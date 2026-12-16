// Host half of AuditLens: configuration, tools, commands, read-only guard,
// system prompt, skills, HTTP routes and the edit-triggered incremental scan.
import z from '@deepseek-ai/schemastery'
import { readFile } from 'node:fs/promises'
import { createUserMessage } from '@deepseek-ai/dsh-llm'
import { AuditService } from './src/service.js'
import { defineAuditTools } from './src/tools.js'
import { defineCommands } from './src/commands.js'
import { buildPromptSection } from './src/prompt.js'
import { registerRoutes } from './src/http.js'
import { semgrepConfigured } from './src/external.js'

export const name = 'dsh-audit-lens'
export const inject = ['tools', 'fs']

export const Config = z.object({
  rulesets: z.array(z.string()).default(['secrets', 'injection', 'deserialization', 'web', 'crypto', 'path', 'config']),
  customRulesDir: z.string().default('.audit-lens/rules'),
  ignoreFile: z.string().default('.audit-lens/ignore.yml'),
  include: z.array(z.string()).default(['**/*']),
  exclude: z.array(z.string()).default([]),
  maxFileBytes: z.number().default(1024 * 1024),
  maxFiles: z.number().default(20000),
  concurrency: z.number().min(1).max(32).default(8),
  severityFloor: z.string().default('low'),
  maxFindings: z.number().default(500),
  autoScanOnEdit: z.boolean().default(false),
  strictModeDefault: z.boolean().default(false),
  reportDir: z.string().default('.audit-lens/reports'),
  ruleBudgetMs: z.number().default(50),
  totalTimeoutMs: z.number().default(120000),
  external: z.object({
    backend: z.string().default('none'),
    semgrepPath: z.string().default(''),
    semgrepConfig: z.string().default('auto'),
    timeoutMs: z.number().default(120000),
  }).default({}),
  skills: z.object({
    suggest: z.boolean().default(true),
    maxHints: z.number().min(0).max(20).default(8),
    include: z.array(z.string()).default([]),
    exclude: z.array(z.string()).default([]),
    bindings: z.any().default({}),
    allowProjectSkills: z.boolean().default(false),
    projectSkillsDir: z.string().default('.audit-lens/skills'),
    trustedRoots: z.array(z.string()).default([]),
  }).default({}),
  progress: z.object({
    throttleMs: z.number().min(100).max(1000).default(250),
    keepCompleted: z.number().min(1).max(200).default(20),
  }).default({}),
})

/** Tools the read-only audit mode blocks. */
export const MUTATING_TOOLS = new Set([
  'write', 'edit', 'apply_patch', 'str_replace_editor', 'delete', 'move', 'bash', 'pwsh', 'run_code', 'cua_run_code', 'terminal_open',
])

const VERSION = '0.1.0'
const READONLY_REASON = 'Read-only audit mode is on: review first. The user can turn it off with /audit-mode off.'

/** Workspace-relative paths touched by a successful write/edit/apply_patch call. */
export function editedPaths(exec) {
  const args = /** @type {any} */ (exec.arguments ?? {})
  if (exec.name === 'apply_patch') {
    const text = typeof args.input === 'string' ? args.input : typeof args.patch === 'string' ? args.patch : ''
    const out = []
    for (const m of text.matchAll(/^\*\*\* (?:Update|Add|Delete) File: (.+)$/gm)) out.push(m[1].trim())
    return out
  }
  const p = args.path ?? args.file_path ?? args.filePath
  return typeof p === 'string' && p.trim() !== '' ? [p.trim()] : []
}

/**
 * @param {any} ctx
 * @param {any} config
 */
export async function apply(ctx, config) {
  const logger = ctx.logger ?? console
  const playbook = await readFile(new URL('./skills/playbook.md', import.meta.url), 'utf8')
    .catch(error => { logger.warn(`[audit-lens] playbook unavailable: ${String(error)}`); return '' })
  const service = new AuditService({ ctx, config, version: VERSION, playbook, logger })
  // Register the disposer before anything can throw, so a failed activation
  // never leaks the storage domain (its name would stay "already open").
  ctx.effect(() => () => service.dispose(), 'audit-lens: service')
  await service.init()

  const cwdOf = async (agent) => {
    const wd = ctx.get('workingDirectory')
    try { const dir = wd?.get?.(agent.session); if (dir) return dir } catch { /* fall through */ }
    return agent?.session?.header?.cwd ?? wd?.defaultDirectory ?? process.cwd()
  }

  // Incremental summaries enter the next step without waking the agent.
  service.onIncremental = (agent, outcome) => {
    try {
      agent.inject(createUserMessage({ content: [{ type: 'text', text: outcome.text }], source: { kind: 'audit-lens' } }))
    } catch (error) {
      logger.warn(`[audit-lens] could not inject audit notice: ${String(error)}`)
    }
  }

  // ── tools ────────────────────────────────────────────────────────────────
  for (const tool of defineAuditTools(service, { cwdOf, authorOf: () => 'model' })) {
    ctx.effect(() => ctx.tools.register(tool), `audit-lens: tool ${tool.name}`)
  }

  // ── read-only audit mode: a synchronous, order-independent hard denial ──
  ctx.effect(() => ctx.tools.guard((exec) => {
    if (!exec.agent || !service.isStrict(exec.agent.id)) return undefined
    if (!MUTATING_TOOLS.has(exec.name)) return undefined
    return { reason: READONLY_REASON, info: { name: 'AuditLensReadOnly', code: 'AUDIT_LENS_READONLY' } }
  }), 'audit-lens: read-only guard')

  // ── external scanner: ask before running a binary outside the sandbox ───
  ctx.on('tools/pre-execute', async (exec, next) => {
    if (exec.name === 'audit_scan' && semgrepConfigured(service.config) && (/** @type {any} */ (exec.arguments ?? {})).external === true) {
      return {
        kind: 'ask',
        reason: 'AuditLens will run the external Semgrep scanner configured in external.segrepPath over the workspace.',
        displayReason: {
          en: 'Allow AuditLens to run the configured Semgrep binary on this workspace?',
          zh: '允许审计透镜在此工作区运行已配置的 Semgrep 外部扫描器？',
        },
      }
    }
    return next()
  })

  // ── auto-scan after edits (debounced in the service) ─────────────────────
  ctx.on('tools/result', (exec, result) => {
    if (!service.config.autoScanOnEdit || result.isError || !exec.agent) return
    if (!['write', 'edit', 'apply_patch'].includes(exec.name)) return
    const files = editedPaths(exec)
    if (files.length > 0) service.scheduleIncremental(exec.agent, files)
  })

  // ── session lifecycle ────────────────────────────────────────────────────
  ctx.on('agent/disposed', ({ agent }) => { service.bus.forgetSession(agent.id) })

  // ── commands (same service as the tools) ─────────────────────────────────
  ctx.inject(['commands'], (scoped) => {
    for (const command of defineCommands(service, ctx)) {
      scoped.effect(() => scoped.commands.register(command), `audit-lens: command ${command.name}`)
    }
  })

  // ── system prompt section (short, per session) ───────────────────────────
  ctx.inject(['systemPrompt'], (scoped) => {
    scoped.effect(() => scoped.systemPrompt.section({
      name: 'audit-lens',
      order: scoped.systemPrompt.getSectionOrder('TOOL_LSP') + 5,
      text: (context) => buildPromptSection(service, context),
      retirement: 'The AuditLens plugin is no longer active.',
    }), 'audit-lens: prompt section')
  })

  // ── HTTP + SSE for the Client half ───────────────────────────────────────
  ctx.inject(['webServer'], (scoped) => {
    scoped.effect(() => registerRoutes(scoped, service), 'audit-lens: http routes')
  })

  // `apply` returns nothing: cordis treats a returned value as the plugin's disposer.
}

// AuditLens 宿主侧：配置、工具、命令、只读守卫、系统提示、技能与 HTTP 路由。
// 漏洞分析由 LLM（智能体）完成；插件只提供登记、复核与中文报告。
import z from '@deepseek-ai/schemastery'
import { readFile } from 'node:fs/promises'
import { AuditService } from './src/service.js'
import { defineAuditTools } from './src/tools.js'
import { defineCommands } from './src/commands.js'
import { buildPromptSection } from './src/prompt.js'
import { registerRoutes } from './src/http.js'

export const name = 'dsh-audit-lens'
export const inject = ['tools', 'fs']

export const Config = z.object({
  severityFloor: z.string().default('low'),
  reportDir: z.string().default('.audit-lens/reports'),
  ignoreFile: z.string().default('.audit-lens/ignore.yml'),
  maxSnippetBytes: z.number().default(8192),
  maxCallChainSteps: z.number().min(1).max(50).default(20),
  strictModeDefault: z.boolean().default(false),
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
})

/** 只读审计模式阻断的工具。 */
export const MUTATING_TOOLS = new Set([
  'write', 'edit', 'apply_patch', 'str_replace_editor', 'delete', 'move', 'bash', 'pwsh', 'run_code', 'cua_run_code', 'terminal_open',
])

const VERSION = '0.2.0'
const READONLY_REASON = '只读审计模式已开启：先分析再改代码。用户可用 /audit-mode off 关闭。'

/**
 * @param {any} ctx
 * @param {any} config
 */
export async function apply(ctx, config) {
  const logger = ctx.logger ?? console
  const playbook = await readFile(new URL('./skills/playbook.md', import.meta.url), 'utf8')
    .catch(error => { logger.warn(`[audit-lens] playbook unavailable: ${String(error)}`); return '' })
  const service = new AuditService({ ctx, config, version: VERSION, playbook, logger })
  // 先注册 disposer：激活失败也不会泄漏存储域（否则重载会报 "already open"）。
  ctx.effect(() => () => service.dispose(), 'audit-lens: service')
  await service.init()

  const cwdOf = async (agent) => {
    const wd = ctx.get('workingDirectory')
    try { const dir = wd?.get?.(agent.session); if (dir) return dir } catch { /* 继续回退 */ }
    return agent?.session?.header?.cwd ?? wd?.defaultDirectory ?? process.cwd()
  }

  // ── 工具 ────────────────────────────────────────────────────────────────
  for (const tool of defineAuditTools(service, { cwdOf, authorOf: () => 'model' })) {
    ctx.effect(() => ctx.tools.register(tool), `audit-lens: tool ${tool.name}`)
  }

  // ── 只读审计模式：同步、与顺序无关的硬拒绝 ──────────────────────────────
  ctx.effect(() => ctx.tools.guard((exec) => {
    if (!exec.agent || !service.isStrict(exec.agent.id)) return undefined
    if (!MUTATING_TOOLS.has(exec.name)) return undefined
    return { reason: READONLY_REASON, info: { name: 'AuditLensReadOnly', code: 'AUDIT_LENS_READONLY' } }
  }), 'audit-lens: read-only guard')

  // ── 命令（与工具共用同一个 service） ────────────────────────────────────
  ctx.inject(['commands'], (scoped) => {
    for (const command of defineCommands(service, ctx)) {
      scoped.effect(() => scoped.commands.register(command), `audit-lens: command ${command.name}`)
    }
  })

  // ── 系统提示段落（每个会话生成一次） ────────────────────────────────────
  ctx.inject(['systemPrompt'], (scoped) => {
    scoped.effect(() => scoped.systemPrompt.section({
      name: 'audit-lens',
      order: scoped.systemPrompt.getSectionOrder('TOOL_LSP') + 5,
      text: (context) => buildPromptSection(service, context),
      retirement: 'AuditLens 插件已停用。',
    }), 'audit-lens: prompt section')
  })

  // ── 客户端页面使用的 HTTP 路由 ──────────────────────────────────────────
  ctx.inject(['webServer'], (scoped) => {
    scoped.effect(() => registerRoutes(scoped, service), 'audit-lens: http routes')
  })

  // apply 不返回值：cordis 会把返回值当作插件的 disposer。
}

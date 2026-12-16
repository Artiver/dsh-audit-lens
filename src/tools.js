// The five audit tools. Parameters carry their own rules; descriptions state
// behaviour and return values; results are bounded so one call never floods
// the context (top findings only, details through audit_findings).
import { defineTool, ToolArgsError, ToolContextUnavailableError } from '@deepseek-ai/dsh-tools'
import { truncate } from './util.js'

const SEVERITY = ['critical', 'high', 'medium', 'low', 'info']
const STATUS = ['open', 'confirmed', 'false_positive', 'accepted']
const FORMATS = ['markdown', 'sarif', 'html']
const OUTPUT_BUDGET = 8000

export const GUIDANCE = {
  section: 'tool:audit-lens',
  order: 'TOOL_LSP',
  text: (available) => {
    const names = typeof available === 'function' ? [] : (available ?? [])
    const has = (n) => names.includes(n)
    return [
      'AuditLens tools scan source code statically (nothing from the repository is executed) and keep findings, triage decisions and reports in a workspace store.',
      has('audit_scan') ? 'Use audit_scan when the user asks to audit, review or secure code, or to check what a change introduced (scope "changed" or "git-diff"). It returns the top findings only; page through audit_findings instead of rescanning.' : '',
      has('audit_triage') ? 'Read the file around a finding before you call audit_triage; a false_positive needs a note naming the mitigation and accepted risk needs an expiry.' : '',
      has('audit_report') ? 'Use audit_report when the user wants a file (Markdown, SARIF 2.1.0 or HTML) for a pull request, CI or archive.' : '',
      has('audit_rules') ? 'audit_rules lists the loaded packs and any custom-rule errors; do not use it to discover findings.' : '',
      'Do not paste raw secrets into the conversation: the tools already mask them.',
    ].filter(Boolean).join('\n')
  },
  retirement: 'The AuditLens tools are no longer available. Findings and reports already written stay in .audit-lens/.',
}

/** Compact one-line-per-finding text that fits the output budget. */
function compactFindings(items, { withSnippet = false } = {}) {
  const lines = []
  let used = 0
  for (const f of items) {
    const cwe = f.cwe?.length ? ` ${f.cwe[0]}` : ''
    const line = `${f.severity.toUpperCase().padEnd(8)} ${f.ruleId}${cwe} ${f.file}:${f.line}${f.status && f.status !== 'open' ? ` [${f.status}]` : ''} #${String(f.fingerprint).slice(0, 12)}\n         ${truncate(f.message, 160)}`
    const marked = withSnippet && f.snippet ? String(f.snippet).split('\n').find(l => l.startsWith('> ')) : undefined
    const extra = marked ? `\n         ${truncate(marked.slice(2), 140)}` : ''
    const block = line + extra
    if (used + block.length > OUTPUT_BUDGET - 600 && lines.length > 0) { lines.push(`… ${items.length - lines.length} more`); break }
    lines.push(block)
    used += block.length
  }
  return lines.join('\n')
}

function cardMeta(value) {
  const v = /** @type {any} */ (value)
  return lossless({
    scanId: v.scanId,
    status: v.status,
    counts: v.summary?.counts,
    total: v.total,
    files: v.summary?.files,
    elapsedMs: v.summary?.elapsedMs,
    suppressed: v.summary?.suppressed,
    top: (v.top ?? []).slice(0, 5).map(f => ({ fingerprint: f.fingerprint, severity: f.severity, ruleId: f.ruleId, file: f.file, line: f.line, message: f.message, cwe: f.cwe?.[0], status: f.status })),
    suggestedSkills: v.suggestedSkills ?? [],
  })
}

const findingItem = { type: 'json' }

/**
 * @param {import('./service.js').AuditService} service
 * @param {{ cwdOf: (agent: any) => Promise<string | undefined>, authorOf: (agent: any) => string }} helpers
 */
export function defineAuditTools(service, { cwdOf, authorOf }) {
  const cwdFor = async (exec) => {
    if (exec.agent === undefined) throw new ToolContextUnavailableError('this audit tool needs an agent session (working directory)')
    const cwd = await cwdOf(exec.agent)
    if (!cwd) throw new ToolContextUnavailableError('the session has no working directory to scan')
    return cwd
  }

  const scan = defineTool({
    name: 'audit_scan',
    host: 'independent',
    guidance: GUIDANCE,
    description: 'Statically scan the workspace, one file or directory, the files changed in this session, or the lines a git diff adds, and return the highest-severity findings with file:line evidence plus a scanId for audit_findings and audit_report. Nothing in the repository is executed.',
    parameters: {
      scope: { type: 'string', required: true, enum: ['workspace', 'file', 'dir', 'changed', 'git-diff'], description: 'workspace: everything under the session directory; file or dir: the path parameter; changed: files edited in this session; git-diff: lines the diff against base adds.' },
      path: { type: 'string', description: 'Workspace-relative file (scope=file) or directory (scope=dir). Required for those scopes.' },
      base: { type: 'string', description: 'Git ref to diff against for scope=git-diff, for example origin/main. Defaults to the working tree versus HEAD when omitted.' },
      rules: { type: 'array', items: { type: 'string' }, description: 'Only run these rule packs or rule ids (secrets, injection, deserialization, web, crypto, path, config, supply-chain). Omit for the configured packs.' },
      severity: { type: 'string', enum: SEVERITY, description: 'Minimum severity to return; defaults to the configured floor.' },
      limit: { type: 'integer', description: 'Maximum findings in the result, 1–50 (default 20). Use audit_findings for the rest.' },
      external: { type: 'boolean', description: 'Also run the configured external scanner (Semgrep) when one is set up. Off by default.' },
    },
    output: {
      schema: {
        type: 'object', additionalProperties: false,
        properties: {
          scanId: { type: 'string', required: true },
          status: { type: 'string', required: true, description: 'completed, partial (some files skipped), cancelled or failed' },
          summary: { type: 'object', required: true, additionalProperties: true, description: 'files, elapsedMs, counts by severity, suppressed, skipped and notes' },
          top: { type: 'array', required: true, items: findingItem, description: 'Findings sorted by severity; each has fingerprint, ruleId, severity, confidence, file, line, snippet (secrets masked), message, remediation, cwe' },
          total: { type: 'integer', required: true, description: 'Findings at or above the severity floor' },
          suggestedSkills: { type: 'array', items: { type: 'json' }, description: 'Skills whose description matches the languages, frameworks or finding categories; load with the skill tool when useful' },
        },
      },
      render: (_args, value) => {
        const v = /** @type {any} */ (value)
        const c = v.summary?.counts ?? {}
        const notes = (v.summary?.notes ?? []).map(n => `note: ${n.code}${n.file ? ` (${n.file})` : ''}${n.message ? `: ${n.message}` : ''}`)
        const skills = (v.suggestedSkills ?? []).map(s => `${s.name} — ${s.reason}`)
        const text = [
          `Audit scan ${v.status}: ${v.total} finding(s) · critical ${c.critical ?? 0} · high ${c.high ?? 0} · medium ${c.medium ?? 0} · low ${c.low ?? 0} · info ${c.info ?? 0} (fingerprint prefix after #)`,
          `${v.summary?.files ?? 0} files in ${((v.summary?.elapsedMs ?? 0) / 1000).toFixed(1)}s${v.summary?.suppressed ? ` · ${v.summary.suppressed} suppressed` : ''} · scanId ${v.scanId}`,
          v.summary?.cwd ? `workspace ${v.summary.cwd}` : '',
          ...notes,
          '',
          compactFindings(v.top ?? [], { withSnippet: true }),
          v.total > (v.top ?? []).length ? `\n… ${v.total - v.top.length} more: call audit_findings(scanId="${v.scanId}") to page through` : '',
          skills.length ? `\nSuggested skills: ${skills.join('; ')}` : '',
        ].filter(x => x !== '').join('\n')
        return [{ type: 'text', text: truncate(text, OUTPUT_BUDGET) }]
      },
      presentationMeta: (_args, value) => cardMeta(value),
    },
    async execute(args, exec) {
      const cwd = await cwdFor(exec)
      if ((args.scope === 'file' || args.scope === 'dir') && (!args.path || args.path.trim() === '')) throw new ToolArgsError([`scope "${args.scope}" requires path`])
      if (args.limit !== undefined && (args.limit < 1 || args.limit > 50)) throw new ToolArgsError(['limit must be between 1 and 50'])
      const result = await service.run({ agent: exec.agent, cwd, scope: args.scope, path: args.path, base: args.base, rules: args.rules, external: args.external, signal: exec.signal })
      const scan = result.scan
      if (scan.status === 'failed') return lossless({ scanId: scan.scanId, status: 'failed', summary: { error: scan.error, files: scan.files, elapsedMs: scan.timings?.total ?? 0, counts: scan.counts }, top: [], total: 0, suggestedSkills: [] })
      const floor = args.severity ?? service.config.severityFloor
      const rank = { critical: 5, high: 4, medium: 3, low: 2, info: 1 }
      const ranked = result.findings.filter(f => rank[f.severity] >= rank[floor]).sort((a, b) => rank[b.severity] - rank[a.severity] || a.file.localeCompare(b.file) || a.line - b.line)
      const limit = args.limit ?? 20
      const top = ranked.slice(0, limit).map(publicFinding)
      return lossless({
        scanId: scan.scanId,
        status: scan.status,
        summary: { files: scan.files, elapsedMs: scan.timings?.total ?? 0, counts: scan.counts, suppressed: result.suppressed.length, skipped: scan.skipped, notes: scan.notes, cwd },
        top,
        total: ranked.length,
        suggestedSkills: scan.suggestedSkills ?? [],
      })
    },
  })

  const findings = defineTool({
    name: 'audit_findings',
    host: 'independent',
    guidance: GUIDANCE,
    description: 'Page through stored findings of the latest or a given scan with filters, 50 per page by default. Each item carries fingerprint, location, masked snippet, remediation and triage status.',
    parameters: {
      scanId: { type: 'string', description: 'Scan to list; defaults to the most recent scan in this workspace.' },
      severity: { type: 'string', enum: SEVERITY, description: 'Only this severity.' },
      status: { type: 'string', enum: [...STATUS, 'fixed'], description: 'Only findings in this triage status.' },
      category: { type: 'string', description: 'Only this rule category, for example injection or secrets.' },
      path: { type: 'string', description: 'Only findings whose file path starts with this prefix.' },
      cursor: { type: 'string', description: 'nextCursor from the previous page.' },
      limit: { type: 'integer', description: 'Items per page, 1–200 (default 50).' },
    },
    output: {
      schema: {
        type: 'object', additionalProperties: false,
        properties: {
          items: { type: 'array', required: true, items: findingItem },
          nextCursor: { type: 'string', description: 'Pass as cursor for the next page; absent on the last page' },
          total: { type: 'integer', required: true },
        },
      },
      render: (_args, value) => {
        const v = /** @type {any} */ (value)
        return [{ type: 'text', text: truncate(`${v.total} finding(s)${v.nextCursor ? ` · page continues with cursor ${v.nextCursor}` : ''}\n${compactFindings(v.items ?? [])}`, OUTPUT_BUDGET) }]
      },
      presentationMeta: (_args, value) => cardMeta({ scanId: undefined, status: 'completed', summary: {}, total: value.total, top: value.items, suggestedSkills: [] }),
    },
    async execute(args, exec) {
      const cwd = await cwdFor(exec)
      if (args.limit !== undefined && (args.limit < 1 || args.limit > 200)) throw new ToolArgsError(['limit must be between 1 and 200'])
      const page = await service.listFindings({ cwd, scanId: args.scanId, severity: args.severity, status: args.status, category: args.category, path: args.path, cursor: args.cursor, limit: args.limit, floor: 'info' })
      return lossless({ items: page.items.map(publicFinding), nextCursor: page.nextCursor, total: page.total })
    },
  })

  const triage = defineTool({
    name: 'audit_triage',
    host: 'independent',
    guidance: GUIDANCE,
    description: 'Record a review decision for one finding by fingerprint: confirmed, false_positive (needs a note naming the mitigation) or accepted risk (needs expiresAt). Decisions persist across scans and appear in reports.',
    parameters: {
      fingerprint: { type: 'string', required: true, description: 'The finding fingerprint shown after # in audit_scan/audit_findings results (a unique prefix of at least 8 characters is enough).' },
      status: { type: 'string', required: true, enum: STATUS, description: 'open reopens a finding; fixed is assigned automatically by a rescan.' },
      note: { type: 'string', description: 'Why: the mitigation for false_positive, the exploit for confirmed, the agreement for accepted. At least 8 characters for false_positive.' },
      severity: { type: 'string', enum: SEVERITY, description: 'Override the scanner severity when the context warrants it; explain in note.' },
      expiresAt: { type: 'string', description: 'ISO date when an accepted risk should be raised again; required for accepted.' },
    },
    output: {
      schema: {
        type: 'object', additionalProperties: false,
        properties: { updated: { type: 'json', required: true }, counts: { type: 'object', required: true, additionalProperties: true } },
      },
      render: (_args, value) => {
        const v = /** @type {any} */ (value)
        const c = v.counts ?? {}
        return [{ type: 'text', text: `Updated ${v.updated.ruleId} ${v.updated.file}:${v.updated.line} → ${v.updated.status}${v.updated.severity ? ` (${v.updated.severity})` : ''}. Workspace: ${c.open ?? 0} open · ${c.confirmed ?? 0} confirmed · ${c.false_positive ?? 0} false positive · ${c.accepted ?? 0} accepted · ${c.fixed ?? 0} fixed.` }]
      },
    },
    async execute(args, exec) {
      const cwd = await cwdFor(exec)
      const r = await service.triage({ cwd, fingerprint: args.fingerprint, status: args.status, note: args.note, severity: args.severity, expiresAt: args.expiresAt, author: authorOf(exec.agent) })
      return lossless({ updated: publicFinding(r.updated), counts: r.counts })
    },
  })

  const report = defineTool({
    name: 'audit_report',
    host: 'independent',
    guidance: GUIDANCE,
    description: 'Write a report for the latest or a given scan into the workspace (.audit-lens/reports by default) as Markdown, SARIF 2.1.0 or self-contained HTML, and return its path and summary. When the workspace is read-only the Markdown body is returned inline instead.',
    parameters: {
      scanId: { type: 'string', description: 'Scan to report; defaults to the most recent scan.' },
      format: { type: 'string', enum: FORMATS, description: 'Report format (default markdown). SARIF for CI, HTML for archives.' },
      outputPath: { type: 'string', description: 'Workspace-relative file path; defaults to <reportDir>/<scanId>.<ext>.' },
    },
    output: {
      schema: {
        type: 'object', additionalProperties: false,
        properties: {
          path: { type: 'string', description: 'Workspace-relative path of the written report; absent when not writable' },
          written: { type: 'boolean', required: true },
          bytes: { type: 'integer' },
          inline: { type: 'string', description: 'Markdown body when the workspace is not writable' },
          reason: { type: 'string' },
          summary: { type: 'object', required: true, additionalProperties: true },
        },
      },
      render: (_args, value) => {
        const v = /** @type {any} */ (value)
        if (v.written) return [{ type: 'text', text: `Report written to ${v.path} (${v.bytes} bytes). Scan ${v.summary.scanId}: ${v.summary.findings} findings, ${v.summary.counts?.critical ?? 0} critical, ${v.summary.counts?.high ?? 0} high${v.summary.truncated ? ' · truncated at the size limit' : ''}.` }]
        return [{ type: 'text', text: truncate(`The workspace is not writable (${v.reason ?? 'read-only'}); report follows inline.\n\n${v.inline ?? ''}`, OUTPUT_BUDGET) }]
      },
      presentationMeta: (_args, value) => {
        const v = /** @type {any} */ (value)
        return lossless({ report: { path: v.path, written: v.written, bytes: v.bytes, format: _args.format ?? 'markdown' }, counts: v.summary?.counts, findings: v.summary?.findings, scanId: v.summary?.scanId })
      },
    },
    async execute(args, exec) {
      const cwd = await cwdFor(exec)
      const r = await service.report({ cwd, scanId: args.scanId, format: args.format ?? 'markdown', outputPath: args.outputPath })
      return lossless({ path: r.path, written: r.written, bytes: r.bytes, inline: r.inline, reason: r.reason, summary: r.summary })
    },
  })

  const rules = defineTool({
    name: 'audit_rules',
    host: 'independent',
    guidance: GUIDANCE,
    description: 'List the loaded AuditLens rule packs, their sizes and any custom-rule loading errors, or reload custom rules from .audit-lens/rules after editing them.',
    parameters: {
      action: { type: 'string', enum: ['list', 'reload'], description: 'reload re-reads custom rules and the ignore file (default list).' },
    },
    output: {
      schema: {
        type: 'object', additionalProperties: false,
        properties: {
          rulesets: { type: 'array', required: true, items: { type: 'json' } },
          count: { type: 'integer', required: true },
          errors: { type: 'array', required: true, items: { type: 'string' } },
          version: { type: 'string' },
          customRulesDir: { type: 'string', description: 'Workspace directory scanned for custom rule files' },
          storage: { type: 'object', additionalProperties: true, description: 'Where findings persist: degraded true means the storage domain was unavailable and JSON files under .audit-lens/db are used instead' },
        },
      },
      render: (_args, value) => {
        const v = /** @type {any} */ (value)
        const storage = v.storage?.degraded ? `\nStorage: degraded — ${v.storage.error ?? 'storage domain unavailable'}; using ${v.storage.location}` : ''
        return [{ type: 'text', text: truncate(`${v.count} rules loaded${v.version ? ` (set ${v.version})` : ''}: ${(v.rulesets ?? []).map(r => `${r.name} ${r.rules}`).join(', ')}.${v.errors?.length ? `\nErrors:\n- ${v.errors.join('\n- ')}` : ''}${storage}`, OUTPUT_BUDGET) }]
      },
    },
    async execute(args, exec) {
      const cwd = await cwdFor(exec)
      if (args.action === 'reload') await service.reloadWorkspace(cwd)
      return lossless(await service.rulesInfo(cwd))
    },
  })

  return [scan, findings, triage, report, rules]
}

/** Strip internal bookkeeping from a finding before it leaves the service. */
function publicFinding(f) {
  const { scanIds, createdAt, updatedAt, triageAuthor, suppressedBy, ...rest } = f
  return lossless(rest)
}

/** Remove `undefined` properties recursively: tool values must be lossless JSON. */
export function lossless(value) {
  if (Array.isArray(value)) return value.map(lossless)
  if (value && typeof value === 'object') {
    const out = {}
    for (const [k, v] of Object.entries(value)) if (v !== undefined) out[k] = lossless(v)
    return out
  }
  return value
}

// Slash commands: the human entry points. Every command calls the same
// AuditService methods the tools use, so results and errors match.
import { truncate, formatMs } from './util.js'

const SEV = ['critical', 'high', 'medium', 'low', 'info']

/** @param {import('./service.js').AuditService} service @param {any} ctx */
export function defineCommands(service, ctx) {
  const cwdOf = async (agent) => {
    try {
      const dir = ctx.get('workingDirectory')?.get?.(agent.session)
      if (dir) return dir
    } catch { /* fall through */ }
    return agent.session?.header?.cwd ?? ctx.get('workingDirectory')?.defaultDirectory ?? process.cwd()
  }

  /** @param {any} result @param {number} top */
  const summaryText = (result, top = 10) => {
    const scan = result.scan
    if (scan.status === 'failed') return `Audit failed: ${scan.error ?? 'unknown error'}`
    if (scan.status === 'cancelled') return `Audit cancelled after ${scan.files} file(s); ${result.findings.length} finding(s) were kept.`
    const c = scan.counts
    const lines = [
      `AuditLens ${scan.status}: ${result.findings.length} finding(s) in ${scan.files} file(s) · ${formatMs(scan.timings?.total ?? 0)} · scope ${scan.scope}`,
      `  critical ${c.critical} · high ${c.high} · medium ${c.medium} · low ${c.low} · info ${c.info}${result.suppressed.length ? ` · ${result.suppressed.length} suppressed` : ''}`,
    ]
    const skipped = scan.skipped ?? {}
    if (skipped.oversized || skipped.unreadable || skipped.limit) lines.push(`  skipped: ${[skipped.oversized ? `${skipped.oversized} oversized` : '', skipped.unreadable ? `${skipped.unreadable} unreadable` : '', skipped.limit ? 'file limit reached' : ''].filter(Boolean).join(', ')}`)
    for (const n of scan.notes ?? []) lines.push(`  note: ${n.code}${n.file ? ` (${n.file})` : ''}${n.message ? `: ${n.message}` : ''}`)
    const ranked = [...result.findings].sort((a, b) => SEV.indexOf(a.severity) - SEV.indexOf(b.severity))
    for (const f of ranked.slice(0, top)) lines.push(`  ${f.severity.toUpperCase().padEnd(8)} ${f.ruleId}  ${f.file}:${f.line}  ${f.message}`)
    if (ranked.length > top) lines.push(`  … ${ranked.length - top} more (audit_findings)`)
    if (scan.suggestedSkills?.length) lines.push(`  suggested skills: ${scan.suggestedSkills.map(s => `${s.name} (${s.reason})`).join(', ')}`)
    lines.push(`  scanId ${scan.scanId} · /audit-report to export`)
    return lines.join('\n')
  }

  const runCommand = async (invocation, scope, extra = {}) => {
    const cwd = await cwdOf(invocation.agent)
    const result = await service.run({ agent: invocation.agent, cwd, scope, ...extra, signal: invocation.signal })
    return result
  }

  const parseAuditInput = (raw) => {
    const tokens = raw.trim().split(/\s+/).filter(Boolean)
    const out = { scope: 'workspace' }
    for (const t of tokens) {
      if (t === '--changed') out.scope = 'changed'
      else if (t === '--diff') out.scope = 'git-diff'
      else if (t.startsWith('--base=')) out.base = t.slice(7)
      else if (t.startsWith('--rules=')) out.rules = t.slice(8).split(',').map(s => s.trim()).filter(Boolean)
      else if (t.startsWith('--')) { /* unknown flag: ignored */ }
      else if (out.base === undefined && out.scope === 'git-diff') out.base = t
      else if (out.path === undefined) out.path = t
    }
    if (out.path !== undefined && out.scope === 'workspace') {
      out.scope = out.path.endsWith('/') ? 'dir' : 'file'
    }
    return out
  }

  return [
    {
      name: 'audit',
      description: 'Scan the workspace, a path, this session\'s changes or a git diff for security findings',
      input: { hint: '[path|--changed|--diff [base]] [--rules=secrets,injection]' },
      async handler(invocation) {
        try {
          const args = parseAuditInput(invocation.rawInput)
          const result = await runCommand(invocation, args.scope, { path: args.path, base: args.base, rules: args.rules })
          return { kind: 'success', text: summaryText(result) }
        } catch (error) {
          return { kind: 'error', text: `Audit failed: ${error instanceof Error ? error.message : String(error)}` }
        }
      },
    },
    {
      name: 'audit-changed',
      description: 'Audit only the files edited in this session',
      async handler(invocation) {
        try {
          const result = await runCommand(invocation, 'changed')
          if (result.scan.status === 'completed' && result.scan.files === 0) return { kind: 'success', text: 'No edited files to audit in this session yet.' }
          return { kind: 'success', text: summaryText(result) }
        } catch (error) {
          return { kind: 'error', text: `Audit failed: ${error instanceof Error ? error.message : String(error)}` }
        }
      },
    },
    {
      name: 'audit-report',
      description: 'Export the latest scan as a Markdown, SARIF or HTML report',
      input: { hint: '[md|sarif|html]' },
      async handler(invocation) {
        try {
          const raw = invocation.rawInput.trim().toLowerCase()
          const format = raw.startsWith('sarif') ? 'sarif' : raw.startsWith('html') ? 'html' : 'markdown'
          const cwd = await cwdOf(invocation.agent)
          const r = await service.report({ cwd, format })
          if (r.written) return { kind: 'success', text: `Report written to ${r.path} (${r.bytes} bytes): ${r.summary.findings} findings, ${r.summary.counts.critical} critical, ${r.summary.counts.high} high${r.summary.truncated ? ' · truncated at the size limit' : ''}.` }
          return { kind: 'success', text: truncate(`The workspace is not writable (${r.reason ?? 'read-only'}); report follows inline.\n\n${r.inline ?? ''}`, 6000) }
        } catch (error) {
          return { kind: 'error', text: `Report failed: ${error instanceof Error ? error.message : String(error)}` }
        }
      },
    },
    {
      name: 'audit-mode',
      description: 'Toggle read-only audit mode for this session (blocks write, edit, apply_patch and shell tools)',
      input: { hint: '[readonly|off|status]' },
      async handler(invocation) {
        try {
          const arg = invocation.rawInput.trim().toLowerCase()
          if (arg === '' || arg === 'status') {
            const on = service.isStrict(invocation.agent.id)
            return { kind: 'success', text: on ? 'Read-only audit mode is ON. /audit-mode off restores write and shell tools.' : 'Read-only audit mode is off. /audit-mode readonly blocks write/edit/apply_patch/shell tools for this session.' }
          }
          if (arg !== 'readonly' && arg !== 'on' && arg !== 'off') return { kind: 'error', text: 'Usage: /audit-mode readonly | off' }
          const on = arg !== 'off'
          await service.setStrict(invocation.agent.id, on)
          return { kind: 'success', text: on ? 'Read-only audit mode ON: write, edit, apply_patch and shell tools are blocked for this session. /audit-mode off restores them.' : 'Read-only audit mode OFF: write and shell tools are available again.' }
        } catch (error) {
          return { kind: 'error', text: `Mode change failed: ${error instanceof Error ? error.message : String(error)}` }
        }
      },
    },
    {
      name: 'audit-status',
      description: "Show the running scan's progress or the latest audit result for this session",
      async handler(invocation) {
        try {
          const sessionId = invocation.agent.id
          const active = service.activeFor(sessionId)
          if (active) {
            const pct = active.filesTotal !== null && active.filesTotal > 0 ? `${Math.round(100 * active.filesDone / active.filesTotal)}%` : `${active.filesDone} file(s) found`
            const eta = active.etaMs ? ` · ~${Math.ceil(active.etaMs / 1000)}s left` : ''
            return { kind: 'success', text: `Scan ${active.scanId} is running: ${active.phase} ${pct} · critical ${active.findings.critical} · high ${active.findings.high}${eta}${active.cancelling ? ' · cancelling' : ''}` }
          }
          const cwd = await cwdOf(invocation.agent)
          const ws = await service.workspace(cwd)
          const last = ws.store.latestScan()
          if (!last) return { kind: 'success', text: 'No scan yet. Run /audit to scan the workspace.' }
          const c = last.counts
          const skills = (last.suggestedSkills ?? []).map(s => `${s.name} (${s.reason})`).join(', ')
          return { kind: 'success', text: `Last scan ${last.scanId}: ${last.status} · ${last.files} files · critical ${c.critical} · high ${c.high} · medium ${c.medium} · low ${c.low}${skills ? `\nSuggested skills: ${skills}` : ''}${service.isStrict(sessionId) ? '\nRead-only audit mode is ON.' : ''}` }
        } catch (error) {
          return { kind: 'error', text: `Status failed: ${error instanceof Error ? error.message : String(error)}` }
        }
      },
    },
    {
      name: 'audit-trust-skills',
      description: 'Trust or stop trusting this repository\'s .audit-lens/skills so the model can be advised to load them',
      input: { hint: 'on|off' },
      async handler(invocation) {
        try {
          const arg = invocation.rawInput.trim().toLowerCase()
          if (arg !== 'on' && arg !== 'off') return { kind: 'error', text: 'Usage: /audit-trust-skills on | off. Skills in a repository are prompts: trust only repositories you have reviewed.' }
          if (service.activeFor(invocation.agent.id)) return { kind: 'error', text: 'A scan is running. Saving configuration reloads AuditLens and would interrupt it; cancel the scan first (Cancel button or /audit-status).' }
          const cwd = await cwdOf(invocation.agent)
          const roots = await service.trustSkills(cwd, arg === 'on')
          return { kind: 'success', text: arg === 'on' ? `Trusted project skills in ${cwd}. AuditLens reloads its configuration; later scans suggest skills from ${cwd}/.audit-lens/skills.` : `Stopped trusting project skills in ${cwd}. ${roots.length} root(s) remain trusted.` }
        } catch (error) {
          return { kind: 'error', text: `Trust change failed: ${error instanceof Error ? error.message : String(error)}` }
        }
      },
    },
  ]
}

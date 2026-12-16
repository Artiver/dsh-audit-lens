// Report rendering: Markdown, SARIF 2.1.0 and a self-contained HTML page.
// Every dynamic value is escaped; reports never include scripts or external
// resources, and oversized reports are truncated with an explicit notice.
import { toIso } from './util.js'

export const REPORT_MAX_BYTES = 2 * 1024 * 1024
const SEV_ORDER = ['critical', 'high', 'medium', 'low', 'info']
const SARIF_LEVEL = { critical: 'error', high: 'error', medium: 'warning', low: 'note', info: 'note' }
const SARIF_SCORE = { critical: '9.0', high: '7.0', medium: '5.0', low: '3.0', info: '1.0' }
const SEV_LABEL = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', info: 'Info' }
const STATUS_LABEL = { open: 'Open', confirmed: 'Confirmed', false_positive: 'False positive', fixed: 'Fixed', accepted: 'Accepted risk' }

/** @param {unknown} s */
function mdEscape(s) {
  return String(s ?? '').replace(/([\\`*_[\]{}()#+!|>~])/g, '\\$1').replace(/\r?\n/g, ' ')
}

/** @param {unknown} s */
function htmlEscape(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]))
}

/** @param {string} lang */
function fenceLang(file) {
  const ext = file.split('.').pop()?.toLowerCase()
  const map = { js: 'js', mjs: 'js', cjs: 'js', jsx: 'jsx', ts: 'ts', tsx: 'tsx', py: 'python', go: 'go', java: 'java', kt: 'kotlin', rb: 'ruby', php: 'php', cs: 'csharp', sh: 'bash', bash: 'bash', ps1: 'powershell', yml: 'yaml', yaml: 'yaml', json: 'json', tf: 'hcl', sql: 'sql' }
  return map[ext] ?? ''
}

/** @param {any[]} findings @param {string} status */
function bySeverity(findings) {
  const groups = new Map(SEV_ORDER.map(s => [s, []]))
  for (const f of findings) groups.get(f.severity)?.push(f)
  return groups
}

function triageStats(findings) {
  const stats = { open: 0, confirmed: 0, false_positive: 0, fixed: 0, accepted: 0 }
  for (const f of findings) if (f.status in stats) stats[f.status] += 1
  return stats
}

function headerLines(scan) {
  return [
    `- Workspace: \`${mdEscape(scan.cwd)}\``,
    `- Scope: ${mdEscape(scan.scope)}${scan.path ? ` (\`${mdEscape(scan.path)}\`)` : ''}${scan.base ? ` against \`${mdEscape(scan.base)}\`` : ''}`,
    `- Scanned: ${scan.files} files (${(scan.bytes / 1024).toFixed(1)} KiB) in ${(scan.timings?.total ?? (scan.endedAt - scan.startedAt)) / 1000}s`,
    `- Rulesets: ${mdEscape((scan.rulesets ?? []).join(', '))} (rule set ${mdEscape(scan.ruleSetVersion)})`,
    `- Status: ${mdEscape(scan.status)} · ${toIso(scan.endedAt)}`,
  ]
}

/**
 * @param {any} scan @param {any[]} findings @param {number} [suppressedCount]
 * @returns {{ text: string, truncated: boolean }}
 */
export function renderMarkdown(scan, findings, suppressedCount = 0) {
  const parts = ['# Code audit report', '', ...headerLines(scan), '']
  const counts = scan.counts ?? { critical: 0, high: 0, medium: 0, low: 0, info: 0 }
  parts.push('## Summary', '')
  parts.push('| Critical | High | Medium | Low | Info | Total | Suppressed |', '|---|---|---|---|---|---|---|')
  parts.push(`| ${counts.critical} | ${counts.high} | ${counts.medium} | ${counts.low} | ${counts.info} | ${findings.length} | ${suppressedCount} |`, '')
  const tri = triageStats(findings)
  parts.push(`Triage: ${tri.open} open · ${tri.confirmed} confirmed · ${tri.false_positive} false positive · ${tri.accepted} accepted risk · ${tri.fixed} fixed`, '')
  const skipped = scan.skipped ?? {}
  const skipNotes = []
  if (skipped.oversized) skipNotes.push(`${skipped.oversized} file(s) over the size limit`)
  if (skipped.unreadable) skipNotes.push(`${skipped.unreadable} unreadable file(s)`)
  if (skipped.links) skipNotes.push(`${skipped.links} symbolic link(s) not followed`)
  if (skipped.limit) skipNotes.push('file limit reached; the scan is incomplete')
  if (skipNotes.length) parts.push(`Skipped: ${skipNotes.join(', ')}.`, '')
  for (const note of scan.notes ?? []) {
    parts.push(`- ⚠ ${mdEscape(note.code)}${note.file ? ` in \`${mdEscape(note.file)}\`` : ''}${note.rule ? ` (rule ${mdEscape(note.rule)})` : ''}${note.message ? `: ${mdEscape(note.message)}` : ''}`)
  }
  if ((scan.notes ?? []).length) parts.push('')
  if (scan.external?.backend) parts.push(`External scanner: ${mdEscape(scan.external.backend)} (${scan.external.findings ?? 0} findings).`, '')

  let truncated = false
  let budget = REPORT_MAX_BYTES
  const fixed = findings.filter(f => f.status === 'fixed')
  const active = findings.filter(f => f.status !== 'fixed')
  parts.push('## Findings', '')
  const groups = bySeverity(active)
  for (const sev of SEV_ORDER) {
    const list = groups.get(sev) ?? []
    if (list.length === 0) continue
    parts.push(`### ${SEV_LABEL[sev]} (${list.length})`, '')
    for (const f of list) {
      const block = findingBlock(f)
      if (budget - block.length < 4096) { truncated = true; break }
      budget -= block.length
      parts.push(...block)
    }
    if (truncated) break
  }
  if (active.length === 0) parts.push('No findings at or above the configured severity floor.', '')
  if (fixed.length > 0 && !truncated) {
    parts.push(`## Fixed since the previous scan (${fixed.length})`, '')
    for (const f of fixed) {
      const line = `- ${mdEscape(f.ruleId)} — \`${mdEscape(f.file)}:${f.line}\``
      if (budget - line.length < 2048) { truncated = true; break }
      budget -= line.length
      parts.push(line)
    }
    parts.push('')
  }
  if (suppressedCount > 0 && !truncated) {
    parts.push(`## Suppressed (${suppressedCount})`, '', 'Hidden by `.audit-lens/ignore.yml`, inline directives or the baseline; pass `includeSuppressed` to `audit_findings` to list them.', '')
  }
  if (truncated) parts.push('', `_Report truncated: the remaining findings are available through the audit_findings tool or the audit panel._`)
  parts.push('---', `_Generated by AuditLens ${mdEscape(scan.ruleSetVersion)} · scan ${mdEscape(scan.scanId)}_`, '')
  return { text: parts.join('\n'), truncated }
}

function findingBlock(f) {
  const lines = []
  lines.push(`#### ${mdEscape(f.message)} — \`${mdEscape(f.file)}:${f.line}\``, '')
  lines.push(`- Rule: \`${mdEscape(f.ruleId)}\` · ${SEV_LABEL[f.severity]} · confidence ${f.confidence} · ${STATUS_LABEL[f.status] ?? f.status}`)
  if (f.cwe?.length) lines.push(`- CWE: ${f.cwe.map(c => mdEscape(c)).join(', ')}`)
  if (f.tags?.length) lines.push(`- Tags: ${f.tags.map(t => `\`${mdEscape(t)}\``).join(' ')}`)
  if (f.alsoAt?.length) lines.push(`- Also at: ${f.alsoAt.slice(0, 20).map(n => `line ${n}`).join(', ')}`)
  lines.push(`- Fingerprint: \`${mdEscape(f.fingerprint)}\``, '')
  if (f.snippet) lines.push('```' + fenceLang(f.file), mdEscapeCode(f.snippet), '```', '')
  if (f.remediation) lines.push(`**Remediation:** ${mdEscape(f.remediation)}`, '')
  if (f.note) lines.push(`**Note:** ${mdEscape(f.note)}`, '')
  return lines
}

function mdEscapeCode(s) {
  // Inside a fenced block only a fence-shaped line needs neutralising.
  return String(s ?? '').replace(/^(\s*)(`{3,})/gm, '$1\u200b$2').replace(/^(~~~)/gm, '\u200b$1')
}

/** @param {string} p */
function sarifUri(p) {
  return String(p).replace(/\\/g, '/').split('/').map(encodeURIComponent).join('/')
}

/** SARIF 2.1.0 — validated shape: tool.driver.rules[] and results[]. */
export function renderSarif(scan, findings, pluginVersion = '0.1.0') {
  const rules = new Map()
  const results = []
  let truncated = false
  for (const f of findings) {
    if (!rules.has(f.ruleId)) {
      rules.set(f.ruleId, {
        id: f.ruleId,
        name: f.ruleId,
        shortDescription: { text: f.message },
        fullDescription: { text: `${f.message} (${f.category})` },
        help: { text: f.remediation ?? f.message },
        helpUri: f.cwe?.[0] ? `https://cwe.mitre.org/data/definitions/${f.cwe[0].replace('CWE-', '')}.html` : undefined,
        defaultConfiguration: { level: SARIF_LEVEL[f.severity] ?? 'note' },
        properties: { 'security-severity': SARIF_SCORE[f.severity] ?? '1.0', tags: ['security', f.category, ...(f.tags ?? [])] },
      })
    }
    results.push({
      ruleId: f.ruleId,
      level: SARIF_LEVEL[f.severity] ?? 'note',
      message: { text: `${f.message} — ${f.file}:${f.line}${f.status !== 'open' ? ` [${STATUS_LABEL[f.status] ?? f.status}]` : ''}` },
      locations: [{
        physicalLocation: {
          artifactLocation: { uri: sarifUri(f.file), uriBaseId: '%SRCROOT%' },
          region: { startLine: f.line, ...(f.column ? { startColumn: f.column } : {}), ...(f.snippet ? { snippet: { text: String(f.snippet).split('\n')[0].slice(0, 300) } } : {}) },
        },
      }],
      partialFingerprints: { 'auditLens/v1': f.fingerprint },
      properties: { status: f.status, confidence: f.confidence, cwe: f.cwe ?? [], ...(f.alsoAt?.length ? { alsoAt: f.alsoAt } : {}) },
    })
    if (results.length >= 5000) { truncated = true; break }
  }
  const sarif = {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [{
      tool: {
        driver: {
          name: 'AuditLens',
          version: pluginVersion,
          semanticVersion: pluginVersion,
          informationUri: 'https://github.com/deepseek-ai/deepseek-harness',
          rules: [...rules.values()],
        },
      },
      invocations: [{
        executionSuccessful: scan.status !== 'failed',
        endTimeUtc: toIso(scan.endedAt),
        properties: { scanId: scan.scanId, scope: scan.scope, status: scan.status, files: scan.files, ruleSetVersion: scan.ruleSetVersion, workspace: scan.cwd },
      }],
      originalUriBaseIds: { '%SRCROOT%': { uri: 'file:///' } },
      columnKind: 'utf16CodeUnits',
      results,
      properties: { tags: ['security'], ...(truncated ? { truncated: true } : {}) },
    }],
  }
  return { json: sarif, truncated }
}

/** Self-contained HTML: inline CSS only, no scripts, no external resources. */
export function renderHtml(scan, findings, suppressedCount = 0) {
  const counts = scan.counts ?? { critical: 0, high: 0, medium: 0, low: 0, info: 0 }
  const tri = triageStats(findings)
  const rows = []
  let truncated = false
  let budget = REPORT_MAX_BYTES - 16384
  for (const sev of SEV_ORDER) {
    for (const f of findings.filter(x => x.severity === sev && x.status !== 'fixed')) {
      const row = `<tr class="f-${htmlEscape(f.severity)}"><td><span class="sev s-${htmlEscape(f.severity)}">${htmlEscape(SEV_LABEL[f.severity])}</span></td><td><a name="f${rows.length}"></a><code>${htmlEscape(f.ruleId)}</code><div class="msg">${htmlEscape(f.message)}</div><div class="meta">${htmlEscape(STATUS_LABEL[f.status] ?? f.status)} · confidence ${htmlEscape(f.confidence)}${f.cwe?.length ? ` · ${htmlEscape(f.cwe.join(', '))}` : ''}</div></td><td><code class="loc">${htmlEscape(f.file)}:${f.line}</code>${f.alsoAt?.length ? `<div class="meta">+${f.alsoAt.length} more</div>` : ''}<pre class="snippet">${htmlEscape(f.snippet)}</pre></td><td class="rem">${htmlEscape(f.remediation ?? '')}</td></tr>`
      if (row.length > budget) { truncated = true; break }
      budget -= row.length
      rows.push(row)
    }
    if (truncated) break
  }
  const css = `body{font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"PingFang SC","Microsoft YaHei",sans-serif;color:#1f2937;background:#f8fafc;margin:0;padding:24px}h1{font-size:22px;margin:0 0 4px}.sub{color:#64748b;margin:0 0 20px}.cards{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:20px}.card{background:#fff;border:1px solid #e2e8f0;border-radius:10px;padding:12px 16px;min-width:110px}.card b{display:block;font-size:22px}.card span{color:#64748b;font-size:12px}table{width:100%;border-collapse:collapse;background:#fff;border:1px solid #e2e8f0;border-radius:8px;overflow:hidden}th,td{padding:10px 12px;border-bottom:1px solid #eef2f7;vertical-align:top;text-align:left}th{background:#f1f5f9;font-size:12px;text-transform:uppercase;letter-spacing:.03em;color:#475569}.sev{display:inline-block;padding:1px 8px;border-radius:999px;font-size:12px;font-weight:600;color:#fff}.s-critical{background:#b91c1c}.s-high{background:#c2410c}.s-medium{background:#b45309}.s-low{background:#15803d}.s-info{background:#475569}code{font:12px/1.4 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}.msg{margin:2px 0}.meta{color:#64748b;font-size:12px}.loc{white-space:nowrap}pre.snippet{margin:6px 0 0;padding:8px;background:#0f172a;color:#e2e8f0;border-radius:6px;white-space:pre-wrap;word-break:break-word;max-width:520px;font:12px/1.4 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}.rem{color:#334155;font-size:13px;max-width:360px}.note{background:#fffbeb;border:1px solid #fde68a;border-radius:8px;padding:10px 14px;margin:0 0 16px}footer{color:#94a3b8;font-size:12px;margin-top:20px}`
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="no-referrer"><title>Code audit report — ${htmlEscape(scan.cwd.split(/[\\/]/).pop() || scan.cwd)}</title><style>${css}</style></head><body><h1>Code audit report</h1><p class="sub">${htmlEscape(scan.cwd)} · ${htmlEscape(scan.scope)}${scan.base ? ` vs ${htmlEscape(scan.base)}` : ''} · ${htmlEscape(toIso(scan.endedAt))} · ${scan.files} files in ${((scan.timings?.total ?? 0) / 1000).toFixed(1)}s · status ${htmlEscape(scan.status)}</p><div class="cards">${SEV_ORDER.map(s => `<div class="card"><b>${counts[s] ?? 0}</b><span>${SEV_LABEL[s]}</span></div>`).join('')}<div class="card"><b>${tri.confirmed}</b><span>Confirmed</span></div><div class="card"><b>${tri.false_positive}</b><span>False positives</span></div><div class="card"><b>${suppressedCount}</b><span>Suppressed</span></div></div>${(scan.notes ?? []).length ? `<div class="note">${htmlEscape(scan.notes.map(n => `${n.code}${n.file ? `: ${n.file}` : ''}${n.rule ? ` (${n.rule})` : ''}`).join('; '))}</div>` : ''}<table><thead><tr><th>Severity</th><th>Finding</th><th>Location</th><th>Remediation</th></tr></thead><tbody>${rows.join('') || '<tr><td colspan="4">No findings at or above the configured severity floor.</td></tr>'}</tbody></table>${truncated ? '<p class="note">Report truncated: remaining findings are available through audit_findings.</p>' : ''}<footer>Generated by AuditLens rule set ${htmlEscape(scan.ruleSetVersion)} · scan ${htmlEscape(scan.scanId)}</footer></body></html>`
}

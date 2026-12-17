// 报告渲染：Markdown、SARIF 2.1.0 与自包含 HTML，全部使用中文。
// 每个漏洞固定呈现四段证据：漏洞片段代码、代码位置、漏洞原理、调用链；
// 所有动态值都会转义，报告不包含脚本或外部资源，超长时显式截断。
import { toIso } from './util.js'
import { SEV_LABEL, CONF_LABEL } from './findings.js'

export const REPORT_MAX_BYTES = 2 * 1024 * 1024
const SEV_ORDER = ['critical', 'high', 'medium', 'low', 'info']
const SARIF_LEVEL = { critical: 'error', high: 'error', medium: 'warning', low: 'note', info: 'note' }
const SARIF_SCORE = { critical: '9.0', high: '7.0', medium: '5.0', low: '3.0', info: '1.0' }
const STATUS_LABEL = { open: '待处理', confirmed: '已确认', false_positive: '误报', fixed: '已修复', accepted: '接受风险' }
const STATUS_ORDER = ['open', 'confirmed', 'false_positive', 'accepted', 'fixed']

/** @param {unknown} s */
function mdEscape(s) {
  return String(s ?? '').replace(/([\\`*_[\]<>|~])/g, '\\$1').replace(/\r?\n/g, ' ')
}

/** @param {unknown} s */
function htmlEscape(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]))
}

/** @param {string} file */
function fenceLang(file) {
  const ext = String(file ?? '').split('.').pop()?.toLowerCase()
  const map = { js: 'js', mjs: 'js', cjs: 'js', jsx: 'jsx', ts: 'ts', tsx: 'tsx', py: 'python', go: 'go', java: 'java', kt: 'kotlin', rb: 'ruby', php: 'php', cs: 'csharp', sh: 'bash', bash: 'bash', ps1: 'powershell', yml: 'yaml', yaml: 'yaml', json: 'json', tf: 'hcl', sql: 'sql', html: 'html', vue: 'vue' }
  return map[ext] ?? ''
}

/** 代码围栏内只需中和与围栏同形的行。 */
function mdEscapeCode(s) {
  return String(s ?? '').replace(/^(\s*)(`{3,})/gm, '$1\u200b$2').replace(/^(~~~)/gm, '\u200b$1')
}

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

/** 片段代码带行号，读者不用回文件就能定位。 */
function numberedSnippet(snippet, startLine) {
  const lines = String(snippet ?? '').replace(/\r\n/g, '\n').split('\n')
  const start = Number.isInteger(startLine) && startLine > 0 ? startLine : 1
  const width = String(start + lines.length - 1).length
  return lines.map((line, i) => `${String(start + i).padStart(width, ' ')} | ${line}`).join('\n')
}

/** @param {any} audit */
function headerLines(audit) {
  return [
    `- 工作区：\`${mdEscape(audit.cwd)}\``,
    `- 审计记录：\`${mdEscape(audit.auditId)}\``,
    `- 分析模型：${audit.model ? mdEscape(audit.model) : '未记录'}`,
    `- 时间：${mdEscape(toIso(audit.startedAt))} · 状态：${mdEscape(audit.status === 'completed' ? '已完成' : audit.status === 'in_progress' ? '进行中' : '失败')}`,
  ]
}

/**
 * @param {any} audit @param {any[]} findings @param {number} [suppressedCount]
 * @returns {{ text: string, truncated: boolean }}
 */
export function renderMarkdown(audit, findings, suppressedCount = 0) {
  const parts = ['# 代码审计报告', '', ...headerLines(audit), '']
  const counts = audit.counts ?? { critical: 0, high: 0, medium: 0, low: 0, info: 0 }
  parts.push('## 漏洞概览', '')
  parts.push('| 严重 | 高危 | 中危 | 低危 | 提示 | 合计 | 已抑制 |', '|---|---|---|---|---|---|---|')
  parts.push(`| ${counts.critical ?? 0} | ${counts.high ?? 0} | ${counts.medium ?? 0} | ${counts.low ?? 0} | ${counts.info ?? 0} | ${findings.length} | ${suppressedCount} |`, '')
  const tri = triageStats(findings)
  parts.push(`复核：${STATUS_ORDER.filter(s => s !== 'fixed').map(s => `${STATUS_LABEL[s]} ${tri[s] ?? 0}`).join(' · ')}`, '')

  let truncated = false
  let budget = REPORT_MAX_BYTES
  const fixed = findings.filter(f => f.status === 'fixed')
  const active = findings.filter(f => f.status !== 'fixed')
  parts.push('## 漏洞详情', '')
  if (active.length === 0) parts.push('当前审计记录中没有待处理的漏洞。', '')
  let index = 0
  const groups = bySeverity(active)
  for (const sev of SEV_ORDER) {
    const list = groups.get(sev) ?? []
    if (list.length === 0) continue
    parts.push(`### ${SEV_LABEL[sev]}（${list.length}）`, '')
    for (const f of list) {
      index += 1
      const block = findingBlock(f, index)
      if (budget - block.length < 4096) { truncated = true; break }
      budget -= block.length
      parts.push(...block)
    }
    if (truncated) break
  }
  if (fixed.length > 0 && !truncated) {
    parts.push(`## 已修复（${fixed.length}）`, '')
    for (const f of fixed) {
      index += 1
      const block = findingBlock(f, index)
      if (budget - block.length < 4096) { truncated = true; break }
      budget -= block.length
      parts.push(...block)
    }
    parts.push('')
  }
  if (truncated) parts.push('', '_报告已截断：剩余漏洞可通过 audit_findings 工具或审计透镜页签查看。_')
  parts.push('---', `_由 AuditLens ${mdEscape(audit.auditId)} 生成 · ${mdEscape(toIso(audit.endedAt ?? audit.updatedAt ?? Date.now()))}_`, '')
  return { text: parts.join('\n'), truncated }
}

function findingBlock(f, index) {
  const lines = []
  const severity = SEV_LABEL[f.severity] ?? f.severity
  lines.push(`#### ${index}. ${mdEscape(f.message)}（${severity}）`, '')

  // 1. 漏洞片段代码
  lines.push('**漏洞片段代码**', '', '```' + fenceLang(f.file), mdEscapeCode(numberedSnippet(f.snippet, f.line)), '```', '')

  // 2. 代码位置
  const range = f.endLine && f.endLine !== f.line ? `（第 ${f.line}–${f.endLine} 行）` : f.column ? `（第 ${f.line} 行第 ${f.column} 列）` : ''
  lines.push('**代码位置**', '')
  lines.push(`\`${mdEscape(f.file)}:${f.line}\`${range}`, '')
  lines.push(`- 规则：\`${mdEscape(f.ruleId)}\` · 置信度：${CONF_LABEL[f.confidence] ?? f.confidence} · 状态：${STATUS_LABEL[f.status] ?? f.status}`)
  if (f.cwe?.length) lines.push(`- CWE：${f.cwe.map(c => mdEscape(c)).join('、')}`)
  if (f.tags?.length) lines.push(`- 标签：${f.tags.map(t => `\`${mdEscape(t)}\``).join(' ')}`)
  lines.push(`- 指纹：\`${mdEscape(f.fingerprint)}\``, '')

  // 3. 漏洞原理
  lines.push('**漏洞原理**', '', mdEscape(f.principle), '')

  // 4. 调用链
  lines.push('**调用链**', '')
  lines.push(...callChainLines(f.callChain))

  if (f.remediation) lines.push(`**修复建议**`, '', mdEscape(f.remediation), '')
  if (f.note) lines.push(`**复核备注**`, '', mdEscape(f.note), '')
  return lines
}

/** 调用链渲染为有序步骤；每步带 file:line、符号与可选的代码摘录。 */
function callChainLines(chain) {
  if (!Array.isArray(chain) || chain.length === 0) return ['（未提供调用链）', '']
  const out = []
  for (const [i, step] of chain.entries()) {
    const where = [
      step.file ? `\`${mdEscape(step.file)}${step.line ? `:${step.line}` : ''}\`` : '',
      step.symbol ? `\`${mdEscape(step.symbol)}\`` : '',
    ].filter(Boolean).join(' — ')
    out.push(`${i + 1}. ${where || '（未命名步骤）'}`)
    if (step.code) {
      const code = String(step.code).replace(/\r\n/g, '\n')
      if (code.includes('\n')) out.push('   ```', ...code.split('\n').map(l => `   ${mdEscapeCode(l)}`), '   ```')
      else out.push(`   \`${mdEscapeCode(code)}\``)
    }
  }
  out.push('')
  return out
}

/** @param {string} p */
function sarifUri(p) {
  return String(p).replace(/\\/g, '/').split('/').map(encodeURIComponent).join('/')
}

/** SARIF 2.1.0 —— 校验过的形状：tool.driver.rules[] 与 results[]。 */
export function renderSarif(audit, findings, pluginVersion = '0.1.0') {
  const rules = new Map()
  const results = []
  let truncated = false
  for (const f of findings) {
    if (!rules.has(f.ruleId)) {
      rules.set(f.ruleId, {
        id: f.ruleId,
        name: f.ruleId,
        shortDescription: { text: f.message },
        fullDescription: { text: `${f.message}（${f.category}）` },
        help: { text: f.remediation ?? f.principle ?? f.message },
        helpUri: f.cwe?.[0] ? `https://cwe.mitre.org/data/definitions/${f.cwe[0].replace('CWE-', '')}.html` : undefined,
        defaultConfiguration: { level: SARIF_LEVEL[f.severity] ?? 'note' },
        properties: { 'security-severity': SARIF_SCORE[f.severity] ?? '1.0', tags: ['security', f.category, ...(f.tags ?? [])], principle: f.principle, callChain: f.callChain ?? [] },
      })
    }
    results.push({
      ruleId: f.ruleId,
      level: SARIF_LEVEL[f.severity] ?? 'note',
      message: { text: `${f.message} — ${f.file}:${f.line}${f.status !== 'open' ? `（${STATUS_LABEL[f.status] ?? f.status}）` : ''}` },
      locations: [{
        physicalLocation: {
          artifactLocation: { uri: sarifUri(f.file), uriBaseId: '%SRCROOT%' },
          region: {
            startLine: f.line,
            ...(f.endLine ? { endLine: f.endLine } : {}),
            ...(f.column ? { startColumn: f.column } : {}),
            ...(f.snippet ? { snippet: { text: String(f.snippet).split('\n')[0].slice(0, 300) } } : {}),
          },
        },
      }],
      partialFingerprints: { 'auditLens/v1': f.fingerprint },
      properties: { status: f.status, confidence: f.confidence, cwe: f.cwe ?? [], principle: f.principle, callChain: f.callChain ?? [] },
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
        executionSuccessful: audit.status !== 'failed',
        endTimeUtc: toIso(audit.endedAt ?? audit.updatedAt ?? Date.now()),
        properties: { auditId: audit.auditId, status: audit.status, model: audit.model, workspace: audit.cwd },
      }],
      originalUriBaseIds: { '%SRCROOT%': { uri: 'file:///' } },
      columnKind: 'utf16CodeUnits',
      results,
      properties: { tags: ['security'], ...(truncated ? { truncated: true } : {}) },
    }],
  }
  return { json: sarif, truncated }
}

/** 自包含 HTML：仅内联 CSS，无脚本、无外部资源。 */
export function renderHtml(audit, findings, suppressedCount = 0) {
  const counts = audit.counts ?? { critical: 0, high: 0, medium: 0, low: 0, info: 0 }
  const tri = triageStats(findings)
  const articles = []
  let truncated = false
  let budget = REPORT_MAX_BYTES - 16384
  for (const [index, f] of findings.entries()) {
    const article = findingArticle(f, index + 1)
    if (article.length > budget) { truncated = true; break }
    budget -= article.length
    articles.push(article)
  }
  const css = 'body{font:14px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"PingFang SC","Microsoft YaHei",sans-serif;color:#1f2937;background:#f8fafc;margin:0;padding:24px}h1{font-size:22px;margin:0 0 4px}h2{font-size:18px;margin:28px 0 8px}h3{font-size:15px;margin:18px 0 6px}.sub{color:#64748b;margin:0 0 20px}.cards{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:20px}.card{background:#fff;border:1px solid #e2e8f0;border-radius:10px;padding:12px 16px;min-width:96px}.card b{display:block;font-size:22px}.card span{color:#64748b;font-size:12px}.finding{background:#fff;border:1px solid #e2e8f0;border-radius:10px;padding:16px 20px;margin-bottom:16px}.sev{display:inline-block;padding:1px 8px;border-radius:999px;font-size:12px;font-weight:600;color:#fff;margin-left:6px}.s-critical{background:#b91c1c}.s-high{background:#c2410c}.s-medium{background:#b45309}.s-low{background:#15803d}.s-info{background:#475569}code{font:12px/1.5 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}pre{background:#0f172a;color:#e2e8f0;border-radius:8px;padding:12px;overflow:auto;white-space:pre-wrap;word-break:break-word;font:12px/1.5 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}.meta{color:#64748b;font-size:12px}ol{padding-left:22px}footer{color:#94a3b8;font-size:12px;margin-top:20px}'
  const title = `代码审计报告 — ${htmlEscape(String(audit.cwd ?? '').split(/[\\/]/).pop() || audit.cwd)}`
  return `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="no-referrer"><title>${title}</title><style>${css}</style></head><body><h1>代码审计报告</h1><p class="sub">${htmlEscape(audit.cwd)} · ${htmlEscape(audit.auditId)} · ${htmlEscape(audit.model ?? '未记录模型')} · ${htmlEscape(toIso(audit.startedAt))} · 状态 ${htmlEscape(audit.status === 'completed' ? '已完成' : audit.status === 'in_progress' ? '进行中' : '失败')}</p><div class="cards">${SEV_ORDER.map(s => `<div class="card"><b>${counts[s] ?? 0}</b><span>${SEV_LABEL[s]}</span></div>`).join('')}<div class="card"><b>${tri.confirmed}</b><span>已确认</span></div><div class="card"><b>${tri.false_positive}</b><span>误报</span></div><div class="card"><b>${suppressedCount}</b><span>已抑制</span></div></div>${articles.join('') || '<p>当前审计记录中没有待处理的漏洞。</p>'}${truncated ? '<p>报告已截断：剩余漏洞可通过 audit_findings 查看。</p>' : ''}<footer>由 AuditLens 生成 · 审计记录 ${htmlEscape(audit.auditId)} · ${htmlEscape(toIso(audit.endedAt ?? audit.updatedAt ?? Date.now()))}</footer></body></html>`
}

function findingArticle(f, index) {
  const severity = SEV_LABEL[f.severity] ?? f.severity
  const chain = Array.isArray(f.callChain) && f.callChain.length > 0
    ? `<ol>${f.callChain.map(step => `<li><code>${htmlEscape(step.file ?? '')}${step.line ? `:${step.line}` : ''}</code>${step.symbol ? ` — <code>${htmlEscape(step.symbol)}</code>` : ''}${step.code ? `<pre>${htmlEscape(step.code)}</pre>` : ''}</li>`).join('')}</ol>`
    : '<p>（未提供调用链）</p>'
  const range = f.endLine && f.endLine !== f.line ? `（第 ${f.line}–${f.endLine} 行）` : f.column ? `（第 ${f.line} 行第 ${f.column} 列）` : ''
  return `<article class="finding"><h2>${index}. ${htmlEscape(f.message)}<span class="sev s-${htmlEscape(f.severity)}">${htmlEscape(severity)}</span></h2><h3>漏洞片段代码</h3><pre>${htmlEscape(numberedSnippet(f.snippet, f.line))}</pre><h3>代码位置</h3><p><code>${htmlEscape(f.file)}:${f.line}</code>${htmlEscape(range)}</p><p class="meta">规则 ${htmlEscape(f.ruleId)} · 置信度 ${htmlEscape(CONF_LABEL[f.confidence] ?? f.confidence)} · 状态 ${htmlEscape(STATUS_LABEL[f.status] ?? f.status)}${f.cwe?.length ? ` · ${htmlEscape(f.cwe.join('、'))}` : ''}</p><h3>漏洞原理</h3><p>${htmlEscape(f.principle)}</p><h3>调用链</h3>${chain}${f.remediation ? `<h3>修复建议</h3><p>${htmlEscape(f.remediation)}</p>` : ''}${f.note ? `<h3>复核备注</h3><p>${htmlEscape(f.note)}</p>` : ''}</article>`
}

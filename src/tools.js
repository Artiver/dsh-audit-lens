// 审计工具：分析由 LLM（智能体）完成，插件只负责把结论登记为可复核、
// 可导出的漏洞记录。工具结果有界，详情通过 audit_findings 分页读取。
import { defineTool, ToolArgsError, ToolContextUnavailableError } from '@deepseek-ai/dsh-tools'
import { truncate } from './util.js'
import { SEV_LABEL } from './findings.js'

const SEVERITY = ['critical', 'high', 'medium', 'low', 'info']
const CONFIDENCE = ['high', 'medium', 'low']
const STATUS = ['open', 'confirmed', 'false_positive', 'accepted']
const FORMATS = ['markdown', 'sarif', 'html']
const OUTPUT_BUDGET = 8000
const STATUS_LABEL = { open: '待处理', confirmed: '已确认', false_positive: '误报', fixed: '已修复', accepted: '接受风险' }

export const GUIDANCE = {
  section: 'tool:audit-lens',
  order: 'TOOL_LSP',
  text: (available) => {
    const names = typeof available === 'function' ? [] : (available ?? [])
    const has = (n) => names.includes(n)
    return [
      'AuditLens（审计透镜）不包含本地静态扫描器：漏洞分析由你（LLM）阅读代码完成。',
      has('audit_record') ? '确认一个漏洞后，用 audit_record 登记：必须给出漏洞片段代码、代码位置、漏洞原理和调用链；重复登记同一片段会合并并保留复核状态。' : '',
      has('audit_record') ? '长时审计要控制单步输出：每个步骤只登记一条漏洞，字段保持精简，完整报告交给 audit_report，不要在回复里重述。' : '',
      has('audit_findings') ? '用 audit_findings 分页查看已登记漏洞；需要重新阅读代码上下文再判断。' : '',
      has('audit_triage') ? '复核前先读文件：误报需要写明缓解措施，接受风险需要到期时间。' : '',
      has('audit_report') ? '用 audit_report 导出中文报告（Markdown、SARIF 2.1.0 或自包含 HTML）。' : '',
      '不要把原始密钥粘进对话：登记时插件会自动遮蔽凭据。',
    ].filter(Boolean).join('\n')
  },
  retirement: 'AuditLens 工具已不可用；已登记的漏洞与报告仍保留在 .audit-lens/ 中。',
}

/** 一行一条漏洞的紧凑文本，控制在输出预算内。 */
function compactFindings(items, { withSnippet = false } = {}) {
  const lines = []
  let used = 0
  for (const f of items) {
    const cwe = f.cwe?.length ? ` ${f.cwe[0]}` : ''
    const label = SEV_LABEL[f.severity] ?? f.severity
    const line = `${label.padEnd(2, '　')} ${f.ruleId}${cwe} ${f.file}:${f.line}${f.status && f.status !== 'open' ? ` [${STATUS_LABEL[f.status] ?? f.status}]` : ''} #${String(f.fingerprint).slice(0, 12)}\n         ${truncate(f.message, 160)}`
    const extra = withSnippet && f.snippet ? `\n         ${truncate(String(f.snippet).split('\n')[0], 140)}` : ''
    const block = line + extra
    if (used + block.length > OUTPUT_BUDGET - 600 && lines.length > 0) { lines.push(`… 其余 ${items.length - lines.length} 条`); break }
    lines.push(block)
    used += block.length
  }
  return lines.join('\n')
}

function cardMeta(value) {
  const v = /** @type {any} */ (value)
  return lossless({
    auditId: v.auditId,
    counts: v.counts,
    total: v.total,
    findings: v.findings,
    suppressed: v.suppressed,
    finding: v.finding,
    top: (v.top ?? []).slice(0, 5).map(f => ({ fingerprint: f.fingerprint, severity: f.severity, ruleId: f.ruleId, file: f.file, line: f.line, message: f.message, cwe: f.cwe?.[0], status: f.status })),
    suggestedSkills: v.suggestedSkills ?? [],
  })
}

const findingItem = { type: 'json' }
const callChainItem = {
  type: 'object',
  additionalProperties: false,
  properties: {
    file: { type: 'string', description: '该步骤所在文件（工作区相对路径）' },
    line: { type: 'integer', description: '该步骤行号' },
    symbol: { type: 'string', description: '函数、方法或变量名' },
    code: { type: 'string', description: '该步骤的代码摘录（可选）' },
  },
}

/**
 * @param {import('./service.js').AuditService} service
 * @param {{ cwdOf: (agent: any) => Promise<string | undefined>, authorOf: (agent: any) => string }} helpers
 */
export function defineAuditTools(service, { cwdOf, authorOf }) {
  const cwdFor = async (exec) => {
    if (exec.agent === undefined) throw new ToolContextUnavailableError('该审计工具需要智能体会话（工作目录）')
    const cwd = await cwdOf(exec.agent)
    if (!cwd) throw new ToolContextUnavailableError('当前会话没有可审计的工作目录')
    return cwd
  }

  const record = defineTool({
    name: 'audit_record',
    host: 'independent',
    guidance: GUIDANCE,
    description: '登记一个经你阅读代码确认的漏洞。必须提供漏洞片段代码（snippet）、代码位置（file/line）、漏洞原理（principle）和调用链（callChain）；分析由你完成，插件负责持久化、复核与中文报告。重复登记同一片段会更新已有记录并保留复核状态。为避免长任务触发单步输出上限，每个步骤只登记一条，字段保持精简。',
    parameters: {
      file: { type: 'string', required: true, description: '工作区相对路径，例如 src/auth.js' },
      line: { type: 'integer', required: true, description: '漏洞片段起始行（1 起）' },
      endLine: { type: 'integer', description: '漏洞片段结束行；省略表示单行' },
      column: { type: 'integer', description: '列号（1 起），可选' },
      title: { type: 'string', required: true, description: '一句话漏洞标题（中文）' },
      severity: { type: 'string', required: true, enum: SEVERITY, description: '严重度' },
      confidence: { type: 'string', enum: CONFIDENCE, description: '置信度，默认 medium' },
      category: { type: 'string', description: '漏洞类别，例如 injection/xss/ssrf/auth/access-control/secrets/crypto/deserialization/path/config' },
      snippet: { type: 'string', required: true, description: '漏洞片段代码（原样引用，建议 1–15 行；凭据会被自动遮蔽）' },
      principle: { type: 'string', required: true, description: '漏洞原理（中文，建议 200–500 字）：数据从哪里来、缺少什么校验、攻击者能得到什么' },
      callChain: {
        type: 'array',
        required: true,
        items: callChainItem,
        description: '调用链（建议 3–6 个关键步骤）：从入口到危险点的有序步骤，每步给出 file/line/symbol 或 code',
      },
      remediation: { type: 'string', description: '修复建议（1–2 句）' },
      cwe: { type: 'array', items: { type: 'string' }, description: 'CWE 编号，例如 CWE-89' },
      tags: { type: 'array', items: { type: 'string' }, description: '标签，例如 owasp-a03' },
    },
    output: {
      schema: {
        type: 'object', additionalProperties: false,
        properties: {
          auditId: { type: 'string', required: true, description: '本次审计记录 ID' },
          finding: { type: 'json', description: '已登记的漏洞记录；被抑制时省略' },
          suppressed: { type: 'json', description: '抑制信息：{ kind, reason }' },
          counts: { type: 'object', required: true, additionalProperties: true, description: '本次审计记录按严重度的计数' },
        },
      },
      render: (_args, value) => {
        const v = /** @type {any} */ (value)
        const c = v.counts ?? {}
        const summary = `严重 ${c.critical ?? 0} · 高危 ${c.high ?? 0} · 中危 ${c.medium ?? 0} · 低危 ${c.low ?? 0} · 提示 ${c.info ?? 0}`
        if (v.suppressed) return [{ type: 'text', text: `已抑制（${v.suppressed.reason}），未写入审计记录。${summary}` }]
        const f = v.finding ?? {}
        return [{ type: 'text', text: `已登记${SEV_LABEL[f.severity] ?? f.severity}漏洞 ${f.file}:${f.line} — ${truncate(f.message ?? '', 120)} #${String(f.fingerprint ?? '').slice(0, 12)}\n审计记录 ${v.auditId}：${summary}` }]
      },
      presentationMeta: (_args, value) => cardMeta(value),
    },
    async execute(args, exec) {
      const cwd = await cwdFor(exec)
      try {
        const r = await service.record({ agent: exec.agent, cwd, input: args })
        return lossless({ auditId: r.auditId, finding: r.finding ? publicFinding(r.finding) : undefined, suppressed: r.suppressed, counts: r.counts })
      } catch (error) {
        if (error?.code === 'AUDIT_BAD_ARGUMENT') throw new ToolArgsError([error.message])
        throw error
      }
    },
  })

  const findings = defineTool({
    name: 'audit_findings',
    host: 'independent',
    guidance: GUIDANCE,
    description: '分页查看已登记的漏洞（默认每页 50 条）。每条包含指纹、位置、片段代码、漏洞原理、调用链、修复建议与复核状态。',
    parameters: {
      auditId: { type: 'string', description: '只看某次审计记录；省略则列出工作区全部已登记漏洞' },
      severity: { type: 'string', enum: SEVERITY, description: '只看该严重度' },
      status: { type: 'string', enum: [...STATUS, 'fixed'], description: '只看该复核状态' },
      category: { type: 'string', description: '只看该漏洞类别' },
      path: { type: 'string', description: '只看路径前缀匹配的漏洞' },
      cursor: { type: 'string', description: '上一页返回的 nextCursor' },
      limit: { type: 'integer', description: '每页条数，1–200（默认 50）' },
    },
    output: {
      schema: {
        type: 'object', additionalProperties: false,
        properties: {
          items: { type: 'array', required: true, items: findingItem },
          nextCursor: { type: 'string', description: '下一页游标；最后一页省略' },
          total: { type: 'integer', required: true },
        },
      },
      render: (_args, value) => {
        const v = /** @type {any} */ (value)
        return [{ type: 'text', text: truncate(`${v.total} 条漏洞${v.nextCursor ? ` · 下一页游标 ${v.nextCursor}` : ''}\n${compactFindings(v.items ?? [])}`, OUTPUT_BUDGET) }]
      },
      presentationMeta: (_args, value) => cardMeta({ counts: undefined, total: value.total, top: value.items, suggestedSkills: [] }),
    },
    async execute(args, exec) {
      const cwd = await cwdFor(exec)
      if (args.limit !== undefined && (args.limit < 1 || args.limit > 200)) throw new ToolArgsError(['limit 必须在 1–200 之间'])
      const page = await service.listFindings({ cwd, auditId: args.auditId, severity: args.severity, status: args.status, category: args.category, path: args.path, cursor: args.cursor, limit: args.limit, floor: 'info' })
      return lossless({ items: page.items.map(publicFinding), nextCursor: page.nextCursor, total: page.total })
    },
  })

  const triage = defineTool({
    name: 'audit_triage',
    host: 'independent',
    guidance: GUIDANCE,
    description: '按指纹记录一条漏洞的复核决定：confirmed（确认）、false_positive（误报，需要写明缓解措施）、accepted（接受风险，需要到期时间）或 open（重新打开）。决定会跨审计保留并出现在报告中。',
    parameters: {
      fingerprint: { type: 'string', required: true, description: 'audit_record / audit_findings 结果中的指纹（至少 8 个字符的唯一前缀即可）' },
      status: { type: 'string', required: true, enum: STATUS, description: 'open 重新打开；fixed 由后续登记自动判定' },
      note: { type: 'string', description: '理由：误报写缓解措施，确认写利用方式，接受风险写约定' },
      severity: { type: 'string', enum: SEVERITY, description: '需要时覆盖严重度，并在 note 说明' },
      expiresAt: { type: 'string', description: '接受风险的到期时间（ISO 日期）' },
    },
    output: {
      schema: {
        type: 'object', additionalProperties: false,
        properties: { updated: { type: 'json', required: true }, counts: { type: 'object', required: true, additionalProperties: true } },
      },
      render: (_args, value) => {
        const v = /** @type {any} */ (value)
        const c = v.counts ?? {}
        return [{ type: 'text', text: `已更新 ${v.updated.ruleId} ${v.updated.file}:${v.updated.line} → ${STATUS_LABEL[v.updated.status] ?? v.updated.status}${v.updated.severity ? `（${SEV_LABEL[v.updated.severity] ?? v.updated.severity}）` : ''}。工作区：待处理 ${c.open ?? 0} · 已确认 ${c.confirmed ?? 0} · 误报 ${c.false_positive ?? 0} · 接受风险 ${c.accepted ?? 0} · 已修复 ${c.fixed ?? 0}。` }]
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
    description: '把最新（或指定）审计记录导出为中文报告，写入工作区（默认 .audit-lens/reports）并返回路径；支持 Markdown、SARIF 2.1.0 与自包含 HTML。工作区不可写时内联返回 Markdown 正文。',
    parameters: {
      auditId: { type: 'string', description: '要导出的审计记录；省略则用最近一次' },
      format: { type: 'string', enum: FORMATS, description: '报告格式（默认 markdown）' },
      outputPath: { type: 'string', description: '工作区相对输出路径；默认 <reportDir>/<auditId>.<ext>' },
    },
    output: {
      schema: {
        type: 'object', additionalProperties: false,
        properties: {
          path: { type: 'string', description: '报告的工作区相对路径；不可写时省略' },
          written: { type: 'boolean', required: true },
          bytes: { type: 'integer' },
          inline: { type: 'string', description: '工作区不可写时的 Markdown 正文' },
          reason: { type: 'string' },
          summary: { type: 'object', required: true, additionalProperties: true },
        },
      },
      render: (_args, value) => {
        const v = /** @type {any} */ (value)
        if (v.written) return [{ type: 'text', text: `报告已写入 ${v.path}（${v.bytes} 字节）。审计记录 ${v.summary.auditId}：${v.summary.findings} 条漏洞，严重 ${v.summary.counts?.critical ?? 0}，高危 ${v.summary.counts?.high ?? 0}${v.summary.truncated ? ' · 已按大小上限截断' : ''}。` }]
        return [{ type: 'text', text: truncate(`工作区不可写（${v.reason ?? '只读'}），报告正文如下：\n\n${v.inline ?? ''}`, OUTPUT_BUDGET) }]
      },
      presentationMeta: (_args, value) => {
        const v = /** @type {any} */ (value)
        return lossless({ report: { path: v.path, written: v.written, bytes: v.bytes, format: _args.format ?? 'markdown' }, counts: v.summary?.counts, findings: v.summary?.findings, auditId: v.summary?.auditId })
      },
    },
    async execute(args, exec) {
      const cwd = await cwdFor(exec)
      const r = await service.report({ cwd, auditId: args.auditId, format: args.format ?? 'markdown', outputPath: args.outputPath })
      return lossless({ path: r.path, written: r.written, bytes: r.bytes, inline: r.inline, reason: r.reason, summary: r.summary })
    },
  })

  return [record, findings, triage, report]
}

/** 去掉内部记账字段后交给模型。 */
function publicFinding(f) {
  const { auditIds, createdAt, updatedAt, triageAuthor, ...rest } = f
  return lossless(rest)
}

/** 递归移除 undefined：工具返回值必须是 lossless JSON。 */
export function lossless(value) {
  if (Array.isArray(value)) return value.map(lossless)
  if (value && typeof value === 'object') {
    const out = {}
    for (const [k, v] of Object.entries(value)) if (v !== undefined) out[k] = lossless(v)
    return out
  }
  return value
}

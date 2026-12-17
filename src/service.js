// AuditService：工具、命令与 HTTP 路由共用的唯一实现。
// 漏洞分析由调用方（LLM）阅读代码完成；本服务负责登记、去重、抑制、
// 复核状态、审计记录与中文报告，任何入口得到的结果与错误都一致。
import { readFile } from 'node:fs/promises'
import { randomUUID } from 'node:crypto'
import { join, posix } from 'node:path'
import { openStore, WorkspaceStore, STATUSES } from './store.js'
import { parseIgnoreFile, matchIgnore, parseInlineDisables, isInlineDisabled } from './ignore.js'
import { renderMarkdown, renderSarif, renderHtml, REPORT_MAX_BYTES } from './report.js'
import { suggestSkills, registerProjectSkills, registerPlaybook } from './skills.js'
import {
  SEVERITIES, SEVERITY_RANK, CONFIDENCE, normalizeCategory, ruleIdFor, normalizeCallChain, cleanText, clampText,
} from './findings.js'
import { sanitizeCode, maskTokens } from './redact.js'
import { fingerprintOf } from './fingerprint.js'
import { sha256, normalizePath, clamp, formatMs, languageOf } from './util.js'

const PAGE_DEFAULT = 50
const PAGE_MAX = 200
const REPORT_FORMATS = ['markdown', 'md', 'sarif', 'html']
const MAX_INLINE_CHECK_BYTES = 1024 * 1024

/** @param {number} rank */
const rankOf = (sev) => SEVERITY_RANK[sev] ?? 0

/** 空的严重度计数。 */
export function emptyCounts() {
  return { critical: 0, high: 0, medium: 0, low: 0, info: 0 }
}

/** 应用默认值并校验原始配置（失败即抛错）。 @param {any} raw */
export function resolveConfig(raw = {}) {
  const cfg = { ...raw }
  cfg.severityFloor = SEVERITY_RANK[cfg.severityFloor] ? cfg.severityFloor : 'low'
  cfg.reportDir = typeof cfg.reportDir === 'string' && cfg.reportDir ? cfg.reportDir : '.audit-lens/reports'
  cfg.ignoreFile = typeof cfg.ignoreFile === 'string' && cfg.ignoreFile ? cfg.ignoreFile : '.audit-lens/ignore.yml'
  cfg.maxSnippetBytes = Number.isFinite(cfg.maxSnippetBytes) && cfg.maxSnippetBytes > 0 ? Math.floor(cfg.maxSnippetBytes) : 8192
  cfg.maxCallChainSteps = clamp(Number.isFinite(cfg.maxCallChainSteps) ? Math.floor(cfg.maxCallChainSteps) : 20, 1, 50)
  cfg.strictModeDefault = cfg.strictModeDefault === true
  cfg.skills = { suggest: true, maxHints: 8, include: [], exclude: [], bindings: {}, allowProjectSkills: false, projectSkillsDir: '.audit-lens/skills', trustedRoots: [], ...(cfg.skills ?? {}) }
  if (cfg.skills.maxHints < 0 || cfg.skills.maxHints > 20) throw new Error('audit-lens: skills.maxHints must be within [0,20]')
  if (cfg.skills.allowProjectSkills === true && !(Array.isArray(cfg.skills.trustedRoots) && cfg.skills.trustedRoots.every(r => typeof r === 'string' && r.startsWith('/')))) {
    throw new Error('audit-lens: skills.trustedRoots must be absolute paths when allowProjectSkills is on')
  }
  return cfg
}

/** 参数错误：带稳定 code，供工具层转换成 ToolArgsError。 */
function badArgument(message) {
  return Object.assign(new Error(message), { code: 'AUDIT_BAD_ARGUMENT' })
}

/** 必填文本：去控制字符、限制长度，空值报错。 */
function requiredText(value, field, maxBytes) {
  if (typeof value !== 'string') throw badArgument(`${field} 必须是字符串`)
  const text = clampText(value, maxBytes).trim()
  if (text === '') throw badArgument(`${field} 不能为空`)
  return text
}

/** 可选文本。 */
function optionalText(value, field, maxBytes) {
  if (value === undefined || value === null || value === '') return undefined
  if (typeof value !== 'string') throw badArgument(`${field} 必须是字符串`)
  return clampText(value, maxBytes).trim() || undefined
}

/**
 * 把模型给出的路径归一化为工作区相对路径；绝对路径只要落在工作区内也接受。
 * @param {string} raw @param {string} cwd
 */
function relativeFile(raw, cwd) {
  if (typeof raw !== 'string' || raw.trim() === '') throw badArgument('file 不能为空')
  let p = normalizePath(cleanText(raw).trim())
  const root = normalizePath(cwd).replace(/\/+$/, '')
  if (root && p.startsWith(root + '/')) p = p.slice(root.length + 1)
  p = p.replace(/^(\.\/)+/, '')
  const segments = p.split('/')
  if (p.startsWith('/') || /^[A-Za-z]:\//.test(p) || segments.some(seg => seg === '..' || seg === '.')) {
    throw badArgument(`file 必须是工作区内的相对路径，收到 "${raw}"`)
  }
  if (p === '') throw badArgument('file 不能为空')
  return p
}

export class AuditService {
  /** @param {{ ctx: any, config: any, version: string, playbook: string, logger?: Console, storeDir?: string }} options */
  constructor({ ctx, config, version, playbook, logger = console, storeDir }) {
    this.ctx = ctx
    this.fallbackDir = storeDir
    this.config = resolveConfig(config)
    this.version = version
    this.logger = logger
    /** @type {Map<string, { store: WorkspaceStore, ignoreEntries: any[], ignoreError?: string }>} */
    this.workspaces = new Map()
    /** @type {any} */
    this.storeRoot = undefined
    this.playbook = playbook
    this.disposed = false
  }

  /** 打开进程级存储并注册技能。 */
  async init() {
    const storageDomain = this.ctx.get('storageDomain')
    const fallbackDir = this.fallbackDir ?? join(process.cwd(), '.audit-lens', 'db')
    this.storeRoot = await openStore({ storageDomain, fallbackDir, logger: this.logger })
    const skills = this.ctx.get('skills')
    if (skills && typeof skills.register === 'function') this._playbookDisposer = registerPlaybook(skills, this.playbook)
    this._projectDisposer = registerProjectSkills(skills, this.config)
    return this
  }

  async dispose() {
    this.disposed = true
    this._playbookDisposer?.()
    this._projectDisposer?.()
    if (this.storeRoot) await this.storeRoot.close?.()
  }

  /** @param {string} cwd */
  workspaceKey(cwd) { return sha256(normalizePath(cwd)).slice(0, 12) }

  /** @param {string} cwd */
  async workspace(cwd) {
    const key = this.workspaceKey(cwd)
    let ws = this.workspaces.get(key)
    if (!ws) {
      const store = new WorkspaceStore(this.storeRoot, key)
      ws = { key, store, ignoreEntries: [], ignoreError: undefined }
      await this.loadIgnore(ws, cwd)
      this.workspaces.set(key, ws)
    }
    return ws
  }

  /** 重新读取 `.audit-lens/ignore.yml`。 @param {string} cwd */
  async reloadWorkspace(cwd) {
    const ws = await this.workspace(cwd)
    await this.loadIgnore(ws, cwd)
    return ws
  }

  async loadIgnore(ws, cwd) {
    const file = normalizePath(this.config.ignoreFile).replace(/^\/+/, '')
    try {
      const text = await readFile(join(cwd, file), 'utf8')
      const parsed = parseIgnoreFile(text)
      ws.ignoreEntries = parsed.entries
      ws.ignoreError = parsed.error
    } catch (error) {
      if (error?.code !== 'ENOENT') ws.ignoreError = `${file}: ${error instanceof Error ? error.message : String(error)}`
      else { ws.ignoreEntries = []; ws.ignoreError = undefined }
    }
  }

  /** @param {string} sessionId */
  sessionState(sessionId) {
    return this.storeRoot.tables.sessionState.get(sessionId)
  }

  /** @param {string} sessionId @param {boolean} strict */
  async setStrict(sessionId, strict) {
    const prev = this.sessionState(sessionId) ?? { sessionId }
    const next = { ...prev, sessionId, strict, updatedAt: Date.now() }
    await this.storeRoot.tables.sessionState.put(sessionId, next)
    return next
  }

  /** @param {string} sessionId */
  isStrict(sessionId) {
    const state = this.sessionState(sessionId)
    return state?.strict === true || (state?.strict === undefined && this.config.strictModeDefault)
  }

  /** 取得当前会话进行中的审计记录，没有则创建一条。 */
  async ensureAudit(ws, { sessionId, cwd, model }) {
    const latest = ws.store.latestAudit()
    if (latest && latest.status === 'in_progress' && (latest.sessionId ?? 'headless') === (sessionId ?? 'headless')) return latest
    const now = Date.now()
    const audit = {
      auditId: `audit-${randomUUID()}`,
      sessionId,
      workspaceKey: ws.key,
      cwd,
      status: 'in_progress',
      model,
      startedAt: now,
      updatedAt: now,
      findings: 0,
      counts: emptyCounts(),
      suppressed: 0,
      notes: [],
      suggestedSkills: [],
    }
    await ws.store.putAudit(audit)
    const state = this.sessionState(sessionId) ?? { sessionId }
    await this.storeRoot.tables.sessionState.put(sessionId, {
      ...state,
      sessionId,
      strict: state.strict ?? this.config.strictModeDefault,
      workspaceKey: ws.key,
      cwd,
      lastAuditId: audit.auditId,
      updatedAt: now,
    })
    return audit
  }

  /**
   * 登记一条经 LLM 阅读代码确认的漏洞。
   * @param {{ agent?: any, cwd: string, input: any }} params
   */
  async record({ agent, cwd, input }) {
    const ws = await this.workspace(cwd)
    await this.loadIgnore(ws, cwd)
    const normalized = this.normalizeInput(input, cwd)
    const sessionId = agent?.id ?? 'headless'
    const model = agent?.options?.provider && agent?.options?.model ? `${agent.options.provider}/${agent.options.model}` : undefined
    const audit = await this.ensureAudit(ws, { sessionId, cwd, model })
    const now = Date.now()

    const suppressed = await this.suppressionFor(ws, cwd, normalized)
    if (suppressed) {
      audit.suppressed = (audit.suppressed ?? 0) + 1
      audit.updatedAt = now
      await ws.store.putAudit(audit)
      return { auditId: audit.auditId, finding: undefined, suppressed, counts: this.auditCounts(ws, audit.auditId) }
    }

    const existing = ws.store.getFinding(normalized.fingerprint)
    const finding = {
      ...normalized,
      auditId: audit.auditId,
      status: existing?.status ?? 'open',
      note: existing?.note,
      expiresAt: existing?.expiresAt,
      createdAt: existing?.createdAt ?? now,
      updatedAt: now,
      auditIds: [...new Set([...(existing?.auditIds ?? []), audit.auditId])].slice(-50),
    }
    await ws.store.putFinding(finding)

    const counts = this.auditCounts(ws, audit.auditId)
    audit.counts = counts
    audit.findings = Object.values(counts).reduce((a, b) => a + b, 0)
    audit.updatedAt = now
    if (this.config.skills.suggest) {
      const suggested = await this.suggestFor(ws, { cwd, agent, finding })
      if (suggested.length > 0) audit.suggestedSkills = suggested
    }
    await ws.store.putAudit(audit)
    return { auditId: audit.auditId, finding, counts, suppressed: undefined }
  }

  /** 校验并归一化一条漏洞记录。 */
  normalizeInput(input, cwd) {
    const raw = /** @type {any} */ (input ?? {})
    const file = relativeFile(raw.file, cwd)
    const line = Number(raw.line)
    if (!Number.isInteger(line) || line < 1) throw badArgument('line 必须是大于 0 的整数')
    const endLine = raw.endLine === undefined || raw.endLine === null ? undefined : Number(raw.endLine)
    if (endLine !== undefined && (!Number.isInteger(endLine) || endLine < line)) throw badArgument('endLine 不能小于 line')
    const column = raw.column === undefined || raw.column === null ? undefined : Number(raw.column)
    if (column !== undefined && (!Number.isInteger(column) || column < 1)) throw badArgument('column 必须是大于 0 的整数')
    const severity = String(raw.severity ?? '').trim().toLowerCase()
    if (!SEVERITIES.includes(severity)) throw badArgument(`severity 必须是 ${SEVERITIES.join(' / ')} 之一`)
    const confidence = raw.confidence === undefined || raw.confidence === null ? 'medium' : String(raw.confidence).trim().toLowerCase()
    if (!CONFIDENCE.includes(confidence)) throw badArgument(`confidence 必须是 ${CONFIDENCE.join(' / ')} 之一`)
    const category = normalizeCategory(raw.category)
    const ruleId = ruleIdFor(category)
    const message = requiredText(raw.title ?? raw.message, 'title', 500)
    const snippet = sanitizeCode(requiredText(raw.snippet, 'snippet', this.config.maxSnippetBytes))
    const principle = maskTokens(requiredText(raw.principle, 'principle', 8000))
    const chain = normalizeCallChain(raw.callChain, { maxSteps: this.config.maxCallChainSteps, defaultFile: file })
    if (chain.error) throw badArgument(chain.error)
    const callChain = chain.steps.map(step => (step.code ? { ...step, code: maskTokens(step.code) } : step))
    const remediation = optionalText(raw.remediation, 'remediation', 4000)
    const cwe = Array.isArray(raw.cwe) ? raw.cwe.map(x => String(x).trim()).filter(x => /^CWE-\d+$/i.test(x)).map(x => x.toUpperCase()).slice(0, 20) : []
    const tags = Array.isArray(raw.tags) ? raw.tags.map(x => cleanText(x).trim()).filter(Boolean).slice(0, 20) : []
    return {
      fingerprint: fingerprintOf(file, ruleId, snippet.split('\n')),
      ruleId,
      severity,
      confidence,
      category,
      file,
      line,
      endLine,
      column,
      snippet,
      message,
      principle,
      callChain,
      remediation,
      cwe,
      tags,
    }
  }

  /** 内联指令与 ignore.yml 抑制。 */
  async suppressionFor(ws, cwd, finding) {
    const now = Date.now()
    const ignore = matchIgnore(finding, ws.ignoreEntries, now)
    if (ignore.ignore) return { kind: 'ignore', reason: ignore.ignore.reason || ignore.ignore.path }
    const text = await this.readWorkspaceFile(cwd, finding.file)
    if (text === undefined) return undefined
    const disables = parseInlineDisables(text.split('\n'))
    if (isInlineDisabled(disables, finding.line, finding.ruleId)) return { kind: 'inline', reason: 'audit-lens-disable 内联指令' }
    return undefined
  }

  async readWorkspaceFile(cwd, rel) {
    try {
      const root = await this.ctx.fs.resolve(cwd, {})
      const target = await this.ctx.fs.resolve(rel, { cwd })
      if (!this.ctx.fs.contains(root, target)) return undefined
      const info = await this.ctx.fs.stat(target, undefined)
      if (info?.size !== undefined && info.size > MAX_INLINE_CHECK_BYTES) return undefined
      return await this.ctx.fs.readText(target)
    } catch {
      return undefined
    }
  }

  /** 某次审计记录的严重度计数。 */
  auditCounts(ws, auditId) {
    const counts = emptyCounts()
    for (const f of ws.store.findings()) {
      if (!(f.auditIds ?? [f.auditId]).includes(auditId)) continue
      if (f.status === 'fixed') continue
      counts[f.severity] = (counts[f.severity] ?? 0) + 1
    }
    return counts
  }

  /**
   * 分页查询漏洞。
   * @param {{ cwd: string, auditId?: string, severity?: string, status?: string, category?: string, path?: string, cursor?: string, limit?: number, floor?: string }} query
   */
  async listFindings(query) {
    const ws = await this.workspace(query.cwd)
    const items = []
    const floor = rankOf(query.floor ?? this.config.severityFloor)
    const pathRe = query.path ? new RegExp('^' + normalizePath(query.path).replace(/[.*+?^${}()|[\]\\]/g, '\\$&')) : undefined
    for (const f of ws.store.findings()) {
      if (query.auditId && !(f.auditIds ?? [f.auditId]).includes(query.auditId)) continue
      if (query.severity && f.severity !== query.severity) continue
      if (rankOf(f.severity) < floor) continue
      if (query.status && f.status !== query.status) continue
      if (query.category && f.category !== query.category) continue
      if (pathRe && !pathRe.test(f.file)) continue
      items.push(f)
    }
    items.sort((a, b) => rankOf(b.severity) - rankOf(a.severity) || a.file.localeCompare(b.file) || a.line - b.line || a.fingerprint.localeCompare(b.fingerprint))
    return paginate(items, query.cursor, query.limit)
  }

  /**
   * 记录复核决定（状态机校验）。
   * @param {{ cwd: string, fingerprint: string, status: string, note?: string, severity?: string, expiresAt?: string | number, author: string }} decision
   */
  async triage(decision) {
    const ws = await this.workspace(decision.cwd)
    const f = this.resolveFinding(ws, decision.fingerprint)
    if (!f) throw Object.assign(new Error(`漏洞 "${decision.fingerprint}" 不在当前工作区的审计记录中`), { code: 'AUDIT_FINDING_NOT_FOUND' })
    const status = decision.status
    if (!STATUSES.includes(status)) throw Object.assign(new Error(`status 必须是 ${STATUSES.join(', ')} 之一`), { code: 'AUDIT_BAD_STATUS' })
    if (status === 'fixed') throw Object.assign(new Error('"fixed"（已修复）由后续登记自动判定，不能手动设置；请使用 confirmed/false_positive/accepted/open'), { code: 'AUDIT_BAD_TRANSITION' })
    const note = (decision.note ?? '').trim()
    if (status === 'false_positive' && note.length < 8) throw Object.assign(new Error('标记为误报需要至少 8 个字符的说明，指出缓解措施'), { code: 'AUDIT_NOTE_REQUIRED' })
    let expiresAt
    if (status === 'accepted') {
      const t = typeof decision.expiresAt === 'number' ? decision.expiresAt : Date.parse(String(decision.expiresAt ?? ''))
      if (!Number.isFinite(t) || t <= Date.now()) throw Object.assign(new Error('接受风险需要未来的 expiresAt（ISO 日期或 epoch 毫秒）'), { code: 'AUDIT_EXPIRY_REQUIRED' })
      expiresAt = t
    }
    const next = {
      ...f,
      status,
      note: note || f.note,
      severity: decision.severity && SEVERITY_RANK[decision.severity] ? decision.severity : f.severity,
      expiresAt,
      updatedAt: Date.now(),
      triageAuthor: decision.author,
    }
    await ws.store.putFinding(next)
    // 严重度可能被复核修改，重算受影响的审计记录计数。
    for (const audit of ws.store.audits()) {
      if (!(next.auditIds ?? [next.auditId]).includes(audit.auditId)) continue
      const counts = this.auditCounts(ws, audit.auditId)
      await ws.store.putAudit({ ...audit, counts, findings: Object.values(counts).reduce((a, b) => a + b, 0), updatedAt: Date.now() })
    }
    return { updated: next, counts: this.triageCounts(ws) }
  }

  /** 精确指纹，或至少 8 个字符的唯一前缀。 */
  resolveFinding(ws, fingerprint) {
    const exact = ws.store.getFinding(fingerprint)
    if (exact) return exact
    if (typeof fingerprint !== 'string' || fingerprint.length < 8) return undefined
    const matches = [...ws.store.findings()].filter(f => f.fingerprint.startsWith(fingerprint))
    if (matches.length > 1) throw Object.assign(new Error(`指纹前缀 "${fingerprint}" 有歧义（${matches.length} 条漏洞）`), { code: 'AUDIT_AMBIGUOUS_FINGERPRINT' })
    return matches[0]
  }

  /** @param {any} ws */
  triageCounts(ws) {
    const counts = { open: 0, confirmed: 0, false_positive: 0, fixed: 0, accepted: 0, total: 0, active: 0 }
    for (const f of ws.store.findings()) {
      counts[f.status] = (counts[f.status] ?? 0) + 1
      counts.total += 1
      if (f.status !== 'fixed' && f.status !== 'false_positive') counts.active += 1
    }
    return counts
  }

  /**
   * 写出一份中文报告，返回路径（工作区不可写时返回内联正文）。
   * @param {{ cwd: string, auditId?: string, format: string, outputPath?: string }} request
   */
  async report(request) {
    const ws = await this.workspace(request.cwd)
    const format = request.format ?? 'markdown'
    if (!REPORT_FORMATS.includes(format)) throw Object.assign(new Error(`format 必须是 markdown|sarif|html，收到 "${format}"`), { code: 'AUDIT_BAD_FORMAT' })
    const audit = request.auditId ? ws.store.getAudit(request.auditId) : ws.store.latestAudit()
    if (!audit) throw Object.assign(new Error('还没有审计记录；请先让智能体阅读代码并调用 audit_record 登记漏洞'), { code: 'AUDIT_NO_AUDIT' })
    const findings = [...ws.store.findings()]
      .filter(f => (f.auditIds ?? [f.auditId]).includes(audit.auditId) || f.status === 'fixed')
      .sort((a, b) => rankOf(b.severity) - rankOf(a.severity) || a.file.localeCompare(b.file) || a.line - b.line)
    const suppressedCount = audit.suppressed ?? 0
    const counts = this.auditCounts(ws, audit.auditId)
    const now = Date.now()
    const completed = { ...audit, status: 'completed', endedAt: audit.endedAt ?? now, updatedAt: now, counts, findings: findings.length }
    await ws.store.putAudit(completed)

    const ext = format === 'sarif' ? 'sarif' : format === 'html' ? 'html' : 'md'
    let content
    let truncated = false
    if (format === 'sarif') { const r = renderSarif(completed, findings, this.version); content = JSON.stringify(r.json, null, 2); truncated = r.truncated }
    else if (format === 'html') { content = renderHtml(completed, findings, suppressedCount); }
    else { const r = renderMarkdown(completed, findings, suppressedCount); content = r.text; truncated = r.truncated }
    if (Buffer.byteLength(content) > REPORT_MAX_BYTES) content = content.slice(0, REPORT_MAX_BYTES - 200) + '\n\n_报告超过 2 MiB，已截断。_', truncated = true

    const rel = request.outputPath ? normalizePath(request.outputPath) : posix.join(normalizePath(this.config.reportDir), `${audit.auditId}.${ext}`)
    const target = await this.ctx.fs.resolve(rel, { cwd: request.cwd })
    const root = await this.ctx.fs.resolve(request.cwd, {})
    if (!this.ctx.fs.contains(root, target)) throw Object.assign(new Error(`outputPath "${rel}" 在工作区之外`), { code: 'AUDIT_BAD_PATH' })
    const display = typeof target === 'string' ? target : target?.displayPath ?? rel
    try {
      await this.ctx.fs.writeText(target, content, undefined, undefined)
    } catch (error) {
      const reason = error instanceof Error ? error.message : String(error)
      if (format !== 'sarif' && format !== 'html') return { path: undefined, written: false, inline: content, reason, audit: completed, summary: reportSummary(completed, findings, truncated, counts) }
      throw Object.assign(new Error(`无法写入报告（${reason}）；工作区不可写`), { code: 'AUDIT_REPORT_WRITE_FAILED' })
    }
    return { path: rel, display, bytes: Buffer.byteLength(content), written: true, audit: completed, summary: reportSummary(completed, findings, truncated, counts) }
  }

  /** @param {string} sessionId @param {string} cwd */
  async statusFor(sessionId, cwd) {
    const ws = await this.workspace(cwd)
    const state = this.sessionState(sessionId)
    const latest = (state?.lastAuditId ? ws.store.getAudit(state.lastAuditId) : undefined) ?? ws.store.latestAudit()
    return {
      audit: latest ? {
        auditId: latest.auditId,
        status: latest.status,
        startedAt: latest.startedAt,
        endedAt: latest.endedAt,
        updatedAt: latest.updatedAt,
        model: latest.model,
        findings: latest.findings,
        counts: latest.counts ?? emptyCounts(),
        suppressed: latest.suppressed ?? 0,
        suggestedSkills: latest.suggestedSkills ?? [],
        notes: latest.notes ?? [],
      } : undefined,
      triage: this.triageCounts(ws),
      strict: this.isStrict(sessionId),
      cwd,
      degraded: this.storeRoot.degraded,
      lastAuditId: state?.lastAuditId,
    }
  }

  /** @param {string} cwd @param {boolean} on */
  async trustSkills(cwd, on) {
    const editor = this.ctx.get('configEditor')
    const entry = this.ctx.fiber?.entry
    if (!editor || !entry) throw Object.assign(new Error('当前 profile 无法保存配置（configEditor 不可用）'), { code: 'AUDIT_CONFIG_UNAVAILABLE' })
    const roots = [...(this.config.skills.trustedRoots ?? [])]
    const idx = roots.indexOf(cwd)
    if (on && idx === -1) roots.push(cwd)
    if (!on && idx !== -1) roots.splice(idx, 1)
    await editor.edit(entry, (current) => ({ ...current, skills: { ...(current.skills ?? {}), allowProjectSkills: on ? true : (current.skills?.allowProjectSkills ?? false), trustedRoots: roots } }))
    return roots
  }

  /** 按漏洞类别与文件语言推荐已安装技能。 */
  async suggestFor(ws, { cwd, agent, finding }) {
    try {
      const skills = this.ctx.get('skills')
      if (!skills) return []
      return await suggestSkills({
        skills, cwd, agent,
        languages: [languageOf(finding.file)],
        frameworks: [],
        categories: [finding.category],
        config: this.config,
      }) ?? []
    } catch {
      return []
    }
  }
}

function paginate(items, cursor, limit) {
  const size = clamp(Number.isFinite(limit) ? Math.floor(limit) : PAGE_DEFAULT, 1, PAGE_MAX)
  const start = cursor ? Number.parseInt(cursor, 10) : 0
  const from = Number.isFinite(start) ? clamp(start, 0, items.length) : 0
  const page = items.slice(from, from + size)
  return { items: page, total: items.length, nextCursor: from + size < items.length ? String(from + size) : undefined }
}

function reportSummary(audit, findings, truncated, counts) {
  return {
    auditId: audit.auditId,
    status: audit.status,
    findings: findings.length,
    counts,
    elapsedMs: (audit.endedAt ?? Date.now()) - audit.startedAt,
    truncated,
    duration: formatMs((audit.endedAt ?? Date.now()) - audit.startedAt),
  }
}

export { PAGE_DEFAULT, PAGE_MAX, rankOf }

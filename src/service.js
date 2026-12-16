// AuditService: the single implementation behind the tools, the commands and
// the HTTP routes. Every caller goes through the same methods, so results and
// failure reasons are identical whichever entry point the user chose.
import { readdir, readFile } from 'node:fs/promises'
import { join, posix } from 'node:path'
import { loadRules, DEFAULT_RULESETS, PACKS } from './rules/index.js'
import { runScan, ScanCache } from './scan.js'
import { ProgressBus, newScanId } from './progress.js'
import { openStore, WorkspaceStore, STATUSES } from './store.js'
import { parseIgnoreFile } from './ignore.js'
import { renderMarkdown, renderSarif, renderHtml, REPORT_MAX_BYTES } from './report.js'
import { suggestSkills, registerProjectSkills, registerPlaybook } from './skills.js'
import { semgrepConfigured, runSemgrep } from './external.js'
import { parseYamlSubset, sha256, normalizePath, matchAny, clamp, formatMs } from './util.js'

const SEV_RANK = { critical: 5, high: 4, medium: 3, low: 2, info: 1 }
const DEFAULT_EXCLUDES = ['**/node_modules/**', '**/dist/**', '**/build/**', '**/out/**', '**/coverage/**', '**/.next/**', '**/.nuxt/**', '**/.venv/**', '**/venv/**', '**/__pycache__/**', '**/target/**', '**/vendor/**', '**/*.min.js', '**/*.map', '**/package-lock.json', '**/pnpm-lock.yaml', '**/yarn.lock', '**/bun.lock', '**/poetry.lock', '**/go.sum', '**/composer.lock', '**/Gemfile.lock', '**/Cargo.lock', '**/uv.lock']
const PAGE_DEFAULT = 50
const PAGE_MAX = 200
const TOP_DEFAULT = 20
const TOP_MAX = 50

/** @param {number} rank */
const rankOf = (sev) => SEV_RANK[sev] ?? 0

/** Apply defaults and validate a raw config (fail loud). @param {any} raw */
export function resolveConfig(raw = {}) {
  const cfg = { ...raw }
  cfg.rulesets = Array.isArray(cfg.rulesets) && cfg.rulesets.length > 0 ? cfg.rulesets.map(String) : [...DEFAULT_RULESETS]
  for (const r of cfg.rulesets) if (!PACKS[r]) throw new Error(`audit-lens: unknown ruleset "${r}" (available: ${Object.keys(PACKS).join(', ')})`)
  cfg.customRulesDir = typeof cfg.customRulesDir === 'string' && cfg.customRulesDir ? cfg.customRulesDir : '.audit-lens/rules'
  cfg.ignoreFile = typeof cfg.ignoreFile === 'string' && cfg.ignoreFile ? cfg.ignoreFile : '.audit-lens/ignore.yml'
  cfg.include = Array.isArray(cfg.include) && cfg.include.length > 0 ? cfg.include.map(String) : ['**/*']
  // User excludes add to the built-in defaults (dependencies, build output, lockfiles).
  cfg.exclude = [...DEFAULT_EXCLUDES, ...(Array.isArray(cfg.exclude) ? cfg.exclude.map(String) : [])]
  cfg.maxFileBytes = Number.isFinite(cfg.maxFileBytes) ? cfg.maxFileBytes : 1024 * 1024
  cfg.maxFiles = Number.isFinite(cfg.maxFiles) ? Math.floor(cfg.maxFiles) : 20000
  cfg.concurrency = clamp(Number.isFinite(cfg.concurrency) ? cfg.concurrency : 8, 1, 32)
  cfg.severityFloor = SEV_RANK[cfg.severityFloor] ? cfg.severityFloor : 'low'
  cfg.maxFindings = Number.isFinite(cfg.maxFindings) ? Math.floor(cfg.maxFindings) : 500
  cfg.autoScanOnEdit = cfg.autoScanOnEdit === true
  cfg.strictModeDefault = cfg.strictModeDefault === true
  cfg.reportDir = typeof cfg.reportDir === 'string' && cfg.reportDir ? cfg.reportDir : '.audit-lens/reports'
  cfg.ruleBudgetMs = Number.isFinite(cfg.ruleBudgetMs) ? cfg.ruleBudgetMs : 50
  cfg.totalTimeoutMs = Number.isFinite(cfg.totalTimeoutMs) ? cfg.totalTimeoutMs : 120000
  cfg.external = { backend: 'none', semgrepPath: '', semgrepConfig: 'auto', timeoutMs: 120000, ...(cfg.external ?? {}) }
  if (!['none', 'semgrep'].includes(cfg.external.backend)) throw new Error(`audit-lens: external.backend must be none|semgrep, got "${cfg.external.backend}"`)
  cfg.skills = { suggest: true, maxHints: 8, include: [], exclude: [], bindings: {}, allowProjectSkills: false, projectSkillsDir: '.audit-lens/skills', trustedRoots: [], ...(cfg.skills ?? {}) }
  if (cfg.skills.maxHints < 0 || cfg.skills.maxHints > 20) throw new Error('audit-lens: skills.maxHints must be within [0,20]')
  if (cfg.skills.allowProjectSkills === true && !(Array.isArray(cfg.skills.trustedRoots) && cfg.skills.trustedRoots.every(r => typeof r === 'string' && r.startsWith('/')))) {
    throw new Error('audit-lens: skills.trustedRoots must be absolute paths when allowProjectSkills is on')
  }
  cfg.progress = { throttleMs: 250, keepCompleted: 20, ...(cfg.progress ?? {}) }
  if (cfg.progress.throttleMs < 100 || cfg.progress.throttleMs > 1000) throw new Error('audit-lens: progress.throttleMs must be within [100,1000]')
  if (cfg.progress.keepCompleted < 1 || cfg.progress.keepCompleted > 200) throw new Error('audit-lens: progress.keepCompleted must be within [1,200]')
  return cfg
}

export class AuditService {
  /** @param {{ ctx: any, config: any, version: string, playbook: string, logger?: Console, storeDir?: string }} options */
  constructor({ ctx, config, version, playbook, logger = console, storeDir }) {
    this.ctx = ctx
    this.fallbackDir = storeDir
    this.config = resolveConfig(config)
    this.version = version
    this.logger = logger
    this.bus = new ProgressBus(this.config.progress)
    this.cache = new ScanCache(2000)
    /** @type {Map<string, { store: WorkspaceStore, rules: any[], ruleErrors: string[], ruleSetVersion: string, ignoreEntries: IgnoreEntry[], ignoreError?: string }>} */
    this.workspaces = new Map()
    /** @type {Map<string, AbortController>} */
    this.controllers = new Map()
    /** @type {Map<string, { timer: NodeJS.Timeout, files: Set<string> }>} */
    this.incremental = new Map()
    /** @type {any} */
    this.storeRoot = undefined
    this.playbook = playbook
    this.disposed = false
  }

  /** Open the process-wide store and register the skills. */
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
    for (const ac of this.controllers.values()) ac.abort()
    this.controllers.clear()
    for (const entry of this.incremental.values()) clearTimeout(entry.timer)
    this.incremental.clear()
    this.bus.dispose()
    this._playbookDisposer?.()
    this._projectDisposer?.()
    if (this.storeRoot) await this.storeRoot.close?.()
  }

  /** @param {string} cwd */
  workspaceKey(cwd) { return sha256(normalizePath(cwd)).slice(0, 12) }

  /**
   * Load rules for a workspace (built-in packs + `.audit-lens/rules/*.yml`).
   * @param {string} cwd
   */
  async loadRulesFor(cwd) {
    const custom = []
    const errors = []
    const dir = normalizePath(this.config.customRulesDir).replace(/^\/+/, '')
    try {
      const names = await readdir(join(cwd, dir))
      for (const name of names.sort()) {
        if (!/\.ya?ml$/i.test(name)) continue
        try {
          const text = await readFile(join(cwd, dir, name), 'utf8')
          if (text.length > 256 * 1024) { errors.push(`${dir}/${name}: file exceeds 256 KiB`); continue }
          const { value, error } = parseYamlSubset(text)
          if (error) { errors.push(`${dir}/${name}: ${error}`); continue }
          const list = Array.isArray(value) ? value : Array.isArray(value?.rules) ? value.rules : [value]
          for (const [i, raw] of list.entries()) custom.push({ raw, origin: `${dir}/${name}[${i}]` })
        } catch (error) {
          errors.push(`${dir}/${name}: ${error instanceof Error ? error.message : String(error)}`)
        }
      }
    } catch { /* no custom rules directory */ }
    const loaded = loadRules({ rulesets: this.config.rulesets, custom })
    const allErrors = [...errors, ...loaded.errors]
    const selected = new Set(this.config.rulesets)
    for (const e of allErrors) this.logger.warn(`[audit-lens] ${e}`)
    return { rules: loaded.rules, ruleErrors: allErrors, ruleSetVersion: loaded.version, rulesets: [...selected] }
  }

  /** @param {string} cwd */
  async workspace(cwd) {
    const key = this.workspaceKey(cwd)
    let ws = this.workspaces.get(key)
    if (!ws) {
      const store = new WorkspaceStore(this.storeRoot, key)
      const rules = await this.loadRulesFor(cwd)
      ws = { key, store, ...rules, ignoreEntries: [], ignoreError: undefined }
      this.workspaces.set(key, ws)
    }
    return ws
  }

  /** Reload rules and the ignore file for a workspace. @param {string} cwd */
  async reloadWorkspace(cwd) {
    const ws = await this.workspace(cwd)
    Object.assign(ws, await this.loadRulesFor(cwd))
    await this.loadIgnore(ws, cwd)
    this.cache.map.clear()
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

  /** @param {string} scanId */
  cancel(scanId) {
    const ac = this.controllers.get(scanId)
    if (!ac) return false
    const ok = this.bus.cancel(scanId, 'user')
    ac.abort()
    return ok
  }

  /** @param {string} sessionId */
  activeFor(sessionId) { return this.bus.activeFor(sessionId) }
  /** @param {string} sessionId */
  lastFor(sessionId) { return this.bus.lastFor(sessionId) }

  /**
   * Run a scan. @param {{ agent: any, cwd: string, scope: string, path?: string, base?: string, rules?: string[], external?: boolean, signal: AbortSignal, trigger?: string, scanId?: string, onProgress?: Function }} params
   */
  async run(params) {
    const { agent, cwd } = params
    const ws = await this.workspace(cwd)
    await this.loadIgnore(ws, cwd)
    // A caller that started the scan from the UI already holds its id, so the
    // progress stream can be followed from the first frame.
    const scanId = params.scanId ?? newScanId()
    const ac = new AbortController()
    const signal = params.signal ? AbortSignal.any([params.signal, ac.signal]) : ac.signal
    this.controllers.set(scanId, ac)
    const sessionId = agent?.id ?? 'headless'
    // One live scan per session: a new one supersedes the previous.
    const previous = this.bus.activeFor(sessionId)
    if (previous && previous.scanId !== scanId) this.cancel(previous.scanId)
    const prior = new Map()
    for (const f of ws.store.findings()) prior.set(f.fingerprint, f)
    const rulesKey = params.rules?.join(',')
    const rules = selectRules(ws.rules, params.rules)
    const startedAt = Date.now()
    const timeout = AbortSignal.timeout(this.config.totalTimeoutMs)
    const result = await runScan({
      fs: this.ctx.fs,
      config: { ...this.config, cwd, ruleSetVersion: ws.ruleSetVersion },
      rules,
      rulesKey,
      bus: this.bus,
      scanId,
      sessionId,
      scope: params.scope,
      path: params.path,
      base: params.base,
      signal: AbortSignal.any([signal, timeout]),
      cache: this.cache,
      workspaceChanges: this.ctx.get('workspaceChanges') ? async (sid) => {
        const changes = this.ctx.get('workspaceChanges')
        const events = agent?.session?.snapshotEvents?.() ?? []
        const last = [...events].reverse().find(e => e.type === 'workspace/changes')
        if (!last) return []
        const summary = changes.summary(sid, last.seq)
        return summary?.files ?? []
      } : undefined,
      external: runSemgrep,
      externalEnabled: params.external === true || (params.external === undefined && semgrepConfigured(this.config) && (params.scope === 'workspace' || params.scope === 'dir')),
      workspaceKey: ws.key,
      ignoreEntries: ws.ignoreEntries,
      suppressions: { get: (fp) => ws.store.getSuppression(fp) },
      prior,
      suggest: async (context) => {
        try {
          return await suggestSkills({ skills: this.ctx.get('skills'), cwd, agent, languages: [...context.languages], frameworks: context.frameworks, categories: [...context.categories], config: this.config })
        } catch { return [] }
      },
    })
    this.controllers.delete(scanId)
    if (result.failed) {
      await ws.store.putScan(result.scan)
      throw Object.assign(new Error(result.scan.error ?? 'scan failed'), { code: result.errorCode })
    }
    if (result.scan.status === 'cancelled' && result.findings.length === 0) {
      await ws.store.putScan(result.scan)
      return { ...result, ws, persisted: false }
    }
    // Persist scan + findings (bounded by maxFindings, highest severity first).
    const ordered = [...result.findings].sort((a, b) => rankOf(b.severity) - rankOf(a.severity) || a.file.localeCompare(b.file) || a.line - b.line)
    const kept = ordered.slice(0, this.config.maxFindings)
    for (const f of kept) await ws.store.putFinding(f)
    const overflow = ordered.length - kept.length
    if (overflow > 0) result.scan.notes.push({ code: 'max-findings', message: `${overflow} findings beyond maxFindings=${this.config.maxFindings} were not stored; narrow the scope or raise severity` })
    await ws.store.putScan(result.scan)
    const state = this.sessionState(sessionId)
    if (state || sessionId !== 'headless') await this.storeRoot.tables.sessionState.put(sessionId, { sessionId, strict: state?.strict ?? this.config.strictModeDefault, workspaceKey: ws.key, cwd, lastScanId: scanId, updatedAt: Date.now() })
    return { ...result, ws, persisted: true, stored: kept.length, overflow }
  }

  /**
   * Page through findings.
   * @param {{ cwd: string, scanId?: string, severity?: string, status?: string, category?: string, path?: string, cursor?: string, limit?: number, includeSuppressed?: boolean }} query
   */
  async listFindings(query) {
    const ws = await this.workspace(query.cwd)
    const items = []
    const floor = rankOf(query.floor ?? this.config.severityFloor)
    const pathRe = query.path ? new RegExp('^' + normalizePath(query.path).replace(/[.*+?^${}()|[\]\\]/g, '\\$&')) : undefined
    const all = [...ws.store.findings()]
    for (const f of all) {
      if (query.scanId && f.scanId !== query.scanId && !(f.scanIds ?? []).includes(query.scanId)) continue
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
   * Apply a triage decision with state-machine validation.
   * @param {{ cwd: string, fingerprint: string, status: string, note?: string, severity?: string, expiresAt?: string | number, author: string }} decision
   */
  async triage(decision) {
    const ws = await this.workspace(decision.cwd)
    const f = this.resolveFinding(ws, decision.fingerprint)
    if (!f) throw Object.assign(new Error(`finding "${decision.fingerprint}" is not in the audit store for this workspace`), { code: 'AUDIT_FINDING_NOT_FOUND' })
    const status = decision.status
    if (!STATUSES.includes(status)) throw Object.assign(new Error(`status must be one of ${STATUSES.join(', ')}`), { code: 'AUDIT_BAD_STATUS' })
    if (status === 'fixed') throw Object.assign(new Error('"fixed" is assigned by a rescan, not manually; use confirmed/false_positive/accepted/open'), { code: 'AUDIT_BAD_TRANSITION' })
    const note = (decision.note ?? '').trim()
    if (status === 'false_positive' && note.length < 8) throw Object.assign(new Error('false_positive requires a note of at least 8 characters naming the mitigation'), { code: 'AUDIT_NOTE_REQUIRED' })
    let expiresAt
    if (status === 'accepted') {
      const t = typeof decision.expiresAt === 'number' ? decision.expiresAt : Date.parse(String(decision.expiresAt ?? ''))
      if (!Number.isFinite(t) || t <= Date.now()) throw Object.assign(new Error('accepted requires a future expiresAt (ISO date or epoch ms)'), { code: 'AUDIT_EXPIRY_REQUIRED' })
      expiresAt = t
    }
    const next = {
      ...f,
      status,
      note: note || f.note,
      severity: decision.severity && SEV_RANK[decision.severity] ? decision.severity : f.severity,
      expiresAt,
      updatedAt: Date.now(),
      triageAuthor: decision.author,
    }
    await ws.store.putFinding(next)
    return { updated: next, counts: this.triageCounts(ws) }
  }

  /** Exact fingerprint, or a unique prefix of at least 8 characters. */
  resolveFinding(ws, fingerprint) {
    const exact = ws.store.getFinding(fingerprint)
    if (exact) return exact
    if (typeof fingerprint !== 'string' || fingerprint.length < 8) return undefined
    const matches = [...ws.store.findings()].filter(f => f.fingerprint.startsWith(fingerprint))
    if (matches.length > 1) throw Object.assign(new Error(`fingerprint prefix "${fingerprint}" is ambiguous (${matches.length} findings)`), { code: 'AUDIT_AMBIGUOUS_FINGERPRINT' })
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
   * Write a report and return its path (or the inline text when the workspace is not writable).
   * @param {{ cwd: string, scanId?: string, format: string, outputPath?: string, includeSuppressed?: boolean }} request
   */
  async report(request) {
    const ws = await this.workspace(request.cwd)
    const format = request.format ?? 'markdown'
    if (!['markdown', 'md', 'sarif', 'html'].includes(format)) throw Object.assign(new Error(`format must be markdown|sarif|html, got "${format}"`), { code: 'AUDIT_BAD_FORMAT' })
    const scan = request.scanId ? ws.store.getScan(request.scanId) : ws.store.latestScan()
    if (!scan) throw Object.assign(new Error('no scan to report; run audit_scan first'), { code: 'AUDIT_NO_SCAN' })
    const { items } = await this.listFindings({ cwd: request.cwd, floor: 'info' })
    const findings = items.filter(f => f.scanId === scan.scanId || (f.scanIds ?? []).includes(scan.scanId) || f.status === 'fixed')
    const suppressedCount = scan.suppressed ?? 0
    const ext = format === 'sarif' ? 'sarif' : format === 'html' ? 'html' : 'md'
    let content
    let truncated = false
    if (format === 'sarif') { const r = renderSarif(scan, findings, this.version); content = JSON.stringify(r.json, null, 2); truncated = r.truncated }
    else if (format === 'html') { content = renderHtml(scan, findings, suppressedCount); }
    else { const r = renderMarkdown(scan, findings, suppressedCount); content = r.text; truncated = r.truncated }
    if (Buffer.byteLength(content) > REPORT_MAX_BYTES) content = content.slice(0, REPORT_MAX_BYTES - 200) + '\n\n_Report truncated at 2 MiB._', truncated = true
    const rel = request.outputPath ? normalizePath(request.outputPath) : posix.join(normalizePath(this.config.reportDir), `${scan.scanId}.${ext}`)
    const target = await this.ctx.fs.resolve(rel, { cwd: request.cwd })
    const root = await this.ctx.fs.resolve(request.cwd, {})
    if (!this.ctx.fs.contains(root, target)) throw Object.assign(new Error(`outputPath "${rel}" is outside the workspace`), { code: 'AUDIT_BAD_PATH' })
    const display = typeof target === 'string' ? target : target?.displayPath ?? rel
    try {
      await this.ctx.fs.writeText(target, content, undefined, undefined)
    } catch (error) {
      const reason = error instanceof Error ? error.message : String(error)
      if (format !== 'sarif' && format !== 'html') return { path: undefined, written: false, inline: content, reason, scan, summary: reportSummary(scan, findings, truncated) }
      throw Object.assign(new Error(`cannot write report (${reason}); the workspace is not writable`), { code: 'AUDIT_REPORT_WRITE_FAILED' })
    }
    return { path: rel, display, bytes: Buffer.byteLength(content), written: true, scan, summary: reportSummary(scan, findings, truncated) }
  }

  /** Rules listing for audit_rules. */
  async rulesInfo(cwd) {
    const ws = await this.workspace(cwd)
    const rules = ws.rules
    const byPack = new Map()
    for (const r of rules) {
      const pack = r.origin?.startsWith('pack:') ? r.origin.slice(5) : r.entropy ? 'builtin' : (r.origin ?? 'custom')
      if (!byPack.has(pack)) byPack.set(pack, { pack, count: 0, categories: new Set() })
      const entry = byPack.get(pack)
      entry.count += 1
      entry.categories.add(r.category)
    }
    return {
      rulesets: [...byPack.entries()].map(([pack, e]) => ({ name: pack, rules: e.count, categories: [...e.categories] })),
      count: rules.length,
      errors: ws.ruleErrors ?? [],
      version: ws.ruleSetVersion,
      customRulesDir: this.config.customRulesDir,
      storage: { degraded: this.storeRoot.degraded, location: this.storeRoot.location, error: this.storeRoot.error },
    }
  }

  /** @param {string} cwd */
  async trustSkills(cwd, on) {
    const editor = this.ctx.get('configEditor')
    const entry = this.ctx.fiber?.entry
    if (!editor || !entry) throw Object.assign(new Error('configuration cannot be saved in this profile (configEditor unavailable)'), { code: 'AUDIT_CONFIG_UNAVAILABLE' })
    const roots = [...(this.config.skills.trustedRoots ?? [])]
    const idx = roots.indexOf(cwd)
    if (on && idx === -1) roots.push(cwd)
    if (!on && idx !== -1) roots.splice(idx, 1)
    await editor.edit(entry, (current) => ({ ...current, skills: { ...(current.skills ?? {}), allowProjectSkills: on ? true : (current.skills?.allowProjectSkills ?? false), trustedRoots: roots } }))
    return roots
  }

  /** @param {string} sessionId @param {string[]} files */
  scheduleIncremental(agent, files) {
    if (!this.config.autoScanOnEdit || !agent?.id) return
    const key = agent.id
    const existing = this.incremental.get(key) ?? { timer: undefined, files: new Set() }
    for (const f of files) existing.files.add(f)
    this.incremental.set(key, existing)
    if (existing.timer) clearTimeout(existing.timer)
    existing.timer = setTimeout(() => {
      this.incremental.delete(key)
      this.runIncremental(agent, [...existing.files]).catch(error => this.logger.warn(`[audit-lens] incremental scan failed: ${String(error)}`))
    }, 800)
    existing.timer.unref?.()
  }

  async runIncremental(agent, files) {
    const cwd = agent.session?.header?.cwd ?? this.ctx.get('workingDirectory')?.get(agent.session) ?? process.cwd()
    const before = new Map()
    const ws = await this.workspace(cwd)
    for (const f of ws.store.findings()) if (f.status !== 'fixed' && f.status !== 'false_positive') before.set(f.fingerprint, f)
    const results = []
    for (const file of files.slice(0, 50)) {
      try {
        const r = await this.run({ agent, cwd, scope: 'file', path: file, signal: new AbortController().signal, trigger: 'incremental' })
        results.push(r)
      } catch { /* file may have been deleted */ }
    }
    const after = new Map()
    for (const r of results) for (const f of r.findings) after.set(f.fingerprint, f)
    const added = [...after.values()].filter(f => !before.has(f.fingerprint) && (f.severity === 'critical' || f.severity === 'high'))
    const fixed = [...before.values()].filter(f => f.status === 'confirmed' && files.includes(f.file) && !after.has(f.fingerprint))
    if (added.length === 0 && fixed.length === 0) return undefined
    const lines = []
    if (added.length) lines.push(`AuditLens: ${added.length} new high-severity finding(s) in ${[...new Set(added.map(f => f.file))].join(', ')}: ${added.slice(0, 3).map(f => `${f.ruleId} ${f.file}:${f.line}`).join('; ')}`)
    if (fixed.length) lines.push(`AuditLens: ${fixed.length} confirmed finding(s) are no longer present: ${fixed.slice(0, 3).map(f => `${f.ruleId} ${f.file}:${f.line}`).join('; ')}`)
    const outcome = { text: lines.join('\n').slice(0, 300), added, fixed }
    await this.onIncremental?.(agent, outcome)
    return outcome
  }

  /** @param {string} sessionId */
  statusFor(sessionId) {
    const active = this.bus.activeFor(sessionId)
    const state = this.sessionState(sessionId)
    const last = this.bus.lastFor(sessionId)
    return { active: active ? this.bus.snapshotOf(active) : undefined, last: last ? { ...last, findings: { ...last.findings } } : undefined, strict: this.isStrict(sessionId), lastScanId: state?.lastScanId }
  }
}

function paginate(items, cursor, limit) {
  const size = clamp(Number.isFinite(limit) ? Math.floor(limit) : PAGE_DEFAULT, 1, PAGE_MAX)
  const start = cursor ? Number.parseInt(cursor, 10) : 0
  const from = Number.isFinite(start) ? clamp(start, 0, items.length) : 0
  const page = items.slice(from, from + size)
  return { items: page, total: items.length, nextCursor: from + size < items.length ? String(from + size) : undefined }
}

function reportSummary(scan, findings, truncated) {
  return { scanId: scan.scanId, status: scan.status, files: scan.files, counts: scan.counts, findings: findings.length, elapsedMs: scan.timings?.total ?? 0, truncated, duration: formatMs(scan.timings?.total ?? 0) }
}

/** Keep rules whose pack, category or id is selected; an empty selection keeps everything. */
function selectRules(rules, selection) {
  if (!Array.isArray(selection) || selection.length === 0) return rules
  const wanted = new Set(selection.map(String))
  return rules.filter(r => wanted.has(r.id) || wanted.has(r.category) || (r.origin?.startsWith('pack:') && wanted.has(r.origin.slice(5))) || (r.entropy && wanted.has('secrets')))
}

export { TOP_DEFAULT, TOP_MAX, PAGE_DEFAULT, PAGE_MAX, rankOf, matchAny }

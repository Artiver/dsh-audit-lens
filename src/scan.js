// Scan pipeline: enumerate → read → match → fingerprint → de-duplicate →
// suppress → persist. Progress is published through the bus at every phase.
import { matchText, rulesFor } from './rules/index.js'
import { fingerprintOf, dedupeFindings } from './fingerprint.js'
import { buildSnippet } from './redact.js'
import { parseInlineDisables, isInlineDisabled, matchIgnore } from './ignore.js'
import { languageOf, looksBinary, matchAny, normalizePath, sha256 } from './util.js'
import { execFile } from 'node:child_process'
import { promisify } from 'node:util'

const execFileAsync = promisify(execFile)
const SEV_ORDER = ['critical', 'high', 'medium', 'low', 'info']
const ALWAYS_EXCLUDE = ['**/.git/**', '**/.audit-lens/**', '**/node_modules/**', '**/.svn/**', '**/.hg/**']
const LOCKFILES = ['**/package-lock.json', '**/pnpm-lock.yaml', '**/yarn.lock', '**/bun.lockb', '**/bun.lock',
  '**/poetry.lock', '**/Pipfile.lock', '**/Cargo.lock', '**/go.sum', '**/composer.lock', '**/Gemfile.lock', '**/mix.lock', '**/flake.lock', '**/uv.lock', '**/Packages.lock.json', '**/gradle.lockfile']

/** @typedef {{ rel: string, target: any, size?: number }} FileEntry */

/**
 * Recursively list scannable files under a directory.
 * @param {{ fs: any, root: any, config: any, signal: AbortSignal, onEntry?: () => void }} deps
 * @param {string} relDir
 * @returns {Promise<{ files: FileEntry[], skipped: { oversized: number, excluded: number, links: number, limit: boolean }}>}
 */
export async function enumerateFiles({ fs, root, config, signal, onEntry }, relDir = '') {
  const files = []
  const skipped = { oversized: 0, excluded: 0, links: 0, limit: false }
  const excludes = [...ALWAYS_EXCLUDE, ...config.exclude]
  const stack = [relDir]
  while (stack.length > 0) {
    if (signal.aborted) break
    const dir = stack.pop()
    let entries
    try {
      const target = dir === '' ? root : await fs.resolve(dir, { cwd: config.cwd, signal })
      entries = await fs.listDir(target, signal)
    } catch (error) {
      if (signal.aborted) break
      continue // unreadable directory: skip quietly, the summary reports the file count
    }
    for (const entry of entries) {
      if (signal.aborted) break
      const rel = normalizePath(dir === '' ? entry.name : `${dir}/${entry.name}`)
      if (matchAny(excludes, rel) || matchAny(excludes, rel + '/')) { skipped.excluded++; continue }
      const isDir = entry.type === 'directory'
      if (!isDir && !matchAny(config.include, rel)) { skipped.excluded++; continue }
      if (isDir) {
        // Never descend through symbolic links: keeps the walk inside the workspace.
        if (await isSymlink(fs, entry.target)) { skipped.links++; continue }
        stack.push(rel)
        continue
      }
      if (entry.type !== 'file') continue
      if (await isSymlink(fs, entry.target)) { skipped.links++; continue }
      if (entry.size !== undefined && entry.size > config.maxFileBytes) { skipped.oversized++; continue }
      onEntry?.()
      files.push({ rel, target: entry.target, size: entry.size })
      if (files.length >= config.maxFiles) { skipped.limit = true; return { files, skipped } }
    }
  }
  files.sort((a, b) => a.rel.localeCompare(b.rel))
  return { files, skipped }
}

async function isSymlink(fs, target) {
  try {
    const host = fs.processPath?.(target)
    if (typeof host !== 'string') return false
    const info = await fs.lstat(host, {})
    return info?.type === 'symlink'
  } catch {
    return false
  }
}

/** Build the file list for `scope`. */
async function resolveScope({ fs, config, scope, path, base, signal, workspaceChanges, sessionId }) {
  const root = await fs.resolve(config.cwd, {})
  if (scope === 'file') {
    const rel = normalizePath(path ?? '')
    if (rel === '') throw Object.assign(new Error('scope "file" requires path'), { code: 'AUDIT_BAD_PATH' })
    const target = await fs.resolve(rel, { cwd: config.cwd, signal })
    if (!fs.contains(root, target)) throw Object.assign(new Error(`path "${rel}" is outside the workspace`), { code: 'AUDIT_BAD_PATH' })
    const info = await fs.stat(target, signal).catch(() => undefined)
    if (!info || info.type === 'directory') throw Object.assign(new Error(`path "${rel}" is not a file`), { code: 'AUDIT_BAD_PATH' })
    if (info.size !== undefined && info.size > config.maxFileBytes) throw Object.assign(new Error(`file "${rel}" exceeds maxFileBytes`), { code: 'AUDIT_FILE_TOO_LARGE' })
    return { root, files: [{ rel, target, size: info.size }], skipped: emptySkipped(), addedLines: null, frameworks: [] }
  }
  if (scope === 'dir') {
    const rel = normalizePath(path ?? '')
    if (rel !== '') {
      const target = await fs.resolve(rel, { cwd: config.cwd, signal })
      if (!fs.contains(root, target)) throw Object.assign(new Error(`path "${rel}" is outside the workspace`), { code: 'AUDIT_BAD_PATH' })
    }
    const result = await enumerateFiles({ fs, root, config, signal }, rel)
    return { root, ...result, addedLines: null, frameworks: [] }
  }
  if (scope === 'workspace') {
    const result = await enumerateFiles({ fs, root, config, signal }, '')
    return { root, ...result, addedLines: null, frameworks: [] }
  }
  if (scope === 'changed') {
    const list = await workspaceChanges?.(sessionId)
    const files = []
    for (const item of list ?? []) {
      const rel = toRelative(item, config.cwd)
      if (!rel || matchAny([...ALWAYS_EXCLUDE, ...config.exclude], rel)) continue
      try {
        const target = await fs.resolve(rel, { cwd: config.cwd, signal })
        if (!fs.contains(root, target)) continue
        const info = await fs.stat(target, signal).catch(() => undefined)
        if (!info || info.type !== 'file') continue
        if (info.size !== undefined && info.size > config.maxFileBytes) continue
        files.push({ rel, target, size: info.size })
      } catch { /* deleted or unreadable file: not scannable */ }
    }
    return { root, files, skipped: { ...emptySkipped(), excluded: (list?.length ?? 0) - files.length }, addedLines: null, frameworks: [] }
  }
  if (scope === 'git-diff') {
    const diff = await gitAddedLines(config.cwd, base, signal)
    const files = []
    for (const rel of Object.keys(diff)) {
      if (matchAny([...ALWAYS_EXCLUDE, ...config.exclude], rel)) continue
      try {
        const target = await fs.resolve(rel, { cwd: config.cwd, signal })
        if (!fs.contains(root, target)) continue
        const info = await fs.stat(target, signal).catch(() => undefined)
        if (!info || info.type !== 'file') continue
        if (info.size !== undefined && info.size > config.maxFileBytes) continue
        files.push({ rel, target, size: info.size })
      } catch { /* file removed in the diff */ }
    }
    return { root, files, skipped: emptySkipped(), addedLines: diff, frameworks: [], base: diff.base }
  }
  throw Object.assign(new Error(`unknown scope "${scope}"`), { code: 'AUDIT_BAD_SCOPE' })
}

function emptySkipped() {
  return { oversized: 0, excluded: 0, links: 0, limit: false }
}

function toRelative(item, cwd) {
  const raw = typeof item === 'string' ? item : item?.path
  if (typeof raw !== 'string' || raw === '') return undefined
  const norm = normalizePath(raw)
  if (norm.startsWith('~/')) return norm.slice(2)
  if (/^[A-Za-z]:\//.test(norm) || norm.startsWith('/')) {
    const c = normalizePath(cwd)
    return norm.startsWith(c + '/') ? norm.slice(c.length + 1) : undefined
  }
  return norm.replace(/^(\.\.\/)+/, '')
}

/**
 * Added line numbers per file from `git diff --unified=0`.
 * @returns {Promise<Record<string, Set<number>> & { base?: string }>}
 */
export async function gitAddedLines(cwd, base, signal) {
  const args = ['--no-pager', 'diff', '--no-color', '--no-ext-diff', '--unified=0', '--diff-filter=AM']
  if (base && base.trim() !== '') args.push(base.trim() + '...')
  const { stdout } = await execFileAsync('git', args, { cwd, maxBuffer: 64 * 1024 * 1024, signal, windowsHide: true })
  const out = /** @type {Record<string, Set<number>> & { base?: string }} */ ({})
  if (base) out.base = base.trim()
  let current
  for (const line of stdout.split('\n')) {
    if (line.startsWith('+++ b/')) { current = normalizePath(line.slice(6)); out[current] = out[current] ?? new Set(); continue }
    if (line.startsWith('+++ /dev/null')) { current = undefined; continue }
    const hunk = /^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@/.exec(line)
    if (hunk && current) {
      const start = Number(hunk[1])
      const count = hunk[2] === undefined ? 1 : Number(hunk[2])
      for (let i = 0; i < count; i++) out[current].add(start + i)
    }
  }
  return out
}

/** A bounded content cache: identical bytes skip the rule engine. */
export class ScanCache {
  constructor(limit = 2000) { this.limit = limit; this.map = new Map() }
  /** @param {string} text @param {string} rulesVersion */
  key(text, rulesVersion) { return rulesVersion + ':' + sha256(text) }
  get(key) {
    const v = this.map.get(key)
    if (v) this.map.delete(key), this.map.set(key, v)
    return v
  }
  set(key, value) {
    if (this.map.size >= this.limit) this.map.delete(this.map.keys().next().value)
    this.map.set(key, value)
  }
}

/**
 * Run one scan to completion. Resolves with the scan record and findings; never
 * rejects for user-correctable conditions (they become `failed` scans).
 * @param {object} deps
 */
export async function runScan(deps) {
  const { fs, config, rules, bus, scanId, sessionId, scope, signal, cache, workspaceChanges, external } = deps
  const startedAt = Date.now()
  const progress = bus.start({ scanId, sessionId, scope })
  const timings = {}
  let phaseStart = startedAt
  const phase = (name, patch = {}) => {
    timings[progress.phase] = (timings[progress.phase] ?? 0) + (Date.now() - phaseStart)
    phaseStart = Date.now()
    bus.update(scanId, { phase: name, ...patch })
  }
  const abort = () => bus.cancel(scanId, 'aborted')
  signal.addEventListener('abort', abort, { once: true })
  try {
    // ── enumerating ────────────────────────────────────────────────────────
    const resolved = await resolveScope({ fs, config, scope, path: deps.path, base: deps.base, signal, workspaceChanges, sessionId })
    if (signal.aborted) throw Object.assign(new Error('scan cancelled'), { code: 'AUDIT_CANCELLED' })
    const files = resolved.files
    phase('matching', { filesTotal: files.length, cancellable: true })

    // ── reading + matching (bounded concurrency) ───────────────────────────
    const raw = []
    const notes = []
    let readErrors = 0
    let index = 0
    const worker = async () => {
      while (index < files.length) {
        if (signal.aborted) return
        const file = files[index++]
        const applicable = rulesFor(rules, languageOf(file.rel), file.rel)
        // Cache on content (keyed by rules version and file name, which decide rule applicability).
        let text
        try {
          text = await fs.readText(file.target, signal)
        } catch {
          readErrors++
          bus.fileDone(scanId, 0)
          continue
        }
        const cacheKey = cache.key(text, `${config.ruleSetVersion}:${deps.rulesKey ?? ''}:${file.rel}`)
        let result = cache.get(cacheKey)
        if (!result) {
          result = matchFile({ text, fileName: file.rel, applicable, config })
          cache.set(cacheKey, result)
        }
        if (result.hitCount > 0) {
          for (const hit of result.hits) bus.finding(scanId, hit.rule.severity)
        }
        if (result.budgetExceeded) notes.push({ code: 'rule-budget-exceeded', file: file.rel, rule: result.budgetRule })
        raw.push({ file, text, hits: result.hits, result })
        bus.fileDone(scanId, text.length)
      }
    }
    await Promise.all(Array.from({ length: Math.max(1, Math.min(config.concurrency, files.length)) }, worker))
    if (signal.aborted) throw Object.assign(new Error('scan cancelled'), { code: 'AUDIT_CANCELLED' })

    // ── external scanner (optional) ────────────────────────────────────────
    let externalResult
    if (external && deps.externalEnabled) {
      phase('external')
      externalResult = await external({ cwd: config.cwd, files: files.map(f => f.rel), signal, config })
      if (externalResult?.findings) for (const f of externalResult.findings) bus.finding(scanId, f.severity)
      if (externalResult?.error) notes.push({ code: 'external-failed', message: externalResult.error })
    }

    // ── dedupe + suppress ──────────────────────────────────────────────────
    phase('dedupe')
    const findings = buildFindings({ raw, scanId, addedLines: resolved.addedLines, external: externalResult, ignoreEntries: deps.ignoreEntries, suppressions: deps.suppressions, now: Date.now(), prior: deps.prior })
    phase('reporting')

    const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 }
    for (const f of findings.kept) counts[f.severity] += 1
    const elapsedMs = Date.now() - startedAt
    timings.total = elapsedMs
    const partial = resolved.skipped.limit || readErrors > 0 || notes.length > 0
    const frameworks = detectFrameworks(files)
    const languages = [...new Set(raw.filter(r => r.hits.length > 0).map(r => languageOf(r.file.rel)))]
    const categories = [...new Set(findings.kept.map(f => f.category))]
    let suggestedSkills = []
    if (deps.suggest && findings.kept.length > 0) {
      try { suggestedSkills = await deps.suggest({ languages, categories, frameworks }) ?? [] } catch { suggestedSkills = [] }
    }
    const scan = {
      scanId,
      sessionId,
      workspaceKey: deps.workspaceKey,
      cwd: config.cwd,
      scope,
      path: deps.path,
      base: resolved.base,
      startedAt,
      endedAt: Date.now(),
      files: files.length,
      bytes: raw.reduce((n, r) => n + r.text.length, 0),
      findings: findings.kept.length,
      counts,
      suppressed: findings.suppressed.length,
      skipped: { ...resolved.skipped, unreadable: readErrors },
      ruleSetVersion: config.ruleSetVersion,
      rulesets: config.rulesets,
      status: partial ? 'partial' : 'completed',
      progress: bus.snapshotOf({ ...progress, status: 'completed', phase: 'done' }),
      timings,
      notes,
      suggestedSkills,
      external: externalResult ? { backend: externalResult.backend, findings: externalResult.findings?.length ?? 0 } : undefined,
    }
    bus.finish(scanId, 'completed', { summary: scan, elapsedMs })
    return { scan, findings: findings.kept, suppressed: findings.suppressed, notes, frameworks, languages }
  } catch (error) {
    const cancelled = signal.aborted || error?.code === 'AUDIT_CANCELLED'
    const status = cancelled ? 'cancelled' : 'failed'
    const message = cancelled ? 'scan cancelled' : (error instanceof Error ? error.message : String(error))
    timings.total = Date.now() - startedAt
    bus.finish(scanId, status, cancelled ? { filesDone: progress.filesDone } : { code: error?.code ?? 'AUDIT_SCAN_FAILED', message })
    const scan = {
      scanId, sessionId, workspaceKey: deps.workspaceKey, cwd: config.cwd, scope, path: deps.path, base: deps.base,
      startedAt, endedAt: Date.now(), files: progress.filesDone, bytes: progress.bytesDone, findings: 0,
      counts: { ...progress.findings }, suppressed: 0, skipped: { ...emptySkipped() }, ruleSetVersion: config.ruleSetVersion,
      rulesets: config.rulesets, status, error: message, timings, notes: [], suggestedSkills: [],
    }
    return { scan, findings: [], suppressed: [], notes: [], frameworks: [], cancelled, failed: !cancelled, errorCode: cancelled ? 'AUDIT_CANCELLED' : (error?.code ?? 'AUDIT_SCAN_FAILED') }
  } finally {
    signal.removeEventListener('abort', abort)
  }
}

function matchFile({ text, fileName, applicable, config }) {
  const lang = languageOf(fileName)
  if (applicable.length === 0 || looksBinary(text)) return { hits: [], budgetExceeded: false, hitCount: 0 }
  const r = matchText({ text, lang, fileName, rules: applicable, budgetMs: config.ruleBudgetMs })
  return { ...r, hitCount: r.hits.length }
}

/**
 * Turn raw hits into de-duplicated, suppressed findings and carry triage state.
 */
function buildFindings({ raw, scanId, addedLines, external, ignoreEntries, suppressions, now, prior }) {
  const candidates = []
  for (const item of raw) {
    if (item.hits.length === 0) continue
    const lines = item.text.split('\n')
    const disables = parseInlineDisables(lines)
    for (const hit of item.hits) {
      if (isInlineDisabled(disables, hit.line, hit.rule.id)) continue
      if (addedLines && addedLines[item.file.rel] && !addedLines[item.file.rel].has(hit.line)) continue
      const window = [lines[hit.line - 2], lines[hit.line - 1], lines[hit.line]].filter(l => l !== undefined)
      const snippet = buildSnippet(lines, hit.line, hit.match, hit.rule.category)
      candidates.push(makeFinding(scanId, hit.rule, item.file.rel, hit.line, hit.column, snippet, window))
    }
  }
  for (const f of external?.findings ?? []) candidates.push(f)
  const deduped = dedupeFindings(candidates)
  const kept = []
  const suppressed = []
  for (const f of deduped) {
    const ignore = matchIgnore(f, ignoreEntries, now)
    if (ignore.ignore) { suppressed.push({ ...f, suppressedBy: { kind: 'ignore', reason: ignore.ignore.reason || ignore.ignore.path } }); continue }
    const baseline = suppressions.get(f.fingerprint)
    if (baseline && (baseline.expiresAt === undefined || baseline.expiresAt > now)) {
      suppressed.push({ ...f, suppressedBy: { kind: 'baseline', reason: baseline.reason } })
      continue
    }
    const previous = prior.get(f.fingerprint)
    if (previous) {
      f.status = previous.status === 'fixed' ? 'open' : previous.status
      f.note = previous.note
      f.createdAt = previous.createdAt
      if (previous.status === 'accepted' && previous.expiresAt !== undefined && previous.expiresAt < now) {
        f.status = 'open'
        f.expiresAt = undefined
        f.note = previous.note ? `${previous.note} (acceptance expired)` : 'acceptance expired'
      } else {
        f.expiresAt = previous.expiresAt
      }
      f.scanIds = [...(previous.scanIds ?? []), ...(f.scanIds ?? [])].filter((v, i, a) => a.indexOf(v) === i).slice(-20)
    }
    kept.push(f)
  }
  // Previously confirmed findings that vanished are now fixed.
  const present = new Set(kept.map(f => f.fingerprint))
  for (const [fp, previous] of prior) {
    if (previous.status === 'confirmed' && !present.has(fp)) {
      kept.push({ ...previous, status: 'fixed', scanIds: previous.scanIds ?? [] })
    }
  }
  return { kept, suppressed }
}

function makeFinding(scanId, rule, file, line, column, snippet, window) {
  return {
    fingerprint: fingerprintOf(file, rule.id, window),
    scanId,
    ruleId: rule.id,
    severity: rule.severity,
    confidence: rule.confidence,
    category: rule.category,
    file,
    line,
    column,
    snippet,
    message: rule.message,
    remediation: rule.remediation,
    cwe: rule.cwe ?? [],
    tags: rule.tags ?? [],
    status: 'open',
    createdAt: Date.now(),
    updatedAt: Date.now(),
    scanIds: [scanId],
  }
}

/** Framework hints from manifest file names, used for skill suggestions. */
export function detectFrameworks(files) {
  const names = new Set(files.map(f => f.rel.split('/').pop().toLowerCase()))
  const hints = new Set()
  const table = {
    'manage.py': 'django', 'requirements.txt': 'python', 'pyproject.toml': 'python', 'pipfile': 'python',
    'pom.xml': 'spring', 'build.gradle': 'spring', 'build.gradle.kts': 'spring', 'go.mod': 'go',
    'gemfile': 'rails', 'composer.json': 'laravel', 'artisan': 'laravel', 'cargo.toml': 'rust',
    'package.json': 'node', 'next.config.js': 'next', 'nuxt.config.js': 'nuxt', 'angular.json': 'angular',
    'svelte.config.js': 'svelte', 'vue.config.js': 'vue', 'vite.config.js': 'vue', 'deno.json': 'deno',
    'dockerfile': 'docker', 'docker-compose.yml': 'docker', 'docker-compose.yaml': 'docker', 'compose.yaml': 'docker',
    'kustomization.yaml': 'kubernetes', 'chart.yaml': 'helm', 'terraform.tfvars': 'terraform', 'main.tf': 'terraform',
    'celery.py': 'celery', 'flask': 'flask', 'app.py': 'flask', 'asgi.py': 'django', 'wsgi.py': 'django',
  }
  for (const n of names) if (table[n]) hints.add(table[n])
  return [...hints]
}

export { SEV_ORDER, LOCKFILES }

// 持久化：`audit_lens` 存储域（audits / findings / session_state），
// 当存储域服务未挂载时退回 `.audit-lens/db/` 下的 JSON 文件。
// 分析由 LLM 完成，这里只保存“审计记录 + 漏洞记录 + 会话状态”。
import { mkdir, readFile, rename, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { any, array, boolean, enumeration, number, object, string } from './validate.js'
import { SEVERITIES, CONFIDENCE } from './findings.js'

export const STATUSES = ['open', 'confirmed', 'false_positive', 'fixed', 'accepted']
export const STORAGE_DOMAIN = 'audit_lens'
export const STORAGE_VERSION = 2

const countsSchema = object({
  critical: number(), high: number(), medium: number(), low: number(), info: number(),
})

export const callChainStepSchema = object({
  file: string(true),
  line: number(true),
  symbol: string(true),
  code: string(true),
})

export const findingSchema = object({
  fingerprint: string(),
  auditId: string(),
  ruleId: string(),
  severity: enumeration(SEVERITIES),
  confidence: enumeration(CONFIDENCE),
  category: string(),
  file: string(),
  line: number(),
  endLine: number(true),
  column: number(true),
  snippet: string(),
  message: string(),
  principle: string(),
  callChain: array(callChainStepSchema, true),
  remediation: string(true),
  cwe: array(string(), true),
  tags: array(string(), true),
  status: enumeration(STATUSES),
  note: string(true),
  expiresAt: number(true),
  createdAt: number(),
  updatedAt: number(),
  alsoAt: array(number(), true),
  auditIds: array(string(), true),
})

export const auditSchema = object({
  auditId: string(),
  sessionId: string(true),
  workspaceKey: string(),
  cwd: string(),
  status: enumeration(['in_progress', 'completed', 'failed']),
  model: string(true),
  startedAt: number(),
  updatedAt: number(true),
  endedAt: number(true),
  findings: number(),
  counts: countsSchema,
  suppressed: number(true),
  notes: array(any(), true),
  suggestedSkills: array(any(), true),
})

export const sessionStateSchema = object({
  sessionId: string(),
  strict: boolean(true),
  workspaceKey: string(true),
  cwd: string(true),
  lastAuditId: string(true),
  updatedAt: number(),
})

/** In-memory table with the KvTable shape the storage domain exposes. */
export class MemoryTable {
  constructor() { this.map = new Map() }
  get size() { return this.map.size }
  get(key) { return this.map.get(key) }
  entries() { return this.map.entries() }
  keys() { return this.map.keys() }
  put(key, value) { this.map.set(key, value); return Promise.resolve() }
  delete(key) { return Promise.resolve(this.map.delete(key)) }
  async deleteMany(keys) { let n = 0; for (const k of keys) if (this.map.delete(k)) n++; return n }
  async update(key, fn) { const next = fn(this.map.get(key)); this.map.set(key, next); return next }
}

/** @typedef {MemoryTable} Table */

/**
 * Open a store. Never throws: falls back to JSON files and reports `degraded`.
 * @param {{ storageDomain?: any, fallbackDir: string, logger?: Console }} options
 * @returns {Promise<{ tables: Record<string, Table>, degraded: boolean, location: string, close: () => Promise<void>, flush: () => Promise<void> }>}
 */
export async function openStore({ storageDomain, fallbackDir, logger = console }) {
  if (storageDomain && typeof storageDomain.open === 'function') {
    const spec = {
      name: STORAGE_DOMAIN,
      version: STORAGE_VERSION,
      layout: 'per-record',
      invalidRecords: 'backup-and-skip',
      tables: {
        audits: { valueSchema: auditSchema },
        findings: { valueSchema: findingSchema },
        session_state: { valueSchema: sessionStateSchema },
      },
    }
    // A hot reload disposes the previous plugin instance asynchronously; its
    // domain frees its name only after teardown completes, so wait briefly.
    let domain
    let lastError
    for (let attempt = 0; attempt < 20 && !domain; attempt++) {
      try {
        domain = await storageDomain.open(spec)
      } catch (error) {
        lastError = error
        const alreadyOpen = error?.code === 'already-open' || /already open/.test(String(error?.message ?? error))
        if (!alreadyOpen || attempt === 19) break
        await new Promise(resolve => setTimeout(resolve, 100))
      }
    }
    if (domain) {
      return {
        tables: {
          audits: domain.table('audits'),
          findings: domain.table('findings'),
          sessionState: domain.table('session_state'),
        },
        degraded: false,
        location: `storage-domain:${STORAGE_DOMAIN}`,
        close: () => domain.close(),
        flush: async () => {},
      }
    }
    // An orphaned handle from an earlier instance that failed before it could
    // register a disposer stays open for the process lifetime; reuse it.
    const existing = typeof storageDomain.get === 'function' ? storageDomain.get(STORAGE_DOMAIN) : undefined
    if (existing && typeof existing.table === 'function') {
      return {
        tables: {
          audits: existing.table('audits'),
          findings: existing.table('findings'),
          sessionState: existing.table('session_state'),
        },
        degraded: false,
        location: `storage-domain:${STORAGE_DOMAIN} (reused)`,
        close: async () => {},
        flush: async () => {},
      }
    }
    const error = lastError
    const reason = error instanceof Error ? error.message : String(error)
    logger.warn(`[audit-lens] storage domain unavailable, falling back to JSON files: ${reason}`)
    const fallback = await openJsonStore(fallbackDir)
    fallback.error = `${error?.code ?? 'open-failed'}: ${reason}`
    return fallback
  }
  const fallback = await openJsonStore(fallbackDir)
  fallback.error = storageDomain ? undefined : 'storageDomain service not mounted'
  return fallback
}

async function openJsonStore(dir) {
  const tables = { audits: new MemoryTable(), findings: new MemoryTable(), sessionState: new MemoryTable() }
  await mkdir(dir, { recursive: true })
  const files = { audits: 'audits.json', findings: 'findings.json', sessionState: 'session_state.json' }
  for (const [name, table] of Object.entries(tables)) {
    try {
      const text = await readFile(join(dir, files[name]), 'utf8')
      const data = JSON.parse(text)
      if (data && typeof data === 'object') for (const [k, v] of Object.entries(data)) table.map.set(k, v)
    } catch (error) {
      if (error?.code !== 'ENOENT') console.warn(`[audit-lens] ignoring unreadable ${files[name]}: ${error instanceof Error ? error.message : String(error)}`)
    }
  }
  let dirty = new Set()
  let timer
  const write = async (name) => {
    const file = join(dir, files[name])
    const tmp = `${file}.${process.pid}.tmp`
    const data = Object.fromEntries(tables[name].map)
    await writeFile(tmp, JSON.stringify(data), 'utf8')
    await rename(tmp, file)
  }
  const flush = async () => {
    if (timer) { clearTimeout(timer); timer = undefined }
    const pending = [...dirty]
    dirty = new Set()
    await Promise.all(pending.map(write))
  }
  const schedule = (name) => {
    dirty.add(name)
    if (timer) return
    timer = setTimeout(() => { timer = undefined; flush().catch(error => console.warn(`[audit-lens] db write failed: ${String(error)}`)) }, 250)
  }
  for (const [name, table] of Object.entries(tables)) {
    const origPut = table.put.bind(table)
    const origDelete = table.delete.bind(table)
    const origDeleteMany = table.deleteMany.bind(table)
    const origUpdate = table.update.bind(table)
    table.put = async (k, v) => { await origPut(k, v); schedule(name) }
    table.delete = async (k) => { const r = await origDelete(k); schedule(name); return r }
    table.deleteMany = async (ks) => { const r = await origDeleteMany(ks); schedule(name); return r }
    table.update = async (k, fn) => { const r = await origUpdate(k, fn); schedule(name); return r }
  }
  return { tables, degraded: true, location: `json:${dir}`, close: flush, flush }
}

/**
 * Workspace-scoped view over the tables. Finding keys are prefixed with a short
 * hash of the workspace path so several repositories can share one store.
 */
export class WorkspaceStore {
  /** @param {Awaited<ReturnType<typeof openStore>>} store @param {string} workspaceKey */
  constructor(store, workspaceKey) {
    this.store = store
    this.workspaceKey = workspaceKey
    this.degraded = store.degraded
    this.location = store.location
  }
  // Per-record storage keys must be path-safe ([A-Za-z0-9_-]), so the workspace
  // prefix and the fingerprint are joined with a hyphen.
  key(fp) { return `${this.workspaceKey}-${fp}` }

  getFinding(fp) { return this.store.tables.findings.get(this.key(fp)) }
  putFinding(finding) { return this.store.tables.findings.put(this.key(finding.fingerprint), finding) }
  *findings() {
    const prefix = this.workspaceKey + '-'
    for (const [k, v] of this.store.tables.findings.entries()) if (k.startsWith(prefix)) yield v
  }

  putAudit(audit) { return this.store.tables.audits.put(audit.auditId, audit) }
  getAudit(id) { const a = this.store.tables.audits.get(id); return a && a.workspaceKey === this.workspaceKey ? a : undefined }
  *audits() {
    const out = []
    for (const [, v] of this.store.tables.audits.entries()) if (v.workspaceKey === this.workspaceKey) out.push(v)
    out.sort((a, b) => b.startedAt - a.startedAt)
    yield* out
  }
  latestAudit() { const it = this.audits().next(); return it.done ? undefined : it.value }

  getSessionState(sessionId) { return this.store.tables.sessionState.get(sessionId) }
  putSessionState(state) { return this.store.tables.sessionState.put(state.sessionId, state) }
  flush() { return this.store.flush() }
  close() { return this.store.close() }
}

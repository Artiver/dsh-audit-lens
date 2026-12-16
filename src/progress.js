// In-memory progress bus: throttled scan progress for tool cards and the
// status dock, delivered over SSE with monotonic sequence numbers so clients can
// de-duplicate and resume after a reconnect with Last-Event-ID.
import { randomUUID } from 'node:crypto'

const TERMINAL = new Set(['completed', 'failed', 'cancelled'])
const HISTORY_LIMIT = 200

export class ProgressBus {
  /** @param {{ throttleMs?: number, keepCompleted?: number }} [options] */
  constructor({ throttleMs = 250, keepCompleted = 20 } = {}) {
    this.throttleMs = throttleMs
    this.keepCompleted = keepCompleted
    /** @type {Map<string, any>} */
    this.active = new Map()
    /** @type {Map<string, string>} */
    this.bySession = new Map()
    /** @type {Map<string, Map<import('node:http').ServerResponse, true>>} */
    this.subs = new Map()
    /** @type {Map<string, Array<{ id: number, event: string, data: any }>>} */
    this.history = new Map()
    /** @type {Map<string, number>} */
    this.seq = new Map()
    this.lastEmit = new Map()
    this.samples = new Map()
    /** @type {any[]} */
    this.completed = []
  }

  nextSeq(sessionId) {
    const n = (this.seq.get(sessionId) ?? 0) + 1
    this.seq.set(sessionId, n)
    return n
  }

  /**
   * Register a running scan and emit `scan.started` immediately.
   * @param {{ scanId: string, sessionId: string, scope: string, phase?: string }} meta
   */
  start(meta) {
    const now = Date.now()
    const progress = {
      scanId: meta.scanId,
      sessionId: meta.sessionId,
      phase: meta.phase ?? 'enumerating',
      filesTotal: null,
      filesDone: 0,
      bytesDone: 0,
      findings: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
      startedAt: now,
      updatedAt: now,
      etaMs: null,
      status: 'running',
      scope: meta.scope,
      cancellable: false,
      cancelling: false,
    }
    this.active.set(meta.scanId, progress)
    const previous = this.bySession.get(meta.sessionId)
    if (previous && previous !== meta.scanId) this.cancel(previous, 'superseded')
    this.bySession.set(meta.sessionId, meta.scanId)
    this.samples.set(meta.scanId, [{ t: now, n: 0 }])
    this.emit(meta.sessionId, 'scan.started', { scanId: meta.scanId, sessionId: meta.sessionId, phase: progress.phase, scope: progress.scope })
    return progress
  }

  /** @param {string} scanId @param {Partial<any>} patch */
  update(scanId, patch) {
    const p = this.active.get(scanId)
    if (!p || p.status !== 'running') return
    Object.assign(p, patch)
    this.maybeProgress(p)
  }

  /** @param {string} scanId @param {string} severity */
  finding(scanId, severity) {
    const p = this.active.get(scanId)
    if (!p || p.status !== 'running') return
    if (severity in p.findings) p.findings[severity] += 1
  }

  /** @param {string} scanId @param {number} bytes */
  fileDone(scanId, bytes) {
    const p = this.active.get(scanId)
    if (!p || p.status !== 'running') return
    p.filesDone += 1
    p.bytesDone += bytes
    const samples = this.samples.get(scanId)
    const now = Date.now()
    samples.push({ t: now, n: p.filesDone })
    while (samples.length > 2 && now - samples[0].t > 5000) samples.shift()
    p.etaMs = this.eta(samples, p.filesTotal, p.filesDone)
    this.maybeProgress(p)
  }

  /** @param {Array<{t:number,n:number}>} samples @param {number|null} total @param {number} done */
  eta(samples, total, done) {
    if (total === null || total <= done || samples.length < 3) return null
    const first = samples[0]
    const last = samples[samples.length - 1]
    const dt = last.t - first.t
    const dn = last.n - first.n
    if (dt < 1500 || dn <= 0) return null
    const rate = dn / dt
    const remaining = total - done
    // Throughput collapse: report "estimating" instead of a misleading number.
    const recent = samples.slice(-2)
    if (recent.length === 2 && recent[1].t - recent[0].t > 2000 && recent[1].n - recent[0].n === 0) return null
    return Math.min(Math.round(remaining / rate), 24 * 3600 * 1000)
  }

  maybeProgress(p) {
    const now = Date.now()
    if (now - (this.lastEmit.get(p.scanId) ?? 0) < this.throttleMs) return
    this.lastEmit.set(p.scanId, now)
    p.updatedAt = now
    this.emit(p.sessionId, 'scan.progress', this.snapshotOf(p))
  }

  /**
   * Finish a scan exactly once with a terminal event.
   * @param {string} scanId @param {'completed'|'failed'|'cancelled'} status @param {Record<string, any>} extra
   */
  finish(scanId, status, extra = {}) {
    const p = this.active.get(scanId)
    if (!p) return undefined
    if (!TERMINAL.has(status)) throw new Error(`invalid terminal status ${status}`)
    p.status = status
    p.phase = status === 'completed' ? 'done' : p.phase
    p.etaMs = null
    p.updatedAt = Date.now()
    p.cancellable = false
    p.cancelling = false
    this.active.delete(scanId)
    if (this.bySession.get(p.sessionId) === scanId) this.bySession.delete(p.sessionId)
    this.samples.delete(scanId)
    this.lastEmit.delete(scanId)
    const summary = { scanId, sessionId: p.sessionId, status, ...this.snapshotOf(p), ...extra }
    this.emit(p.sessionId, `scan.${status}`, summary)
    this.completed.unshift({ ...p })
    while (this.completed.length > this.keepCompleted) this.completed.pop()
    return summary
  }

  /** @param {string} scanId @param {string} [reason] */
  cancel(scanId, reason = 'user') {
    const p = this.active.get(scanId)
    if (!p || p.status !== 'running') return false
    if (p.cancelling) return true
    p.cancelling = true
    this.emit(p.sessionId, 'scan.cancelling', { scanId, reason })
    return true
  }

  /** @param {string} sessionId */
  activeFor(sessionId) {
    const id = this.bySession.get(sessionId)
    return id ? this.active.get(id) : undefined
  }

  /** @param {string} sessionId */
  lastFor(sessionId) {
    return this.completed.find(p => p.sessionId === sessionId)
  }

  /** @param {any} p */
  snapshotOf(p) {
    return {
      scanId: p.scanId,
      sessionId: p.sessionId,
      phase: p.phase,
      filesTotal: p.filesTotal,
      filesDone: p.filesDone,
      bytesDone: p.bytesDone,
      findings: { ...p.findings },
      startedAt: p.startedAt,
      updatedAt: p.updatedAt,
      etaMs: p.etaMs,
      status: p.status,
      scope: p.scope,
      cancelling: Boolean(p.cancelling),
    }
  }

  /** @param {string} sessionId @param {string} event @param {any} data */
  emit(sessionId, event, data) {
    const record = { id: this.nextSeq(sessionId), event, data }
    const history = this.history.get(sessionId) ?? []
    history.push(record)
    while (history.length > HISTORY_LIMIT) history.shift()
    this.history.set(sessionId, history)
    const frame = this.frame(record)
    for (const res of this.subs.get(sessionId)?.keys() ?? []) {
      try { res.write(frame) } catch { /* socket already gone; close handler cleans up */ }
    }
  }

  /** @param {{ id: number, event: string, data: any }} record */
  frame(record) {
    return `id: ${record.id}\nevent: ${record.event}\ndata: ${JSON.stringify({ ...record.data, event: record.event, seq: record.id })}\n\n`
  }

  /**
   * Attach an SSE response to a session, replaying events newer than `since`.
   * @param {string} sessionId @param {import('node:http').ServerResponse} res @param {number} [since]
   */
  subscribe(sessionId, res, since = 0) {
    res.writeHead(200, {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-store',
      Connection: 'keep-alive',
      'X-Accel-Buffering': 'no',
    })
    res.write(`: audit-lens ${Date.now()}\n\n`)
    const history = this.history.get(sessionId) ?? []
    for (const record of history) if (record.id > since) res.write(this.frame(record))
    // Fresh snapshot for a client that reconnected after the buffer moved on.
    const active = this.activeFor(sessionId)
    if (active) res.write(this.frame({ id: this.nextSeq(sessionId), event: 'scan.progress', data: this.snapshotOf(active) }))
    if (!this.subs.has(sessionId)) this.subs.set(sessionId, new Map())
    this.subs.get(sessionId).set(res, true)
    const heartbeat = setInterval(() => { try { res.write(': ping\n\n') } catch { /* ignore */ } }, 25000)
    heartbeat.unref?.()
    const cleanup = () => {
      clearInterval(heartbeat)
      const set = this.subs.get(sessionId)
      set?.delete(res)
      if (set && set.size === 0) this.subs.delete(sessionId)
    }
    res.on('close', cleanup)
    return cleanup
  }

  /** Drop per-session memory when an agent is disposed. @param {string} sessionId */
  forgetSession(sessionId) {
    this.history.delete(sessionId)
    this.seq.delete(sessionId)
    const active = this.activeFor(sessionId)
    if (active) this.cancel(active.scanId, 'session-disposed')
  }

  /** Abort every running scan (plugin unload). */
  dispose() {
    for (const p of [...this.active.values()]) {
      p.status = 'cancelled'
      this.active.delete(p.scanId)
    }
    this.bySession.clear()
    for (const set of this.subs.values()) for (const res of set.keys()) { try { res.end() } catch { /* ignore */ } }
    this.subs.clear()
  }
}

export function newScanId() {
  return `scan-${randomUUID()}`
}

// HTTP routes under /audit-lens/api for the Client half. Every route requires
// an authenticated owner Peer; bodies and responses are size-capped; SSE
// subscriptions clean up when the socket closes.
import { qs, truncate } from './util.js'
import { newScanId } from './progress.js'

const PREFIX = '/audit-lens/api'
const MAX_BODY = 16 * 1024
const MAX_RESPONSE = 2 * 1024 * 1024

/** @param {import('node:http').ServerResponse} res @param {number} status @param {unknown} body */
export function json(res, status, body) {
  if (res.headersSent) return
  const text = JSON.stringify(body ?? null)
  const bytes = Buffer.byteLength(text)
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', 'Content-Length': String(Math.min(bytes, MAX_RESPONSE)) })
  res.end(bytes > MAX_RESPONSE ? JSON.stringify({ error: 'response-too-large', bytes }) : text)
}

/** @param {import('node:http').IncomingMessage} req */
export function readJson(req, maxBytes = MAX_BODY) {
  return new Promise((resolve, reject) => {
    const chunks = []
    let size = 0
    req.on('data', (chunk) => {
      size += chunk.length
      if (size > maxBytes) { reject(Object.assign(new Error('request body too large'), { code: 'AUDIT_BODY_TOO_LARGE' })); req.destroy(); return }
      chunks.push(chunk)
    })
    req.on('end', () => {
      if (chunks.length === 0) return resolve({})
      try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8'))) } catch { reject(Object.assign(new Error('request body is not valid JSON'), { code: 'AUDIT_BAD_JSON' })) }
    })
    req.on('error', reject)
  })
}

/**
 * Register all routes.
 * @param {any} ctx @param {import('./service.js').AuditService} service
 * @returns {() => void} disposer
 */
export function registerRoutes(ctx, service) {
  const cwdFor = async (sessionId) => {
    const agent = ctx.get('agents')?.get?.(sessionId)
    if (agent) {
      const dir = ctx.get('workingDirectory')?.get?.(agent.session) ?? agent.session?.header?.cwd
      if (dir) return dir
    }
    const state = service.sessionState(sessionId)
    if (state?.cwd) return state.cwd
    return ctx.get('workingDirectory')?.defaultDirectory ?? process.cwd()
  }

  const handler = async (req, res, peer) => {
    try {
      if (!peer || peer.principal?.kind !== 'owner') return json(res, 403, { error: 'forbidden', message: 'AuditLens data is available to the owner only' })
      const url = new URL(req.url ?? '/', 'http://audit-lens.local')
      const route = url.pathname.slice(PREFIX.length) || '/'
      const method = req.method ?? 'GET'
      const session = url.searchParams.get('session') ?? undefined
      if (route === '/events' && method === 'GET') {
        if (!session) return json(res, 400, { error: 'missing session' })
        service.bus.subscribe(session, res, Number.parseInt(req.headers['last-event-id'] ?? '0', 10) || 0)
        return
      }
      if (route === '/health') return json(res, 200, { ok: true, degraded: service.storeRoot.degraded, version: service.version })
      if (route === '/status' && method === 'GET') {
        if (!session) return json(res, 400, { error: 'missing session' })
        const cwd = await cwdFor(session)
        const ws = await service.workspace(cwd)
        const state = service.sessionState(session)
        const last = (state?.lastScanId ? ws.store.getScan(state.lastScanId) : undefined) ?? ws.store.latestScan()
        const triage = service.triageCounts(ws)
        return json(res, 200, {
          active: service.bus.activeFor(session) ? service.bus.snapshotOf(service.bus.activeFor(session)) : null,
          last: last ? { scanId: last.scanId, status: last.status, endedAt: last.endedAt, files: last.files, counts: last.counts, findings: last.findings, suppressed: last.suppressed, scope: last.scope, suggestedSkills: last.suggestedSkills ?? [], notes: last.notes ?? [] } : null,
          triage,
          strict: service.isStrict(session),
          cwd,
          degraded: service.storeRoot.degraded,
        })
      }
      if (route === '/active' && method === 'GET') {
        if (!session) return json(res, 400, { error: 'missing session' })
        const active = service.bus.activeFor(session)
        return json(res, 200, { active: active ? service.bus.snapshotOf(active) : null })
      }
      if (route === '/run' && method === 'POST') {
        // The panel's own entry point: it starts the same service method as the
        // tools and /audit, but returns as soon as the scan is on the progress
        // bus, so a UI run never appends a command or tool row to the Session.
        if (!session) return json(res, 400, { error: 'missing session' })
        const body = await readJson(req, 4096)
        const scope = typeof body.scope === 'string' ? body.scope : 'workspace'
        if (!['workspace', 'changed', 'git-diff'].includes(scope)) {
          return json(res, 400, { error: 'bad-scope', message: `scope "${scope}" cannot be started from the panel` })
        }
        if (service.bus.activeFor(session)) {
          return json(res, 409, { error: 'scan-running', message: 'A scan is already running for this session.' })
        }
        const cwd = await cwdFor(session)
        const agent = ctx.get('agents')?.get?.(session) ?? { id: session }
        const scanId = newScanId()
        let failure
        let settled = false
        void service.run({
          agent,
          cwd,
          scope,
          scanId,
          path: typeof body.path === 'string' ? body.path : undefined,
          base: typeof body.base === 'string' ? body.base : undefined,
          rules: Array.isArray(body.rules) ? body.rules.filter(rule => typeof rule === 'string') : undefined,
          // A UI run never launches the external binary: that needs the explicit
          // approval the tool path asks for.
          external: false,
          trigger: 'ui',
        }).catch((error) => { failure = error }).finally(() => { settled = true })
        // Wait until the scan registers on the progress bus (usually the next
        // tick) so the response names a scan whose stream is already live.
        let started = false
        for (let i = 0; i < 150; i++) {
          if (service.bus.active.has(scanId)) { started = true; break }
          if (settled) break
          await new Promise((resolve) => setTimeout(resolve, 20))
        }
        if (failure && !started) {
          const message = failure instanceof Error ? failure.message : String(failure)
          return json(res, 500, { error: failure?.code ?? 'AUDIT_RUN_FAILED', message: truncate(message, 400) })
        }
        return json(res, 202, { scanId, scope })
      }
      if (route === '/findings' && method === 'GET') {
        if (!session) return json(res, 400, { error: 'missing session' })
        const cwd = await cwdFor(session)
        const page = await service.listFindings({
          cwd, scanId: url.searchParams.get('scan') ?? undefined, severity: url.searchParams.get('severity') ?? undefined,
          status: url.searchParams.get('status') ?? undefined, category: url.searchParams.get('category') ?? undefined,
          path: url.searchParams.get('path') ?? undefined, cursor: url.searchParams.get('cursor') ?? undefined,
          limit: Number(url.searchParams.get('limit') ?? 50) || 50, floor: url.searchParams.get('floor') ?? service.config.severityFloor,
        })
        return json(res, 200, { items: page.items.map(publicFinding), nextCursor: page.nextCursor, total: page.total })
      }
      if (route === '/skills' && method === 'GET') {
        if (!session) return json(res, 400, { error: 'missing session' })
        const cwd = await cwdFor(session)
        const ws = await service.workspace(cwd)
        const scan = ws.store.getScan(url.searchParams.get('scan') ?? '') ?? ws.store.latestScan()
        return json(res, 200, { skills: scan?.suggestedSkills ?? [], trusted: service.config.skills.trustedRoots?.includes(cwd) ?? false })
      }
      if (route === '/cancel' && method === 'POST') {
        const body = await readJson(req, 4096)
        const scanId = typeof body.scanId === 'string' ? body.scanId : ''
        if (!scanId) return json(res, 400, { error: 'missing scanId' })
        const active = service.bus.active.get(scanId)
        if (!active) return json(res, 409, { error: 'not-running', message: 'The scan already finished.' })
        if (session && active.sessionId !== session) return json(res, 403, { error: 'forbidden', message: 'The scan belongs to another session.' })
        const ok = service.cancel(scanId)
        return json(res, ok ? 200 : 409, { ok })
      }
      if (route === '/triage' && method === 'POST') {
        const body = await readJson(req)
        if (typeof body.fingerprint !== 'string' || typeof body.status !== 'string') return json(res, 400, { error: 'fingerprint and status are required' })
        if (!session) return json(res, 400, { error: 'missing session' })
        const cwd = await cwdFor(session)
        const r = await service.triage({ cwd, fingerprint: body.fingerprint, status: body.status, note: body.note, severity: body.severity, expiresAt: body.expiresAt, author: 'user' })
        return json(res, 200, { updated: publicFinding(r.updated), counts: r.counts })
      }
      if (route === '/report' && method === 'POST') {
        const body = await readJson(req)
        if (!session) return json(res, 400, { error: 'missing session' })
        const cwd = await cwdFor(session)
        const r = await service.report({ cwd, scanId: body.scanId, format: body.format ?? 'markdown', outputPath: body.outputPath })
        return json(res, 200, { path: r.path, written: r.written, bytes: r.bytes, inline: r.written ? undefined : truncate(r.inline ?? '', 60000), reason: r.reason, summary: r.summary })
      }
      if (route === '/mode' && method === 'POST') {
        const body = await readJson(req, 1024)
        if (!session) return json(res, 400, { error: 'missing session' })
        if (typeof body.strict !== 'boolean') return json(res, 400, { error: 'strict (boolean) is required' })
        await service.setStrict(session, body.strict)
        return json(res, 200, { strict: body.strict })
      }
      if (route === '/config' && method === 'GET') {
        const c = service.config
        return json(res, 200, { config: { rulesets: c.rulesets, severityFloor: c.severityFloor, autoScanOnEdit: c.autoScanOnEdit, concurrency: c.concurrency, maxFiles: c.maxFiles, maxFileBytes: c.maxFileBytes, reportDir: c.reportDir, external: { backend: c.external.backend, semgrepPath: c.external.segrepPath, semgrepConfig: c.external.segrepConfig }, skills: { suggest: c.skills.suggest, allowProjectSkills: c.skills.allowProjectSkills, trustedRoots: c.skills.trustedRoots } }, rules: await service.rulesInfo(session ? await cwdFor(session) : process.cwd()), busy: service.bus.active.size > 0 })
      }
      if (route === '/config' && method === 'POST') {
        const body = await readJson(req)
        const patch = body?.config
        if (!patch || typeof patch !== 'object') return json(res, 400, { error: 'config object is required' })
        if (service.bus.active.size > 0) return json(res, 409, { error: 'scan-running', message: 'A scan is running; cancel it before changing configuration, which reloads the plugin.' })
        const editor = ctx.get('configEditor')
        const entry = ctx.fiber?.entry
        if (!editor || !entry) return json(res, 503, { error: 'config-unavailable', message: 'Configuration cannot be saved in this profile.' })
        const allowed = ['rulesets', 'severityFloor', 'autoScanOnEdit', 'concurrency', 'maxFiles', 'maxFileBytes', 'reportDir']
        await editor.edit(entry, (current) => {
          const next = { ...current }
          for (const key of allowed) if (key in patch) next[key] = patch[key]
          if (patch.external && typeof patch.external === 'object') next.external = { ...(current.external ?? {}), ...patch.external }
          if (patch.skills && typeof patch.skills === 'object') next.skills = { ...(current.skills ?? {}), ...patch.skills }
          return next
        })
        return json(res, 200, { saved: true, note: 'AuditLens reloads with the new configuration.' })
      }
      return json(res, 404, { error: 'not-found', route })
    } catch (error) {
      const code = error?.code ?? 'AUDIT_HTTP_ERROR'
      const message = error instanceof Error ? error.message : String(error)
      if (code === 'AUDIT_BODY_TOO_LARGE' || code === 'AUDIT_BAD_JSON') return json(res, 400, { error: code, message })
      if (code === 'AUDIT_FINDING_NOT_FOUND') return json(res, 404, { error: code, message })
      if (code === 'AUDIT_NOTE_REQUIRED' || code === 'AUDIT_EXPIRY_REQUIRED' || code === 'AUDIT_BAD_STATUS' || code === 'AUDIT_BAD_TRANSITION' || code === 'AUDIT_BAD_PATH' || code === 'AUDIT_BAD_FORMAT') return json(res, 422, { error: code, message })
      if (code === 'AUDIT_NO_SCAN') return json(res, 404, { error: code, message })
      if (res.headersSent) { try { res.end() } catch { /* ignore */ } return }
      return json(res, 500, { error: code, message: truncate(message, 400) })
    }
  }

  return ctx.webServer.register({ kind: 'prefix', path: PREFIX, auth: 'required', handler })
}

function publicFinding(f) {
  const { scanIds, createdAt, updatedAt, triageAuthor, suppressedBy, ...rest } = f
  return rest
}

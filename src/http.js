// 客户端页面使用的 HTTP 路由（/audit-lens/api）。每条路由都要求已认证的
// owner Peer；请求体与响应有大小上限；错误带稳定 code。
import { truncate } from './util.js'

const PREFIX = '/audit-lens/api'
const MAX_BODY = 64 * 1024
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
      if (size > maxBytes) { reject(Object.assign(new Error('请求体过大'), { code: 'AUDIT_BODY_TOO_LARGE' })); req.destroy(); return }
      chunks.push(chunk)
    })
    req.on('end', () => {
      if (chunks.length === 0) return resolve({})
      try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8'))) } catch { reject(Object.assign(new Error('请求体不是合法 JSON'), { code: 'AUDIT_BAD_JSON' })) }
    })
    req.on('error', reject)
  })
}

/**
 * 注册全部路由。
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
      if (!peer || peer.principal?.kind !== 'owner') return json(res, 403, { error: 'forbidden', message: '审计数据仅对所有者开放' })
      const url = new URL(req.url ?? '/', 'http://audit-lens.local')
      const route = url.pathname.slice(PREFIX.length) || '/'
      const method = req.method ?? 'GET'
      const session = url.searchParams.get('session') ?? undefined
      if (route === '/health') return json(res, 200, { ok: true, degraded: service.storeRoot.degraded, version: service.version })
      if (route === '/status' && method === 'GET') {
        if (!session) return json(res, 400, { error: 'missing-session', message: '缺少 session 参数' })
        const cwd = await cwdFor(session)
        const status = await service.statusFor(session, cwd)
        return json(res, 200, status)
      }
      if (route === '/findings' && method === 'GET') {
        if (!session) return json(res, 400, { error: 'missing-session', message: '缺少 session 参数' })
        const cwd = await cwdFor(session)
        const page = await service.listFindings({
          cwd, auditId: url.searchParams.get('audit') ?? undefined, severity: url.searchParams.get('severity') ?? undefined,
          status: url.searchParams.get('status') ?? undefined, category: url.searchParams.get('category') ?? undefined,
          path: url.searchParams.get('path') ?? undefined, cursor: url.searchParams.get('cursor') ?? undefined,
          limit: Number(url.searchParams.get('limit') ?? 50) || 50, floor: url.searchParams.get('floor') ?? service.config.severityFloor,
        })
        return json(res, 200, { items: page.items.map(publicFinding), nextCursor: page.nextCursor, total: page.total })
      }
      if (route === '/triage' && method === 'POST') {
        const body = await readJson(req)
        if (typeof body.fingerprint !== 'string' || typeof body.status !== 'string') return json(res, 400, { error: 'bad-request', message: 'fingerprint 与 status 必填' })
        if (!session) return json(res, 400, { error: 'missing-session', message: '缺少 session 参数' })
        const cwd = await cwdFor(session)
        const r = await service.triage({ cwd, fingerprint: body.fingerprint, status: body.status, note: body.note, severity: body.severity, expiresAt: body.expiresAt, author: 'user' })
        return json(res, 200, { updated: publicFinding(r.updated), counts: r.counts })
      }
      if (route === '/report' && method === 'POST') {
        const body = await readJson(req)
        if (!session) return json(res, 400, { error: 'missing-session', message: '缺少 session 参数' })
        const cwd = await cwdFor(session)
        const r = await service.report({ cwd, auditId: body.auditId, format: body.format ?? 'markdown', outputPath: body.outputPath })
        return json(res, 200, { path: r.path, written: r.written, bytes: r.bytes, inline: r.written ? undefined : truncate(r.inline ?? '', 120000), reason: r.reason, summary: r.summary })
      }
      if (route === '/mode' && method === 'POST') {
        const body = await readJson(req, 1024)
        if (!session) return json(res, 400, { error: 'missing-session', message: '缺少 session 参数' })
        if (typeof body.strict !== 'boolean') return json(res, 400, { error: 'bad-request', message: 'strict（布尔值）必填' })
        await service.setStrict(session, body.strict)
        return json(res, 200, { strict: body.strict })
      }
      if (route === '/config' && method === 'GET') {
        const c = service.config
        return json(res, 200, {
          config: { severityFloor: c.severityFloor, reportDir: c.reportDir, skills: { suggest: c.skills.suggest, allowProjectSkills: c.skills.allowProjectSkills, trustedRoots: c.skills.trustedRoots } },
          degraded: service.storeRoot.degraded,
        })
      }
      if (route === '/config' && method === 'POST') {
        const body = await readJson(req)
        const patch = body?.config
        if (!patch || typeof patch !== 'object') return json(res, 400, { error: 'bad-request', message: 'config 对象必填' })
        const editor = ctx.get('configEditor')
        const entry = ctx.fiber?.entry
        if (!editor || !entry) return json(res, 503, { error: 'config-unavailable', message: '当前 profile 无法保存配置' })
        const allowed = ['severityFloor', 'reportDir']
        await editor.edit(entry, (current) => {
          const next = { ...current }
          for (const key of allowed) if (key in patch) next[key] = patch[key]
          if (patch.skills && typeof patch.skills === 'object') next.skills = { ...(current.skills ?? {}), ...patch.skills }
          return next
        })
        return json(res, 200, { saved: true, note: 'AuditLens 会按新配置重新加载。' })
      }
      return json(res, 404, { error: 'not-found', route })
    } catch (error) {
      const code = error?.code ?? 'AUDIT_HTTP_ERROR'
      const message = error instanceof Error ? error.message : String(error)
      if (code === 'AUDIT_BODY_TOO_LARGE' || code === 'AUDIT_BAD_JSON') return json(res, 400, { error: code, message })
      if (code === 'AUDIT_FINDING_NOT_FOUND' || code === 'AUDIT_NO_AUDIT') return json(res, 404, { error: code, message })
      if (code === 'AUDIT_NOTE_REQUIRED' || code === 'AUDIT_EXPIRY_REQUIRED' || code === 'AUDIT_BAD_STATUS' || code === 'AUDIT_BAD_TRANSITION' || code === 'AUDIT_BAD_PATH' || code === 'AUDIT_BAD_FORMAT' || code === 'AUDIT_BAD_ARGUMENT') return json(res, 422, { error: code, message })
      if (res.headersSent) { try { res.end() } catch { /* 忽略 */ } return }
      return json(res, 500, { error: code, message: truncate(message, 400) })
    }
  }

  return ctx.webServer.register({ kind: 'prefix', path: PREFIX, auth: 'required', handler })
}

function publicFinding(f) {
  const { auditIds, createdAt, updatedAt, triageAuthor, ...rest } = f
  return rest
}

// 页签调用的 HTTP 面：所有者校验、状态、漏洞分页、复核、报告、配置与只读模式。
import { test, before, after } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, rm } from 'node:fs/promises'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import { EventEmitter } from 'node:events'
import { mockFs } from './mock-fs.js'
import { makeFixture } from './fixture.js'
import { AuditService } from '../src/service.js'
import { registerRoutes } from '../src/http.js'

let fixture
let service
let storeDir
let route
const OWNER = { principal: { kind: 'owner' } }
const agent = { id: 'http-run', options: { provider: 'test', model: 'audit-model' }, session: { header: { cwd: '' } } }

const input = (overrides = {}) => ({
  file: 'src/app.js',
  line: 3,
  title: 'SQL 注入',
  severity: 'high',
  confidence: 'high',
  category: 'injection',
  snippet: 'return db.query("SELECT * FROM users WHERE id = " + id)',
  principle: 'id 来自请求参数，直接拼进 SQL。',
  callChain: [{ file: 'src/routes.js', line: 12, symbol: 'handleRequest' }, { file: 'src/app.js', line: 3, symbol: 'find' }],
  remediation: '使用参数化查询。',
  ...overrides,
})

before(async () => {
  fixture = await makeFixture()
  agent.session.header.cwd = fixture.dir
  storeDir = await mkdtemp(join(tmpdir(), 'audit-lens-http-'))
  const ctx = {
    fs: mockFs(),
    fiber: { entry: { id: 'entry' } },
    get(name) {
      if (name === 'workingDirectory') return { defaultDirectory: fixture.dir }
      if (name === 'configEditor') return { async edit(_entry, fn) { fn({}) } }
      return undefined
    },
    logger: { warn() {}, error() {}, info() {} },
    webServer: { register(spec) { route = spec; return () => {} } },
  }
  service = new AuditService({ ctx, config: {}, version: '0.2.0', playbook: '', logger: { warn() {}, error() {}, info() {} }, storeDir })
  await service.init()
  registerRoutes(ctx, service)
  await service.record({ agent, cwd: fixture.dir, input: input() })
})

after(async () => {
  await service.dispose()
  await fixture.cleanup()
  await rm(storeDir, { recursive: true, force: true })
})

/** 用一个假请求驱动已注册的前缀处理器，并收集 JSON 响应。 */
function call(pathname, { method = 'GET', body, peer = OWNER } = {}) {
  return new Promise((resolve) => {
    const req = new EventEmitter()
    req.url = pathname
    req.method = method
    req.headers = {}
    const res = {
      headersSent: false,
      writeHead(status, headers) { this.status = status; this.headers = headers; this.headersSent = true },
      end(text) { resolve({ status: this.status, body: text ? JSON.parse(text) : null }) },
    }
    route.handler(req, res, peer)
    if (body === undefined) setImmediate(() => req.emit('end'))
    else setImmediate(() => { req.emit('data', Buffer.from(JSON.stringify(body))); req.emit('end') })
  })
}

test('GET /status reports the latest audit and review progress', async () => {
  const status = await call('/audit-lens/api/status?session=http-run')
  assert.equal(status.status, 200)
  assert.match(status.body.audit.auditId, /^audit-/)
  assert.equal(status.body.audit.findings >= 1, true)
  assert.ok(status.body.triage.total >= 1)
  assert.equal(status.body.strict, false)
  assert.equal(status.body.cwd, fixture.dir)
})

test('GET /findings pages and filters; owner is required', async () => {
  const page = await call('/audit-lens/api/findings?session=http-run&limit=1&floor=info')
  assert.equal(page.status, 200)
  assert.equal(page.body.items.length, 1)
  assert.ok(page.body.items[0].principle)
  assert.ok(Array.isArray(page.body.items[0].callChain))
  const denied = await call('/audit-lens/api/status?session=http-run', { peer: { principal: { kind: 'peer' } } })
  assert.equal(denied.status, 403)
})

test('POST /triage records a decision', async () => {
  const page = await call('/audit-lens/api/findings?session=http-run&limit=1&floor=info')
  const finding = page.body.items[0]
  const triaged = await call('/audit-lens/api/triage?session=http-run', {
    method: 'POST',
    body: { fingerprint: finding.fingerprint, status: 'false_positive', note: '参数化查询，无法注入' },
  })
  assert.equal(triaged.status, 200)
  assert.equal(triaged.body.updated.status, 'false_positive')
})

test('POST /report writes a Chinese Markdown report', async () => {
  const { readFile } = await import('node:fs/promises')
  const report = await call('/audit-lens/api/report?session=http-run', { method: 'POST', body: { format: 'markdown' } })
  assert.equal(report.status, 200)
  assert.equal(report.body.written, true)
  assert.match(report.body.path, /^\.audit-lens\/reports\/audit-.*\.md$/)
  const text = await readFile(join(fixture.dir, report.body.path), 'utf8')
  for (const heading of ['漏洞片段代码', '代码位置', '漏洞原理', '调用链']) assert.ok(text.includes(heading), `${heading} missing`)
})

test('GET /config and POST /config update the allowed fields', async () => {
  const got = await call('/audit-lens/api/config')
  assert.equal(got.status, 200)
  assert.ok(got.body.config.severityFloor)
  const saved = await call('/audit-lens/api/config', { method: 'POST', body: { config: { severityFloor: 'high', reportDir: 'reports' } } })
  assert.equal(saved.status, 200)
  assert.equal(saved.body.saved, true)
})

test('POST /mode toggles read-only mode', async () => {
  const on = await call('/audit-lens/api/mode?session=http-run', { method: 'POST', body: { strict: true } })
  assert.equal(on.status, 200)
  assert.equal(on.body.strict, true)
  assert.equal(service.isStrict('http-run'), true)
  const off = await call('/audit-lens/api/mode?session=http-run', { method: 'POST', body: { strict: false } })
  assert.equal(off.status, 200)
  assert.equal(service.isStrict('http-run'), false)
})

test('unknown routes answer 404', async () => {
  const missing = await call('/audit-lens/api/run?session=http-run', { method: 'POST', body: { scope: 'workspace' } })
  assert.equal(missing.status, 404)
})

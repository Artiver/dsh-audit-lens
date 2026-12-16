// The HTTP surface the AuditLens tab calls: an owner-only /run that starts the
// same service method as the tools and /audit without writing a command row,
// plus the reads the tab renders.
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

before(async () => {
  fixture = await makeFixture()
  storeDir = await mkdtemp(join(tmpdir(), 'audit-lens-http-'))
  const ctx = {
    fs: mockFs(),
    get(name) {
      if (name === 'workingDirectory') return { defaultDirectory: fixture.dir }
      return undefined
    },
    logger: { warn() {}, error() {}, info() {} },
    webServer: {
      register(spec) { route = spec; return () => {} },
    },
  }
  service = new AuditService({
    ctx,
    config: { exclude: ['**/tests/fixtures/**'], maxFileBytes: 1024 * 1024 },
    version: 'test',
    playbook: '',
    logger: { warn() {}, error() {}, info() {} },
    storeDir,
  })
  await service.init()
  registerRoutes(ctx, service)
})

after(async () => {
  await service.dispose()
  await fixture.cleanup()
  await rm(storeDir, { recursive: true, force: true })
})

/** Drive the registered prefix handler with one fake request and collect its JSON answer. */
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

const settle = (ms) => new Promise((resolve) => setTimeout(resolve, ms))

test('POST /run starts a workspace scan and /status reports it', async () => {
  const started = await call('/audit-lens/api/run?session=http-run', { method: 'POST', body: { scope: 'workspace' } })
  assert.equal(started.status, 202)
  assert.match(started.body.scanId, /^scan-/)
  assert.equal(started.body.scope, 'workspace')

  let status
  for (let i = 0; i < 120; i++) {
    status = await call('/audit-lens/api/status?session=http-run')
    if (status.body?.last?.scanId === started.body.scanId) break
    await settle(25)
  }
  assert.equal(status.body.last.scanId, started.body.scanId)
  assert.equal(status.body.last.status, 'completed')
  assert.ok(status.body.last.findings > 0, 'the fixture scan should find planted issues')
  assert.equal(status.body.active, null)
})

test('POST /run rejects a scope the tab cannot start and an unknown owner', async () => {
  const badScope = await call('/audit-lens/api/run?session=http-run', { method: 'POST', body: { scope: 'file' } })
  assert.equal(badScope.status, 400)
  assert.equal(badScope.body.error, 'bad-scope')

  const denied = await call('/audit-lens/api/run?session=http-run', { method: 'POST', body: { scope: 'workspace' }, peer: { principal: { kind: 'peer' } } })
  assert.equal(denied.status, 403)
})

test('POST /triage records a decision for the given Session', async () => {
  const page = await call('/audit-lens/api/findings?session=http-run&limit=1&floor=info')
  assert.equal(page.status, 200)
  const finding = page.body.items[0]
  assert.ok(finding?.fingerprint)
  const triaged = await call(`/audit-lens/api/triage?session=http-run`, {
    method: 'POST',
    body: { fingerprint: finding.fingerprint, status: 'false_positive', note: 'fixture credential with no production path' },
  })
  assert.equal(triaged.status, 200)
  assert.equal(triaged.body.updated.status, 'false_positive')
})

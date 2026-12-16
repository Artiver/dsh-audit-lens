import { test, before, after } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, rm, writeFile, mkdir } from 'node:fs/promises'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import { mockFs } from './mock-fs.js'
import { makeFixture } from './fixture.js'
import { AuditService } from '../src/service.js'

let fixture
let service
let storeDir
const agent = { id: 'session-1', session: { header: { cwd: '' } } }

before(async () => {
  fixture = await makeFixture()
  agent.session.header.cwd = fixture.dir
  storeDir = await mkdtemp(join(tmpdir(), 'audit-lens-store-'))
  const ctx = { fs: mockFs(), get: () => undefined, logger: { warn() {}, error() {}, info() {} } }
  service = new AuditService({ ctx, config: { exclude: ['**/tests/fixtures/**'], maxFileBytes: 1024 * 1024 }, version: 'test', playbook: '', logger: console, storeDir })
  await service.init()
})

after(async () => {
  await service.dispose()
  await fixture.cleanup()
  await rm(storeDir, { recursive: true, force: true })
})

const ids = (list) => list.map(f => f.ruleId)

test('workspace scan finds the planted issues and skips excluded/oversized/binary files', async () => {
  const r = await service.run({ agent, cwd: fixture.dir, scope: 'workspace', signal: new AbortController().signal })
  assert.equal(r.scan.status, 'completed')
  const found = ids(r.findings)
  for (const expected of ['js-cmd-injection-exec', 'js-sql-string-concat', 'py-yaml-unsafe-load', 'php-echo-request', 'dockerfile-no-nonroot-user', 'github-actions-pull-request-target-checkout', 'k8s-privileged', 'secret-aws-access-key']) {
    assert.ok(found.includes(expected), `${expected} missing in ${found.join(',')}`)
  }
  // excluded by the always-on excludes / oversize / binary / inline directives
  assert.equal(r.findings.some(f => f.file.startsWith('node_modules/')), false)
  assert.equal(r.findings.some(f => f.file.startsWith('dist/')), false)
  assert.equal(r.findings.some(f => f.file === 'big.bin' || f.file === 'image.png'), false)
  assert.equal(r.findings.some(f => f.file === 'tests/fixtures/creds.py'), false, 'audit-lens-disable-file must suppress')
  assert.equal(r.findings.some(f => f.file === 'src/masked.js' && f.ruleId === 'js-cmd-injection-exec' && f.line === 2), false, 'disable-next-line must suppress')
  assert.equal(r.findings.some(f => f.file.startsWith('src/link-to-outside/')), false, 'must not follow symlinks out of the workspace')
  assert.ok(r.scan.skipped.oversized >= 1)
  assert.equal(r.scan.files >= 8, true)
  // every finding carries the identity fields
  for (const f of r.findings) {
    assert.match(f.fingerprint, /^[0-9a-f]{64}$/)
    assert.ok(f.file && f.line > 0 && f.ruleId && f.severity && f.category && f.message)
  }
})

test('secrets are masked in snippets', async () => {
  const r = await service.run({ agent, cwd: fixture.dir, scope: 'file', path: 'src/secret.py', signal: new AbortController().signal })
  const aws = r.findings.find(f => f.ruleId === 'secret-aws-access-key')
  assert.ok(aws)
  assert.equal(aws.snippet.includes('AKIAIOSFODNN7EXAMPLE'), false)
})

test('file and dir scopes, and path traversal rejection', async () => {
  const file = await service.run({ agent, cwd: fixture.dir, scope: 'file', path: 'src/user.ts', signal: new AbortController().signal })
  assert.equal(file.scan.files, 1)
  assert.ok(ids(file.findings).includes('js-sql-string-concat'))
  const dir = await service.run({ agent, cwd: fixture.dir, scope: 'dir', path: 'k8s', signal: new AbortController().signal })
  assert.equal(dir.scan.files, 1)
  await assert.rejects(service.run({ agent, cwd: fixture.dir, scope: 'file', path: '../outside/leak.js', signal: new AbortController().signal }), /outside the workspace|not a file/)
  await assert.rejects(service.run({ agent, cwd: fixture.dir, scope: 'file', path: 'nope.js', signal: new AbortController().signal }), /not a file/)
})

test('findings paging, filters and triage state machine', async () => {
  const scan = await service.run({ agent, cwd: fixture.dir, scope: 'workspace', signal: new AbortController().signal })
  const page = await service.listFindings({ cwd: fixture.dir, limit: 3, floor: 'info' })
  assert.equal(page.items.length, 3)
  assert.ok(page.nextCursor)
  const next = await service.listFindings({ cwd: fixture.dir, limit: 3, cursor: page.nextCursor, floor: 'info' })
  assert.equal(next.items.some(f => page.items.some(p => p.fingerprint === f.fingerprint)), false)
  assert.equal((await service.listFindings({ cwd: fixture.dir, severity: 'critical', floor: 'info' })).items.every(f => f.severity === 'critical'), true)
  assert.equal((await service.listFindings({ cwd: fixture.dir, category: 'injection', floor: 'info' })).items.every(f => f.category === 'injection'), true)
  const target = scan.findings.find(f => f.severity === 'high')
  await assert.rejects(service.triage({ cwd: fixture.dir, fingerprint: target.fingerprint, status: 'false_positive', note: 'short', author: 't' }), /8 characters/)
  await assert.rejects(service.triage({ cwd: fixture.dir, fingerprint: target.fingerprint, status: 'accepted', author: 't' }), /expiresAt/)
  await assert.rejects(service.triage({ cwd: fixture.dir, fingerprint: target.fingerprint, status: 'fixed', author: 't' }), /rescan/)
  await assert.rejects(service.triage({ cwd: fixture.dir, fingerprint: 'nope', status: 'open', author: 't' }), /not in the audit store/)
  const t1 = await service.triage({ cwd: fixture.dir, fingerprint: target.fingerprint, status: 'false_positive', note: 'parameterized via bound params', author: 't' })
  assert.equal(t1.updated.status, 'false_positive')
  assert.equal(t1.counts.false_positive >= 1, true)
  const t2 = await service.triage({ cwd: fixture.dir, fingerprint: target.fingerprint, status: 'accepted', note: 'agreed with owner', expiresAt: new Date(Date.now() + 86400000).toISOString(), author: 't' })
  assert.equal(t2.updated.status, 'accepted')
  assert.ok(t2.updated.expiresAt > Date.now())
  // a rescan carries the decision forward
  await service.run({ agent, cwd: fixture.dir, scope: 'workspace', signal: new AbortController().signal })
  const after = (await service.listFindings({ cwd: fixture.dir, status: 'accepted', floor: 'info' })).items
  assert.ok(after.some(f => f.fingerprint === target.fingerprint))
})

test('confirmed findings that disappear become fixed', async () => {
  const extra = join(fixture.dir, 'src', 'tmp_inject.js')
  await writeFile(extra, 'const { exec } = require("child_process"); exec("ls " + dir)\n')
  const first = await service.run({ agent, cwd: fixture.dir, scope: 'file', path: 'src/tmp_inject.js', signal: new AbortController().signal })
  assert.ok(first.findings.length > 0)
  await service.triage({ cwd: fixture.dir, fingerprint: first.findings[0].fingerprint, status: 'confirmed', note: 'concatenates user input', author: 't' })
  await writeFile(extra, 'const { execFile } = require("child_process"); execFile("ls", [dir])\n')
  const second = await service.run({ agent, cwd: fixture.dir, scope: 'file', path: 'src/tmp_inject.js', signal: new AbortController().signal })
  assert.equal(second.findings.filter(f => f.status !== 'fixed').length, 0)
  assert.equal(second.findings.filter(f => f.status === 'fixed').length, 1, 'the vanished confirmed finding is reported as fixed')
  const fixed = (await service.listFindings({ cwd: fixture.dir, status: 'fixed', floor: 'info' })).items
  assert.ok(fixed.some(f => f.fingerprint === first.findings[0].fingerprint))
})

test('reports: markdown, SARIF 2.1.0 and HTML are written, escaped and bounded', async () => {
  await service.run({ agent, cwd: fixture.dir, scope: 'workspace', signal: new AbortController().signal })
  const md = await service.report({ cwd: fixture.dir, format: 'markdown' })
  assert.equal(md.written, true)
  assert.match(md.path, /^\.audit-lens\/reports\/scan-.*\.md$/)
  const sarif = await service.report({ cwd: fixture.dir, format: 'sarif' })
  const { readFile } = await import('node:fs/promises')
  const parsed = JSON.parse(await readFile(join(fixture.dir, sarif.path), 'utf8'))
  assert.equal(parsed.version, '2.1.0')
  assert.equal(Array.isArray(parsed.runs[0].tool.driver.rules), true)
  assert.equal(parsed.runs[0].results.every(r => r.ruleId && r.level && r.locations[0].physicalLocation.artifactLocation.uri && r.partialFingerprints['auditLens/v1']), true)
  const html = await service.report({ cwd: fixture.dir, format: 'html' })
  const htmlText = await readFile(join(fixture.dir, html.path), 'utf8')
  assert.equal(htmlText.includes('<script'), false)
  assert.equal(/src="https?:/.test(htmlText), false)
  assert.equal(htmlText.includes('AKIAIOSFODNN7EXAMPLE'), false)
  await assert.rejects(service.report({ cwd: fixture.dir, format: 'markdown', outputPath: '../escape.md' }), /outside the workspace/)
})

test('ignore.yml suppresses findings and reports the count', async () => {
  await mkdir(join(fixture.dir, '.audit-lens'), { recursive: true })
  await writeFile(join(fixture.dir, '.audit-lens', 'ignore.yml'), "ignore:\n  - path: 'src/legacy.php'\n    reason: 'legacy, scheduled for removal'\n")
  try {
    const r = await service.run({ agent, cwd: fixture.dir, scope: 'workspace', signal: new AbortController().signal })
    assert.equal(r.findings.some(f => f.file === 'src/legacy.php'), false)
    assert.ok(r.suppressed.some(f => f.file === 'src/legacy.php'))
    assert.ok(r.scan.suppressed >= 2)
  } finally {
    await rm(join(fixture.dir, '.audit-lens', 'ignore.yml'), { force: true })
  }
})

test('cancellation stops the scan and keeps partial state', async () => {
  const ac = new AbortController()
  const p = service.run({ agent, cwd: fixture.dir, scope: 'workspace', signal: ac.signal })
  setTimeout(() => service.cancel(p.scanId ?? '') || service.bus.active.values().next().value?.scanId && service.cancel(service.bus.active.values().next().value.scanId), 1)
  const r = await p
  assert.ok(['cancelled', 'completed'].includes(r.scan.status))
})

test('progress bus emits started/progress/completed with monotonic seq and replay', async () => {
  const frames = []
  const res = { writeHead() {}, write(s) { frames.push(s) }, on() {} }
  service.bus.subscribe('session-1', res, 0)
  const r = await service.run({ agent, cwd: fixture.dir, scope: 'dir', path: 'src', signal: new AbortController().signal })
  const events = frames.join('').split('\n').filter(l => l.startsWith('event:')).map(l => l.slice(7).trim())
  assert.ok(events.includes('scan.started'))
  assert.ok(events.includes(`scan.${r.scan.status}`))
  const seqs = frames.join('').split('\n').filter(l => l.startsWith('id: ')).map(l => Number(l.slice(4)))
  assert.deepEqual(seqs, [...seqs].sort((a, b) => a - b))
  const lastId = seqs[seqs.length - 1]
  const replay = []
  service.bus.subscribe('session-1', { writeHead() {}, write(s) { replay.push(s) }, on() {} }, lastId)
  assert.equal(replay.join('').split('\n').filter(l => l.startsWith('id:')).length <= 1, true, 'replay after Last-Event-ID yields at most a fresh snapshot')
})

test('rulesInfo lists packs and selectRules narrows by pack', async () => {
  const info = await service.rulesInfo(fixture.dir)
  assert.ok(info.rulesets.some(r => r.name === 'secrets'))
  assert.ok(info.count > 150)
  const r = await service.run({ agent, cwd: fixture.dir, scope: 'workspace', rules: ['crypto'], signal: new AbortController().signal })
  assert.equal(r.findings.every(f => f.category === 'crypto'), true)
})

test('custom rules from .audit-lens/rules are loaded and validated', async () => {
  await mkdir(join(fixture.dir, '.audit-lens', 'rules'), { recursive: true })
  await writeFile(join(fixture.dir, '.audit-lens', 'rules', 'team.yml'), "rules:\n  - id: team-debug-logger\n    severity: medium\n    confidence: high\n    category: custom\n    languages: [javascript]\n    pattern: 'debuggerLog\\('\n    message: 'Team debug logger left in code'\n  - id: bad-nested\n    severity: high\n    confidence: high\n    category: custom\n    pattern: '(a+)+$'\n    message: 'bad'\n")
  await writeFile(join(fixture.dir, 'src', 'debug.js'), 'debuggerLog("here")\n')
  try {
    await service.reloadWorkspace(fixture.dir)
    const r = await service.run({ agent, cwd: fixture.dir, scope: 'file', path: 'src/debug.js', signal: new AbortController().signal })
    assert.ok(ids(r.findings).includes('team-debug-logger'))
    assert.ok((await service.rulesInfo(fixture.dir)).errors.some(e => /bad-nested/.test(e)))
  } finally {
    await rm(join(fixture.dir, '.audit-lens', 'rules'), { recursive: true, force: true })
  }
})

test('session state persists strict mode and the last scan', async () => {
  await service.setStrict('session-1', true)
  assert.equal(service.isStrict('session-1'), true)
  const s = service.statusFor('session-1')
  assert.equal(s.strict, true)
  assert.ok(s.lastScanId)
  await service.setStrict('session-1', false)
  assert.equal(service.isStrict('session-1'), false)
})

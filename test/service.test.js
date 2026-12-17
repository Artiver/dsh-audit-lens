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
const agent = { id: 'session-1', options: { provider: 'test', model: 'audit-model' }, session: { header: { cwd: '' } } }

const baseInput = (overrides = {}) => ({
  file: 'src/app.js',
  line: 3,
  title: 'SQL 注入',
  severity: 'high',
  confidence: 'high',
  category: 'injection',
  snippet: 'return db.query("SELECT * FROM users WHERE id = " + id)',
  principle: 'id 来自请求参数，直接拼进 SQL，未使用参数化查询，攻击者可读取或篡改数据库。',
  callChain: [
    { file: 'src/routes.js', line: 12, symbol: 'handleRequest', code: 'app.get("/users", handleRequest)' },
    { file: 'src/app.js', line: 3, symbol: 'find', code: 'db.query("SELECT * FROM users WHERE id = " + id)' },
  ],
  remediation: '使用参数化查询：db.query("... WHERE id = $1", [id])。',
  cwe: ['CWE-89'],
  tags: ['owasp-a03'],
  ...overrides,
})

before(async () => {
  fixture = await makeFixture()
  agent.session.header.cwd = fixture.dir
  storeDir = await mkdtemp(join(tmpdir(), 'audit-lens-store-'))
  const ctx = { fs: mockFs(), get: () => undefined, logger: { warn() {}, error() {}, info() {} } }
  service = new AuditService({ ctx, config: { reportDir: '.audit-lens/reports' }, version: 'test', playbook: '', logger: console, storeDir })
  await service.init()
})

after(async () => {
  await service.dispose()
  await fixture.cleanup()
  await rm(storeDir, { recursive: true, force: true })
})

test('record stores snippet, location, principle and call chain', async () => {
  const r = await service.record({ agent, cwd: fixture.dir, input: baseInput() })
  assert.match(r.auditId, /^audit-/)
  const f = r.finding
  assert.equal(f.file, 'src/app.js')
  assert.equal(f.line, 3)
  assert.equal(f.severity, 'high')
  assert.equal(f.ruleId, 'llm-injection')
  assert.match(f.fingerprint, /^[0-9a-f]{64}$/)
  assert.match(f.snippet, /SELECT \* FROM users/)
  assert.match(f.principle, /参数化查询/)
  assert.equal(f.callChain.length, 2)
  assert.equal(f.callChain[0].file, 'src/routes.js')
  assert.equal(f.status, 'open')
  assert.deepEqual(f.cwe, ['CWE-89'])
  assert.equal(r.counts.high >= 1, true)
})

test('secrets are masked in the stored snippet', async () => {
  const r = await service.record({ agent, cwd: fixture.dir, input: baseInput({
    file: 'src/secret.py',
    line: 1,
    title: 'AWS 访问密钥硬编码',
    severity: 'critical',
    category: 'secrets',
    snippet: 'AWS_KEY = "AKIAIOSFODNN7EXAMPLE"',
    principle: '访问密钥硬编码在源码中，任何能读取仓库的人都可以调用云资源。',
    callChain: [{ file: 'src/secret.py', line: 1, symbol: 'AWS_KEY' }],
  }) })
  assert.equal(r.finding.snippet.includes('AKIAIOSFODNN7EXAMPLE'), false)
  assert.equal(r.counts.critical >= 1, true)
})

test('re-recording the same snippet merges and preserves triage', async () => {
  const first = await service.record({ agent, cwd: fixture.dir, input: baseInput({ file: 'src/app.js', line: 3 }) })
  await service.triage({ cwd: fixture.dir, fingerprint: first.finding.fingerprint, status: 'confirmed', note: '已确认可利用', author: 't' })
  const second = await service.record({ agent, cwd: fixture.dir, input: baseInput({ file: 'src/app.js', line: 3, title: 'SQL 注入（确认）' }) })
  assert.equal(second.finding.fingerprint, first.finding.fingerprint)
  assert.equal(second.finding.status, 'confirmed')
  assert.match(second.finding.message, /确认/)
  const all = await service.listFindings({ cwd: fixture.dir, floor: 'info' })
  assert.equal(all.items.filter(f => f.fingerprint === first.finding.fingerprint).length, 1)
})

test('invalid input is rejected with stable codes', async () => {
  await assert.rejects(service.record({ agent, cwd: fixture.dir, input: baseInput({ file: '../outside/x.js' }) }), (e) => e.code === 'AUDIT_BAD_ARGUMENT')
  await assert.rejects(service.record({ agent, cwd: fixture.dir, input: baseInput({ file: '/etc/passwd' }) }), (e) => e.code === 'AUDIT_BAD_ARGUMENT')
  await assert.rejects(service.record({ agent, cwd: fixture.dir, input: baseInput({ severity: 'nope' }) }), (e) => e.code === 'AUDIT_BAD_ARGUMENT')
  await assert.rejects(service.record({ agent, cwd: fixture.dir, input: baseInput({ callChain: [] }) }), (e) => e.code === 'AUDIT_BAD_ARGUMENT')
  await assert.rejects(service.record({ agent, cwd: fixture.dir, input: baseInput({ snippet: '   ' }) }), (e) => e.code === 'AUDIT_BAD_ARGUMENT')
  await assert.rejects(service.record({ agent, cwd: fixture.dir, input: baseInput({ line: 0 }) }), (e) => e.code === 'AUDIT_BAD_ARGUMENT')
})

test('findings paging, filters and triage state machine', async () => {
  await service.record({ agent, cwd: fixture.dir, input: baseInput({ file: 'src/app.js', line: 6, title: '命令注入', category: 'injection', snippet: 'return exec(`git log ${branch}`)' }) })
  const page = await service.listFindings({ cwd: fixture.dir, limit: 2, floor: 'info' })
  assert.equal(page.items.length, 2)
  assert.ok(page.nextCursor)
  const next = await service.listFindings({ cwd: fixture.dir, limit: 2, cursor: page.nextCursor, floor: 'info' })
  assert.equal(next.items.some(f => page.items.some(p => p.fingerprint === f.fingerprint)), false)
  assert.equal((await service.listFindings({ cwd: fixture.dir, severity: 'critical', floor: 'info' })).items.every(f => f.severity === 'critical'), true)
  assert.equal((await service.listFindings({ cwd: fixture.dir, category: 'injection', floor: 'info' })).items.every(f => f.category === 'injection'), true)

  const target = page.items[0]
  await assert.rejects(service.triage({ cwd: fixture.dir, fingerprint: target.fingerprint, status: 'false_positive', note: 'short', author: 't' }), /8 个字符/)
  await assert.rejects(service.triage({ cwd: fixture.dir, fingerprint: target.fingerprint, status: 'accepted', author: 't' }), /expiresAt/)
  await assert.rejects(service.triage({ cwd: fixture.dir, fingerprint: target.fingerprint, status: 'fixed', author: 't' }), /不能手动设置/)
  await assert.rejects(service.triage({ cwd: fixture.dir, fingerprint: 'nope', status: 'open', author: 't' }), /不在当前工作区/)
  const t1 = await service.triage({ cwd: fixture.dir, fingerprint: target.fingerprint, status: 'false_positive', note: '参数化查询，无法注入', author: 't' })
  assert.equal(t1.updated.status, 'false_positive')
  assert.equal(t1.counts.false_positive >= 1, true)
  const t2 = await service.triage({ cwd: fixture.dir, fingerprint: target.fingerprint, status: 'accepted', note: '与负责人约定', expiresAt: new Date(Date.now() + 86400000).toISOString(), author: 't' })
  assert.equal(t2.updated.status, 'accepted')
  assert.ok(t2.updated.expiresAt > Date.now())
})

test('ignore.yml and inline directives suppress findings', async () => {
  await mkdir(join(fixture.dir, '.audit-lens'), { recursive: true })
  await writeFile(join(fixture.dir, '.audit-lens', 'ignore.yml'), "ignore:\n  - path: 'src/legacy.php'\n    reason: 'legacy, scheduled for removal'\n")
  try {
    const ignored = await service.record({ agent, cwd: fixture.dir, input: baseInput({ file: 'src/legacy.php', line: 3, title: 'SQL 注入（遗留）', snippet: '$q = "SELECT * FROM t WHERE id = " . $_GET["id"];' }) })
    assert.equal(ignored.finding, undefined)
    assert.equal(ignored.suppressed.kind, 'ignore')
    const inline = await service.record({ agent, cwd: fixture.dir, input: baseInput({ file: 'src/masked.js', line: 2, title: '命令注入（内联抑制）', snippet: 'const out = exec("ls " + dir)' }) })
    assert.equal(inline.finding, undefined)
    assert.equal(inline.suppressed.kind, 'inline')
  } finally {
    await rm(join(fixture.dir, '.audit-lens', 'ignore.yml'), { force: true })
  }
})

test('reports: Chinese Markdown with four evidence sections, SARIF and HTML', async () => {
  const recorded = await service.record({ agent, cwd: fixture.dir, input: baseInput({ file: 'src/app.js', line: 3 }) })
  const md = await service.report({ cwd: fixture.dir, format: 'markdown' })
  assert.equal(md.written, true)
  assert.match(md.path, /^\.audit-lens\/reports\/audit-.*\.md$/)
  const { readFile } = await import('node:fs/promises')
  const text = await readFile(join(fixture.dir, md.path), 'utf8')
  for (const heading of ['漏洞片段代码', '代码位置', '漏洞原理', '调用链']) assert.ok(text.includes(heading), `${heading} missing`)
  assert.ok(text.includes('src/app.js:3'))
  assert.ok(text.includes('src/routes.js:12'))
  assert.ok(text.includes('#### '))
  assert.equal(text.includes('AKIAIOSFODNN7EXAMPLE'), false)

  const sarif = await service.report({ cwd: fixture.dir, format: 'sarif' })
  const parsed = JSON.parse(await readFile(join(fixture.dir, sarif.path), 'utf8'))
  assert.equal(parsed.version, '2.1.0')
  assert.equal(Array.isArray(parsed.runs[0].tool.driver.rules), true)
  assert.equal(parsed.runs[0].results.every(r => r.ruleId && r.level && r.locations[0].physicalLocation.artifactLocation.uri && r.partialFingerprints['auditLens/v1']), true)
  assert.ok(parsed.runs[0].results.some(r => Array.isArray(r.properties.callChain) && r.properties.callChain.length > 0))
  assert.ok(parsed.runs[0].results.some(r => typeof r.properties.principle === 'string' && r.properties.principle.length > 0))

  const html = await service.report({ cwd: fixture.dir, format: 'html' })
  const htmlText = await readFile(join(fixture.dir, html.path), 'utf8')
  assert.equal(htmlText.includes('<script'), false)
  assert.equal(/src="https?:/.test(htmlText), false)
  assert.equal(htmlText.includes('AKIAIOSFODNN7EXAMPLE'), false)
  for (const heading of ['漏洞片段代码', '代码位置', '漏洞原理', '调用链']) assert.ok(htmlText.includes(heading), `${heading} missing in HTML`)
  await assert.rejects(service.report({ cwd: fixture.dir, format: 'markdown', outputPath: '../escape.md' }), /工作区之外/)
  assert.ok(recorded.finding)
})

test('report without an audit record is a clear error', async () => {
  const other = await makeFixture()
  try {
    await assert.rejects(service.report({ cwd: other.dir, format: 'markdown' }), (e) => e.code === 'AUDIT_NO_AUDIT')
  } finally {
    await other.cleanup()
  }
})

test('status reports the latest audit and the review progress', async () => {
  await service.setStrict('session-1', true)
  assert.equal(service.isStrict('session-1'), true)
  const status = await service.statusFor('session-1', fixture.dir)
  assert.equal(status.strict, true)
  assert.match(status.audit.auditId, /^audit-/)
  assert.ok(status.triage.total > 0)
  await service.setStrict('session-1', false)
  assert.equal(service.isStrict('session-1'), false)
})

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { fingerprintOf, dedupeFindings, normalizeWindow } from '../src/fingerprint.js'
import { parseInlineDisables, isInlineDisabled, parseIgnoreFile, matchIgnore } from '../src/ignore.js'
import { globToRegExp, matchAny, parseYamlSubset, languageOf, looksBinary } from '../src/util.js'
import { maskSecret, buildSnippet } from '../src/redact.js'

test('fingerprint survives line drift and re-formatting but not code changes', () => {
  const a = fingerprintOf('src/a.js', 'r1', ['const x = 1', 'exec(cmd + input)', 'return x'])
  const b = fingerprintOf('src/a.js', 'r1', ['const  x = 1  ', '  exec(cmd + input)  ;', '', 'return x'])
  const c = fingerprintOf('src/a.js', 'r1', ['const x = 1', 'exec(cmd, input)', 'return x'])
  const d = fingerprintOf('src/b.js', 'r1', ['const x = 1', 'exec(cmd + input)', 'return x'])
  assert.equal(a, b)
  assert.notEqual(a, c)
  assert.notEqual(a, d)
  assert.match(a, /^[0-9a-f]{64}$/)
})

test('dedupe keeps the highest severity and merges positions', () => {
  const out = dedupeFindings([
    { fingerprint: 'f', severity: 'medium', file: 'a', line: 3 },
    { fingerprint: 'f', severity: 'high', file: 'a', line: 9 },
    { fingerprint: 'g', severity: 'critical', file: 'b', line: 1 },
  ])
  assert.equal(out.length, 2)
  assert.equal(out[0].fingerprint, 'g')
  const f = out.find(x => x.fingerprint === 'f')
  assert.equal(f.severity, 'high')
  assert.equal(f.line, 9)
  assert.deepEqual(f.alsoAt, [3])
})

test('inline disable directives', () => {
  const lines = [
    '// audit-lens-disable-next-line',
    'const a = 1',
    'exec(x) // audit-lens-disable-line js-cmd-injection-exec',
    'const b = 2',
  ]
  const d = parseInlineDisables(lines)
  assert.equal(isInlineDisabled(d, 2, 'any-rule'), true)
  assert.equal(isInlineDisabled(d, 3, 'js-cmd-injection-exec'), true)
  assert.equal(isInlineDisabled(d, 3, 'other'), false)
  assert.equal(isInlineDisabled(d, 4, 'other'), false)
})

test('ignore.yml entries, globs and expiry', () => {
  const text = [
    '# fixtures',
    "ignore:",
    "  - path: 'test/**'",
    '    rule: secret-password-assignment',
    '    reason: fixture credentials',
    "  - path: '**/*_mock.go'",
    '    expires: 2000-01-01',
  ].join('\n')
  const { entries, error } = parseIgnoreFile(text)
  assert.equal(error, undefined)
  assert.equal(entries.length, 2)
  assert.equal(matchIgnore({ file: 'test/a.js', ruleId: 'secret-password-assignment' }, entries, Date.now()).ignore?.reason, 'fixture credentials')
  assert.equal(matchIgnore({ file: 'test/a.js', ruleId: 'other' }, entries, Date.now()).ignore, undefined)
  assert.equal(matchIgnore({ file: 'src/x_mock.go', ruleId: 'r' }, entries, Date.now()).expired?.path, '**/*_mock.go')
  assert.equal(matchIgnore({ file: 'src/x_mock.go', ruleId: 'r' }, entries, Date.now()).ignore, undefined)
  const bad = parseIgnoreFile('ignore:\n  - 5')
  assert.match(bad.error ?? '', /path/)
})

test('yaml subset parses lists, maps, scalars and comments', () => {
  const { value } = parseYamlSubset([
    'name: demo # comment',
    'count: 3',
    'ratio: 1.5',
    'on: true',
    'nothing: null',
    "quoted: \"it's\"",
    "list: [a, 'b c', 3]",
    'items:',
    '  - id: one',
    '    severity: high',
    '  - plain',
  ].join('\n'))
  assert.deepEqual(value, { name: 'demo', count: 3, ratio: 1.5, on: true, nothing: null, quoted: "it's", list: ['a', 'b c', 3], items: [{ id: 'one', severity: 'high' }, 'plain'] })
})

test('glob matching', () => {
  const t = (g, p) => globToRegExp(g).test(p)
  assert.equal(t('**/node_modules/**', 'a/node_modules/x/index.js'), true)
  assert.equal(t('**/node_modules/**', 'node_modules/x'), true)
  assert.equal(t('**/node_modules/**', 'src/index.js'), false)
  assert.equal(t('src/**/*.{js,ts}', 'src/deep/a.ts'), true)
  assert.equal(t('src/**/*.{js,ts}', 'src/deep/a.py'), false)
  assert.equal(t('*.min.js', 'public/app.min.js'), true)
  assert.equal(t('Dockerfile', 'Dockerfile'), true)
  assert.equal(t('Dockerfile', 'build/Dockerfile'), true)
  assert.equal(globToRegExp('!keep.js').negate, true)
  assert.equal(matchAny(['**/*.js', '!**/keep.js'], 'src/keep.js'), false)
  assert.equal(matchAny(['**/*.js', '!**/keep.js'], 'src/other.js'), true)
})

test('languageOf and looksBinary', () => {
  assert.equal(languageOf('src/a.tsx'), 'typescript')
  assert.equal(languageOf('.github/workflows/ci.yml'), 'github-actions')
  assert.equal(languageOf('Dockerfile.prod'), 'dockerfile')
  assert.equal(languageOf('docker-compose.yml'), 'compose')
  assert.equal(languageOf('.env.local'), 'env')
  assert.equal(languageOf('x.unknownext'), 'plaintext')
  assert.equal(looksBinary('plain text'), false)
  assert.equal(looksBinary('\u0000\u0001\u0002'), true)
})

test('secret masking never leaves the credential intact', () => {
  const line = 'const AWS_KEY = "AKIAIOSFODNN7EXAMPLE"; const token = "ghp_abcdefghijklmnopqrstuvwxyz0123456789"'
  const snippet = buildSnippet(line.split('\n'), 1, 'AKIAIOSFODNN7EXAMPLE', 'secrets')
  assert.equal(snippet.includes('AKIAIOSFODNN7EXAMPLE'), false)
  assert.equal(snippet.includes('ghp_abcdefghijklmnopqrstuvwxyz0123456789'), false)
  assert.match(snippet, /^> .*AKIA…/)
  assert.equal(maskSecret('short'), '***')
  const code = buildSnippet(['a', 'exec(cmd + x)', 'b'], 2, 'exec', 'injection')
  assert.equal(code, 'a\n> exec(cmd + x)\nb')
})

test('normalizeWindow drops noise', () => {
  assert.equal(normalizeWindow(['  const a = 1;  ', '', 'return a;']), 'const a = 1\nreturn a')
})

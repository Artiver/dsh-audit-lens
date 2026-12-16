import { test } from 'node:test'
import assert from 'node:assert/strict'
import { loadRules, matchText, lintRegex, compileRule } from '../src/rules/index.js'

const rules = () => loadRules({}).rules

test('all built-in rules compile and pass the ReDoS lint', () => {
  const { rules: r, errors } = loadRules({})
  assert.equal(errors.length, 0, errors.join('\n'))
  assert.ok(r.length > 150, `expected a substantial ruleset, got ${r.length}`)
  const ids = new Set(r.map(x => x.id))
  assert.equal(ids.size, r.length, 'rule ids must be unique')
})

test('lintRegex rejects nested quantifiers and accepts safe patterns', () => {
  assert.match(lintRegex('(a+)+') ?? '', /nested quantifier/)
  assert.match(lintRegex('(\\w+\\s?)*') ?? '', /nested quantifier/)
  assert.match(lintRegex('(?:[a-z]{2,})+') ?? '', /nested quantifier/)
  assert.match(lintRegex('(a(b+)+)+') ?? '', /nested quantifier/)
  assert.equal(lintRegex('[a-z0-9]{16}'), undefined)
  assert.equal(lintRegex('(select|insert|update)\\b[^"\']*["\']\\s*\\+'), undefined)
  assert.equal(lintRegex('(?:[^/]*/)*'), undefined)
})

test('compileRule validates required fields', () => {
  assert.match(compileRule({ id: 'xy-rule', severity: 'high' }, 't').error ?? '', /confidence/)
  assert.match(compileRule({ id: 'Bad', severity: 'high', confidence: 'high', category: 'c', message: 'm', pattern: 'a' }, 't').error ?? '', /rule id/)
  assert.match(compileRule({ id: 'ok-1', severity: 'high', confidence: 'high', category: 'c', message: 'm', pattern: '(a+)+$' }, 't').error ?? '', /unsafe regular expression/)
  assert.equal(compileRule({ id: 'ok-1', severity: 'high', confidence: 'high', category: 'c', message: 'm', pattern: 'a+' }, 't').error, undefined)
})

const cases = [
  // positive
  ['a.js', 'javascript', "exec(`git log ${branch}`)", 'js-cmd-injection-exec'],
  ['a.js', 'javascript', "db.query('SELECT * FROM t WHERE id = ' + id)", 'js-sql-string-concat'],
  ['a.js', 'javascript', "db.query(`SELECT * FROM t WHERE name = ${name}`)", 'js-sql-template-interpolation'],
  ['a.js', 'javascript', 'el.innerHTML = "<b>" + user.name + "</b>"', 'js-innerhtml-dynamic'],
  ['a.js', 'javascript', 'const token = Math.random().toString(36) // session token', 'js-math-random-security'],
  ['a.js', 'javascript', 'const cipher = crypto.createCipheriv("aes-256-ecb", key, iv)', 'js-weak-cipher'],
  ['a.js', 'javascript', 'axios.get(url, { httpsAgent: new Agent({ rejectUnauthorized: false }) })', 'js-tls-verify-disabled'],
  ['a.js', 'javascript', 'res.sendFile(req.params.name)', 'js-res-sendfile-user-input'],
  ['a.js', 'javascript', 'const token = "ghp_abcdefghijklmnopqrstuvwxyz0123456789"', 'secret-github-token'],
  ['a.py', 'python', 'subprocess.Popen(cmd, shell=True)', 'py-shell-true'],
  ['a.py', 'python', 'cursor.execute(f"SELECT * FROM users WHERE name = {name}")', 'py-sql-format-concat'],
  ['a.py', 'python', 'data = yaml.load(stream)', 'py-yaml-unsafe-load'],
  ['a.py', 'python', 'requests.get(url, verify=False)', 'py-tls-verify-disabled'],
  ['a.py', 'python', 'open(os.path.join(base, request.args["f"]))', 'py-open-user-input'],
  ['a.py', 'python', 'import tarfile\ntar.extractall(path=dest)', 'py-tarfile-extract-all'],
  ['a.py', 'python', 'token = random.choice("abcdef")  # session token', 'py-random-security'],
  ['a.java', 'java', 'ObjectInputStream ois = new ObjectInputStream(in);', 'java-objectinputstream'],
  ['a.java', 'java', 'Cipher c = Cipher.getInstance("AES");', 'java-weak-cipher'],
  ['a.java', 'java', 'String q = "SELECT * FROM t WHERE id = " + id; stmt.executeQuery(q);', 'java-sql-statement-concat'],
  ['a.php', 'php', '<?php echo $_GET["name"];', 'php-echo-request'],
  ['a.php', 'php', '$q = "SELECT * FROM t WHERE id = " . $_GET["id"]; mysqli_query($conn, $q);', 'php-sql-concat'],
  ['a.php', 'php', '$data = unserialize($_POST["payload"]);', 'php-unserialize-external'],
  ['a.rb', 'ruby', 'User.where("name = #{params[:name]}")', 'ruby-sql-interpolation'],
  ['a.go', 'go', 'db.Query(fmt.Sprintf("SELECT * FROM t WHERE id = %s", id))', 'go-sql-sprintf'],
  ['a.go', 'go', 'http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}', 'go-tls-insecure'],
  ['Dockerfile', 'dockerfile', 'FROM ubuntu\nRUN apt-get update\nCMD ["bash"]', 'dockerfile-no-nonroot-user'],
  ['Dockerfile', 'dockerfile', 'FROM node AS build\nUSER node\nRUN npm ci', 'dockerfile-latest-base-image'],
  ['deploy.yaml', 'kubernetes', 'spec:\n  containers:\n    securityContext:\n      privileged: true', 'k8s-privileged'],
  ['.github/workflows/x.yml', 'github-actions', 'on: pull_request_target\njobs:\n  steps:\n    - uses: actions/checkout@v4', 'github-actions-pull-request-target-checkout'],
  ['.github/workflows/x.yml', 'github-actions', 'run: echo "${{ github.event.pull_request.title }}"', 'github-actions-script-injection'],
  ['.npmrc', 'ini', '//registry.npmjs.org/:_authToken=npm_abcdefghijklmnopqrstuvwxyz012345', 'secret-npmrc-auth-token'],
  ['sshd_config', 'plaintext', 'PasswordAuthentication yes', 'ssh-password-authentication-yes'],
  // negative
  ['ok.js', 'javascript', 'execFile("ls", [dir], (e, out) => console.log(out))'],
  ['ok.js', 'javascript', 'pool.query("SELECT * FROM users WHERE id = $1", [id])'],
  ['ok.js', 'javascript', 'el.textContent = user.name'],
  ['ok.js', 'javascript', 'const jitter = Math.random() * 10 // animation delay'],
  ['ok.js', 'javascript', 'const password = process.env.PASSWORD'],
  ['ok.py', 'python', 'yaml.safe_load(stream)'],
  ['ok.py', 'python', 'cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))'],
  ['ok.py', 'python', 'subprocess.run(["ls", path], check=True)'],
  ['ok.java', 'java', 'PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE id = ?");'],
  ['ok.php', 'php', '$stmt = $pdo->prepare("SELECT * FROM users WHERE id = ?");'],
  ['ok.yaml', 'kubernetes', 'spec:\n  containers:\n    - name: app\n      image: nginx:1.25\n      securityContext:\n        allowPrivilegeEscalation: false'],
  ['ok.yml', 'github-actions', 'on: push\njobs:\n  test:\n    steps:\n      - uses: actions/checkout@8f4b7f84864484a7bf31766abe9204da3cbe65b3 # v4'],
  ['ok.js', 'javascript', 'const r = await fetch(url); const data = await r.json(); res.json(data)'],
]

test('rule packs hit vulnerable samples', () => {
  const r = rules()
  for (const [file, lang, text, id] of cases) {
    const hits = matchText({ text, lang, fileName: file, rules: r, budgetMs: 100 }).hits
    if (id) assert.ok(hits.some(h => h.rule.id === id), `${id} should hit ${file}: ${text} (got ${hits.map(h => h.rule.id).join(',') || 'nothing'})`)
    else assert.deepEqual(hits.map(h => h.rule.id), [], `unexpected noise in ${file}: ${text}`)
  }
})

test('language gates keep rules inside their packs', () => {
  const r = rules()
  const hits = matchText({ text: 'exec("ls " + dir)', lang: 'plaintext', fileName: 'notes.txt', rules: r, budgetMs: 50 }).hits
  assert.equal(hits.length, 0)
})

test('per-file time budget stops runaway rules and reports the rule', () => {
  const r = rules()
  const text = Array(20000).fill('const a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"').join('\n')
  const out = matchText({ text, lang: 'javascript', fileName: 'big.js', rules: r, budgetMs: 1 })
  assert.equal(typeof out.budgetExceeded, 'boolean')
  if (out.budgetExceeded) assert.ok(out.budgetRule)
})

test('high-entropy detection flags key material but not code identifiers or regex sources', () => {
  const r = rules()
  const hit = (s) => matchText({ text: s, lang: 'javascript', fileName: 'x.js', rules: r, budgetMs: 50 }).hits.some(h => h.rule.id === 'secret-high-entropy-string')
  assert.equal(hit('const k = "ZmFrZXNlY3JldDEyMzQ1Njc4OTBhYmNkZWY"'), true, 'base64 literals with mixed case are plausible key material (low severity)')
  assert.equal(hit('const k = "fakesecret1234567890abcdef000000"'), false, 'lowercase+digits only is not key material')
  assert.equal(hit('const k = "Xk9fQ2mP7zR4vB1nT6wY3hJ8cD5g"'), true)
  assert.equal(hit('const k = "aB3dE6fG9hJ2kL5mN8pQ1rS4tU7w=="'), true)
  assert.equal(hit("id: 'k8s-plaintext-secret', severity: 'critical'"), false, 'kebab-case identifiers are not secrets')
  assert.equal(hit("pattern: String.raw`rejectUnauthorized\\s*:\\s*false|NODE_TLS`"), false, 'regex sources are not secrets')
  assert.equal(hit('const h = "da39a3ee5e6b4b0d3255bfef95601890afd80709"'), false)
  assert.equal(hit('const u = "https://example.com/api/v2/resources?type=all"'), false)
  assert.equal(hit('const p = "a plain sentence with plenty of spaces"'), false)
})

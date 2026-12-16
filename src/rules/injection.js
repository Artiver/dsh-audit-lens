// Rule pack: injection — SQL, command, template and script injection.
const JS = ['javascript', 'typescript']
const PY = ['python']
const GO = ['go']
const JAVA = ['java', 'kotlin', 'scala']
const PHP = ['php']
const RB = ['ruby']
const SH = ['shell']

export default [
  // ── JavaScript / TypeScript ──────────────────────────────────────────────
  {
    id: 'js-cmd-injection-exec', severity: 'high', confidence: 'medium', category: 'injection',
    languages: JS, cwe: ['CWE-78'], tags: ['owasp-a03', 'command-injection'],
    pattern: String.raw`\b(exec|execSync)\s*\(\s*(\x60[^\x60]*\$\{|[^)]*["']\s*\+|\+?\s*[a-zA-Z_$][\w$.]*\s*\+|[^)]*\+\s*["'])`,
    notContext: String.raw`\b(execFile|spawn|execFileSync|spawnSync)\s*\(`,
    message: 'Shell command built from a template literal or string concatenation',
    remediation: 'Use execFile/spawn with an argument array; if a shell is unavoidable, validate against an allow-list and shell-escape every dynamic part.',
  },
  {
    id: 'js-eval-dynamic', severity: 'high', confidence: 'medium', category: 'injection',
    languages: JS, cwe: ['CWE-95'], tags: ['owasp-a03', 'code-injection'],
    pattern: String.raw`(^|[^\w$.])eval\s*\(\s*([^)]*\+|\s*(req|request|ctx|args|params|input|data|body|query|message|text|str)\b|\s*[a-zA-Z_$][\w$.]*\s*\))`,
    message: 'eval() on a dynamic expression',
    remediation: 'Replace eval with JSON.parse, a parser, or a lookup map; never evaluate request-derived text.',
  },
  {
    id: 'js-function-constructor-dynamic', severity: 'high', confidence: 'medium', category: 'injection',
    languages: JS, cwe: ['CWE-95'], tags: ['owasp-a03', 'code-injection'],
    pattern: String.raw`new\s+Function\s*\(\s*[^)]*(\+|\$\{|\b(req|request|ctx|args|params|input|body|query)\b)`,
    message: 'Function constructor built from dynamic text',
    remediation: 'Avoid constructing functions from strings; use a fixed handler table keyed by validated input.',
  },
  {
    id: 'js-vm-dynamic-code', severity: 'high', confidence: 'medium', category: 'injection',
    languages: JS, cwe: ['CWE-94'], tags: ['owasp-a03', 'code-injection'],
    pattern: String.raw`new\s+vm\.(Script|Function)\s*\(|\bvm\.run(InNewContext|InThisContext|InContext)?\s*\(\s*[^)]*(\+|\$\{|\b(req|request|ctx|args|params|input|body|query|code)\b)`,
    message: 'Node vm executes dynamically assembled code',
    remediation: 'Run untrusted code in an isolated process with a sandbox such as isolated-vm or a container; vm is not a security boundary.',
  },
  {
    id: 'js-sql-template-interpolation', severity: 'high', confidence: 'medium', category: 'injection',
    languages: JS, flags: 'i', cwe: ['CWE-89'], tags: ['owasp-a03', 'sql-injection'],
    pattern: String.raw`\x60[^\x60]*\b(select|insert|update|delete|drop|alter|create)\b[^\x60]*\$\{`,
    notContext: String.raw`\.raw\s*\(|\.unsafeRaw\(|sql\.raw\(|\$\{\s*(LIMIT|OFFSET|limit|offset)\s*:`,
    message: 'SQL template literal interpolates a value',
    remediation: 'Use parameterized queries ($1, ?, :name) or a tagged query builder that escapes values.',
  },
  {
    id: 'js-sql-string-concat', severity: 'high', confidence: 'medium', category: 'injection',
    languages: JS, flags: 'i', cwe: ['CWE-89'], tags: ['owasp-a03', 'sql-injection'],
    pattern: String.raw`\b(query|execute|exec|raw|querySync|run)\s*\(\s*["'][^"']*\b(select|insert|update|delete)\b[^"']*["']\s*\+`,
    message: 'SQL statement concatenated from strings',
    remediation: 'Pass values as bound parameters; keep the statement text static.',
  },
  {
    id: 'js-child-process-shell-arg', severity: 'medium', confidence: 'medium', category: 'injection',
    languages: JS, cwe: ['CWE-78'], tags: ['owasp-a03', 'command-injection'],
    pattern: String.raw`\b(spawn|spawnSync|execFile|execFileSync)\s*\(\s*["'](sh|bash|zsh|cmd|powershell)["']\s*,\s*\[[^\]]*(\+|\$\{)`,
    message: 'Shell spawned with a concatenated command argument',
    remediation: 'Pass the program and its arguments separately instead of going through a shell.',
  },

  // ── Python ───────────────────────────────────────────────────────────────
  {
    id: 'py-shell-true', severity: 'high', confidence: 'high', category: 'injection',
    languages: PY, cwe: ['CWE-78'], tags: ['owasp-a03', 'command-injection'],
    pattern: String.raw`subprocess\.(call|run|Popen|check_output|check_call)\s*\([^)]*shell\s*=\s*True`,
    message: 'subprocess invoked with shell=True',
    remediation: 'Use shell=False with an argument list; when a shell is unavoidable, use shlex.quote on every dynamic value.',
  },
  {
    id: 'py-os-system-dynamic', severity: 'high', confidence: 'medium', category: 'injection',
    languages: PY, cwe: ['CWE-78'], tags: ['owasp-a03', 'command-injection'],
    pattern: String.raw`\bos\.(system|popen)\s*\(\s*(f["']|["'][^"']*["']\s*[%+]|[^"')\s][^)]*[%+])`,
    message: 'os.system/os.popen runs a formatted command string',
    remediation: 'Use subprocess.run([...]) without a shell and pass arguments separately.',
  },
  {
    id: 'py-sql-format-concat', severity: 'high', confidence: 'medium', category: 'injection',
    languages: PY, flags: 'i', cwe: ['CWE-89'], tags: ['owasp-a03', 'sql-injection'],
    pattern: String.raw`f["'][^"']*\b(select|insert|update|delete|drop)\b[^"']*\{|["'][^"']*\b(select|insert|update|delete|drop)\b[^"']*["']\s*(%\s*[\(\w\[]|\.format\s*\(|\+\s*\w)|\+\s*["'][^"']*\b(select|insert|update|delete|drop)\b`,
    notContext: String.raw`%s["']\s*,\s*\(|cursor\.mogrify|mogrify\(|psycopg2\.sql|sql\.SQL\(`,
    message: 'SQL built with f-string, %-formatting or concatenation',
    remediation: 'Use bound parameters: cursor.execute("... WHERE id = %s", (user_id,)).',
  },
  {
    id: 'py-eval-dynamic', severity: 'high', confidence: 'low', category: 'injection',
    languages: PY, cwe: ['CWE-95'], tags: ['owasp-a03', 'code-injection'],
    pattern: String.raw`(^|[^\w.])eval\s*\(\s*([^)]*(request|input|args|data|self\.)|\w+\s*\))`,
    notContext: String.raw`literal_eval|ast\.eval`,
    message: 'eval() on a variable',
    remediation: 'Use ast.literal_eval for literals, or a dedicated parser; avoid eval on external input.',
  },
  {
    id: 'py-exec-dynamic', severity: 'high', confidence: 'low', category: 'injection',
    languages: PY, cwe: ['CWE-95'], tags: ['owasp-a03', 'code-injection'],
    pattern: String.raw`(^|[^\w.])(exec|compile)\s*\(\s*(f["']|[^"')\s][^)]*[%+])`,
    message: 'exec()/compile() on dynamic text',
    remediation: 'Remove dynamic code execution; express the behaviour with ordinary functions.',
  },
  {
    id: 'py-jinja2-autoescape-off', severity: 'medium', confidence: 'medium', category: 'injection',
    languages: PY, cwe: ['CWE-94', 'CWE-1336'], tags: ['owasp-a03', 'template-injection'],
    pattern: String.raw`Environment\s*\([^)]*autoescape\s*=\s*False|from_string\s*\(\s*[^)]*(request|args|data|input|self\.)`,
    message: 'Jinja2 environment disables autoescape or renders external text',
    remediation: 'Keep autoescape=True and never render user-controlled templates; render data, not templates.',
  },

  // ── Go ───────────────────────────────────────────────────────────────────
  {
    id: 'go-sql-sprintf', severity: 'high', confidence: 'medium', category: 'injection',
    languages: GO, cwe: ['CWE-89'], tags: ['owasp-a03', 'sql-injection'],
    pattern: String.raw`\.(Exec|Query|QueryRow|Raw|Where|Order|Having|Select)\s*\(\s*(fmt\.Sprintf\(|ctx,\s*fmt\.Sprintf\()`,
    message: 'SQL statement built with fmt.Sprintf',
    remediation: 'Use placeholders (?, $1) and pass values as arguments.',
  },
  {
    id: 'go-sql-concat', severity: 'high', confidence: 'medium', category: 'injection',
    languages: GO, cwe: ['CWE-89'], tags: ['owasp-a03', 'sql-injection'],
    pattern: String.raw`\.(Exec|Query|QueryRow|Raw|Where|Order|Having)\s*\(\s*[^)]*["']\s*\+[^)]*\)`,
    message: 'SQL statement concatenated from strings',
    remediation: 'Use placeholders and bound parameters instead of string concatenation.',
  },
  {
    id: 'go-exec-concat', severity: 'high', confidence: 'medium', category: 'injection',
    languages: GO, cwe: ['CWE-78'], tags: ['owasp-a03', 'command-injection'],
    pattern: String.raw`exec\.Command(Context)?\s*\(\s*["'][^"']*["']\s*,\s*[^)]*\+`,
    message: 'External command assembled by concatenation',
    remediation: 'Pass arguments as separate, validated values; never build a shell string.',
  },
  {
    id: 'go-exec-sh-c', severity: 'high', confidence: 'medium', category: 'injection',
    languages: GO, cwe: ['CWE-78'], tags: ['owasp-a03', 'command-injection'],
    pattern: String.raw`exec\.Command(Context)?\s*\(\s*["'](sh|bash|cmd|/bin/sh|/bin/bash)["']\s*,\s*["']-c["']`,
    message: 'Runs a shell with -c',
    remediation: 'Avoid sh -c; invoke the target binary directly with an argument array.',
  },

  // ── Java / Kotlin / Scala ────────────────────────────────────────────────
  {
    id: 'java-sql-statement-concat', severity: 'high', confidence: 'medium', category: 'injection',
    languages: JAVA, flags: 'i', cwe: ['CWE-89'], tags: ['owasp-a03', 'sql-injection'],
    pattern: String.raw`["'][^"']*\b(select|insert|update|delete|drop)\b[^"']*["']\s*\+\s*[a-zA-Z_(]|\+\s*["'][^"']*\b(select|insert|update|delete)\b`,
    also: String.raw`(executeQuery|executeUpdate|executeBatch|prepareStatement|createStatement|JdbcTemplate|NamedParameterJdbcTemplate)`,
    notContext: String.raw`\+\s*"(ORDER BY|LIMIT|OFFSET|GROUP BY)|setString|setInt|setLong|setObject`,
    message: 'SQL statement concatenated from strings in JDBC code',
    remediation: 'Use PreparedStatement with ? placeholders and set values with setString/setInt.',
  },
  {
    id: 'java-runtime-exec-concat', severity: 'high', confidence: 'medium', category: 'injection',
    languages: JAVA, cwe: ['CWE-78'], tags: ['owasp-a03', 'command-injection'],
    pattern: String.raw`(Runtime\.getRuntime\(\)\.exec|new\s+ProcessBuilder)\s*\(\s*[^)]*\+`,
    message: 'Process launched with a concatenated command',
    remediation: 'Pass a validated argument list to ProcessBuilder; do not concatenate input into the command.',
  },
  {
    id: 'java-scriptengine-dynamic', severity: 'high', confidence: 'medium', category: 'injection',
    languages: JAVA, cwe: ['CWE-94'], tags: ['owasp-a03', 'code-injection'],
    pattern: String.raw`\.eval\s*\(\s*[^)]*\+\s*[a-zA-Z_]|\$\.eval\s*\(\s*[a-zA-Z_]`,
    also: String.raw`ScriptEngine|Nashorn|Graal`,
    message: 'Script engine evaluates dynamic code',
    remediation: 'Do not evaluate request-derived scripts; use a fixed, pre-compiled expression or a safe rule engine.',
  },
  {
    id: 'java-el-dynamic', severity: 'medium', confidence: 'low', category: 'injection',
    languages: JAVA, cwe: ['CWE-917'], tags: ['owasp-a03', 'expression-injection'],
    pattern: String.raw`createValueExpression\s*\(\s*[^)]*\+|parseExpression\s*\(\s*[^)]*(request|input|param)\w*`,
    message: 'EL expression evaluated from dynamic text',
    remediation: 'Never pass user input into an expression language evaluator.',
  },

  // ── PHP ──────────────────────────────────────────────────────────────────
  {
    id: 'php-sql-concat', severity: 'critical', confidence: 'high', category: 'injection',
    languages: PHP, flags: 'i', cwe: ['CWE-89'], tags: ['owasp-a03', 'sql-injection'],
    pattern: String.raw`["'][^"']*\b(select|insert|update|delete|drop)\b[^"']*["']\s*\.\s*\$|\$\w+\s*\.\s*["'][^"']*\b(where|values|set)\b`,
    also: String.raw`(mysql_query|mysqli_query|mysqli::query|pg_query|->query\s*\(|->exec\s*\()`,
    notContext: String.raw`(prepare|bindParam|bindValue|execute)\s*\(`,
    message: 'SQL query concatenated with variables',
    remediation: 'Use prepared statements with bound parameters (PDO / mysqli_prepare).',
  },
  {
    id: 'php-shell-exec-variable', severity: 'critical', confidence: 'high', category: 'injection',
    languages: PHP, cwe: ['CWE-78'], tags: ['owasp-a03', 'command-injection'],
    pattern: String.raw`\b(shell_exec|system|passthru|exec|popen|proc_open)\s*\(\s*[^)]*\$`,
    message: 'Shell function receives a variable',
    remediation: 'Avoid shell execution; if required, use escapeshellarg/escapeshellcmd and allow-list the command.',
  },
  {
    id: 'php-eval-variable', severity: 'critical', confidence: 'high', category: 'injection',
    languages: PHP, cwe: ['CWE-95'], tags: ['owasp-a03', 'code-injection'],
    pattern: String.raw`\beval\s*\(\s*[^)]*\$|assert\s*\(\s*[^)]*\$|create_function\s*\(`,
    message: 'eval/assert on a variable',
    remediation: 'Remove dynamic evaluation; use a fixed dispatch table.',
  },
  {
    id: 'php-preg-replace-e', severity: 'high', confidence: 'high', category: 'injection',
    languages: PHP, cwe: ['CWE-95'], tags: ['owasp-a03', 'code-injection'],
    pattern: String.raw`preg_replace\s*\(\s*["'][^"']*/[a-zA-Z]*e["']`,
    message: 'preg_replace with the /e (eval) modifier',
    remediation: 'Remove the e modifier and use preg_replace_callback.',
  },

  // ── Ruby ─────────────────────────────────────────────────────────────────
  {
    id: 'ruby-sql-interpolation', severity: 'high', confidence: 'medium', category: 'injection',
    languages: RB, cwe: ['CWE-89'], tags: ['owasp-a03', 'sql-injection'],
    pattern: String.raw`(where|find_by_sql|execute|order|group|having|pluck)\s*\(?\s*["'][^"']*#\{`,
    message: 'SQL string interpolates a value',
    remediation: 'Use parameterized scopes or where(name: value) so ActiveRecord binds parameters.',
  },
  {
    id: 'ruby-system-interpolation', severity: 'high', confidence: 'medium', category: 'injection',
    languages: RB, cwe: ['CWE-78'], tags: ['owasp-a03', 'command-injection'],
    pattern: String.raw`(system|exec|Open3\.popen\w*|IO\.popen|spawn)\s*\(\s*["'][^"']*#\{|\x60[^\x60\n]*#\{[^\x60\n]*\x60`,
    message: 'Shell command interpolates a value',
    remediation: "Pass arguments as separate values (system('cmd', arg)) and avoid backticks with interpolation.",
  },
  {
    id: 'ruby-eval-dynamic', severity: 'high', confidence: 'medium', category: 'injection',
    languages: RB, cwe: ['CWE-95'], tags: ['owasp-a03', 'code-injection'],
    pattern: String.raw`(^|[^\w.])(eval|instance_eval|class_eval|module_eval)\s*\(\s*[^)]*(#\{|params|request)`,
    message: 'eval family on dynamic text',
    remediation: 'Use public_send or a lookup table instead of eval.',
  },
  {
    id: 'ruby-send-dynamic', severity: 'medium', confidence: 'low', category: 'injection',
    languages: RB, cwe: ['CWE-470'], tags: ['owasp-a03', 'unsafe-reflection'],
    pattern: String.raw`\.send\s*\(\s*params|public_send\s*\(\s*params`,
    message: 'Method name taken from request parameters',
    remediation: 'Allow-list method names before dispatching.',
  },

  // ── Shell ────────────────────────────────────────────────────────────────
  {
    id: 'shell-eval-variable', severity: 'medium', confidence: 'medium', category: 'injection',
    languages: SH, cwe: ['CWE-78'], tags: ['owasp-a03', 'command-injection'],
    pattern: String.raw`(^|[;&|]\s*)eval\s+["']?\$\{?[\w@]+`,
    message: 'eval on a variable in a shell script',
    remediation: 'Avoid eval; use arrays or "$@" to pass arguments without re-parsing.',
  },
  {
    id: 'shell-unquoted-variable-rm', severity: 'medium', confidence: 'medium', category: 'injection',
    languages: SH, cwe: ['CWE-78'], tags: ['owasp-a03', 'command-injection'],
    pattern: String.raw`\brm\s+-[a-zA-Z]*r[a-zA-Z]*f?[a-zA-Z]*\s+[^|&;\s"']*\$\{?[a-zA-Z_]`,
    message: 'rm -rf on an unquoted variable',
    remediation: 'Quote and validate the path; refuse to run when the variable is empty or "/".',
  },
  {
    id: 'shell-unquoted-variable-curl-sh', severity: 'critical', confidence: 'high', category: 'injection',
    languages: null, cwe: ['CWE-78', 'CWE-829'], tags: ['owasp-a03', 'command-injection', 'supply-chain'],
    pattern: String.raw`(curl|wget)\b[^|;&\n]*\|\s*(sudo\s+)?(ba|z|da|k)?sh\b`,
    notContext: String.raw`sha256|checksum|\|\s*(grep|awk|sed|tee)\b`,
    message: 'Pipe-to-shell: downloads a script and executes it',
    remediation: 'Download to a file, verify its checksum or signature, then execute the pinned artifact.',
  },
]

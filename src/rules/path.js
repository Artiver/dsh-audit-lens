// Rule pack: path — path traversal, archive extraction, unsafe temporary files.
const JS = ['javascript', 'typescript']
const PY = ['python']
const PHP = ['php']
const JAVA = ['java', 'kotlin', 'scala']
const RB = ['ruby']
const GO = ['go']
const CS = ['csharp']

export default [
  // ── Python ───────────────────────────────────────────────────────────────
  {
    id: 'py-send-file-user-input', severity: 'critical', confidence: 'high', category: 'path',
    languages: PY, cwe: ['CWE-22'], tags: ['owasp-a01', 'path-traversal'],
    pattern: String.raw`send_file\s*\(\s*[^)]*(request\.(args|form|values|data|json|GET|POST)|args\.get|request\.get_json|self\.request\.)`,
    message: 'send_file() path comes from the request',
    remediation: 'Resolve the path under a fixed directory and reject anything outside it with os.path.realpath.',
  },
  {
    id: 'py-open-user-input', severity: 'high', confidence: 'medium', category: 'path',
    languages: PY, cwe: ['CWE-22'], tags: ['owasp-a01', 'path-traversal'],
    pattern: String.raw`(^|[^\w.])(open|io\.open|os\.open)\s*\(\s*(os\.path\.join\s*\(\s*)?[^)]*(request\.(args|form|values|GET|POST)|args\.get|params\[|self\.request\.|request\.get_json)`,
    message: 'File opened with a request-derived path',
    remediation: 'Map the requested name to an allow-list or verify the resolved path stays inside a base directory.',
  },
  {
    id: 'py-path-join-user-input', severity: 'high', confidence: 'medium', category: 'path',
    languages: PY, cwe: ['CWE-22'], tags: ['owasp-a01', 'path-traversal'],
    pattern: String.raw`os\.path\.(join|abspath|normpath)\s*\([^)]*(request\.(args|form|values|GET|POST)|args\.get|params\[|request\.get_json|data\[["']filename["']\])`,
    notContext: String.raw`secure_filename|safe_join|basename\(`,
    message: 'Path built from request data',
    remediation: 'Sanitize with werkzeug.utils.secure_filename and verify the result stays under the upload root.',
  },
  {
    id: 'py-tarfile-extract-all', severity: 'critical', confidence: 'medium', category: 'path',
    languages: PY, cwe: ['CWE-22', 'CWE-35'], tags: ['owasp-a01', 'zip-slip'],
    pattern: String.raw`\.extract(all)?\s*\(`,
    also: String.raw`tarfile|zipfile|TarFile|ZipFile`,
    notContext: String.raw`filter\s*=\s*["'](data|tar)["']|is_within_directory|safe_extract|resolve\(\)\.is_relative_to`,
    message: 'Archive entry extracted without path checks',
    remediation: 'Use Python 3.12+ filter="data", or reject entries whose resolved path escapes the destination.',
  },
  {
    id: 'py-shutil-unpack-archive', severity: 'medium', confidence: 'medium', category: 'path',
    languages: PY, cwe: ['CWE-22'], tags: ['owasp-a01', 'zip-slip'],
    pattern: String.raw`shutil\.unpack_archive\s*\(`,
    message: 'Archive unpacked with shutil.unpack_archive',
    remediation: 'Extract into an empty directory and reject entries that resolve outside it.',
  },
  {
    id: 'py-tempfile-mktemp', severity: 'medium', confidence: 'high', category: 'path',
    languages: PY, cwe: ['CWE-377'], tags: ['owasp-a01', 'insecure-temp-file'],
    pattern: String.raw`tempfile\.mktemp\s*\(|\bos\.tempnam\s*\(|\btempnam\s*\(`,
    message: 'Insecure temporary file name (mktemp)',
    remediation: 'Use tempfile.mkstemp()/NamedTemporaryFile which create the file atomically.',
  },

  // ── JavaScript / TypeScript ──────────────────────────────────────────────
  {
    id: 'js-path-join-user-input', severity: 'high', confidence: 'medium', category: 'path',
    languages: JS, cwe: ['CWE-22'], tags: ['owasp-a01', 'path-traversal'],
    pattern: String.raw`path\.(join|resolve|normalize)\s*\([^)]*(req\.(query|params|body|headers|cookies)|req\[|ctx\.(query|request\.body|params)|request\.(query|body|params)|params\.|args\.|input\.)`,
    notContext: String.raw`path\.basename\(|sanitize|normalize\([^)]*\)\.startsWith|isPathInside|resolveSafePath`,
    message: 'File path built from request data',
    remediation: 'Resolve the path and require it to start with a fixed root (path.resolve + startsWith check with a trailing separator).',
  },
  {
    id: 'js-fs-read-user-input', severity: 'high', confidence: 'medium', category: 'path',
    languages: JS, cwe: ['CWE-22'], tags: ['owasp-a01', 'path-traversal'],
    pattern: String.raw`\b(readFile|readFileSync|createReadStream|readFile)\s*\(\s*[^)]*(req\.(query|params|body)|req\[|ctx\.(query|params|request\.body)|request\.(query|body|params)|params\.)`,
    message: 'File read with a request-derived path',
    remediation: 'Validate the path against an allow-list or confine it to a base directory.',
  },
  {
    id: 'js-res-sendfile-user-input', severity: 'critical', confidence: 'high', category: 'path',
    languages: JS, cwe: ['CWE-22'], tags: ['owasp-a01', 'path-traversal'],
    pattern: String.raw`res\.(sendFile|download)\s*\(\s*[^)]*(req\.(params|query|body)|req\[|params\.|query\.|body\.)`,
    notContext: String.raw`path\.basename\(|path\.resolve\([^)]*root`,
    message: 'Express serves a request-derived file',
    remediation: 'Map the request to a known file or validate with path.resolve under a fixed root; set the root option.',
  },
  {
    id: 'js-express-static-user-root', severity: 'critical', confidence: 'high', category: 'path',
    languages: JS, cwe: ['CWE-22'], tags: ['owasp-a01', 'path-traversal'],
    pattern: String.raw`express\.static\s*\(\s*[^)]*(req\.|req\[|params|query|config\.(root|dir)|process\.env\.[A-Z_]+\s*\)?\s*\))`,
    notContext: String.raw`path\.(join|resolve)\([^)]*(__dirname|process\.cwd\(\))`,
    message: 'express.static root derived from configuration or request',
    remediation: 'Serve from a fixed, compile-time directory; never expose a user-controlled root.',
  },
  {
    id: 'js-archive-extract', severity: 'high', confidence: 'medium', category: 'path',
    languages: JS, cwe: ['CWE-22'], tags: ['owasp-a01', 'zip-slip'],
    pattern: String.raw`\.(extractAllTo|extractAllToAsync|extract)\s*\(`,
    also: String.raw`require\(["'](adm-zip|unzip|unzipper|extract-zip|node-stream-zip|yauzl|decompress)["']\)|from\s+["'](adm-zip|unzip|unzipper|extract-zip|node-stream-zip|yauzl|decompress)["']`,
    notContext: String.raw`(entryName|path|name)\s*\)\s*\.includes\(\s*["']\.\.|isPathInside|sanitizePath|startsWith\([^)]*dest`,
    message: 'Archive extracted without entry path validation',
    remediation: 'Reject entries whose resolved path escapes the destination before extracting.',
  },

  // ── PHP ──────────────────────────────────────────────────────────────────
  {
    id: 'php-include-user-input', severity: 'critical', confidence: 'high', category: 'path',
    languages: PHP, cwe: ['CWE-98'], tags: ['owasp-a01', 'file-inclusion'],
    pattern: String.raw`\b(include|require|include_once|require_once)\s*\(?[^;]*\$_(GET|POST|REQUEST|COOKIE|SERVER)\s*\[`,
    message: 'Include path taken from the request (file inclusion)',
    remediation: 'Map user choices to fixed files through an allow-list; never include request-derived paths.',
  },
  {
    id: 'php-file-user-input', severity: 'critical', confidence: 'high', category: 'path',
    languages: PHP, cwe: ['CWE-22'], tags: ['owasp-a01', 'path-traversal'],
    pattern: String.raw`(file_get_contents|fopen|readfile|file|unlink|include)\s*\(\s*[^)]*\$_(GET|POST|REQUEST|COOKIE)\s*\[`,
    message: 'File operation on a request-derived path',
    remediation: 'Use basename() and confine the path to a fixed directory; reject ".." segments.',
  },
  {
    id: 'php-zip-extract-to', severity: 'medium', confidence: 'medium', category: 'path',
    languages: PHP, cwe: ['CWE-22'], tags: ['owasp-a01', 'zip-slip'],
    pattern: String.raw`->extractTo\s*\(`,
    message: 'ZipArchive::extractTo called',
    remediation: 'Inspect each entry name and skip entries containing ".." or absolute paths.',
  },

  // ── Java / Kotlin ────────────────────────────────────────────────────────
  {
    id: 'java-file-from-request', severity: 'high', confidence: 'high', category: 'path',
    languages: JAVA, cwe: ['CWE-22'], tags: ['owasp-a01', 'path-traversal'],
    pattern: String.raw`(new\s+File|Paths\.get|Path\.of|FileInputStream|FileReader|Files\.(readAllBytes|readString|newInputStream|lines))\s*\(\s*[^)]*(getParameter|getHeader|getRequestURI|getQueryString|getInputStream)\s*\(`,
    message: 'File path built from request parameters',
    remediation: 'Normalize the path and verify it starts with an allowed base directory.',
  },
  {
    id: 'java-zip-slip', severity: 'critical', confidence: 'high', category: 'path',
    languages: JAVA, cwe: ['CWE-22'], tags: ['owasp-a01', 'zip-slip'],
    pattern: String.raw`new\s+File\s*\(\s*[^)]*\b\w*(entry|Entry|ze|zipEntry)\w*\.getName\(\)\s*\)`,
    notContext: String.raw`(getCanonicalPath|toRealPath|normalize\(\))`,
    message: 'File created from an archive entry name (Zip Slip)',
    remediation: 'Validate entry.getName() against the destination: canonical path must start with the target directory.',
  },
  {
    id: 'java-multipart-transfer-to', severity: 'medium', confidence: 'low', category: 'path',
    languages: JAVA, cwe: ['CWE-22'], tags: ['owasp-a01', 'path-traversal', 'upload'],
    pattern: String.raw`(getOriginalFilename|transferTo)\s*\(\s*(new\s+File\s*\(\s*[^)]*getOriginalFilename|\w+\s*\))`,
    notContext: String.raw`StringUtils\.cleanPath|PathCleaner|basename`,
    message: 'Uploaded file stored under its client-supplied name',
    remediation: 'Generate a server-side name and strip path components from the original filename.',
  },

  // ── Ruby ─────────────────────────────────────────────────────────────────
  {
    id: 'ruby-file-read-user-input', severity: 'high', confidence: 'medium', category: 'path',
    languages: RB, cwe: ['CWE-22'], tags: ['owasp-a01', 'path-traversal'],
    pattern: String.raw`(File\.(read|open|new|readlines|delete|exist\?)|IO\.read|send_file|Dir\.(glob|entries|foreach))\s*\(?\s*[^)]*(params\[|params\.|request\.)`,
    message: 'File operation with a request-derived path',
    remediation: 'Use File.expand_path and check the result starts with the intended root; prefer IDs over filenames.',
  },
  {
    id: 'ruby-untar-extract', severity: 'medium', confidence: 'low', category: 'path',
    languages: RB, cwe: ['CWE-22'], tags: ['owasp-a01', 'zip-slip'],
    pattern: String.raw`(extract_files|extract_entry|extract)\s*\(`,
    also: String.raw`(rubyzip|Zip::File|Gem::Package|Zlib::GzipReader|Gem::Installer)`,
    message: 'Archive extraction without entry checks',
    remediation: 'Reject entries with ".." or absolute paths before extraction.',
  },

  // ── Go ───────────────────────────────────────────────────────────────────
  {
    id: 'go-filepath-join-request', severity: 'high', confidence: 'medium', category: 'path',
    languages: GO, cwe: ['CWE-22'], tags: ['owasp-a01', 'path-traversal'],
    pattern: String.raw`filepath\.(Join|Clean)\s*\([^)]*(r\.FormValue|r\.URL\.Query|r\.Form\[|r\.PathValue|r\.Header\.Get|r\.URL\.Path|mux\.Vars)`,
    notContext: String.raw`filepath\.Base\(|strings\.Contains\([^)]*"\.\."|isSafePath`,
    message: 'File path built from request values',
    remediation: 'Use filepath.Base or validate with filepath.Clean and a prefix check on the absolute path.',
  },
  {
    id: 'go-servefile-request-path', severity: 'high', confidence: 'high', category: 'path',
    languages: GO, cwe: ['CWE-22'], tags: ['owasp-a01', 'path-traversal'],
    pattern: String.raw`http\.ServeFile\s*\(\s*\w+\s*,\s*\w+\s*,\s*[^)]*(r\.URL\.Path|r\.FormValue|r\.PathValue)`,
    message: 'http.ServeFile serves a request-derived path',
    remediation: 'Use http.FileServer with http.Dir, which confines access to the root, or validate the path.',
  },
  {
    id: 'go-os-open-request', severity: 'medium', confidence: 'low', category: 'path',
    languages: GO, cwe: ['CWE-22'], tags: ['owasp-a01', 'path-traversal'],
    pattern: String.raw`os\.(Open|ReadFile|OpenFile)\s*\(\s*[^)]*(r\.URL\.Path|r\.FormValue|r\.PathValue)`,
    message: 'File opened with a request-derived path',
    remediation: 'Clean the path and verify it remains under a fixed root.',
  },

  // ── .NET ─────────────────────────────────────────────────────────────────
  {
    id: 'csharp-path-combine-request', severity: 'high', confidence: 'medium', category: 'path',
    languages: CS, cwe: ['CWE-22'], tags: ['owasp-a01', 'path-traversal'],
    pattern: String.raw`Path\.(Combine|Join)\s*\([^)]*(Request\[|Request\.Query|Request\.Form|Request\.Params|Request\.Path|form\[|input\.FileName|fileName)`,
    notContext: String.raw`Path\.GetFileName\(|GetFullPath`,
    message: 'Path combined with request data',
    remediation: 'Use Path.GetFileName and verify Path.GetFullPath stays inside the storage root.',
  },
  {
    id: 'csharp-file-read-request', severity: 'high', confidence: 'medium', category: 'path',
    languages: CS, cwe: ['CWE-22'], tags: ['owasp-a01', 'path-traversal'],
    pattern: String.raw`(File\.(ReadAllText|ReadAllBytes|Open|OpenRead|Exists|Delete)|FileStream)\s*\(\s*[^)]*(Request\[|Request\.Query|Request\.Form|Request\.Params|\bpath\b\s*\))`,
    notContext: String.raw`Path\.GetFileName|GetFullPath|IsPathFullyQualified`,
    message: 'File access on a possibly request-derived path',
    remediation: 'Validate the resolved path against the storage root before access.',
  },

  // ── Generic ──────────────────────────────────────────────────────────────
  {
    id: 'path-dotdot-into-file-api', severity: 'medium', confidence: 'low', category: 'path',
    languages: null, cwe: ['CWE-22'], tags: ['owasp-a01', 'path-traversal'],
    pattern: String.raw`(open|readFile|readFileSync|fopen|file_get_contents|File\.read|send_file)\s*\(\s*[^)]*["']\.\./|\+\s*["']\.\./["']|\.\./\.\.`,
    message: 'Literal parent-directory segment near a file operation',
    remediation: 'Confirm the path cannot escape its base directory; prefer absolute, validated paths.',
  },
]

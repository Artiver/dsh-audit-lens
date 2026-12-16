import { createHash } from 'node:crypto'

/** @param {string} text */
export function sha256(text) {
  return createHash('sha256').update(text).digest('hex')
}

/** @param {string} s @param {number} n */
export function truncate(s, n) {
  if (typeof s !== 'string') return ''
  return s.length > n ? s.slice(0, Math.max(0, n - 1)) + '…' : s
}

/** @param {number} v @param {number} lo @param {number} hi */
export function clamp(v, lo, hi) {
  return Math.min(hi, Math.max(lo, v))
}

/**
 * Glob → anchored RegExp source. Supports `**` (any path segments, including
 * none), `*` (within one segment), `?`, `[...]` and `{a,b}`.
 * @param {string} p
 */
function compileGlob(p) {
  let re = ''
  for (let i = 0; i < p.length; i++) {
    const c = p[i]
    if (c === '*') {
      if (p[i + 1] === '*') {
        let j = i + 2
        while (p[j] === '*') j++
        if (p[j] === '/') { re += '(?:[^/]*/)*'; i = j } else { re += '.*'; i = j - 1 }
      } else {
        re += '[^/]*'
      }
    } else if (c === '?') {
      re += '[^/]'
    } else if (c === '[') {
      const end = p.indexOf(']', i + 1)
      if (end === -1) { re += '\\[' } else {
        let cls = p.slice(i + 1, end).replace(/\\/g, '\\\\').replace(/\^/g, '\\^')
        if (cls.startsWith('!')) cls = '^' + cls.slice(1)
        re += '[' + cls + ']'
        i = end
      }
    } else if (c === '{') {
      const end = matchBrace(p, i)
      if (end === -1) { re += '\\{' } else {
        const alts = splitBrace(p.slice(i + 1, end)).map(alt => compileGlob(alt))
        re += '(?:' + alts.join('|') + ')'
        i = end
      }
    } else if ('\\^$.|()+}'.includes(c)) {
      re += '\\' + c
    } else {
      re += c
    }
  }
  return re
}

/**
 * Compile a glob into a tester. A pattern without a slash matches the
 * basename as well; a leading `!` marks a negation.
 * @param {string} pattern
 */
export function globToRegExp(pattern) {
  let negate = false
  let p = pattern
  if (p.startsWith('!')) { negate = true; p = p.slice(1) }
  const basenameOnly = !p.includes('/')
  const body = basenameOnly ? '^(?:[^/]*?/)?' + compileGlob(p) + '$' : '^' + compileGlob(p) + '$'
  const re = new RegExp(body)
  return { negate, source: body, test: (/** @type {string} */ s) => re.test(normalizePath(s)) }
}

/** Find the matching `}` for the `{` at index `i`, respecting nesting. */
function matchBrace(s, i) {
  let depth = 0
  for (let j = i; j < s.length; j++) {
    if (s[j] === '{') depth++
    else if (s[j] === '}') { depth--; if (depth === 0) return j }
  }
  return -1
}

/** Split `a,b,{c,d}` on top-level commas. */
function splitBrace(s) {
  const out = []
  let depth = 0
  let cur = ''
  for (const ch of s) {
    if (ch === '{') depth++
    if (ch === '}') depth--
    if (ch === ',' && depth === 0) { out.push(cur); cur = '' } else cur += ch
  }
  if (cur.length) out.push(cur)
  return out
}

/** @param {string} p */
export function normalizePath(p) {
  return p.replace(/\\/g, '/').replace(/^\.\//, '').replace(/\/{2,}/g, '/')
}

/**
 * Does `path` match any pattern? Later patterns win over earlier ones when a
 * pattern starts with `!` (negation), following gitignore-style precedence.
 * @param {readonly string[]} patterns @param {string} path
 */
export function matchAny(patterns, path) {
  const norm = normalizePath(path)
  let matched = false
  for (const raw of patterns) {
    if (typeof raw !== 'string' || raw.trim() === '') continue
    const g = globToRegExp(raw.trim())
    if (g.test(norm)) matched = !g.negate
  }
  return matched
}

const EXT_LANG = {
  js: 'javascript', mjs: 'javascript', cjs: 'javascript', jsx: 'javascript',
  ts: 'typescript', tsx: 'typescript', mts: 'typescript', cts: 'typescript',
  py: 'python', pyi: 'python', pyw: 'python',
  go: 'go', java: 'java', kt: 'kotlin', kts: 'kotlin', scala: 'scala',
  rb: 'ruby', erb: 'ruby', php: 'php', phtml: 'php',
  cs: 'csharp', fs: 'fsharp',
  c: 'c', h: 'c', cc: 'cpp', cpp: 'cpp', cxx: 'cpp', hpp: 'cpp', hh: 'cpp',
  m: 'objc', mm: 'objc',
  swift: 'swift', rs: 'rust',
  sh: 'shell', bash: 'shell', zsh: 'shell', ksh: 'shell',
  ps1: 'powershell', psm1: 'powershell',
  yml: 'yaml', yaml: 'yaml',
  json: 'json', jsonc: 'json', json5: 'json', toml: 'toml', ini: 'ini', cfg: 'ini', conf: 'ini',
  env: 'env',
  sql: 'sql', gql: 'graphql', graphql: 'graphql',
  html: 'html', htm: 'html', vue: 'vue', svelte: 'svelte',
  tf: 'terraform', tfvars: 'terraform',
  properties: 'properties', gradle: 'groovy',
  xml: 'xml', pl: 'perl', pm: 'perl', lua: 'lua', r: 'r',
  dart: 'dart', ex: 'elixir', exs: 'elixir', clj: 'clojure',
}

const NAME_LANG = {
  dockerfile: 'dockerfile',
  makefile: 'make',
  '.gitignore': 'ignore',
  '.npmrc': 'ini',
  '.env': 'env',
  '.gitlab-ci.yml': 'ci',
  'jenkinsfile': 'groovy',
  'vagrantfile': 'ruby',
}

/** @param {string} path */
export function languageOf(path) {
  const base = normalizePath(path).split('/').pop() ?? ''
  const lower = base.toLowerCase()
  if (NAME_LANG[lower]) return NAME_LANG[lower]
  if (lower.startsWith('dockerfile')) return 'dockerfile'
  if (lower.endsWith('.cshtml') || lower.endsWith('.razor')) return 'csharp'
  if (lower.startsWith('.env.')) return 'env'
  const ext = lower.includes('.') ? lower.split('.').pop() : ''
  if (ext === 'yml' || ext === 'yaml') {
    if (/(^|\/)\.github\/workflows\//.test(normalizePath(path))) return 'github-actions'
    if (/(^|\/)\.gitlab-ci\.yml$/.test(normalizePath(path))) return 'gitlab-ci'
    if (/(^|\/)(docker-compose[^/]*|compose)\.ya?ml$/.test(lower)) return 'compose'
    if (/(^|\/)kustomization\.ya?ml$/.test(lower)) return 'kubernetes'
    if (/(^|\/)chart\.ya?ml$/.test(lower)) return 'helm'
    return 'yaml'
  }
  return EXT_LANG[ext] ?? 'plaintext'
}

/** Languages that the rule packs target by default. */
export const SOURCE_LANGS = new Set([
  'javascript', 'typescript', 'python', 'go', 'java', 'kotlin', 'scala', 'ruby', 'php', 'csharp',
  'shell', 'powershell', 'yaml', 'json', 'github-actions', 'gitlab-ci', 'compose', 'dockerfile',
  'kubernetes', 'helm', 'terraform', 'env', 'c', 'cpp', 'rust', 'swift',
])

/** @param {string} text */
export function looksBinary(text) {
  const head = text.slice(0, 8192)
  if (head.includes('\0')) return true
  // Count C0 control characters other than tab/newline/CR/form feed.
  let ctrl = 0
  for (let i = 0; i < head.length; i++) {
    const code = head.charCodeAt(i)
    if (code < 32 && code !== 9 && code !== 10 && code !== 13 && code !== 12) ctrl++
  }
  return ctrl > head.length / 32 && ctrl > 4
}

/** Shannon entropy over the string's characters. @param {string} s */
export function shannonEntropy(s) {
  if (s.length === 0) return 0
  const freq = new Map()
  for (const ch of s) freq.set(ch, (freq.get(ch) ?? 0) + 1)
  let h = 0
  for (const n of freq.values()) {
    const p = n / s.length
    h -= p * Math.log2(p)
  }
  return h
}

/**
 * Minimal YAML-subset reader for `.audit-lens/ignore.yml` and rule files:
 * nested mappings by 2-space indentation, `- ` lists (scalars or mappings),
 * scalars, quoted strings, inline `[a, b]` arrays and `#` comments.
 * Returns `{ value, error }`; `error` is a readable message when parsing fails.
 * @param {string} text
 */
export function parseYamlSubset(text) {
  try {
    const lines = []
    text.split(/\r?\n/).forEach((raw, idx) => {
      const noComment = stripComment(raw)
      if (noComment.trim() === '') return
      const indent = noComment.length - noComment.trimStart().length
      lines.push({ indent, text: noComment.trim(), line: idx + 1 })
    })
    let pos = 0
    const peek = () => lines[pos]
    const parseBlock = (indent) => {
      const line = peek()
      if (!line || line.indent < indent) return undefined
      if (line.text.startsWith('- ') || line.text === '-') return parseList(line.indent)
      return parseMap(line.indent)
    }
    const parseList = (ind) => {
      const out = []
      while (peek() && peek().indent === ind && (peek().text.startsWith('- ') || peek().text === '-')) {
        const line = peek()
        const rest = line.text === '-' ? '' : line.text.slice(2).trim()
        pos++
        if (rest === '') {
          out.push(parseBlock(line.indent + 1))
        } else if (isMappingLine(rest)) {
          // Inline first key of a mapping item; continuation lines are indented deeper.
          const itemIndent = line.indent + 2
          const synthetic = { indent: itemIndent, text: rest, line: line.line }
          out.push(parseMap(itemIndent, synthetic))
        } else {
          out.push(parseScalar(rest))
        }
      }
      return out
    }
    const parseMap = (ind, first) => {
      const out = {}
      let line = first ?? peek()
      while (line && line.indent === ind && isMappingLine(line.text)) {
        if (!first || line !== first) pos++
        const { key, value } = splitKey(line.text)
        if (value !== '') {
          out[key] = parseScalar(value)
        } else {
          const nxt = peek()
          if (nxt && (nxt.indent > ind || (nxt.indent === ind && nxt.text.startsWith('- ')))) {
            out[key] = parseBlock(nxt.indent > ind ? nxt.indent : ind)
          } else {
            out[key] = null
          }
        }
        line = peek()
        first = undefined
      }
      return out
    }
    const value = lines.length === 0 ? {} : parseBlock(lines[0].indent)
    if (pos !== lines.length) {
      return { value: undefined, error: `unexpected indentation at line ${lines[pos].line}` }
    }
    return { value, error: undefined }
  } catch (error) {
    return { value: undefined, error: String(error?.message ?? error) }
  }
}

function stripComment(raw) {
  let inS = null
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i]
    if (inS) { if (ch === inS && raw[i - 1] !== '\\') inS = null; continue }
    if (ch === '"' || ch === "'") inS = ch
    else if (ch === '#' && (i === 0 || /\s/.test(raw[i - 1]))) return raw.slice(0, i)
  }
  return raw
}

function isMappingLine(text) {
  return /^[^:[\s][^:]*:(\s|$)/.test(text) && !text.startsWith('- ')
}

function splitKey(text) {
  const idx = text.indexOf(':')
  const key = text.slice(0, idx).trim().replace(/^['"]|['"]$/g, '')
  return { key, value: text.slice(idx + 1).trim() }
}

/** @param {string} raw */
export function parseScalar(raw) {
  const s = raw.trim()
  if (s.startsWith('[') && s.endsWith(']')) {
    return splitBrace(s.slice(1, -1)).map(x => parseScalar(x))
  }
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    return s.slice(1, -1)
  }
  if (/^-?\d+$/.test(s)) return Number(s)
  if (/^-?\d+\.\d+$/.test(s)) return Number(s)
  if (s === 'true' || s === 'True') return true
  if (s === 'false' || s === 'False') return false
  if (s === 'null' || s === '~') return null
  return s
}

/** @param {number} ms */
export function formatMs(ms) {
  if (ms < 1000) return `${Math.round(ms)}ms`
  if (ms < 60000) return `${(ms / 1000).toFixed(1)}s`
  return `${Math.floor(ms / 60000)}m${Math.round((ms % 60000) / 1000)}s`
}

/** RFC 3339 UTC timestamp. @param {number} ts */
export function toIso(ts) {
  return new Date(ts).toISOString()
}

/** Parse a date (`YYYY-MM-DD` or ISO) into epoch ms, or NaN. @param {unknown} v */
export function parseDate(v) {
  if (typeof v !== 'string') return NaN
  const s = v.trim()
  if (/^\d{4}-\d{2}-\d{2}$/.test(s)) return Date.parse(s + 'T00:00:00Z')
  const n = Date.parse(s)
  return Number.isNaN(n) ? NaN : n
}

/** Join URL-encoded query parts. @param {Record<string, string>} q */
export function qs(q) {
  const parts = Object.entries(q).filter(([, v]) => v !== undefined && v !== null && v !== '')
    .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`)
  return parts.length ? '?' + parts.join('&') : ''
}

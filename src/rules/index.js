// Rule engine: loads rule packs and custom rules, validates them, and matches text.
import secrets from './secrets.js'
import injection from './injection.js'
import deserialization from './deserialization.js'
import web from './web.js'
import cryptoPack from './crypto.js'
import path from './path.js'
import config from './config.js'
import supplyChain from './supply-chain.js'
import { shannonEntropy, languageOf, normalizePath, globToRegExp } from '../util.js'

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info']
export const CONFIDENCE = ['high', 'medium', 'low']
export const SEVERITY_RANK = { critical: 5, high: 4, medium: 3, low: 2, info: 1 }

/** @type {Record<string, { category: string, description: string, rules: object[] }>} */
export const PACKS = {
  secrets: { category: 'secrets', description: 'Keys, tokens, private keys and credential literals', rules: secrets },
  injection: { category: 'injection', description: 'SQL, command, template and script injection', rules: injection },
  deserialization: { category: 'deserialization', description: 'Unsafe deserialization and RCE-capable loaders', rules: deserialization },
  web: { category: 'web', description: 'XSS, open redirect, CORS and CSRF weaknesses', rules: web },
  crypto: { category: 'crypto', description: 'Weak algorithms, insecure randomness, disabled TLS checks', rules: cryptoPack },
  path: { category: 'path', description: 'Path traversal, archive extraction and unsafe temp files', rules: path },
  config: { category: 'config', description: 'Container, CI, Kubernetes and service configuration', rules: config },
  'supply-chain': { category: 'supply-chain', description: 'Dependency manifests and install scripts (optional)', rules: supplyChain },
}

export const DEFAULT_RULESETS = ['secrets', 'injection', 'deserialization', 'web', 'crypto', 'path', 'config']

/** Languages that never receive high-entropy secret detection (lockfiles, data). */
const NO_ENTROPY_LANGS = new Set(['json', 'yaml', 'toml', 'ini', 'lock', 'plaintext', 'ignore', 'xml', 'csv'])

const HIGH_ENTROPY_RULE = {
  id: 'secret-high-entropy-string', severity: 'low', confidence: 'low', category: 'secrets',
  languages: null, cwe: ['CWE-798'], tags: ['owasp-a02', 'secret', 'heuristic'],
  message: 'High-entropy string literal (possible secret)',
  remediation: 'Confirm whether the literal is a credential; if so, rotate it and load it from the environment.',
}

/**
 * Static ReDoS lint: reject sources with a quantified group whose body itself
 * ends in a quantifier (the classic catastrophic-backtracking shape).
 * @param {string} source
 * @returns {string | undefined}
 */
export function lintRegex(source) {
  if (/\(\?\<?[=!]/.test(source) && source.length > 4000) return 'lookaround pattern is unusually long'
  let depth = 0
  let groupStart = -1
  for (let i = 0; i < source.length; i++) {
    const ch = source[i]
    if (ch === '\\') { i++; continue }
    if (ch === '(') { if (depth === 0) groupStart = i; depth++; continue }
    if (ch === ')') {
      depth--
      if (depth === 0 && groupStart >= 0) {
        const next = source[i + 1]
        if (next === '*' || next === '+' || next === '{') {
          const body = source.slice(groupStart + 1, i)
          // Catastrophic shapes: a quantified inner group "(b+)+", or a body that
          // itself ends in an unescaped quantifier "(a+)+", "(x{2,})*".
          const innerQuantifiedGroup = /\)\s*[*+{]/.test(body)
          const endsWithQuantifier = /(^|[^\\])[*+?]\s*$/.test(body) || /\{\d+(,\d*)?\}\s*$/.test(body)
          if (innerQuantifiedGroup || endsWithQuantifier) {
            return `nested quantifier in group "${body.slice(0, 40)}${body.length > 40 ? '…' : ''}"`
          }
        }
        groupStart = -1
      }
    }
  }
  return undefined
}

/**
 * Compile and validate one rule definition.
 * @param {Record<string, unknown>} raw @param {string} origin
 * @returns {{ rule?: object, error?: string }}
 */
export function compileRule(raw, origin) {
  if (typeof raw !== 'object' || raw === null) return { error: `${origin}: rule must be a mapping` }
  const r = /** @type {any} */ (raw)
  if (typeof r.id !== 'string' || !/^[a-z0-9][a-z0-9-]{2,79}$/.test(r.id)) return { error: `${origin}: rule id "${r.id}" must match [a-z0-9-]{3,80}` }
  if (!SEVERITIES.includes(r.severity)) return { error: `${origin}: rule ${r.id} severity must be one of ${SEVERITIES.join('/')}` }
  if (!CONFIDENCE.includes(r.confidence)) return { error: `${origin}: rule ${r.id} confidence must be one of ${CONFIDENCE.join('/')}` }
  if (typeof r.category !== 'string' || r.category.trim() === '') return { error: `${origin}: rule ${r.id} requires category` }
  if (typeof r.message !== 'string' || r.message.trim() === '') return { error: `${origin}: rule ${r.id} requires message` }
  if (!r.pattern && !r.fileCheck) return { error: `${origin}: rule ${r.id} requires pattern or fileCheck` }
  const compiled = { ...r }
  const flags = typeof r.flags === 'string' ? r.flags.replace(/[^gimsuy]/g, '') : ''
  try {
    if (r.pattern !== undefined) {
      if (typeof r.pattern !== 'string') throw new Error('pattern must be a string')
      const issue = lintRegex(r.pattern)
      if (issue) throw new Error(`unsafe regular expression (${issue})`)
      compiled.re = new RegExp(r.pattern, flags)
    }
    for (const key of ['context', 'notContext']) {
      if (r[key] !== undefined) compiled[key] = new RegExp(String(r[key]), flags)
    }
    // File-level gates are case-insensitive keyword checks by default.
    for (const key of ['also', 'notAlso']) {
      if (r[key] !== undefined) compiled[key] = new RegExp(String(r[key]), 'i')
    }
  } catch (error) {
    return { error: `${origin}: rule ${r.id}: ${error instanceof Error ? error.message : String(error)}` }
  }
  if (r.languages !== undefined && r.languages !== null && !(Array.isArray(r.languages) && r.languages.every(x => typeof x === 'string'))) {
    return { error: `${origin}: rule ${r.id} languages must be an array of strings` }
  }
  if (r.files !== undefined && !(Array.isArray(r.files) && r.files.every(x => typeof x === 'string'))) {
    return { error: `${origin}: rule ${r.id} files must be an array of basename globs` }
  }
  if (r.files) compiled.fileGlobs = r.files.map(g => globToRegExp(String(g)))
  compiled.origin = origin
  return { rule: compiled }
}

/**
 * Load the built-in packs plus custom rule definitions.
 * @param {{ rulesets?: readonly string[], custom?: { raw: unknown, origin: string }[] }} options
 * @returns {{ rules: any[], errors: string[], version: string, rulesets: string[] }}
 */
export function loadRules({ rulesets = DEFAULT_RULESETS, custom = [] }) {
  /** @type {any[]} */
  const rules = []
  const errors = []
  const seen = new Set()
  const add = (raw, origin) => {
    const { rule, error } = compileRule(raw, origin)
    if (error) { errors.push(error); return }
    if (seen.has(rule.id)) { errors.push(`${origin}: duplicate rule id ${rule.id}`); return }
    seen.add(rule.id)
    rules.push(rule)
  }
  for (const name of rulesets) {
    const pack = PACKS[name]
    if (!pack) { errors.push(`unknown ruleset "${name}" (available: ${Object.keys(PACKS).join(', ')})`); continue }
    for (const raw of pack.rules) add(raw, `pack:${name}`)
  }
  for (const item of custom) add(item.raw, item.origin)
  if (rulesets.includes('secrets')) rules.push({ ...HIGH_ENTROPY_RULE, entropy: true, origin: 'builtin' })
  // Stable order: pack order, then id. Keeps output deterministic across runs.
  let hash = 0
  for (const r of rules) hash = (Math.imul(hash, 31) + hashString(`${r.id}|${r.pattern ?? ''}|${r.severity}`)) | 0
  return { rules, errors, version: (hash >>> 0).toString(16), rulesets: [...rulesets] }
}

function hashString(s) {
  let h = 0
  for (let i = 0; i < s.length; i++) h = (Math.imul(h, 31) + s.charCodeAt(i)) | 0
  return h
}

/** Rules applicable to this file (language + basename). */
export function rulesFor(rules, lang, fileName) {
  const base = normalizePath(fileName).split('/').pop() ?? ''
  return rules.filter(r => {
    if (r.languages && !r.languages.includes(lang)) return false
    if (r.fileGlobs && !r.fileGlobs.some(g => g.test(base))) return false
    return true
  })
}

/**
 * Run rules over one file's text.
 * @param {{ text: string, lang: string, fileName: string, rules: any[], budgetMs: number, signal?: AbortSignal }} input
 * @returns {{ hits: Array<{ rule: any, line: number, column: number, match: string }>, budgetExceeded: boolean, budgetRule?: string }}
 */
export function matchText({ text, lang, fileName, rules, budgetMs, signal }) {
  /** @type {Array<{ rule: any, line: number, column: number, match: string }>} */
  const hits = []
  const started = performance.now()
  const lines = text.split('\n')
  const applicable = rulesFor(rules, lang, fileName)
  const fileGates = new Map()
  const gate = (re, negate = false) => {
    if (!fileGates.has(re)) fileGates.set(re, re.test(text))
    return negate ? !fileGates.get(re) : fileGates.get(re)
  }
  let budgetExceeded = false
  let budgetRule
  for (const rule of applicable) {
    if (signal?.aborted) break
    if (rule.entropy) {
      if (NO_ENTROPY_LANGS.has(lang)) continue
      collectEntropyHits(lines, rule, hits)
      continue
    }
    if (rule.fileCheck) {
      for (const m of rule.fileCheck(text)) hits.push({ rule, line: m.line, column: m.column, match: m.match ?? '' })
      continue
    }
    if (rule.also && !gate(rule.also)) continue
    if (rule.notAlso && gate(rule.notAlso)) continue
    const re = rule.re
    const needsFullLine = Boolean(rule.context || rule.notContext)
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i]
      // Cheap prefilter: most rules start with a literal-ish token; use re.test on the line.
      re.lastIndex = 0
      const m = re.exec(line)
      if (!m) continue
      if (needsFullLine) {
        if (rule.context && !rule.context.test(line)) continue
        if (rule.notContext && rule.notContext.test(line)) continue
      }
      hits.push({ rule, line: i + 1, column: m.index + 1, match: m[0] })
      if ((i & 255) === 255 && performance.now() - started > budgetMs) break
    }
    if (performance.now() - started > budgetMs) {
      budgetExceeded = true
      budgetRule = rule.id
      break
    }
  }
  hits.sort((a, b) => a.line - b.line || a.column - b.column)
  return { hits, budgetExceeded, budgetRule }
}

const ENTROPY_RE = /(["'`])((?:(?!\1)[^\s\\]){20,})\1/g
const KEBAB_RE = /^[a-z0-9]+(?:[-_.][a-z0-9]+)+$/
const CODE_NOISE_RE = /[{}<>$()|,;:?*[\]^!~]/

/**
 * Heuristic secret detector for literals that no specific pattern knows.
 * Deliberately conservative: a literal must look like key material (mixed
 * character classes, no code punctuation, not a kebab/snake identifier), so
 * regex sources, rule ids and template strings stay quiet.
 */
function collectEntropyHits(lines, rule, hits) {
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]
    if (line.length < 24) continue
    ENTROPY_RE.lastIndex = 0
    let m
    while ((m = ENTROPY_RE.exec(line)) !== null) {
      const value = m[2]
      if (value.length > 200 || CODE_NOISE_RE.test(value)) continue
      if (KEBAB_RE.test(value)) continue
      const lower = /[a-z]/.test(value), upper = /[A-Z]/.test(value), digit = /\d/.test(value), symbol = /[^A-Za-z0-9]/.test(value)
      const alnumClasses = Number(lower) + Number(upper) + Number(digit)
      // Three alphanumeric classes, or two plus a symbol such as _ + / =
      if (alnumClasses < 3 && !(alnumClasses === 2 && symbol)) continue
      if (shannonEntropy(value) < 3.5) continue
      hits.push({ rule, line: i + 1, column: m.index + 1, match: m[0] })
    }
  }
}

export { languageOf }

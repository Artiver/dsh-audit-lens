// Suppression: inline `audit-lens-disable-*` comments, `.audit-lens/ignore.yml`
// entries and baseline records (fingerprints stored in the suppressions table).
import { globToRegExp, parseYamlSubset, parseDate, normalizePath } from './util.js'

const DISABLE_RE = /audit-lens-disable-(next-line|line|file)\b\s*([A-Za-z0-9_,-]*)/
const COMMENT_HINT = /(\/\/|#|\/\*|\*|<!--|--|;%)/

/**
 * Scan a file's lines for inline disable directives.
 * @param {string[]} lines
 * @returns {{ file: Set<string> | null, lines: Map<number, Set<string>> }} rule ids per scope; `file` is null without a file directive; an empty set means "all rules".
 */
export function parseInlineDisables(lines) {
  /** @type {Set<string> | null} */
  let file = null
  /** @type {Map<number, Set<string>>} */
  const byLine = new Map()
  const add = (/** @type {number} */ line, /** @type {string} */ ids) => {
    const set = new Set(ids.split(',').map(s => s.trim()).filter(Boolean))
    byLine.set(line, set)
  }
  for (let i = 0; i < lines.length; i++) {
    const text = lines[i]
    if (!text.includes('audit-lens-disable')) continue
    const m = DISABLE_RE.exec(text)
    if (!m) continue
    // Must sit in a comment: the directive is preceded by a comment marker or starts the line.
    const before = text.slice(0, m.index).trim()
    if (before !== '' && !COMMENT_HINT.test(before)) continue
    const ids = m[2] ?? ''
    if (m[1] === 'file') file = new Set(ids.split(',').map(x => x.trim()).filter(Boolean)) // empty → all rules
    else if (m[1] === 'line') add(i + 1, ids)
    else add(i + 2, ids)
  }
  return { file, lines: byLine }
}

function disabledUnder(set, ruleId) {
  return set.size === 0 || set.has('') || set.has(ruleId)
}

/** @param {ReturnType<typeof parseInlineDisables>} d @param {number} line @param {string} ruleId */
export function isInlineDisabled(d, line, ruleId) {
  if (d.file && disabledUnder(d.file, ruleId)) return true
  const same = d.lines.get(line)
  if (same && disabledUnder(same, ruleId)) return true
  return false
}

/**
 * Parse `.audit-lens/ignore.yml`.
 * @param {string} text
 * @returns {{ entries: IgnoreEntry[], error?: string }}
 */
export function parseIgnoreFile(text) {
  /** @type {IgnoreEntry[]} */
  const entries = []
  if (text.trim() === '') return { entries }
  const { value, error } = parseYamlSubset(text)
  if (error || typeof value !== 'object' || value === null) {
    return { entries, error: error ?? 'ignore.yml must be a mapping with an `ignore` list' }
  }
  const list = /** @type {any} */ (value).ignore
  if (list === undefined) return { entries }
  if (!Array.isArray(list)) return { entries, error: 'ignore.yml: `ignore` must be a list' }
  for (const [i, raw] of list.entries()) {
    const item = /** @type {any} */ (raw)
    if (typeof item !== 'object' || item === null || typeof item.path !== 'string') {
      return { entries, error: `ignore.yml: ignore[${i}] requires a string \`path\`` }
    }
    const expiresAt = item.expires === undefined || item.expires === null ? undefined : parseDate(item.expires)
    if (expiresAt !== undefined && Number.isNaN(expiresAt)) {
      return { entries, error: `ignore.yml: ignore[${i}] has an invalid \`expires\` date "${item.expires}"` }
    }
    entries.push({
      path: item.path,
      glob: globToRegExp(item.path),
      ruleId: typeof item.rule === 'string' && item.rule.trim() !== '' ? item.rule.trim() : undefined,
      reason: typeof item.reason === 'string' ? item.reason : '',
      expiresAt,
    })
  }
  return { entries }
}

/**
 * @param {{ file: string, ruleId: string }} finding
 * @param {IgnoreEntry[]} entries
 * @param {number} now
 * @returns {{ ignore?: IgnoreEntry, expired?: IgnoreEntry }}
 */
export function matchIgnore(finding, entries, now) {
  const p = normalizePath(finding.file)
  for (const entry of entries) {
    if (entry.ruleId !== undefined && entry.ruleId !== finding.ruleId) continue
    if (!entry.glob.test(p)) continue
    if (entry.expiresAt !== undefined && entry.expiresAt < now) return { expired: entry }
    return { ignore: entry }
  }
  return {}
}

/** @typedef {{ path: string, glob: { test(s: string): boolean }, ruleId?: string, reason: string, expiresAt?: number }} IgnoreEntry */

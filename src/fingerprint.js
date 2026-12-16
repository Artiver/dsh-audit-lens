// Fingerprints and de-duplication: a finding's identity is its path, rule and
// the normalized code around the match, so line drift and re-formatting keep
// the same fingerprint while a real code change produces a new one.
import { sha256 } from './util.js'
import { SEVERITY_RANK } from './rules/index.js'

/**
 * Normalize a 1–3 line code window: trim, collapse whitespace, drop blanks.
 * @param {readonly string[]} lines
 */
export function normalizeWindow(lines) {
  return lines
    .map(l => l.replace(/\s+/g, ' ').replace(/[;,]\s*$/, '').trim())
    .filter(l => l.length > 0)
    .join('\n')
}

/**
 * @param {string} path workspace-relative path
 * @param {string} ruleId
 * @param {readonly string[]} window
 * @returns {string} 64-hex sha256 fingerprint
 */
export function fingerprintOf(path, ruleId, window) {
  return sha256(`${path}\0${ruleId}\0${normalizeWindow(window)}`)
}

/**
 * Merge findings with the same fingerprint: keep the highest severity and
 * remember the other positions.
 * @template T {{ fingerprint: string, severity: string, line: number }}
 * @param {T[]} findings
 * @returns {T[]}
 */
export function dedupeFindings(findings) {
  /** @type {Map<string, T & { alsoAt?: number[] }>} */
  const byFp = new Map()
  for (const f of findings) {
    const existing = byFp.get(f.fingerprint)
    if (!existing) { byFp.set(f.fingerprint, { ...f }); continue }
    if (SEVERITY_RANK[f.severity] > SEVERITY_RANK[existing.severity]) {
      const alsoAt = [...(existing.alsoAt ?? []), existing.line]
      byFp.set(f.fingerprint, { ...f, alsoAt: alsoAt.filter(l => l !== f.line) })
    } else if (existing.line !== f.line) {
      existing.alsoAt = [...(existing.alsoAt ?? []), f.line]
    }
  }
  return [...byFp.values()].sort((a, b) =>
    SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] || a.file.localeCompare(b.file) || a.line - b.line)
}

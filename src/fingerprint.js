// 指纹与去重：一条漏洞的身份由「路径 + 类别规则 + 归一化后的片段代码」决定，
// 因此重排格式或行号漂移不会产生重复记录，而真正的代码变化会得到新的指纹。
import { sha256 } from './util.js'
import { SEVERITY_RANK } from './findings.js'

/**
 * Normalize a code window: trim, collapse whitespace, drop blanks.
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

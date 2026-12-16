// Snippet building and secret masking. Findings never store a raw credential:
// the matched secret is reduced to a short prefix and suffix, and other
// token-like literals on the same line are masked as well.
import { truncate } from './util.js'

const TOKEN_RE = /\b[A-Za-z0-9+_=\-]{16,}\b/g
const KEYWORDS = new Set(['internationalization', 'configuration', 'authorization', 'authentication', 'implementation', 'documentation', 'compatibility', 'addEventListener', 'removeEventListener', 'encodeURIComponent', 'decodeURIComponent', 'getElementById', 'getElementsByClassName', 'prototype', 'constructor', 'toString', 'toLowerCase', 'toUpperCase', 'charCodeAt', 'substring', 'javascript', 'typescript', 'description', 'application', 'notification', 'organisation', 'organization', 'representation', 'transformations', 'subscriptions', 'instructions', 'deprecated'])

/** @param {string} value */
export function maskSecret(value) {
  const v = value.trim()
  if (v.length <= 6) return '***'
  if (v.length <= 12) return v.slice(0, 2) + '…'
  return `${v.slice(0, 4)}…${v.slice(-2)} (${v.length})`
}

/**
 * Mask every token-like literal on the line (≥16 chars of key material
 * charset), except plain identifiers that are all lowercase letters.
 * @param {string} line
 */
export function maskTokens(line) {
  return line.replace(TOKEN_RE, (tok) => {
    if (KEYWORDS.has(tok)) return tok
    if (/^[a-z]+$/.test(tok)) return tok
    if (/^[a-z]+[A-Z][a-zA-Z]*$/.test(tok) && !/\d/.test(tok)) return tok
    if (/^https?:/.test(tok) || /^\/\//.test(tok)) return tok
    if (tok.length < 24 && /^[a-z0-9]+(?:[-_.][a-z0-9]+)+$/.test(tok)) return tok // short kebab/snake/dotted identifiers
    return maskSecret(tok)
  })
}

/**
 * Build the snippet for a finding.
 * @param {string[]} lines file lines
 * @param {number} line 1-based
 * @param {string} match the matched text
 * @param {string} category rule category
 */
export function buildSnippet(lines, line, match, category) {
  const text = lines[line - 1] ?? ''
  const clean = (/** @type {string} */ s) => s.replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, '')
  if (category === 'secrets') {
    let masked = match && match.length > 0 ? text.replace(match, maskSecret(match)) : text
    masked = maskTokens(masked)
    return '> ' + truncate(clean(masked).trim(), 200)
  }
  // Three-line window with the matching line marked, so readers (and the
  // compact tool text) can tell the evidence line from its neighbours.
  const parts = []
  if (lines[line - 2] !== undefined) parts.push(truncate(clean(lines[line - 2]).trim(), 200))
  parts.push('> ' + truncate(clean(text).trim(), 200))
  if (lines[line] !== undefined) parts.push(truncate(clean(lines[line]).trim(), 200))
  return parts.join('\n')
}

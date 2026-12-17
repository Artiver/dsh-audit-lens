// 片段与文本遮蔽：漏洞记录里可能引用到凭据，写入存储与报告前统一遮蔽。
// 只保留可识别的前后缀，避免把完整密钥带进会话、存储或报告。
import { cleanText } from './findings.js'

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
  return String(line ?? '').replace(TOKEN_RE, (tok) => {
    if (KEYWORDS.has(tok)) return tok
    if (/^[a-z]+$/.test(tok)) return tok
    if (/^[a-z]+[A-Z][a-zA-Z]*$/.test(tok) && !/\d/.test(tok)) return tok
    if (/^https?:/.test(tok) || /^\/\//.test(tok)) return tok
    if (tok.length < 24 && /^[a-z0-9]+(?:[-_.][a-z0-9]+)+$/.test(tok)) return tok // short kebab/snake/dotted identifiers
    return maskSecret(tok)
  })
}

/**
 * 清理并遮蔽一段代码：去掉控制字符，再遮蔽疑似凭据。
 * @param {string} text
 */
export function sanitizeCode(text) {
  return maskTokens(cleanText(text))
}

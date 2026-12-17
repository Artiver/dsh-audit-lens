// 漏洞数据模型：严重度、置信度、类别与输入归一化。
// 分析由 LLM 完成；这里只定义“一条漏洞记录”必须携带的字段，
// 让每个发现都能在报告里呈现 片段代码 / 代码位置 / 漏洞原理 / 调用链。

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info']
export const SEV_LABEL = { critical: '严重', high: '高危', medium: '中危', low: '低危', info: '提示' }
export const SEVERITY_RANK = { critical: 5, high: 4, medium: 3, low: 2, info: 1 }
export const CONFIDENCE = ['high', 'medium', 'low']
export const CONF_LABEL = { high: '高', medium: '中', low: '低' }

const CATEGORY_ALIASES = {
  sqli: 'injection', 'sql-injection': 'injection', command: 'injection', 'command-injection': 'injection',
  rce: 'injection', template: 'injection', 'template-injection': 'injection',
  'cross-site-scripting': 'xss', 'broken-access-control': 'access-control', idor: 'access-control',
  'hardcoded-secret': 'secrets', secret: 'secrets', credential: 'secrets',
  'weak-crypto': 'crypto', 'insecure-random': 'crypto', tls: 'crypto',
  traversal: 'path', 'path-traversal': 'path', 'unsafe-deserialization': 'deserialization',
  misconfiguration: 'config', 'security-misconfiguration': 'config',
}

/** 归一化类别：小写 kebab-case，未知值保留但限制字符集。 */
export function normalizeCategory(value) {
  const raw = String(value ?? '').trim().toLowerCase()
  if (raw === '') return 'other'
  const slug = raw.replace(/[^a-z0-9-]+/g, '-').replace(/^-+|-+$/g, '')
  const alias = CATEGORY_ALIASES[slug]
  return alias ?? (slug || 'other')
}

/** 规则 ID 由类别派生：没有本地规则引擎，但要给 SARIF / 忽略文件一个稳定标识。 */
export function ruleIdFor(category) {
  return `llm-${normalizeCategory(category)}`
}

/** 严重度必须来自枚举；未知值默认中危，避免报告丢失发现。 */
export function normalizeSeverity(value) {
  const v = String(value ?? '').trim().toLowerCase()
  return SEVERITIES.includes(v) ? v : 'medium'
}

/** 置信度未知时按中置信度处理。 */
export function normalizeConfidence(value) {
  const v = String(value ?? '').trim().toLowerCase()
  return CONFIDENCE.includes(v) ? v : 'medium'
}

/** 去掉不可见控制字符，保留换行与制表符。 */
export function cleanText(value) {
  return String(value ?? '').replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, '')
}

/** 截断到字节预算以内，且不切断代理对。 */
export function clampText(value, maxBytes) {
  const text = cleanText(value)
  if (!Number.isFinite(maxBytes) || maxBytes <= 0) return text
  if (Buffer.byteLength(text, 'utf8') <= maxBytes) return text
  let out = ''
  let used = 0
  for (const ch of text) {
    const size = Buffer.byteLength(ch, 'utf8')
    if (used + size > maxBytes) break
    out += ch
    used += size
  }
  return out
}

/**
 * 归一化调用链：接受对象或字符串步骤，保证每一步至少有一个可读定位。
 * @param {unknown} raw
 * @param {{ maxSteps?: number, defaultFile?: string }} [options]
 * @returns {{ steps: Array<{ file?: string, line?: number, symbol?: string, code?: string }>, error?: string }}
 */
export function normalizeCallChain(raw, options = {}) {
  const maxSteps = Number.isFinite(options.maxSteps) ? Math.max(1, Math.floor(options.maxSteps)) : 20
  if (raw === undefined || raw === null) return { steps: [], error: '调用链不能为空：请给出从入口到危险点的步骤' }
  const list = Array.isArray(raw) ? raw : [raw]
  if (list.length === 0) return { steps: [], error: '调用链不能为空：请给出从入口到危险点的步骤' }
  if (list.length > maxSteps) return { steps: [], error: `调用链最多 ${maxSteps} 步` }
  const steps = []
  for (const [index, item] of list.entries()) {
    const where = `调用链第 ${index + 1} 步`
    if (typeof item === 'string') {
      const code = cleanText(item).trim()
      if (code === '') return { steps: [], error: `${where}不能为空` }
      steps.push({ file: options.defaultFile, code: clampText(code, 4000) })
      continue
    }
    if (typeof item !== 'object' || item === null) return { steps: [], error: `${where}必须是对象或字符串` }
    const rawStep = /** @type {any} */ (item)
    const file = typeof rawStep.file === 'string' && rawStep.file.trim() !== ''
      ? cleanText(rawStep.file).trim().replace(/\\/g, '/').replace(/^\.\//, '')
      : options.defaultFile
    const line = rawStep.line === undefined || rawStep.line === null ? undefined : Number(rawStep.line)
    if (line !== undefined && (!Number.isInteger(line) || line < 1)) return { steps: [], error: `${where}的 line 必须是大于 0 的整数` }
    const symbol = typeof rawStep.symbol === 'string' && rawStep.symbol.trim() !== '' ? cleanText(rawStep.symbol).trim().slice(0, 300) : undefined
    const code = typeof rawStep.code === 'string' && rawStep.code.trim() !== '' ? clampText(cleanText(rawStep.code).trim(), 4000) : undefined
    if (!file && !symbol && !code) return { steps: [], error: `${where}至少需要 file、symbol 或 code 之一` }
    steps.push({ ...(file ? { file } : {}), ...(line ? { line } : {}), ...(symbol ? { symbol } : {}), ...(code ? { code } : {}) })
  }
  return { steps }
}

/**
 * Tiny zod-compatible validators for storage-domain tables.
 *
 * `@deepseek-ai/dsh-storage-domain` only needs `valueSchema.parse(value)` and
 * `valueSchema.safeParse(value)`; a local implementation avoids a second `zod`
 * instance when the plugin is linked into a profile.
 *
 * @typedef {{ parse(value: unknown): unknown, safeParse(value: unknown): { success: true, data: unknown } | { success: false, error: Error }, _check(value: unknown, path: string): unknown }} Schema
 */

class ValidationError extends Error {
  /** @param {string} path @param {string} message */
  constructor(path, message) {
    super(`${path || 'value'}: ${message}`)
    this.name = 'ValidationError'
  }
}

const isPlainObject = (v) => typeof v === 'object' && v !== null && !Array.isArray(v)

/** @param {(value: unknown, path: string) => unknown} check @returns {Schema} */
function makeSchema(check) {
  return {
    _check: check,
    parse(value) {
      return check(value, '')
    },
    safeParse(value) {
      try {
        return { success: true, data: check(value, '') }
      } catch (error) {
        return { success: false, error: error instanceof Error ? error : new Error(String(error)) }
      }
    },
  }
}

/**
 * Object schema. Unknown keys are preserved so a record written by a newer
 * plugin version still loads in an older one.
 * @param {Record<string, Schema>} fields
 * @returns {Schema}
 */
export function object(fields) {
  return makeSchema((value, path) => {
    if (!isPlainObject(value)) throw new ValidationError(path, 'expected an object')
    const out = {}
    for (const [key, inner] of Object.entries(fields)) {
      const p = path ? `${path}.${key}` : key
      if (value[key] === undefined) {
        if (!inner.optional) throw new ValidationError(p, 'required')
        continue
      }
      out[key] = inner._check(value[key], p)
    }
    for (const [key, v] of Object.entries(value)) if (!(key in fields)) out[key] = v
    return out
  })
}

function presence(v, p, optional) {
  if (v === undefined) {
    if (optional) return false
    throw new ValidationError(p, 'required')
  }
  return true
}

/** @param {boolean} [optional] */
export function string(optional = false) {
  const s = makeSchema((v, p) => {
    if (!presence(v, p, optional)) return undefined
    if (typeof v !== 'string') throw new ValidationError(p, 'expected a string')
    return v
  })
  s.optional = optional
  return s
}

/** @param {boolean} [optional] */
export function number(optional = false) {
  const s = makeSchema((v, p) => {
    if (!presence(v, p, optional)) return undefined
    if (typeof v !== 'number' || !Number.isFinite(v)) throw new ValidationError(p, 'expected a finite number')
    return v
  })
  s.optional = optional
  return s
}

/** @param {boolean} [optional] */
export function boolean(optional = false) {
  const s = makeSchema((v, p) => {
    if (!presence(v, p, optional)) return undefined
    if (typeof v !== 'boolean') throw new ValidationError(p, 'expected a boolean')
    return v
  })
  s.optional = optional
  return s
}

/** @param {readonly unknown[]} values @param {boolean} [optional] */
export function enumeration(values, optional = false) {
  const s = makeSchema((v, p) => {
    if (!presence(v, p, optional)) return undefined
    if (!values.includes(v)) throw new ValidationError(p, `expected one of ${values.join(', ')}`)
    return v
  })
  s.optional = optional
  return s
}

/** @param {Schema} inner @param {boolean} [optional] */
export function array(inner, optional = false) {
  const s = makeSchema((v, p) => {
    if (!presence(v, p, optional)) return undefined
    if (!Array.isArray(v)) throw new ValidationError(p, 'expected an array')
    return v.map((item, i) => inner._check(item, `${p}[${i}]`))
  })
  s.optional = optional
  return s
}

/** Any JSON value; the writer validates upstream. @param {boolean} [optional] */
export function any(optional = false) {
  const s = makeSchema((v, p) => {
    if (!presence(v, p, optional)) return undefined
    return v
  })
  s.optional = optional
  return s
}

// External scanner adapter: Semgrep through a whitelisted binary.
// The executable path must be absolute and configured; arguments are an argv
// array (never a shell string), output and time are bounded, and the JSON
// output is schema-checked before it is normalized into findings.
import { execFile } from 'node:child_process'
import { promisify } from 'node:util'
import { realpath, stat } from 'node:fs/promises'
import { isAbsolute } from 'node:path'
import { fingerprintOf } from './fingerprint.js'
import { normalizePath } from './util.js'

const execFileAsync = promisify(execFile)
const MAX_OUTPUT_BYTES = 64 * 1024 * 1024
const MAX_TARGET_ARGS = 400

const SEV = { ERROR: 'high', WARNING: 'medium', INFO: 'low' }
const CONF = { HIGH: 'high', MEDIUM: 'medium', LOW: 'low' }

/** @param {any} config */
export function semgrepConfigured(config) {
  const ext = config.external ?? {}
  return ext.backend === 'semgrep' && typeof ext.segrepPath === 'string' && ext.segrepPath.trim() !== ''
}

/** @param {any} config */
export async function verifyBinary(config) {
  const raw = (config.external?.semgrepPath ?? '').trim()
  if (!isAbsolute(raw)) throw new Error('external.segrepPath must be an absolute path')
  const info = await stat(raw).catch(() => undefined)
  if (!info?.isFile()) throw new Error(`semgrep binary not found at ${raw}`)
  await realpath(raw)
  return raw
}

/**
 * Run Semgrep and normalize its JSON into findings.
 * @param {{ ctx?: any, config: any, cwd: string, files: string[], scope: string, path?: string, signal: AbortSignal }} input
 * @returns {Promise<{ backend: 'semgrep', findings: any[], error?: string, raw: number }>}
 */
export async function runSemgrep({ ctx, config, cwd, files, scope, path, signal }) {
  let binary
  try {
    binary = await verifyBinary(config)
  } catch (error) {
    return { backend: 'semgrep', findings: [], raw: 0, error: error instanceof Error ? error.message : String(error) }
  }
  const ext = config.external ?? {}
  const args = ['--json', '--quiet', '--metrics=off', '--disable-version-check', '--timeout', String(Math.max(1, Math.floor((ext.timeoutMs ?? 120000) / 4000))), '--timeout-threshold', '3', '--max-target-bytes', '1000000']
  const rules = typeof ext.segrepConfig === 'string' && ext.segrepConfig.trim() !== '' ? ext.segrepConfig.trim() : 'auto'
  args.push('--config', rules)
  // Targets: a single directory where possible, otherwise an explicit file list.
  if (scope === 'workspace' || scope === 'dir') {
    args.push(scope === 'dir' && path ? path : '.')
  } else if (files.length <= MAX_TARGET_ARGS) {
    args.push(...files)
  } else {
    args.push('.')
  }
  const timeoutMs = ext.timeoutMs ?? 120000
  const timer = AbortSignal.timeout(timeoutMs)
  const combined = signal ? AbortSignal.any([signal, timer]) : timer
  let stdout
  let stderr
  try {
    if (ctx?.subprocess && typeof ctx.subprocess.spawn === 'function') {
      stdout = await spawnCollect(ctx, { binary, args, cwd, signal: combined })
    } else {
      const result = await execFileAsync(binary, args, { cwd, maxBuffer: MAX_OUTPUT_BYTES, signal: combined, windowsHide: true, encoding: 'utf8' })
      stdout = result.stdout
      stderr = result.stderr
    }
  } catch (error) {
    if (signal?.aborted) return { backend: 'semgrep', findings: [], raw: 0, error: 'cancelled' }
    if (timer.aborted) return { backend: 'semgrep', findings: [], raw: 0, error: `semgrep timed out after ${timeoutMs}ms` }
    const code = error?.code
    if (code !== 1 && typeof code === 'number') {
      return { backend: 'semgrep', findings: [], raw: 0, error: `semgrep exited with code ${code}: ${String(error?.stderr ?? stderr ?? error?.message ?? '').slice(0, 400)}` }
    }
    stdout = error?.stdout ?? ''
    if (typeof stdout !== 'string' || stdout.trim() === '') {
      return { backend: 'semgrep', findings: [], raw: 0, error: `semgrep produced no output: ${String(error?.stderr ?? error?.message ?? '').slice(0, 400)}` }
    }
  }
  return normalizeSemgrep(stdout, cwd)
}

async function spawnCollect(ctx, { binary, args, cwd, signal }) {
  return new Promise((resolve, reject) => {
    const handle = ctx.subprocess.spawn({
      argv: [binary, ...args],
      cwd,
      stdio: { stdin: 'ignore', stdout: { maxBytes: MAX_OUTPUT_BYTES }, stderr: { maxBytes: 64 * 1024 } },
      graceMs: 2000,
      signal,
    })
    const chunks = []
    if (handle.stdout) {
      handle.stdout.on('data', chunk => { if (chunk) chunks.push(chunk) })
      handle.stdout.on('error', () => {})
    }
    const finish = handle.done.then(async (outcome) => {
      let text = ''
      if (handle.collected?.stdout) {
        const read = handle.collected.stdout.readFrom(0)
        text = read.text
      } else text = Buffer.concat(chunks.map(c => (typeof c === 'string' ? Buffer.from(c) : c))).toString('utf8')
      if (outcome.exitCode !== null && outcome.exitCode > 1) {
        const errText = handle.collected?.stderr ? handle.collected.stderr.readFrom(0).text : ''
        const error = new Error(`semgrep exited with code ${outcome.exitCode}: ${errText.slice(0, 400)}`)
        error.exitCode = outcome.exitCode
        reject(error)
        return
      }
      resolve(text)
    }, reject)
    signal?.addEventListener('abort', () => { try { handle.terminate() } catch { /* already gone */ } }, { once: true })
    return finish
  })
}

/** Validate the Semgrep JSON shape and convert results to findings. */
export function normalizeSemgrep(text, cwd) {
  let parsed
  try { parsed = JSON.parse(text) } catch (error) {
    return { backend: 'semgrep', findings: [], raw: 0, error: `semgrep output is not valid JSON: ${error instanceof Error ? error.message : String(error)}` }
  }
  if (!parsed || typeof parsed !== 'object' || !Array.isArray(parsed.results)) {
    return { backend: 'semgrep', findings: [], raw: 0, error: 'semgrep output lacks a results array (schema check failed)' }
  }
  const findings = []
  const now = Date.now()
  const rootPrefix = normalizePath(cwd).replace(/\/$/, '') + '/'
  for (const r of parsed.results) {
    if (!r || typeof r.check_id !== 'string' || typeof r.path !== 'string' || !r.start || typeof r.start.line !== 'number') continue
    const rel = normalizePath(r.path)
    const file = rel.startsWith(rootPrefix) ? rel.slice(rootPrefix.length) : rel
    const meta = r.extra?.metadata ?? {}
    const severity = SEV[String(r.extra?.severity ?? '').toUpperCase()] ?? 'medium'
    const confidence = CONF[String(meta.confidence ?? '').toUpperCase()] ?? 'medium'
    const ruleId = `semgrep:${r.check_id.replace(/[^A-Za-z0-9._-]/g, '-').slice(0, 120)}`
    const snippet = String(r.extra?.lines ?? '').split('\n').slice(0, 3).join('\n').slice(0, 400)
    const cwe = (Array.isArray(meta.cwe) ? meta.cwe : meta.cwe ? [meta.cwe] : []).map(String).filter(c => /^CWE-\d+$/.test(c))
    findings.push({
      fingerprint: fingerprintOf(file, ruleId, [snippet]),
      ruleId,
      severity,
      confidence,
      category: 'external',
      file,
      line: r.start.line,
      column: typeof r.start.col === 'number' ? r.start.col : undefined,
      snippet,
      message: String(r.extra?.message ?? r.check_id).slice(0, 300),
      remediation: typeof r.extra?.fix === 'string' ? String(r.extra.fix).slice(0, 500) : undefined,
      cwe,
      tags: ['semgrep', ...(Array.isArray(meta.owasp) ? meta.owasp.map(String) : [])],
      status: 'open',
      createdAt: now,
      updatedAt: now,
      scanIds: [],
    })
  }
  const scanErrors = Array.isArray(parsed.errors) ? parsed.errors : []
  const error = scanErrors.length > 0 ? `${scanErrors.length} semgrep error(s): ${scanErrors.slice(0, 2).map(e => String(e?.message ?? e?.type ?? e)).join('; ').slice(0, 300)}` : undefined
  return { backend: 'semgrep', findings, raw: parsed.results.length, error }
}

// Skills: the built-in playbook, contextual skill suggestions (L2) and the
// project-level skill provider for trusted repositories (L3).
import { readdir, readFile, realpath, stat } from 'node:fs/promises'
import { join, relative, sep } from 'node:path'

export const PLAYBOOK_NAME = 'audit-lens-playbook'
export const PROJECT_PROVIDER = 'audit-lens-project'
const MAX_SKILL_FILES = 50
const MAX_SKILL_BYTES = 64 * 1024
const MAX_DEPTH = 4

const LANG_KEYWORDS = {
  javascript: ['javascript', 'js', 'node', 'typescript', 'frontend', 'react', 'vue', 'express'],
  typescript: ['typescript', 'node', 'react', 'vue', 'next', 'frontend'],
  python: ['python', 'django', 'flask', 'fastapi'],
  go: ['go', 'golang'],
  java: ['java', 'spring', 'kotlin', 'android'],
  kotlin: ['kotlin', 'java', 'spring', 'android'],
  ruby: ['ruby', 'rails'],
  php: ['php', 'laravel', 'symfony', 'wordpress'],
  csharp: ['csharp', '.net', 'dotnet', 'asp.net'],
  shell: ['shell', 'bash', 'sh'],
  dockerfile: ['docker', 'container'],
  github_actions: ['github', 'actions', 'ci', 'workflow'],
  gitlab_ci: ['gitlab', 'ci'],
  kubernetes: ['kubernetes', 'k8s', 'helm'],
  terraform: ['terraform', 'iac', 'infrastructure'],
}

/** Register the built-in methodology skill. @returns {() => void} */
export function registerPlaybook(skills, content) {
  return skills.register({
    name: PLAYBOOK_NAME,
    description: 'Code audit playbook for AuditLens: choose a scan scope, read the evidence behind each finding before judging it, separate true positives from false positives, record triage with audit_triage, split large reviews across subagents and produce Markdown/SARIF/HTML reports.',
    whenToUse: 'The user asks to audit, review or secure code, or any audit_* tool has produced findings that need review, triage or a report.',
    source: 'custom',
    provider: 'audit-lens',
    invocation: { modelInvocable: true, userInvocable: true },
    content,
  })
}

/**
 * Suggest relevant skills after a scan.
 * @param {{ skills: any, cwd: string, agent?: object, signal?: AbortSignal, languages: string[], frameworks: string[], categories: string[], config: any }} input
 * @returns {Promise<Array<{ name: string, reason: string, source: string }>>}
 */
export async function suggestSkills({ skills, cwd, agent, signal, languages, frameworks, categories, config }) {
  const cfg = config.skills ?? {}
  if (cfg.suggest === false || !skills || cfg.maxHints <= 0) return []
  let list
  try {
    list = await skills.list({ cwd, scope: agent, signal })
  } catch {
    return []
  }
  const exclude = new Set([...(cfg.exclude ?? []), PLAYBOOK_NAME])
  const include = cfg.include ?? []
  const keywords = new Map()
  for (const lang of languages) for (const k of LANG_KEYWORDS[lang] ?? [lang]) keywords.set(k.toLowerCase(), `language:${lang}`)
  for (const fw of frameworks) keywords.set(fw.toLowerCase(), `framework:${fw}`)
  for (const c of categories) keywords.set(c.toLowerCase(), `category:${c}`)
  const scored = []
  for (const skill of list) {
    if (exclude.has(skill.name)) continue
    if (include.length > 0 && !include.includes(skill.name)) continue
    if (!skill.invocation?.modelInvocable) continue
    const name = skill.name.toLowerCase()
    const desc = `${skill.description ?? ''} ${skill.whenToUse ?? ''}`.toLowerCase()
    let best
    let score = 0
    for (const [kw, reason] of keywords) {
      const s = name.includes(kw) ? 3 : desc.includes(kw) ? 1 : 0
      if (s > score) { score = s; best = reason }
    }
    const bound = (cfg.bindings ?? {})
    for (const [category, names] of Object.entries(bound)) {
      if (categories.includes(category) && (Array.isArray(names) ? names : [names]).includes(skill.name) && score < 3) { score = 3; best = `binding:${category}` }
    }
    if (score > 0) scored.push({ name: skill.name, reason: best, source: skill.source, score })
  }
  scored.sort((a, b) => b.score - a.score || a.name.localeCompare(b.name))
  return scored.slice(0, cfg.maxHints ?? 8).map(({ name, reason, source }) => ({ name, reason: `${reason} (${source})`, source }))
}

/**
 * Register the project-level skill provider (L3). Only trusted roots expose
 * skills; every other repository answers with an empty list.
 */
export function registerProjectSkills(skills, config) {
  const cfg = config.skills ?? {}
  if (cfg.allowProjectSkills !== true || !skills || typeof skills.registerProvider !== 'function') return () => {}
  const trusted = new Set(cfg.trustedRoots ?? [])
  return skills.registerProvider(() => ({
    name: PROJECT_PROVIDER,
    async list(options) {
      const cwd = options.cwd
      if (!cwd || !trusted.has(cwd)) return { candidates: [], complete: true }
      const root = join(cwd, cfg.projectSkillsDir ?? '.audit-lens/skills')
      const files = await walkSkillFiles(root, options.signal)
      const candidates = []
      for (const [rank, file] of files.entries()) {
        const meta = await readSkillMeta(file)
        if (!meta) continue
        candidates.push({
          name: meta.name,
          description: meta.description,
          whenToUse: meta.whenToUse,
          invocation: { modelInvocable: true, userInvocable: true },
          source: 'project-audit-lens',
          provider: PROJECT_PROVIDER,
          rank,
          locator: file,
          path: relative(cwd, file).split(sep).join('/'),
        })
      }
      return { candidates, complete: true }
    },
    async get(candidate) {
      try {
        const text = await readFile(candidate.locator, 'utf8')
        if (Buffer.byteLength(text) > MAX_SKILL_BYTES) return undefined
        return { ...candidate, content: stripFrontMatter(text) }
      } catch {
        return undefined
      }
    },
  }))
}

/** Walk SKILL.md files under root with depth, count, size and symlink limits. */
export async function walkSkillFiles(root, signal) {
  const out = []
  let realRoot
  try {
    realRoot = await realpath(root)
    const info = await stat(realRoot)
    if (!info.isDirectory()) return out
  } catch {
    return out
  }
  const stack = [{ dir: realRoot, depth: 0 }]
  while (stack.length > 0 && out.length < MAX_SKILL_FILES) {
    if (signal?.aborted) break
    const { dir, depth } = stack.pop()
    let entries
    try { entries = await readdir(dir, { withFileTypes: true }) } catch { continue }
    for (const entry of entries) {
      if (out.length >= MAX_SKILL_FILES) break
      const full = join(dir, entry.name)
      if (entry.isSymbolicLink()) continue
      if (entry.isDirectory()) {
        if (depth < MAX_DEPTH && !entry.name.startsWith('.')) stack.push({ dir: full, depth: depth + 1 })
        continue
      }
      if (!entry.isFile() || entry.name !== 'SKILL.md') continue
      try {
        const real = await realpath(full)
        if (real !== realRoot && !real.startsWith(realRoot + sep)) continue
        const info = await stat(real)
        if (info.size > MAX_SKILL_BYTES) continue
        out.push(real)
      } catch { /* unreadable: skip */ }
    }
  }
  out.sort()
  return out
}

/** Parse front matter (name / description / whenToUse) without loading the body. */
export async function readSkillMeta(file) {
  let text
  try { text = await readFile(file, 'utf8') } catch { return undefined }
  const meta = {}
  const fm = /^---\r?\n([\s\S]*?)\r?\n---\r?\n?/.exec(text)
  if (fm) {
    for (const line of fm[1].split(/\r?\n/)) {
      const m = /^([A-Za-z][\w-]*):\s*(.+)$/.exec(line.trim())
      if (!m) continue
      const key = m[1].toLowerCase()
      if (key === 'name' || key === 'description' || key === 'whentouse') meta[key] = m[2].trim().replace(/^["']|["']$/g, '')
    }
  }
  const dirName = file.split(/[\\/]/).slice(-2, -1)[0] ?? 'skill'
  const name = (meta.name ?? dirName).toLowerCase().replace(/[^a-z0-9-]/g, '-').replace(/^-+|-+$/g, '')
  if (!/^[a-z0-9][a-z0-9-]{1,79}$/.test(name)) return undefined
  const body = stripFrontMatter(text)
  const heading = /^#\s+(.+)$/m.exec(body)
  const firstPara = body.split(/\r?\n\s*\r?\n/).map(s => s.trim()).find(s => s && !s.startsWith('#'))
  return {
    name,
    description: meta.description ?? (heading?.[1] ?? firstPara ?? `Project audit skill ${name}`).slice(0, 500),
    whenToUse: meta.whenToUse,
  }
}

export function stripFrontMatter(text) {
  return text.replace(/^---\r?\n[\s\S]*?\r?\n---\r?\n?/, '')
}

/** @returns {Promise<string>} */
export async function readPlaybook(url) {
  return readFile(url, 'utf8')
}


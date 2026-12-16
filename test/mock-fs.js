// A minimal ctx.fs implementation over node:fs for tests and fixtures.
import { lstat, readdir, readFile, stat, writeFile, mkdir, realpath } from 'node:fs/promises'
import { isAbsolute, join, relative, resolve, sep } from 'node:path'

export function mockFs() {
  const target = (abs) => ({ targetKey: abs, displayPath: abs })
  return {
    async resolve(path, opts) {
      if (path && typeof path === 'object' && 'targetKey' in path) return path
      const cwd = opts?.cwd ?? process.cwd()
      const abs = isAbsolute(String(path)) ? resolve(String(path)) : resolve(cwd, String(path))
      return target(abs)
    },
    processPath(t) { return t.targetKey },
    async fileUrl(t) { return new URL('file://' + t.targetKey).href },
    contains(parent, child) {
      const rel = relative(parent.targetKey, child.targetKey)
      return rel === '' || (!rel.startsWith('..') && !isAbsolute(rel))
    },
    async stat(t) {
      try { const s = await stat(t.targetKey); return { version: String(s.mtimeMs), type: s.isDirectory() ? 'directory' : s.isFile() ? 'file' : 'other', size: s.size } } catch { return undefined }
    },
    async lstat(path, opts) {
      try { const s = await lstat(String(path)); return { version: String(s.mtimeMs), type: s.isSymbolicLink() ? 'symlink' : s.isDirectory() ? 'directory' : s.isFile() ? 'file' : 'other', size: s.size } } catch { return undefined }
    },
    async readText(t) { return readFile(t.targetKey, 'utf8') },
    async listDir(t) {
      const names = await readdir(t.targetKey)
      const out = []
      for (const name of names) {
        const abs = join(t.targetKey, name)
        const s = await lstat(abs)
        out.push({ name, type: s.isSymbolicLink() ? 'other' : s.isDirectory() ? 'directory' : s.isFile() ? 'file' : 'other', target: target(abs), version: String(s.mtimeMs), size: s.isFile() ? s.size : undefined })
      }
      return out
    },
    async writeText(t, content) {
      await mkdir(resolve(t.targetKey, '..'), { recursive: true })
      await writeFile(t.targetKey, content, 'utf8')
      return { operation: 'update', version: '1', before: null, after: content }
    },
    async realpath(p) { return realpath(p) },
  }
}

export { sep }

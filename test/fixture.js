// 共享夹具：一个临时工作区，包含刻意植入的漏洞、假凭据与内联抑制指令。
import { mkdir, rm, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { tmpdir } from 'node:os'

export async function makeFixture() {
  const dir = join(tmpdir(), `audit-lens-test-${process.pid}-${Date.now()}`)
  const files = {
    'src/app.js': [
      "import { exec } from 'child_process'",
      'export function find(id) {',
      '  return db.query("SELECT * FROM users WHERE id = " + id)',
      '}',
      'export function run(branch) {',
      '  return exec(`git log --format=%H ${branch}`)',
      '}',
      '',
    ].join('\n'),
    'src/secret.py': 'AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\nimport yaml\ndef load(s):\n    return yaml.load(s)\n',
    'src/safe.py': 'import yaml\ndef load(s):\n    return yaml.safe_load(s)\n',
    'src/masked.js': '// audit-lens-disable-next-line llm-injection\nconst out = exec("ls " + dir)\nconst password = process.env.PASSWORD\n',
    'src/legacy.php': '<?php\necho $_GET["name"];\n$q = "SELECT * FROM t WHERE id = " . $_GET["id"];\nmysqli_query($conn, $q);\n',
    'README.md': '# Fixture\nNothing dangerous here, just docs mentioning exec() and yaml.load in prose.\n',
  }
  for (const [rel, content] of Object.entries(files)) {
    await mkdir(join(dir, rel, '..'), { recursive: true })
    await writeFile(join(dir, rel), content)
  }
  return { dir, cleanup: () => rm(dir, { recursive: true, force: true }) }
}

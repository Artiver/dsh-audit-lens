// Shared fixture builder: a throwaway workspace with known vulnerabilities.
import { mkdir, rm, symlink, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { tmpdir } from 'node:os'

export async function makeFixture() {
  const dir = join(tmpdir(), `audit-lens-test-${process.pid}-${Date.now()}`)
  const files = {
    'src/db.js': "import { exec } from 'child_process'\nexport function run(branch) {\n  return exec(`git log --format=%H ${branch}`)\n}\n",
    'src/user.ts': 'export async function find(id) {\n  return db.query("SELECT * FROM users WHERE id = " + id)\n}\n',
    'src/secret.py': 'AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\nimport yaml\ndef load(s):\n    return yaml.load(s)\n',
    'src/safe.py': 'import yaml\ndef load(s):\n    return yaml.safe_load(s)\n',
    'src/legacy.php': '<?php\necho $_GET["name"];\n$q = "SELECT * FROM t WHERE id = " . $_GET["id"];\nmysqli_query($conn, $q);\n',
    'Dockerfile': 'FROM ubuntu\nRUN apt-get update && apt-get install -y curl\nCMD ["node", "server.js"]\n',
    '.github/workflows/ci.yml': 'on: pull_request_target\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n',
    'k8s/deploy.yaml': 'apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n      containers:\n        - name: app\n          image: nginx:1.25\n          securityContext:\n            privileged: true\n',
    'node_modules/dep/index.js': 'const { exec } = require("child_process"); exec(`ls ${dir}`)\n',
    'dist/bundle.min.js': 'eval(x+y); document.write(location.hash)',
    'big.bin': 'x'.repeat(2 * 1024 * 1024),
    'image.png': Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x00, 0x00, 0x01, 0x02]).toString('latin1'),
    'README.md': '# Fixture\nNothing dangerous here, just docs mentioning exec() and yaml.load in prose.\n',
    'src/masked.js': '// audit-lens-disable-next-line js-cmd-injection-exec\nconst out = exec("ls " + dir)\nconst password = process.env.PASSWORD\n',
    'tests/fixtures/creds.py': '# audit-lens-disable-file\nTOKEN = "ghp_abcdefghijklmnopqrstuvwxyz0123456789"\n',
  }
  for (const [rel, content] of Object.entries(files)) {
    await mkdir(join(dir, rel, '..'), { recursive: true })
    await writeFile(join(dir, rel), content)
  }
  await mkdir(join(dir, 'outside'), { recursive: true })
  await writeFile(join(dir, 'outside', 'leak.js'), 'const k = "AKIAIOSFODNN7EXAMPLE"\n')
  await symlink(join(dir, 'outside'), join(dir, 'src', 'link-to-outside'))
  return { dir, cleanup: () => rm(dir, { recursive: true, force: true }) }
}

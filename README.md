# AuditLens (审计透镜) — `dsh-audit-lens`

Static code audit for DeepSeek Harness `0.3.0-rc.1`: a rule engine that scans the workspace (or a file, a directory, this session's changes, or the lines a git diff adds), live progress with cancel, triage that survives restarts, audit skill suggestions and Markdown / SARIF 2.1.0 / HTML reports — all in a dedicated **AuditLens** tab, outside the conversation.

**Scanner for breadth, model for depth, plugin for orchestration.**

## Install

```
Plugins → Add plugin → /mnt/c/Users/Admin/Documents/Github/dsh-audit-lens
```

or ask the agent to run `plugin_manager` `install_bundle` with that directory.

## Use

| Entry point | What it does |
|---|---|
| "审计一下这个仓库" | The model loads the `audit-lens-playbook` skill, runs `audit_scan`, reads the evidence and records `audit_triage` decisions |
| `/audit [path\|--changed\|--diff base]` | Scan and echo a summary |
| `/audit-changed`, `/audit-report [md\|sarif\|html]`, `/audit-status` | Session changes, export, progress |
| `/audit-mode readonly` / `off` | Block write/edit/apply_patch/shell tools for this session |
| `/audit-trust-skills on\|off` | Trust (or stop trusting) `.audit-lens/skills` in this repository |
| AuditLens tab (sidebar row · session-header shield) | Run the audit by scope, live progress with cancel, findings filtered by severity and status, triage, report export |
| Settings → AuditLens | Rule packs, thresholds, concurrency, external scanner, audit skills |

Tools: `audit_scan`, `audit_findings`, `audit_triage`, `audit_report`, `audit_rules`.

The tab is the whole workbench. A scan started from it posts to `/audit-lens/api/run`
and never appends a command or tool row to the conversation; Tool calls made by
the model stay a one-glance summary card that links into the tab.

## Layout

```
index.js, client.js      Host and Client halves (client: the AuditLens tab, tool cards, header action, settings)
src/rules/*.js           Rule packs: secrets, injection, deserialization, web, crypto, path, config (+ optional supply-chain)
src/scan.js              Enumerate → read → match → fingerprint → dedupe → suppress
src/service.js           The single implementation behind tools, commands and HTTP routes
src/http.js              /audit-lens/api/* + SSE (owner-only)
src/progress.js          Throttled progress bus with monotonic seq and Last-Event-ID replay
src/store.js             storage domain `audit_lens` with a JSON fallback under .audit-lens/db
skills/playbook.md       The audit methodology (registered as a skill)
test/                    node:test suites: rules, units, end-to-end service
```

Custom rules: `.audit-lens/rules/*.yml` (`id`, `severity`, `confidence`, `category`, `languages`, `pattern`, `context`/`notContext`, `also`/`notAlso`, `message`, `remediation`). Suppression: `.audit-lens/ignore.yml` and `// audit-lens-disable-next-line <rule>` comments.

Run the tests with `node --test test/`.

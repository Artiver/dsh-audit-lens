// Client half of AuditLens: the AuditLens tab (a keyed `main` panel plus its
// sidebar row), compact tool cards, a header shortcut and a settings page.
// Pure React via the browser module table; theme tokens only.
window.__ModuleLoader__.load({
  id: 'dsh-audit-lens',
  factory(require) {
    const React = require('react')
    const { createElement: h, useState, useEffect, useRef, useCallback } = React
    const NS = 'audit-lens'
    const API = '/audit-lens/api'
    const SEVS = ['critical', 'high', 'medium', 'low', 'info']
    const PAGE_SIZE = 100
    // The sidebar row id and the keyed `main` panel it selects share one id.
    const PANEL_ID = 'audit-lens'

    const DICTS = {
      en: {
        'app.name': 'AuditLens',
        'scan.running': 'Audit running',
        'scan.phase.enumerating': 'Enumerating files',
        'scan.phase.matching': 'Scanning rules',
        'scan.phase.external': 'External scanner',
        'scan.phase.dedupe': 'De-duplicating',
        'scan.phase.reporting': 'Finalizing',
        'scan.phase.done': 'Done',
        'scan.files': '{done} / {total} files',
        'scan.found': '{n} files found',
        'scan.eta': '~{s}s left',
        'scan.estimating': 'estimating',
        'scan.cancel': 'Cancel',
        'scan.cancelling': 'Cancelling…',
        'scan.completed': 'Audit complete',
        'scan.partial': 'Complete with notes',
        'scan.failed': 'Audit failed',
        'scan.cancelled': 'Audit cancelled',
        'scan.duration': '{s}s',
        'scan.findings': '{n} findings',
        'scan.noFindings': 'No findings at the current severity floor',
        'scan.open': 'Open',
        'sev.critical': 'Critical', 'sev.high': 'High', 'sev.medium': 'Medium', 'sev.low': 'Low', 'sev.info': 'Info',
        'card.viewAll': 'View all {n}',
        'card.showLess': 'Show less',
        'card.suggestedSkills': 'Suggested skills',
        'card.locate': 'Open file',
        'card.noMeta': 'Audit result details are not available for this replayed call.',
        'triage.label': 'Mark as',
        'triage.confirmed': 'Confirm',
        'triage.false_positive': 'False positive',
        'triage.accepted': 'Accept risk',
        'triage.open': 'Reopen',
        'triage.notePlaceholder': 'Why is this a false positive? (mitigation)',
        'triage.expiryPlaceholder': 'Expiry date (YYYY-MM-DD)',
        'triage.noteRequired': 'A false positive needs a note of at least 8 characters naming the mitigation.',
        'triage.expiryRequired': 'Accepting risk needs a future expiry date.',
        'triage.submit': 'Save',
        'triage.cancel': 'Cancel',
        'triage.error': 'Could not save: {message}',
        'status.confirmed': 'confirmed', 'status.false_positive': 'false positive', 'status.accepted': 'accepted risk', 'status.fixed': 'fixed', 'status.open': 'open',
        'dock.active': '{phase} · {pct}',
        'dock.last': 'Audit {time} · {files} files · {critical} critical / {high} high',
        'dock.review': 'Review {done}/{total}',
        'dock.view': 'View findings',
        'dock.hide': 'Hide findings',
        'dock.readonly': 'Read-only mode',
        'dock.loading': 'Loading audit status…',
        'dock.degraded': 'Audit data is stored in .audit-lens/db (storage domain unavailable)',
        'header.run': 'Run audit',
        'header.tooltip': 'Scan the workspace for security findings',
        'header.running': 'Audit running',
        'header.open': 'AuditLens',
        'panel.subtitle': 'Static audit of the current workspace: rule packs, live progress, triage and reports.',
        'panel.run': 'Run audit',
        'panel.starting': 'Starting…',
        'panel.scope': 'Scope',
        'panel.scope.workspace': 'Whole workspace',
        'panel.scope.changed': 'Session changes',
        'panel.filter.severity': 'Severity',
        'panel.filter.status': 'Status',
        'panel.filter.all': 'All',
        'panel.loading': 'Loading findings…',
        'panel.empty': 'No audit has run in this workspace yet. Run one to scan it.',
        'panel.noSession': 'Open a session to audit its workspace.',
        'panel.report': 'Export Markdown',
        'panel.open': 'Open AuditLens',
        'panel.refresh': 'Refresh',
        'panel.filteredEmpty': 'No findings match these filters.',
        'panel.runError': 'Could not start the audit: {message}',
        'panel.reportError': 'Report failed: {message}',
        'panel.allReviewed': 'All reviewed',
        'panel.range': '{from}–{to} of {total}',
        'panel.prev': 'Previous page',
        'card.openPanel': 'Open AuditLens',
        'report.title': 'Audit report',
        'report.written': '{format} report · {bytes}',
        'report.open': 'Open report',
        'report.inline': 'Workspace not writable; report returned inline',
        'settings.title': 'AuditLens',
        'settings.description': 'Static code audit: rule packs, thresholds, external scanner and audit skills.',
        'settings.rulesets': 'Rule packs',
        'settings.rulesetsHint': 'Packs applied to every scan. Changes reload the plugin.',
        'settings.floor': 'Lowest severity shown',
        'settings.autoScan': 'Scan after edits',
        'settings.autoScanHint': 'Debounced scan of files the agent writes; new high-severity findings are surfaced to the model.',
        'settings.concurrency': 'Concurrency (1–32)',
        'settings.reportDir': 'Report directory',
        'settings.external': 'External scanner',
        'settings.external.none': 'None', 'settings.external.semgrep': 'Semgrep',
        'settings.semgrepPath': 'Semgrep binary (absolute path)',
        'settings.semgrepConfig': 'Semgrep config (auto, p/… or path)',
        'settings.skills': 'Suggest audit skills',
        'settings.skillsHint': 'Recommend installed skills that match the languages and finding categories after a scan.',
        'settings.projectSkills': 'Project skills from trusted repositories',
        'settings.projectSkillsHint': 'Allow .audit-lens/skills in repositories trusted with /audit-trust-skills.',
        'settings.save': 'Save',
        'settings.saving': 'Saving…',
        'settings.saved': 'Saved. AuditLens reloaded with the new configuration.',
        'settings.error': 'Could not save: {message}',
        'settings.busy': 'Cancel the running scan before changing settings.',
        'settings.rulesLoaded': '{n} rules loaded · {packs}',
        'settings.ruleErrors': 'Rule errors',
        'common.on': 'On', 'common.off': 'Off',
        'common.close': 'Close',
        'scan.cancelFailed': 'Could not cancel; the scan may have finished.',
        'dock.error': 'Audit status unavailable: {message}',
        'dock.degradedShort': 'Local store',
        'card.showing': '{shown} of {total} shown',
        'card.more': 'More details',
        'card.nextPage': 'Next page',
        'report.generating': 'Writing report…',
        'settings.loading': 'Loading settings…',
        'punct.colon': ': ', 'punct.dot': ' · ',
        'pack.secrets': 'Secrets', 'pack.injection': 'Injection', 'pack.deserialization': 'Deserialization', 'pack.web': 'Web', 'pack.crypto': 'Crypto', 'pack.path': 'Path', 'pack.config': 'Config', 'pack.supply-chain': 'Supply chain',
      },
      zh: {
        'app.name': '审计透镜',
        'scan.running': '审计进行中',
        'scan.phase.enumerating': '枚举文件',
        'scan.phase.matching': '规则扫描',
        'scan.phase.external': '外部扫描器',
        'scan.phase.dedupe': '去重',
        'scan.phase.reporting': '整理结果',
        'scan.phase.done': '完成',
        'scan.files': '{done} / {total} 文件',
        'scan.found': '已发现 {n} 个文件',
        'scan.eta': '预计 {s}s',
        'scan.estimating': '估算中',
        'scan.cancel': '取消',
        'scan.cancelling': '取消中…',
        'scan.completed': '审计完成',
        'scan.partial': '完成（有提示）',
        'scan.failed': '审计失败',
        'scan.cancelled': '审计已取消',
        'scan.duration': '{s}',
        'scan.findings': '{n} 条发现',
        'scan.noFindings': '当前严重度阈值下没有发现',
        'scan.open': '打开',
        'sev.critical': '严重', 'sev.high': '高危', 'sev.medium': '中危', 'sev.low': '低危', 'sev.info': '提示',
        'card.viewAll': '查看全部 {n} 条',
        'card.showLess': '收起',
        'card.suggestedSkills': '建议技能',
        'card.locate': '定位到文件',
        'card.noMeta': '此回放调用没有可用的审计结果详情。',
        'triage.label': '标记为',
        'triage.confirmed': '确认',
        'triage.false_positive': '误报',
        'triage.accepted': '接受风险',
        'triage.open': '重新打开',
        'triage.notePlaceholder': '为什么是误报？（缓解措施）',
        'triage.expiryPlaceholder': '到期日期（YYYY-MM-DD）',
        'triage.noteRequired': '标记为误报需要至少 8 个字符的说明，指出缓解措施。',
        'triage.expiryRequired': '接受风险需要填写一个未来的到期日期。',
        'triage.submit': '保存',
        'triage.cancel': '取消',
        'triage.error': '保存失败：{message}',
        'status.confirmed': '已确认', 'status.false_positive': '误报', 'status.accepted': '接受风险', 'status.fixed': '已修复', 'status.open': '待处理',
        'dock.active': '{phase} · {pct}',
        'dock.last': '审计 {time} · {files} 个文件 · 严重 {critical} / 高危 {high}',
        'dock.review': '复核 {done}/{total}',
        'dock.view': '查看发现',
        'dock.hide': '收起发现',
        'dock.readonly': '只读模式',
        'dock.loading': '正在加载审计状态…',
        'dock.degraded': '审计数据保存在 .audit-lens/db（存储域不可用）',
        'header.run': '运行审计',
        'header.tooltip': '扫描工作区中的安全风险',
        'header.running': '审计进行中',
        'header.open': '审计透镜',
        'panel.subtitle': '当前工作区的静态审计：规则包、实时进度、复核与报告。',
        'panel.run': '运行审计',
        'panel.starting': '准备中…',
        'panel.scope': '范围',
        'panel.scope.workspace': '整个工作区',
        'panel.scope.changed': '本会话改动',
        'panel.filter.severity': '严重度',
        'panel.filter.status': '状态',
        'panel.filter.all': '全部',
        'panel.loading': '正在加载发现…',
        'panel.empty': '这个工作区还没有审计记录，运行一次开始扫描。',
        'panel.noSession': '先打开一个会话，再审计它的工作区。',
        'panel.report': '导出 Markdown',
        'panel.open': '打开审计透镜',
        'panel.refresh': '刷新',
        'panel.filteredEmpty': '没有符合筛选条件的发现。',
        'panel.runError': '无法开始审计：{message}',
        'panel.reportError': '报告生成失败：{message}',
        'panel.allReviewed': '已全部复核',
        'panel.range': '{from}–{to} / {total}',
        'panel.prev': '上一页',
        'card.openPanel': '在审计透镜中查看',
        'report.title': '审计报告',
        'report.written': '{format} 报告 · {bytes}',
        'report.open': '打开报告',
        'report.inline': '工作区不可写，报告已内联返回',
        'settings.title': '审计透镜',
        'settings.description': '静态代码审计：规则包、阈值、外部扫描器与审计技能。',
        'settings.rulesets': '规则包',
        'settings.rulesetsHint': '每次扫描应用的规则包。修改后插件会重新加载。',
        'settings.floor': '最低显示严重度',
        'settings.autoScan': '编辑后自动扫描',
        'settings.autoScanHint': '对智能体写入的文件做防抖扫描；新增高危发现会提示给模型。',
        'settings.concurrency': '并发数（1–32）',
        'settings.reportDir': '报告目录',
        'settings.external': '外部扫描器',
        'settings.external.none': '无', 'settings.external.semgrep': 'Semgrep',
        'settings.semgrepPath': 'Semgrep 可执行文件（绝对路径）',
        'settings.semgrepConfig': 'Semgrep 配置（auto、p/… 或路径）',
        'settings.skills': '建议审计技能',
        'settings.skillsHint': '扫描后按语言与发现类目推荐已安装的技能。',
        'settings.projectSkills': '受信任仓库的项目技能',
        'settings.projectSkillsHint': '允许通过 /audit-trust-skills 信任的仓库中的 .audit-lens/skills。',
        'settings.save': '保存',
        'settings.saving': '保存中…',
        'settings.saved': '已保存，审计透镜已按新配置重新加载。',
        'settings.error': '保存失败：{message}',
        'settings.busy': '请先取消正在运行的扫描，再修改设置。',
        'settings.rulesLoaded': '已加载 {n} 条规则 · {packs}',
        'settings.ruleErrors': '规则错误',
        'common.on': '开', 'common.off': '关',
        'common.close': '关闭',
        'scan.cancelFailed': '取消失败，扫描可能已经结束。',
        'dock.error': '审计状态不可用：{message}',
        'dock.degradedShort': '本地存储',
        'card.showing': '已显示 {shown} / {total}',
        'card.more': '更多详情',
        'card.nextPage': '下一页',
        'report.generating': '正在生成报告…',
        'settings.loading': '正在加载设置…',
        'punct.colon': '：', 'punct.dot': ' · ',
        'pack.secrets': '密钥泄露', 'pack.injection': '注入', 'pack.deserialization': '反序列化', 'pack.web': 'Web', 'pack.crypto': '加密', 'pack.path': '路径', 'pack.config': '配置', 'pack.supply-chain': '供应链',
      },
    }

    // ── helpers ─────────────────────────────────────────────────────────────
    function interpolate(template, params) {
      return String(template ?? '').replace(/\{(\w+)\}/g, (m, k) => (params && params[k] !== undefined && params[k] !== null ? String(params[k]) : ''))
    }

    async function api(path, options = {}) {
      const res = await fetch(API + path, { credentials: 'same-origin', ...options, headers: { 'content-type': 'application/json', ...(options.headers ?? {}) } })
      let body = null
      try { body = await res.json() } catch { body = null }
      if (!res.ok) throw Object.assign(new Error(body?.message ?? body?.error ?? `HTTP ${res.status}`), { status: res.status, code: body?.error })
      return body
    }

    function post(path, body) {
      return api(path, { method: 'POST', body: JSON.stringify(body ?? {}) })
    }

    function joinPath(cwd, rel) {
      if (!cwd || !rel) return rel
      if (/^[A-Za-z]:[\\/]/.test(rel) || rel.startsWith('/')) return rel
      return /[\\/]$/.test(cwd) ? cwd + rel : cwd + (cwd.includes('\\') && !cwd.includes('/') ? '\\' : '/') + rel
    }

    function fmtBytes(n) {
      if (!Number.isFinite(n)) return ''
      if (n < 1024) return `${n} B`
      if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`
      return `${(n / 1024 / 1024).toFixed(1)} MB`
    }

    function fmtTime(ts) {
      if (!ts) return ''
      const d = new Date(ts)
      return `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`
    }

    const sevClass = (sev) => (sev === 'critical' || sev === 'high' ? 'err' : sev === 'medium' || sev === 'low' ? 'warn' : 'idle')
    const PHASES = new Set(['enumerating', 'matching', 'external', 'dedupe', 'reporting', 'done'])
    const phaseKey = (phase) => `scan.phase.${PHASES.has(phase) ? phase : 'matching'}`

    const CSS = `
.al-root{--al-err:var(--dsw-alias-state-error-primary);--al-warn:var(--dsw-alias-state-warn-primary);--al-ok:var(--dsw-alias-state-success-primary);--al-idle:var(--dsw-alias-state-idle-primary);--al-brand:var(--dsw-alias-brand-primary);--al-fg:var(--dsw-alias-label-primary);--al-fg2:var(--dsw-alias-label-secondary);--al-bg:var(--dsw-alias-bg-layer-1);--al-bg2:var(--dsw-alias-bg-layer-2);--al-bd:var(--dsw-alias-border-l1);--al-bd2:var(--dsw-alias-border-l2);font-size:13px;line-height:1.45;color:var(--al-fg)}
.al-card{background:var(--al-bg);border:1px solid var(--al-bd);border-radius:10px;padding:10px 12px;display:flex;flex-direction:column;gap:8px;min-width:0}
.al-row{display:flex;align-items:center;gap:8px;min-width:0;flex-wrap:wrap}
.al-row.between{justify-content:space-between}
.al-muted{color:var(--al-fg2)}
.al-small{font-size:12px}
.al-ellipsis{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;min-width:0}
.al-chip{display:inline-flex;align-items:center;gap:4px;padding:1px 8px;border-radius:999px;font-size:12px;font-weight:600;border:1px solid transparent}
.al-chip.err{color:var(--al-err);background:color-mix(in srgb,var(--al-err) 12%,transparent);border-color:color-mix(in srgb,var(--al-err) 30%,transparent)}
.al-chip.warn{color:var(--al-warn);background:color-mix(in srgb,var(--al-warn) 14%,transparent);border-color:color-mix(in srgb,var(--al-warn) 32%,transparent)}
.al-chip.idle{color:var(--al-idle);background:color-mix(in srgb,var(--al-idle) 14%,transparent);border-color:color-mix(in srgb,var(--al-idle) 30%,transparent)}
.al-chip.ok{color:var(--al-ok);background:color-mix(in srgb,var(--al-ok) 14%,transparent);border-color:color-mix(in srgb,var(--al-ok) 30%,transparent)}
.al-bar{height:6px;border-radius:999px;background:var(--al-bg2);overflow:hidden;width:100%}
.al-bar>i{display:block;height:100%;background:var(--al-brand);border-radius:999px;transition:width .25s ease}
.al-bar.ind>i{width:36%;animation:al-slide 1.2s ease-in-out infinite}
@keyframes al-slide{0%{transform:translateX(-110%)}100%{transform:translateX(300%)}}
.al-dot{width:8px;height:8px;border-radius:50%;background:var(--al-brand);display:inline-block;flex:none}
.al-dot.pulse{animation:al-pulse 1s ease-in-out infinite}
@keyframes al-pulse{0%,100%{opacity:1}50%{opacity:.35}}
.al-btn{appearance:none;border:1px solid var(--al-bd2);background:var(--al-bg2);color:var(--al-fg);border-radius:7px;padding:3px 10px;font-size:12px;cursor:pointer;line-height:1.4}
.al-btn:hover{border-color:var(--al-brand)}
.al-btn:disabled{opacity:.5;cursor:default}
.al-btn:focus-visible,.al-btn.link:focus-visible,.al-headerbtn:focus-visible{outline:2px solid var(--al-brand);outline-offset:2px}
.al-btn.primary{background:color-mix(in srgb,var(--al-brand) 16%,transparent);color:var(--al-brand);border-color:color-mix(in srgb,var(--al-brand) 45%,transparent);font-weight:600}
.al-btn.link{border:0;background:none;color:var(--al-brand);padding:0 4px}
.al-btn.icon{display:inline-flex;align-items:center;gap:5px;padding:4px 8px}
.al-finding{display:grid;grid-template-columns:4px 1fr auto;gap:10px;align-items:center;padding:6px 0;border-top:1px solid var(--al-bd)}
.al-finding:first-of-type{border-top:0}
.al-sevbar{width:4px;height:28px;border-radius:2px}
.al-sevbar.err{background:var(--al-err)}.al-sevbar.warn{background:var(--al-warn)}.al-sevbar.idle{background:var(--al-idle)}
.al-loc{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px;white-space:nowrap}
.al-snippet{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:11.5px;background:var(--al-bg2);border:1px solid var(--al-bd);border-radius:6px;padding:6px 8px;white-space:pre-wrap;word-break:break-word;max-height:5.2em;overflow:hidden;color:var(--al-fg2)}
.al-input,.al-select{font:inherit;color:var(--al-fg);background:var(--al-bg2);border:1px solid var(--al-bd2);border-radius:7px;padding:4px 8px}
.al-input{min-width:0;flex:1}
.al-error{color:var(--al-err);font-size:12px}
.al-dock{display:flex;align-items:center;gap:10px;padding:6px 12px;border:1px solid var(--al-bd);border-radius:10px;background:var(--al-bg);font-size:13px;flex-wrap:wrap}
.al-dock .al-bar{flex:1;min-width:120px}
.al-page{display:flex;flex-direction:column;align-items:center;gap:16px;height:100%;overflow-y:auto;box-sizing:border-box;padding:24px clamp(20px,4vw,40px) 40px;color:var(--al-fg)}
.al-page>*{width:100%;max-width:960px;flex:none}
.al-page-head{display:flex;align-items:flex-start;justify-content:space-between;gap:16px;flex-wrap:wrap}
.al-page-title{margin:0;font-size:18px;font-weight:650;line-height:1.3}
.al-page-sub{margin:4px 0 0;font-size:12.5px}
.al-page-note{padding:28px 0;color:var(--al-fg2);font-size:13px}
.al-page-actions{display:flex;align-items:center;gap:8px;flex-wrap:wrap;justify-content:flex-end}
.al-filters{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.al-filters .al-select{flex:none;text-transform:capitalize}
.al-page-stack{display:flex;flex-direction:column;gap:16px}
.al-list{display:flex;flex-direction:column;border:1px solid var(--al-bd);border-radius:10px;background:var(--al-bg);padding:2px 12px}
.al-list-empty{padding:18px 0;color:var(--al-fg2);font-size:13px}
.al-list-foot{display:flex;align-items:center;gap:8px;padding:8px 0}
.al-settings{display:flex;flex-direction:column;gap:18px;max-width:640px}
.al-field{display:flex;flex-direction:column;gap:6px}
.al-field>label{font-weight:600}
.al-checks{display:flex;flex-wrap:wrap;gap:8px 14px}
.al-check{display:inline-flex;align-items:center;gap:6px}
.al-switch{display:inline-flex;align-items:center;gap:8px;cursor:pointer}
.al-switch{position:relative;display:inline-flex;align-items:center}
.al-switch input{appearance:none;width:34px;height:20px;border-radius:999px;background:var(--al-bg2);border:1px solid var(--al-bd2);cursor:pointer;margin:0;position:relative}
.al-switch input:checked{background:var(--al-brand);border-color:var(--al-brand)}
.al-switch .knob{position:absolute;left:17px;top:50%;width:14px;height:14px;margin-top:-7px;border-radius:50%;background:var(--dsw-alias-bg-base);pointer-events:none;transition:transform .15s}
.al-switch input:checked~.knob{transform:translateX(14px)}
.al-loc{max-width:100%;overflow:hidden;text-overflow:ellipsis}
.al-headerbtn{background:transparent;border-color:transparent;color:var(--al-fg)}
.al-header-label{white-space:nowrap}
@media (max-width:520px){.al-header-label{display:none}}
@media (hover:hover){.al-headerbtn:hover{background:var(--al-bg2);border-color:var(--al-bd2)}.al-btn.link:hover{text-decoration:underline}}
@media (prefers-reduced-motion:reduce){.al-bar>i,.al-dot.pulse,.al-switch .knob{animation:none;transition:none}}
`

    function Styles() { return h('style', { 'data-al-style': 'true' }, CSS) }

    // ── shared stream hook ──────────────────────────────────────────────────
    const SSE_EVENTS = ['scan.started', 'scan.progress', 'scan.cancelling', 'scan.completed', 'scan.failed', 'scan.cancelled']

    function useAuditStream(sessionId, enabled = true) {
      const [state, setState] = useState({ loading: true })
      const seq = useRef(-1)
      useEffect(() => {
        if (!sessionId) {
          // No selected Session: drop the previous one's status instead of
          // showing it as if it belonged to this view.
          setState({ loading: false })
          return undefined
        }
        if (!enabled) return undefined
        let alive = true
        seq.current = -1
        let pollTimer
        const load = async () => {
          try {
            const s = await api(`/status?session=${encodeURIComponent(sessionId)}`)
            if (alive) setState((prev) => ({ ...prev, loading: false, error: undefined, ...s }))
            return s
          } catch (error) {
            if (alive) setState((prev) => ({ ...prev, loading: false, error: String(error.message ?? error) }))
            return undefined
          }
        }
        const poll = () => {
          clearTimeout(pollTimer)
          pollTimer = setTimeout(async () => {
            const s = await load()
            if (s?.active) poll()
          }, 2000)
        }
        load()
        // The Host emits named SSE frames; `onmessage` alone would never see them.
        let es
        try { es = new EventSource(`${API}/events?session=${encodeURIComponent(sessionId)}`) } catch { es = undefined }
        if (es) {
          const handler = (e) => {
            let ev
            try { ev = JSON.parse(e.data) } catch { return }
            if (ev.seq !== undefined && ev.seq <= seq.current) return
            seq.current = ev.seq ?? seq.current
            if (ev.event === 'scan.progress' || ev.event === 'scan.started' || ev.event === 'scan.cancelling') {
              setState((prev) => ({ ...prev, loading: false, error: undefined, active: { ...(prev.active ?? {}), ...ev, findings: { ...(prev.active?.findings ?? {}), ...(ev.findings ?? {}) } } }))
            } else if (ev.event === 'scan.completed' || ev.event === 'scan.failed' || ev.event === 'scan.cancelled') {
              setState((prev) => ({ ...prev, active: null }))
              load()
            }
          }
          for (const name of SSE_EVENTS) es.addEventListener(name, handler)
          es.onerror = () => {
            // A closed stream (e.g. the plugin reloaded) falls back to polling while a scan runs.
            if (es.readyState === EventSource.CLOSED) poll()
          }
        } else poll()
        return () => { alive = false; clearTimeout(pollTimer); es?.close() }
      }, [sessionId, enabled])
      const cancel = useCallback(async (scanId) => {
        try { await post('/cancel', { scanId }); return true } catch { return false }
      }, [])
      const refresh = useCallback(() => { api(`/status?session=${encodeURIComponent(sessionId)}`).then((s) => setState((prev) => ({ ...prev, loading: false, error: undefined, ...s }))).catch(() => {}) }, [sessionId])
      return { state, cancel, refresh }
    }

    // ── the tab's Session source ────────────────────────────────────────────
    // A global main panel carries no Session binding, so it follows the main
    // view's current Session through the Session scope's published binding.
    function useSessionKey(source) {
      const read = () => {
        const binding = source?.getSnapshot?.()
        return binding && binding.key ? binding.key : undefined
      }
      const [key, setKey] = useState(read)
      useEffect(() => {
        if (!source || typeof source.subscribe !== 'function') return undefined
        const update = () => setKey(read())
        update()
        return source.subscribe(update)
      }, [source])
      return key
    }

    function fileAddress(sessionId, absolutePath) {
      const normalized = String(absolutePath ?? '').replace(/\\/g, '/').replace(/^(?:\.\/)+/, '')
      const encoded = normalized.split('/').map((segment) => encodeURIComponent(segment).replace(/%3A/gi, ':')).join('/')
      return `dsh-resource://file/session/${encodeURIComponent(sessionId)}/${encoded}`
    }

    // ── progress view (shared by card and dock) ─────────────────────────────
    function ProgressView({ active, t, compact }) {
      const pct = active.filesTotal !== null && active.filesTotal !== undefined && active.filesTotal > 0 ? Math.min(100, Math.round(100 * active.filesDone / active.filesTotal)) : null
      const phase = t(phaseKey(active.phase))
      const done = active.filesDone ?? 0
      const total = active.filesTotal ?? 0
      const files = pct === null ? interpolate(t('scan.found'), { n: done }) : interpolate(t('scan.files'), { done: done.toLocaleString(undefined, { notation: 'standard' }), total: total.toLocaleString() })
      const eta = active.etaMs ? ` · ${interpolate(t('scan.eta'), { s: Math.ceil(active.etaMs / 1000) })}` : pct === null ? '' : ` · ${t('scan.estimating')}`
      const f = active.findings ?? {}
      return h('div', { className: 'al-row', style: { gap: compact ? 8 : 10 } },
        h('span', { className: 'al-dot pulse' }),
        h('span', { className: 'al-ellipsis' }, `${phase}${pct !== null ? ` ${pct}%` : ''} · ${files}${eta}`),
        (f.critical ? h('span', { key: 'c', className: 'al-chip err' }, `${t('sev.critical')} ${f.critical}`) : null),
        (f.high ? h('span', { key: 'h', className: 'al-chip err' }, `${t('sev.high')} ${f.high}`) : null),
        h('div', { className: `al-bar${pct === null ? ' ind' : ''}`, 'aria-hidden': 'true' }, h('i', { style: { width: pct === null ? undefined : `${pct}%` } })),
      )
    }

    function CancelButton({ active, cancel, t }) {
      const [pending, setPending] = useState(false)
      const [failed, setFailed] = useState(false)
      return h('span', { className: 'al-row', style: { gap: 6 } },
        h('button', {
          type: 'button', className: 'al-btn', disabled: pending || Boolean(active.cancelling),
          onClick: async () => {
            setPending(true); setFailed(false)
            const ok = await cancel(active.scanId)
            setPending(false)
            if (!ok) setFailed(true)
          },
        }, active.cancelling || pending ? t('scan.cancelling') : t('scan.cancel')),
        failed ? h('span', { className: 'al-error al-small', role: 'alert' }, t('scan.cancelFailed')) : null)
    }

    function Counts({ counts, t }) {
      const c = counts ?? {}
      return h('div', { className: 'al-row' }, SEVS.filter((s) => c[s]).map((s) => h('span', { key: s, className: `al-chip ${sevClass(s)}` }, `${t('sev.' + s)} ${c[s]}`)))
    }

    // ── triage controls ─────────────────────────────────────────────────────
    function TriageControls({ finding, onDone, sessionId, t }) {
      const [open, setOpen] = useState(false)
      const [status, setStatus] = useState('confirmed')
      const [note, setNote] = useState('')
      const [expiresAt, setExpiresAt] = useState('')
      const [busy, setBusy] = useState(false)
      const [error, setError] = useState('')
      const id = useRef(`al-${Math.random().toString(36).slice(2, 8)}`)
      const submit = async () => {
        if (busy) return
        setBusy(true); setError('')
        try {
          const r = await post(`/triage${sessionId ? `?session=${encodeURIComponent(sessionId)}` : ''}`, { fingerprint: finding.fingerprint, status, note: note || undefined, expiresAt: expiresAt || undefined })
          setOpen(false); setNote(''); setExpiresAt(''); setStatus('confirmed')
          onDone?.(r)
        } catch (e) { setError(interpolate(t('triage.error'), { message: e.message })) }
        setBusy(false)
      }
      const noteOk = status !== 'false_positive' || note.trim().length >= 8
      const expiryOk = status !== 'accepted' || (expiresAt !== '' && Date.parse(expiresAt) > Date.now())
      const canSubmit = noteOk && expiryOk && !busy
      if (!open) {
        return h('div', { className: 'al-row', style: { gap: 6 } },
          finding.status && finding.status !== 'open' ? h('span', { className: 'al-chip idle' }, t('status.' + finding.status)) : null,
          h('button', { type: 'button', className: 'al-btn link', onClick: () => setOpen(true), 'aria-expanded': false }, t('triage.label') + '…'))
      }
      return h('div', { className: 'al-card', style: { padding: 8, gap: 6 } },
        h('div', { className: 'al-row' },
          h('label', { className: 'al-small al-muted', htmlFor: `${id.current}-status` }, t('triage.label')),
          h('select', { id: `${id.current}-status`, className: 'al-select', value: status, onChange: (e) => setStatus(e.target.value) },
            h('option', { value: 'confirmed' }, t('triage.confirmed')),
            h('option', { value: 'false_positive' }, t('triage.false_positive')),
            h('option', { value: 'accepted' }, t('triage.accepted')),
            h('option', { value: 'open' }, t('triage.open'))),
          status === 'accepted' ? h('input', { id: `${id.current}-exp`, className: 'al-input', type: 'date', min: new Date(Date.now() + 86400000).toISOString().slice(0, 10), 'aria-label': t('triage.expiryPlaceholder'), value: expiresAt, onChange: (e) => setExpiresAt(e.target.value) }) : null,
          h('button', { type: 'button', className: 'al-btn primary', disabled: !canSubmit, onClick: submit }, t('triage.submit')),
          h('button', { type: 'button', className: 'al-btn', onClick: () => setOpen(false) }, t('triage.cancel'))),
        status !== 'open' ? h('input', {
          id: `${id.current}-note`, className: 'al-input', placeholder: t('triage.notePlaceholder'), 'aria-label': t('triage.notePlaceholder'),
          value: note, onChange: (e) => setNote(e.target.value),
          // Enter submits from the note only; Cancel and the selects must not submit.
          onKeyDown: (e) => { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); if (canSubmit) submit() } },
        }) : null,
        status === 'false_positive' && !noteOk ? h('div', { className: 'al-small al-muted' }, t('triage.noteRequired')) : null,
        status === 'accepted' && !expiryOk ? h('div', { className: 'al-small al-muted' }, t('triage.expiryRequired')) : null,
        error ? h('div', { className: 'al-error', role: 'alert' }, error) : null)
    }

    function FindingRow({ f, openFile, cwd, t, showTriage, onTriage, sessionId }) {
      const [expanded, setExpanded] = useState(false)
      const loc = `${f.file}:${f.line}`
      return h('div', { className: 'al-finding', 'data-al-finding': f.fingerprint },
        h('span', { className: `al-sevbar ${sevClass(f.severity)}` }),
        h('div', { style: { minWidth: 0 } },
          h('div', { className: 'al-row', style: { gap: 6 } },
            h('span', { className: `al-chip ${sevClass(f.severity)}` }, t('sev.' + f.severity)),
            h('span', { className: 'al-small al-muted' }, f.ruleId),
            f.cwe ? h('span', { className: 'al-small al-muted' }, Array.isArray(f.cwe) ? f.cwe.join(', ') : String(f.cwe)) : null),
          h('div', { className: 'al-ellipsis', title: f.message }, f.message),
          openFile ? h('button', { type: 'button', className: 'al-btn link al-loc', title: t('card.locate'), onClick: () => openFile(joinPath(cwd, f.file), { line: f.line }) }, loc) : h('span', { className: 'al-loc al-muted' }, loc),
          expanded && f.snippet ? h('pre', { className: 'al-snippet' }, f.snippet) : null,
          expanded && f.remediation ? h('div', { className: 'al-small' }, f.remediation) : null,
          showTriage ? h(TriageControls, { finding: f, onDone: onTriage, sessionId, t }) : null),
        h('button', { type: 'button', className: 'al-btn', onClick: () => setExpanded((v) => !v), 'aria-expanded': expanded, 'aria-label': expanded ? t('card.showLess') : t('card.more') }, expanded ? '▴' : '▾'))
    }

    // ── the audit tab ───────────────────────────────────────────────────────
    // The workbench lives in its own main panel: runs, progress, findings,
    // triage and report export never add anything to the Session's transcript.
    function AuditLensPage({ sessionSource, openInSidebar, t }) {
      const sessionId = useSessionKey(sessionSource)
      const { state, cancel, refresh } = useAuditStream(sessionId)
      const [severity, setSeverity] = useState('all')
      const [statusFilter, setStatusFilter] = useState('all')
      const [scope, setScope] = useState('workspace')
      const [page, setPage] = useState(null)
      // Cursor trail: '/findings' pages forward only, so keeping the walked
      // cursors makes "previous page" reachable.
      const [cursor, setCursor] = useState(null)
      const [trail, setTrail] = useState([])
      const [loading, setLoading] = useState(false)
      const [starting, setStarting] = useState(false)
      const [runError, setRunError] = useState('')
      const [report, setReport] = useState({ busy: false, path: '', error: '', inline: '' })
      const active = state.active
      const last = state.last
      const cwd = state.cwd
      const lastScanId = last?.scanId
      const triage = state.triage ?? {}
      const reviewed = (triage.confirmed ?? 0) + (triage.false_positive ?? 0) + (triage.accepted ?? 0)
      const reviewTotal = (triage.total ?? 0) - (triage.fixed ?? 0)
      // Only the newest request may publish: a page fetched before /status
      // resolved must not overwrite the scan-scoped answer that replaced it.
      const loadSeq = useRef(0)

      const load = useCallback(async () => {
        if (!sessionId) return
        const token = ++loadSeq.current
        setLoading(true)
        try {
          const params = new URLSearchParams({ session: sessionId, limit: String(PAGE_SIZE), floor: 'info' })
          // The tab reports one run: keep the list scoped to the scan the status
          // card counts, so both numbers agree.
          if (lastScanId) params.set('scan', lastScanId)
          if (severity !== 'all') params.set('severity', severity)
          if (statusFilter !== 'all') params.set('status', statusFilter)
          if (cursor) params.set('cursor', cursor)
          const next = await api(`/findings?${params.toString()}`)
          if (token === loadSeq.current) setPage(next)
        } catch (error) {
          if (token === loadSeq.current) setPage({ items: [], total: 0, error: String(error?.message ?? error) })
        }
        if (token === loadSeq.current) setLoading(false)
      }, [sessionId, lastScanId, severity, statusFilter, cursor])

      useEffect(() => { void load() }, [load, lastScanId])
      // A new scan or Session restarts the list at its first page.
      useEffect(() => { setTrail([]); setCursor(null) }, [lastScanId, sessionId])
      const prevPage = () => {
        if (trail.length === 0) return
        setCursor(trail[trail.length - 1])
        setTrail(trail.slice(0, -1))
      }
      const nextPage = () => {
        if (!page?.nextCursor) return
        setTrail([...trail, cursor])
        setCursor(page.nextCursor)
      }
      useEffect(() => {
        if (!starting) return undefined
        if (active) { setStarting(false); return undefined }
        const timer = setTimeout(() => setStarting(false), 6000)
        return () => clearTimeout(timer)
      }, [starting, active])
      useEffect(() => {
        if (!starting) return undefined
        // Covers a stream that connected after the first frame of its own run.
        const timer = setInterval(() => refresh(), 1200)
        return () => clearInterval(timer)
      }, [starting, refresh])

      const run = async () => {
        if (!sessionId || starting) return
        setStarting(true)
        setRunError('')
        try {
          await post('/run', { scope })
          refresh()
        } catch (error) {
          setStarting(false)
          setRunError(interpolate(t('panel.runError'), { message: String(error?.message ?? error) }))
        }
      }

      const makeReport = async () => {
        if (!lastScanId) return
        setReport({ busy: true, path: '', error: '', inline: '' })
        try {
          const r = await post('/report', { scanId: lastScanId, format: 'markdown' })
          setReport({ busy: false, path: r?.path ?? '', error: r?.written ? '' : (r?.reason ?? ''), inline: r?.inline ?? '' })
        } catch (error) {
          setReport({ busy: false, path: '', error: String(error?.message ?? error), inline: '' })
        }
      }

      const patchRow = (r) => {
        const updated = r?.updated
        if (updated) setPage((prev) => (prev ? { ...prev, items: prev.items.map((f) => (f.fingerprint === updated.fingerprint ? { ...f, ...updated } : f)) } : prev))
        refresh()
      }

      const canOpen = Boolean(sessionId) && typeof openInSidebar === 'function'
      const openFile = canOpen ? (path, options) => { openInSidebar(sessionId, cwd, path, options?.line) } : undefined
      const statusTitle = !last ? '' : last.status === 'failed' ? t('scan.failed') : last.status === 'cancelled' ? t('scan.cancelled') : last.status === 'partial' ? t('scan.partial') : t('scan.completed')
      const empty = !state.loading && !active && !last && !state.error

      const head = h('header', { className: 'al-page-head' },
        h('div', null,
          h('h2', { className: 'al-page-title' }, t('app.name')),
          h('p', { className: 'al-page-sub al-muted' }, t('panel.subtitle')),
          cwd ? h('p', { className: 'al-page-sub al-muted al-loc', title: cwd }, cwd) : null),
        h('div', { className: 'al-page-actions' },
          h('label', { className: 'al-small al-muted', htmlFor: 'al-scope' }, t('panel.scope')),
          h('select', { id: 'al-scope', className: 'al-select', value: scope, disabled: Boolean(active) || starting, onChange: (e) => setScope(e.target.value) },
            h('option', { value: 'workspace' }, t('panel.scope.workspace')),
            h('option', { value: 'changed' }, t('panel.scope.changed'))),
          active
            ? h(CancelButton, { active, cancel, t })
            : h('button', { type: 'button', className: 'al-btn primary', disabled: starting || !sessionId || state.loading, onClick: run }, starting ? t('panel.starting') : t('panel.run')),
          h('button', { type: 'button', className: 'al-btn', disabled: report.busy || !lastScanId || !sessionId, onClick: makeReport }, report.busy ? t('report.generating') : t('panel.report'))))

      if (!sessionId) return h('div', { className: 'al-root al-page' }, h(Styles), head, h('div', { className: 'al-page-note' }, t('panel.noSession')))

      const status = state.error
        ? null
        : state.loading
          ? h('section', { className: 'al-card' }, h('div', { className: 'al-muted al-small', role: 'status' }, t('dock.loading')))
          : empty
            ? h('section', { className: 'al-card' }, h('div', { className: 'al-muted al-small' }, t('panel.empty')))
            : h('section', { className: 'al-card' },
            h('div', { className: 'al-row between' },
              h('div', { className: 'al-row', style: { gap: 8, minWidth: 0 } },
                h('span', { className: `al-dot${active ? ' pulse' : ''}`, 'aria-hidden': 'true' }),
                h('strong', null, active ? t('scan.running') : statusTitle),
                last && !active
                  ? h('span', { className: 'al-small al-muted', role: 'status' }, interpolate(t('dock.last'), { time: fmtTime(last.endedAt), files: last.files ?? 0, critical: last.counts?.critical ?? 0, high: last.counts?.high ?? 0 }))
                  : null,
                last
                  ? (reviewTotal > 0
                      ? h('span', { className: `al-chip ${reviewed >= reviewTotal ? 'ok' : 'idle'}` }, interpolate(t('dock.review'), { done: reviewed, total: reviewTotal }))
                      : (triage.total ?? 0) > 0 ? h('span', { className: 'al-chip ok' }, t('panel.allReviewed')) : null)
                  : null),
              h('div', { className: 'al-row', style: { gap: 6 } },
                state.strict ? h('span', { className: 'al-chip warn' }, t('dock.readonly')) : null,
                state.degraded ? h('span', { className: 'al-chip warn', title: t('dock.degraded') }, t('dock.degradedShort')) : null,
                last ? h(Counts, { counts: last.counts, t }) : null)),
            active ? h(ProgressView, { active, t }) : null)

      const severityOptions = [['all', t('panel.filter.all')]].concat(SEVS.map((s) => [s, t('sev.' + s)]))
      const statusOptions = [
        ['all', t('panel.filter.all')], ['open', t('status.open')], ['confirmed', t('status.confirmed')],
        ['false_positive', t('status.false_positive')], ['accepted', t('status.accepted')], ['fixed', t('status.fixed')],
      ]
      const noRows = page && page.items.length === 0 && !page.error

      return h('div', { className: 'al-root al-page' }, h(Styles), head,
        state.error ? h('div', { className: 'al-error al-small', role: 'alert' }, interpolate(t('dock.error'), { message: state.error })) : null,
        runError ? h('div', { className: 'al-error al-small', role: 'alert' }, runError) : null,
        status,
        report.error ? h('div', { className: 'al-error al-small', role: 'alert' }, interpolate(t('panel.reportError'), { message: report.error })) : null,
        report.path
          ? h('div', { className: 'al-row al-small' },
              h('span', { className: 'al-muted' }, t('report.title')),
              openFile
                ? h('button', { type: 'button', className: 'al-btn link al-loc', title: t('report.open'), onClick: () => openFile(joinPath(cwd, report.path)) }, report.path)
                : h('span', { className: 'al-loc' }, report.path))
          : null,
        report.inline ? h('details', { className: 'al-small' }, h('summary', null, t('report.inline')), h('pre', { className: 'al-snippet', style: { maxHeight: '18em' } }, report.inline)) : null,
        empty || (state.error && !page) ? null : h('div', { className: 'al-page-stack' },
          h('div', { className: 'al-filters' },
            h('label', { className: 'al-small al-muted', htmlFor: 'al-severity' }, t('panel.filter.severity')),
            h('select', { id: 'al-severity', className: 'al-select', value: severity, onChange: (e) => { setTrail([]); setCursor(null); setSeverity(e.target.value) } },
              severityOptions.map(([value, label]) => h('option', { key: value, value }, label))),
            h('label', { className: 'al-small al-muted', htmlFor: 'al-fstatus' }, t('panel.filter.status')),
            h('select', { id: 'al-fstatus', className: 'al-select', value: statusFilter, onChange: (e) => { setTrail([]); setCursor(null); setStatusFilter(e.target.value) } },
              statusOptions.map(([value, label]) => h('option', { key: value, value }, label))),
            h('button', { type: 'button', className: 'al-btn link', disabled: loading, onClick: () => load() }, t('panel.refresh')),
            page && page.items.length > 0
              ? h('span', { className: 'al-small al-muted' }, interpolate(t('panel.range'), { from: trail.length * PAGE_SIZE + 1, to: trail.length * PAGE_SIZE + page.items.length, total: page.total ?? 0 }))
              : null),
          h('section', { className: 'al-list' },
            loading && !page ? h('div', { className: 'al-list-empty' }, t('panel.loading')) : null,
            page?.error ? h('div', { className: 'al-error al-small', role: 'alert' }, page.error) : null,
            noRows ? h('div', { className: 'al-list-empty' }, severity === 'all' && statusFilter === 'all' ? t('scan.noFindings') : t('panel.filteredEmpty')) : null,
            (page?.items ?? []).map((f) => h(FindingRow, { key: f.fingerprint, f, openFile, cwd, t, showTriage: true, onTriage: patchRow, sessionId })),
            (trail.length > 0 || page?.nextCursor)
              ? h('div', { className: 'al-list-foot' },
                  trail.length > 0 ? h('button', { type: 'button', className: 'al-btn link', onClick: prevPage }, `‹ ${t('panel.prev')}`) : null,
                  page?.nextCursor ? h('button', { type: 'button', className: 'al-btn link', onClick: nextPage }, `${t('card.nextPage')} ›`) : null)
              : null)))
    }

    function AuditPanelIcon({ size }) {
      return h('svg', { width: size, height: size, viewBox: '0 0 36 36', 'aria-hidden': 'true', focusable: 'false' },
        h('path', { d: 'M18 4.5 28.5 8.3V16c0 7.1-4.4 12.8-10.5 15.2C11.9 28.8 7.5 23.1 7.5 16V8.3Z', fill: 'currentColor' }),
        h('circle', { cx: 16, cy: 15.5, r: 5.2, fill: 'none', stroke: 'var(--dsw-alias-bg-layer-2)', strokeWidth: 2.4 }))
    }

    // ── tool cards ──────────────────────────────────────────────────────────
    // Cards stay a one-glance summary: the tab owns finding lists, triage and
    // report export, so a Tool call never reshapes the conversation.
    function AuditScanCard(props) {
      const { phase, block, sessionId, t, openPanel } = props
      // A finished card reads its own result; only a live call follows the stream.
      const { state, cancel } = useAuditStream(sessionId, phase !== 'result')
      const meta = phase === 'result' ? block.meta : undefined
      const open = h('button', { type: 'button', className: 'al-btn primary', onClick: openPanel }, t('card.openPanel'))
      if (phase !== 'result') {
        const active = state.active
        return h('div', { className: 'al-root' }, h(Styles),
          h('div', { className: 'al-card' },
            h('div', { className: 'al-row between' }, h('strong', null, `${t('app.name')} · ${t('scan.running')}`),
              active ? h(CancelButton, { active, cancel, t }) : null),
            active ? h(ProgressView, { active, t, compact: true }) : h('div', { className: 'al-muted al-small', role: 'status' }, t('dock.loading'))))
      }
      if (block.isError) {
        const text = (block.content ?? []).filter((c) => c.type === 'text').map((c) => c.text).join('\n')
        return h('div', { className: 'al-root' }, h(Styles),
          h('div', { className: 'al-card' },
            h('div', { className: 'al-row between' }, h('div', { className: 'al-error', role: 'alert' }, text || (block.error?.reason ?? t('scan.failed'))), open)))
      }
      if (!meta || typeof meta !== 'object' || !meta.scanId) {
        const text = (block.content ?? []).filter((c) => c.type === 'text').map((c) => c.text).join('\n')
        return h('div', { className: 'al-root' }, h(Styles),
          h('div', { className: 'al-card' },
            h('div', { className: 'al-row between' }, h('div', { className: 'al-small al-muted' }, t('card.noMeta')), open),
            text ? h('pre', { className: 'al-snippet', style: { maxHeight: '12em' } }, text) : null))
      }
      const m = meta
      const title = m.status === 'failed' ? t('scan.failed') : m.status === 'partial' ? t('scan.partial') : m.status === 'cancelled' ? t('scan.cancelled') : t('scan.completed')
      return h('div', { className: 'al-root' }, h(Styles),
        h('div', { className: 'al-card' },
          h('div', { className: 'al-row between' },
            h('div', { className: 'al-row', style: { gap: 6 } }, h('span', { className: 'al-dot', 'aria-hidden': 'true' }), h('strong', null, `${t('app.name')} · ${title}`),
              h('span', { className: 'al-muted al-small', role: 'status' }, interpolate(t('scan.findings'), { n: m.total ?? 0 })),
              m.elapsedMs !== undefined ? h('span', { className: 'al-muted al-small' }, interpolate(t('scan.duration'), { s: (m.elapsedMs / 1000).toFixed(1) })) : null),
            open),
          m.counts ? h(Counts, { counts: m.counts, t }) : null,
          (m.total ?? 0) === 0 ? h('div', { className: 'al-muted al-small' }, t('scan.noFindings')) : null))
    }

    function AuditReportCard(props) {
      const { phase, block, openFile, cwd, t } = props
      const meta = phase === 'result' ? block.meta : undefined
      if (phase !== 'result') return h('div', { className: 'al-root' }, h(Styles), h('div', { className: 'al-card al-muted' }, `${t('app.name')} · ${t('report.title')}…`))
      if (block.isError || !meta?.report) {
        const text = (block.content ?? []).filter((c) => c.type === 'text').map((c) => c.text).join('\n')
        return h('div', { className: 'al-root' }, h(Styles), h('div', { className: 'al-card' }, h('pre', { className: 'al-snippet', style: { maxHeight: '16em' } }, text)))
      }
      const r = meta.report
      return h('div', { className: 'al-root' }, h(Styles),
        h('div', { className: 'al-card' },
          h('div', { className: 'al-row between' },
            h('div', { className: 'al-row', style: { gap: 6 } }, h('span', { className: 'al-dot' }), h('strong', null, `${t('app.name')} · ${t('report.title')}`),
              h('span', { className: 'al-muted al-small' }, interpolate(t('report.written'), { format: r.format ?? 'markdown', bytes: fmtBytes(r.bytes) }).replace(/\s*·\s*$/, ''))),
            r.written && r.path ? h('button', { type: 'button', className: 'al-btn primary', onClick: () => openFile(joinPath(cwd, r.path)) }, t('report.open')) : null),
          r.written ? null : h('div', { className: 'al-muted al-small' }, t('report.inline')),
          meta.counts ? h(Counts, { counts: meta.counts, t }) : null))
    }

    function AuditGenericCard(props) {
      const { phase, block, t } = props
      if (phase !== 'result') return h('div', { className: 'al-root' }, h(Styles), h('div', { className: 'al-card al-muted' }, `${t('app.name')}…`))
      const text = (block.content ?? []).filter((c) => c.type === 'text').map((c) => c.text).join('\n')
      return h('div', { className: 'al-root' }, h(Styles), h('div', { className: 'al-card' }, h('pre', { className: 'al-snippet', style: { maxHeight: '14em' } }, text)))
    }

    // ── header action ───────────────────────────────────────────────────────
    // The session header only navigates to the tab; the tab owns running,
    // progress and errors, so the transcript stays untouched.
    function AuditHeaderAction({ t, openPanel }) {
      return h('div', { className: 'al-root', 'data-audit-lens-header': 'true', title: t('panel.open') }, h(Styles),
        h('button', { type: 'button', className: 'al-btn icon al-headerbtn', 'aria-label': t('panel.open'), onClick: openPanel },
          h('svg', { width: 14, height: 14, viewBox: '0 0 36 36', 'aria-hidden': 'true' },
            h('path', { d: 'M18 4.5 28.5 8.3V16c0 7.1-4.4 12.8-10.5 15.2C11.9 28.8 7.5 23.1 7.5 16V8.3Z', fill: 'currentColor' }),
            h('circle', { cx: 16, cy: 15.5, r: 5.2, fill: 'none', stroke: 'var(--dsw-alias-bg-layer-2)', strokeWidth: 2.4 })),
          h('span', { className: 'al-header-label' }, t('header.open'))))
    }

    // ── settings page ───────────────────────────────────────────────────────
    const PACKS = ['secrets', 'injection', 'deserialization', 'web', 'crypto', 'path', 'config', 'supply-chain']

    function AuditSettingsSection({ t, sessionId }) {
      const [data, setData] = useState(null)
      const [draft, setDraft] = useState(null)
      const [status, setStatus] = useState('')
      const [errored, setErrored] = useState(false)
      const [busy, setBusy] = useState(false)
      useEffect(() => {
        api(`/config${sessionId ? `?session=${encodeURIComponent(sessionId)}` : ''}`)
          .then((d) => { setData(d); setDraft(JSON.parse(JSON.stringify(d.config))) })
          .catch((e) => { setErrored(true); setStatus(interpolate(t('settings.error'), { message: e.message })) })
      }, [sessionId])
      if (!draft) {
        return h('div', { className: 'al-root al-settings' }, h(Styles), h('div', { className: errored ? 'al-error' : 'al-muted', role: errored ? 'alert' : undefined }, status || t('settings.loading')))
      }
      const set = (path, value) => setDraft((d) => {
        const next = JSON.parse(JSON.stringify(d))
        const keys = path.split('.')
        let target = next
        for (const key of keys.slice(0, -1)) target = target[key] ??= {}
        target[keys[keys.length - 1]] = value
        return next
      })
      const save = async () => {
        setBusy(true); setStatus(''); setErrored(false)
        try {
          await post('/config', { config: draft })
          setStatus(t('settings.saved'))
        } catch (e) {
          setErrored(true); setStatus(e?.code === 'scan-running' ? t('settings.busy') : interpolate(t('settings.error'), { message: e.message }))
        }
        setBusy(false)
      }
      const toggle = (path, checked) => set(path, checked)
      const packLabel = (p) => t(`pack.${p}`)

      const heading = h('div', null,
        h('h3', { style: { margin: 0 } }, t('settings.title')),
        h('p', { className: 'al-muted', style: { margin: '4px 0 0' } }, t('settings.description')))
      const rulesInfo = data?.rules
        ? h('div', { className: 'al-small al-muted' }, interpolate(t('settings.rulesLoaded'), { n: data.rules.count, packs: (data.rules.rulesets ?? []).map((r) => r.name).join(', ') }))
        : null
      const ruleErrors = data?.rules?.errors?.length
        ? h('div', { className: 'al-error', role: 'alert' }, t('settings.ruleErrors'),
            h('ul', { style: { margin: '4px 0 0', paddingInlineStart: 18 } }, data.rules.errors.map((e, i) => h('li', { key: i }, e))))
        : null
      const rulesets = h('div', { className: 'al-field' },
        h('label', null, t('settings.rulesets')),
        h('div', { className: 'al-checks' }, PACKS.map((p) => {
          const on = draft.rulesets.includes(p)
          return h('label', { key: p, className: 'al-check' },
            h('input', { type: 'checkbox', checked: on, onChange: (e) => set('rulesets', e.target.checked ? [...draft.rulesets, p] : draft.rulesets.filter((x) => x !== p)) }),
            packLabel(p))
        })),
        h('div', { className: 'al-small al-muted' }, t('settings.rulesetsHint')))
      const floor = h('div', { className: 'al-field' },
        h('label', { htmlFor: 'al-floor' }, t('settings.floor')),
        h('select', { id: 'al-floor', className: 'al-select', value: draft.severityFloor, onChange: (e) => set('severityFloor', e.target.value) },
          SEVS.map((s) => h('option', { key: s, value: s }, t('sev.' + s)))))
      const concurrency = h('div', { className: 'al-field' },
        h('label', { htmlFor: 'al-concurrency' }, t('settings.concurrency')),
        h('input', { id: 'al-concurrency', className: 'al-input', type: 'number', min: 1, max: 32, value: draft.concurrency, onChange: (e) => set('concurrency', Number(e.target.value)) }))
      const autoScan = h('div', { className: 'al-field' },
        h('label', { className: 'al-switch' },
          h('input', { type: 'checkbox', checked: draft.autoScanOnEdit === true, onChange: (e) => toggle('autoScanOnEdit', e.target.checked) }),
          h('span', { className: 'knob', 'aria-hidden': 'true' }),
          t('settings.autoScan')),
        h('div', { className: 'al-small al-muted' }, t('settings.autoScanHint')))
      const reportDir = h('div', { className: 'al-field' },
        h('label', { htmlFor: 'al-reportdir' }, t('settings.reportDir')),
        h('input', { id: 'al-reportdir', className: 'al-input', value: draft.reportDir, onChange: (e) => set('reportDir', e.target.value) }))
      const external = h('div', { className: 'al-field' },
        h('label', null, t('settings.external')),
        h('div', { className: 'al-row' },
          h('select', { className: 'al-select', value: draft.external?.backend ?? 'none', onChange: (e) => set('external.backend', e.target.value) },
            h('option', { value: 'none' }, t('settings.external.none')),
            h('option', { value: 'semgrep' }, t('settings.external.semgrep'))),
          h('input', { className: 'al-input', placeholder: t('settings.semgrepPath'), 'aria-label': t('settings.semgrepPath'), value: draft.external?.semgrepPath ?? '', onChange: (e) => set('external.semgrepPath', e.target.value) }),
          h('input', { className: 'al-input', placeholder: t('settings.semgrepConfig'), 'aria-label': t('settings.semgrepConfig'), value: draft.external?.semgrepConfig ?? 'auto', onChange: (e) => set('external.semgrepConfig', e.target.value) })))
      const skills = h('div', { className: 'al-field' },
        h('label', { className: 'al-switch' },
          h('input', { type: 'checkbox', checked: draft.skills?.suggest !== false, onChange: (e) => toggle('skills.suggest', e.target.checked) }),
          h('span', { className: 'knob', 'aria-hidden': 'true' }),
          t('settings.skills')),
        h('div', { className: 'al-small al-muted' }, t('settings.skillsHint')),
        h('label', { className: 'al-switch', style: { marginTop: 8 } },
          h('input', { type: 'checkbox', checked: draft.skills?.allowProjectSkills === true, onChange: (e) => toggle('skills.allowProjectSkills', e.target.checked) }),
          h('span', { className: 'knob', 'aria-hidden': 'true' }),
          t('settings.projectSkills')),
        h('div', { className: 'al-small al-muted' }, t('settings.projectSkillsHint')))
      const actions = h('div', { className: 'al-row' },
        h('button', { type: 'button', className: 'al-btn primary', disabled: busy || Boolean(data?.busy), onClick: save }, busy ? t('settings.saving') : t('settings.save')),
        status ? h('span', { className: errored ? 'al-error' : 'al-muted al-small', role: 'status' }, status) : null,
        data?.busy ? h('span', { className: 'al-small al-muted' }, t('settings.busy')) : null)

      return h('div', { className: 'al-root al-settings' }, h(Styles), heading, rulesInfo, ruleErrors, rulesets,
        h('div', { className: 'al-row', style: { gap: 18, alignItems: 'flex-end' } }, floor, concurrency), autoScan, reportDir, external, skills, actions)
    }

    return {
      inject: ['slots', 'locale', 'layout', 'uiSession'],
      apply(ctx) {
        ctx.effect(() => ctx.locale.register(NS, 'en', DICTS.en), 'audit-lens: en')
        ctx.effect(() => ctx.locale.register(NS, 'zh', DICTS.zh), 'audit-lens: zh')

        const registerAll = (registrations) => {
          const disposers = registrations.map((r) => r())
          return () => { for (const d of disposers.reverse()) d() }
        }

        const openPanel = () => {
          try { ctx.layout.selectPanel(PANEL_ID) } catch { /* the panel is not mounted yet */ }
        }
        // The tab is root-scoped, so it follows the main view's Session binding
        // instead of receiving a `sessionId` prop.
        const sessionSource = ctx.uiSession?.adapter?.current
        // Findings and reports open in the right Sidebar; the Session itself
        // stays untouched. Absent service means plain, non-clickable paths.
        const openInSidebar = (sessionId, cwd, path, line) => {
          const sidebarRight = ctx.get('sidebarRight')
          if (!sidebarRight || typeof sidebarRight.openResourceIn !== 'function') return false
          try {
            const address = fileAddress(sessionId, joinPath(cwd, path))
            sidebarRight.openResourceIn(sessionId, address, line ? { params: { line } } : undefined)
            return true
          } catch { return false }
        }

        ctx.slots.inject('main', () => registerAll([
          () => ctx.slots.register({
            name: 'main', key: PANEL_ID, locale: NS,
            inject: () => ({ sessionSource, openInSidebar }),
          }, AuditLensPage),
        ]))

        ctx.slots.inject('sidebar.panellist', () => registerAll([
          () => ctx.slots.register({
            name: 'sidebar.panellist', id: PANEL_ID, order: 20, locale: NS,
            label: () => ctx.locale.bind(NS)('app.name'),
          }, AuditPanelIcon),
        ]))

        ctx.slots.inject('tool.call.toolview', () => registerAll([
          () => ctx.slots.register({ name: 'tool.call.toolview', key: 'audit_scan', locale: NS, inject: () => ({ openPanel }) }, AuditScanCard),
          () => ctx.slots.register({ name: 'tool.call.toolview', key: 'audit_report', locale: NS }, AuditReportCard),
          () => ctx.slots.register({ name: 'tool.call.toolview', key: 'audit_findings', locale: NS }, AuditGenericCard),
          () => ctx.slots.register({ name: 'tool.call.toolview', key: 'audit_triage', locale: NS }, AuditGenericCard),
          () => ctx.slots.register({ name: 'tool.call.toolview', key: 'audit_rules', locale: NS }, AuditGenericCard),
        ]))

        ctx.slots.inject('conversation.session.header.actions', () => registerAll([
          () => ctx.slots.register({ name: 'conversation.session.header.actions', id: 'audit-lens-run', order: 5, locale: NS, inject: () => ({ openPanel }) }, AuditHeaderAction),
        ]))

        ctx.slots.inject('settings.section', () => registerAll([
          () => ctx.slots.register({ name: 'settings.section', id: 'audit-lens', order: 30, label: () => ctx.locale.bind(NS)('settings.title'), locale: NS }, AuditSettingsSection),
        ]))
      },
    }
  },
})

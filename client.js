// AuditLens 客户端：审计透镜页签（main 面板 + 侧边栏行）、工具卡片、
// 会话头部快捷入口与设置页。纯 React（浏览器模块表），只使用主题令牌。
// 分析由智能体完成；界面负责展示已登记漏洞、复核与中文报告导出。
window.__ModuleLoader__.load({
  id: 'dsh-audit-lens',
  factory(require) {
    const React = require('react')
    const { createElement: h, useState, useEffect, useRef, useCallback } = React
    const NS = 'audit-lens'
    const API = '/audit-lens/api'
    const SEVS = ['critical', 'high', 'medium', 'low', 'info']
    const PAGE_SIZE = 100
    // 侧边栏行 id 与它选中的 keyed `main` 面板共用一个 id。
    const PANEL_ID = 'audit-lens'

    const DICTS = {
      en: {
        'app.name': 'AuditLens',
        'panel.subtitle': 'LLM-driven code audit: the agent reads the code and records each vulnerability with its snippet, location, principle and call chain; review and export a Chinese report.',
        'panel.open': 'Open AuditLens',
        'panel.refresh': 'Refresh',
        'panel.report': 'Export Markdown',
        'panel.loading': 'Loading findings…',
        'panel.empty': 'No vulnerabilities recorded yet. Ask the agent to read the code and record findings with audit_record.',
        'panel.noSession': 'Open a session to review its workspace.',
        'panel.filter.severity': 'Severity',
        'panel.filter.status': 'Status',
        'panel.filter.all': 'All',
        'panel.filteredEmpty': 'No findings match these filters.',
        'panel.range': '{from}–{to} of {total}',
        'panel.prev': 'Previous page',
        'panel.reportError': 'Report failed: {message}',
        'panel.allReviewed': 'All reviewed',
        'sev.critical': 'Critical', 'sev.high': 'High', 'sev.medium': 'Medium', 'sev.low': 'Low', 'sev.info': 'Info',
        'status.open': 'open', 'status.confirmed': 'confirmed', 'status.false_positive': 'false positive', 'status.accepted': 'accepted risk', 'status.fixed': 'fixed',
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
        'report.title': 'Audit report',
        'report.written': '{format} report · {bytes}',
        'report.open': 'Open report',
        'report.inline': 'Workspace not writable; report returned inline',
        'report.generating': 'Writing report…',
        'dock.last': 'Audit {time} · {files} findings · critical {critical} / high {high}',
        'dock.review': 'Review {done}/{total}',
        'dock.readonly': 'Read-only mode',
        'dock.loading': 'Loading audit status…',
        'dock.degraded': 'Audit data is stored in .audit-lens/db (storage domain unavailable)',
        'dock.degradedShort': 'Local store',
        'dock.error': 'Audit status unavailable: {message}',
        'card.locate': 'Open file',
        'card.showLess': 'Show less',
        'card.more': 'More details',
        'card.nextPage': 'Next page',
        'card.openPanel': 'Open AuditLens',
        'card.noMeta': 'Audit result details are not available for this replayed call.',
        'scan.completed': 'Audit complete',
        'scan.inProgress': 'Audit in progress',
        'scan.partial': 'Complete with notes',
        'scan.failed': 'Audit failed',
        'scan.cancelled': 'Audit cancelled',
        'scan.noFindings': 'No vulnerabilities recorded',
        'scan.findings': '{n} findings',
        'scan.duration': '{s}s',
        'settings.title': 'AuditLens',
        'settings.description': 'LLM-driven audit workflow: severity floor, report directory and audit skills.',
        'settings.floor': 'Lowest severity shown',
        'settings.reportDir': 'Report directory',
        'settings.skills': 'Suggest audit skills',
        'settings.skillsHint': 'Recommend installed skills that match the finding categories after a record.',
        'settings.projectSkills': 'Project skills from trusted repositories',
        'settings.projectSkillsHint': 'Allow .audit-lens/skills in repositories trusted with /audit-trust-skills.',
        'settings.save': 'Save',
        'settings.saving': 'Saving…',
        'settings.saved': 'Saved. AuditLens reloaded with the new configuration.',
        'settings.error': 'Could not save: {message}',
        'settings.loading': 'Loading settings…',
        'finding.snippet': 'Vulnerable snippet',
        'finding.location': 'Location',
        'finding.principle': 'Root cause',
        'finding.callChain': 'Call chain',
        'finding.noChain': '(no call chain provided)',
        'finding.remediation': 'Remediation',
        'finding.note': 'Review note',
        'finding.confidence': 'confidence',
        'finding.cwe': 'CWE',
        'finding.fingerprint': 'Fingerprint',
        'record.title': 'Vulnerability recorded',
        'record.pending': 'Recording vulnerability…',
        'common.on': 'On', 'common.off': 'Off',
        'common.close': 'Close',
        'punct.colon': ': ', 'punct.dot': ' · ',
      },
      zh: {
        'app.name': '审计透镜',
        'panel.subtitle': '由智能体阅读代码完成分析：用 audit_record 登记每个漏洞的片段代码、代码位置、漏洞原理与调用链，再复核并导出中文报告。',
        'panel.open': '打开审计透镜',
        'panel.refresh': '刷新',
        'panel.report': '导出 Markdown',
        'panel.loading': '正在加载漏洞…',
        'panel.empty': '还没有登记任何漏洞。让智能体阅读代码后用 audit_record 登记。',
        'panel.noSession': '先打开一个会话，再审计它的工作区。',
        'panel.filter.severity': '严重度',
        'panel.filter.status': '状态',
        'panel.filter.all': '全部',
        'panel.filteredEmpty': '没有符合筛选条件的漏洞。',
        'panel.range': '{from}–{to} / {total}',
        'panel.prev': '上一页',
        'panel.reportError': '报告生成失败：{message}',
        'panel.allReviewed': '已全部复核',
        'sev.critical': '严重', 'sev.high': '高危', 'sev.medium': '中危', 'sev.low': '低危', 'sev.info': '提示',
        'status.open': '待处理', 'status.confirmed': '已确认', 'status.false_positive': '误报', 'status.accepted': '接受风险', 'status.fixed': '已修复',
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
        'report.title': '审计报告',
        'report.written': '{format} 报告 · {bytes}',
        'report.open': '打开报告',
        'report.inline': '工作区不可写，报告已内联返回',
        'report.generating': '正在生成报告…',
        'dock.last': '审计 {time} · {files} 条漏洞 · 严重 {critical} / 高危 {high}',
        'dock.review': '复核 {done}/{total}',
        'dock.readonly': '只读模式',
        'dock.loading': '正在加载审计状态…',
        'dock.degraded': '审计数据保存在 .audit-lens/db（存储域不可用）',
        'dock.degradedShort': '本地存储',
        'dock.error': '审计状态不可用：{message}',
        'card.locate': '定位到文件',
        'card.showLess': '收起',
        'card.more': '更多详情',
        'card.nextPage': '下一页',
        'card.openPanel': '在审计透镜中查看',
        'card.noMeta': '此回放调用没有可用的审计结果详情。',
        'scan.completed': '审计完成',
        'scan.inProgress': '审计进行中',
        'scan.partial': '完成（有提示）',
        'scan.failed': '审计失败',
        'scan.cancelled': '审计已取消',
        'scan.noFindings': '还没有登记漏洞',
        'scan.findings': '{n} 条漏洞',
        'scan.duration': '{s}',
        'settings.title': '审计透镜',
        'settings.description': 'LLM 驱动的审计工作流：严重度阈值、报告目录与审计技能。',
        'settings.floor': '最低显示严重度',
        'settings.reportDir': '报告目录',
        'settings.skills': '建议审计技能',
        'settings.skillsHint': '登记漏洞后按类别推荐已安装的技能。',
        'settings.projectSkills': '受信任仓库的项目技能',
        'settings.projectSkillsHint': '允许通过 /audit-trust-skills 信任的仓库中的 .audit-lens/skills。',
        'settings.save': '保存',
        'settings.saving': '保存中…',
        'settings.saved': '已保存，审计透镜已按新配置重新加载。',
        'settings.error': '保存失败：{message}',
        'settings.loading': '正在加载设置…',
        'finding.snippet': '漏洞片段代码',
        'finding.location': '代码位置',
        'finding.principle': '漏洞原理',
        'finding.callChain': '调用链',
        'finding.noChain': '（未提供调用链）',
        'finding.remediation': '修复建议',
        'finding.note': '复核备注',
        'finding.confidence': '置信度',
        'finding.cwe': 'CWE',
        'finding.fingerprint': '指纹',
        'record.title': '已登记漏洞',
        'record.pending': '正在登记漏洞…',
        'common.on': '开', 'common.off': '关',
        'common.close': '关闭',
        'punct.colon': '：', 'punct.dot': ' · ',
      },
    }

    // ── 辅助函数 ───────────────────────────────────────────────────────────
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
.al-dot{width:8px;height:8px;border-radius:50%;background:var(--al-brand);display:inline-block;flex:none}
.al-btn{appearance:none;border:1px solid var(--al-bd2);background:var(--al-bg2);color:var(--al-fg);border-radius:7px;padding:3px 10px;font-size:12px;cursor:pointer;line-height:1.4}
.al-btn:hover{border-color:var(--al-brand)}
.al-btn:disabled{opacity:.5;cursor:default}
.al-btn:focus-visible,.al-btn.link:focus-visible,.al-headerbtn:focus-visible{outline:2px solid var(--al-brand);outline-offset:2px}
.al-btn.primary{background:color-mix(in srgb,var(--al-brand) 16%,transparent);color:var(--al-brand);border-color:color-mix(in srgb,var(--al-brand) 45%,transparent);font-weight:600}
.al-btn.link{border:0;background:none;color:var(--al-brand);padding:0 4px}
.al-btn.icon{display:inline-flex;align-items:center;gap:5px;padding:4px 8px}
.al-finding{display:grid;grid-template-columns:4px 1fr auto;gap:10px;align-items:start;padding:8px 0;border-top:1px solid var(--al-bd)}
.al-finding:first-of-type{border-top:0}
.al-sevbar{width:4px;height:100%;min-height:24px;border-radius:2px}
.al-sevbar.err{background:var(--al-err)}.al-sevbar.warn{background:var(--al-warn)}.al-sevbar.idle{background:var(--al-idle)}
.al-loc{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px;white-space:nowrap}
.al-snippet{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:11.5px;background:var(--al-bg2);border:1px solid var(--al-bd);border-radius:6px;padding:6px 8px;white-space:pre-wrap;word-break:break-word;max-height:12em;overflow:auto;color:var(--al-fg2);margin:4px 0}
.al-code{color:var(--al-fg);max-height:20em}
.al-detail{display:flex;flex-direction:column;gap:10px;margin:8px 0 4px}
.al-detail h4{margin:0;font-size:12px;font-weight:650;color:var(--al-fg2);text-transform:uppercase;letter-spacing:.04em}
.al-detail p{margin:0;white-space:pre-wrap;word-break:break-word}
.al-chain{margin:0;padding-left:20px;display:flex;flex-direction:column;gap:4px}
.al-chain code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:11.5px}
.al-input,.al-select{font:inherit;color:var(--al-fg);background:var(--al-bg2);border:1px solid var(--al-bd2);border-radius:7px;padding:4px 8px}
.al-input{min-width:0;flex:1}
.al-error{color:var(--al-err);font-size:12px}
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
.al-switch{display:inline-flex;align-items:center;gap:8px;cursor:pointer;position:relative}
.al-switch input{appearance:none;width:34px;height:20px;border-radius:999px;background:var(--al-bg2);border:1px solid var(--al-bd2);cursor:pointer;margin:0;position:relative}
.al-switch input:checked{background:var(--al-brand);border-color:var(--al-brand)}
.al-switch .knob{position:absolute;left:17px;top:50%;width:14px;height:14px;margin-top:-7px;border-radius:50%;background:var(--dsw-alias-bg-base);pointer-events:none;transition:transform .15s}
.al-switch input:checked~.knob{transform:translateX(14px)}
.al-loc{max-width:100%;overflow:hidden;text-overflow:ellipsis}
.al-headerbtn{background:transparent;border-color:transparent;color:var(--al-fg)}
.al-header-label{white-space:nowrap}
@media (max-width:520px){.al-header-label{display:none}}
@media (hover:hover){.al-headerbtn:hover{background:var(--al-bg2);border-color:var(--al-bd2)}.al-btn.link:hover{text-decoration:underline}}
@media (prefers-reduced-motion:reduce){.al-switch .knob{transition:none}}
`

    function Styles() { return h('style', { 'data-al-style': 'true' }, CSS) }

    // ── 会话来源 ───────────────────────────────────────────────────────────
    // 全局 main 面板没有 Session 绑定，跟随主视图当前 Session 的发布绑定。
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

    /** 读取审计状态；没有正在运行的扫描，只需按需刷新。 */
    function useAuditStatus(sessionId, enabled = true) {
      const [state, setState] = useState({ loading: true })
      const load = useCallback(async () => {
        if (!sessionId) { setState({ loading: false }); return }
        try {
          const s = await api(`/status?session=${encodeURIComponent(sessionId)}`)
          setState({ loading: false, ...s })
        } catch (error) {
          setState((prev) => ({ ...prev, loading: false, error: String(error?.message ?? error) }))
        }
      }, [sessionId])
      useEffect(() => { if (enabled) void load() }, [enabled, load])
      return { state, refresh: load }
    }

    function Counts({ counts, t }) {
      const c = counts ?? {}
      return h('div', { className: 'al-row' }, SEVS.filter((s) => c[s]).map((s) => h('span', { key: s, className: `al-chip ${sevClass(s)}` }, `${t('sev.' + s)} ${c[s]}`)))
    }

    function DetailSection({ title, children }) {
      return h('section', null, h('h4', null, title), children)
    }

    function CallChain({ chain, t }) {
      if (!Array.isArray(chain) || chain.length === 0) return h('p', { className: 'al-muted al-small' }, t('finding.noChain'))
      return h('ol', { className: 'al-chain' }, chain.map((step, i) => h('li', { key: i },
        h('code', null, `${step.file ?? ''}${step.line ? `:${step.line}` : ''}`),
        step.symbol ? h('span', { className: 'al-muted' }, ` — ${step.symbol}`) : null,
        step.code ? h('pre', { className: 'al-snippet' }, step.code) : null)))
    }

    function FindingDetail({ f, t }) {
      return h('div', { className: 'al-detail' },
        h(DetailSection, { title: t('finding.snippet') }, h('pre', { className: 'al-snippet al-code' }, f.snippet)),
        h(DetailSection, { title: t('finding.location') },
          h('div', { className: 'al-loc' }, `${f.file}:${f.line}${f.endLine && f.endLine !== f.line ? `–${f.endLine}` : ''}`),
          h('div', { className: 'al-small al-muted' }, `${t('finding.confidence')} ${f.confidence ?? 'medium'}${f.cwe?.length ? ` · ${t('finding.cwe')} ${f.cwe.join('、')}` : ''}`)),
        h(DetailSection, { title: t('finding.principle') }, h('p', null, f.principle ?? '')),
        h(DetailSection, { title: t('finding.callChain') }, h(CallChain, { chain: f.callChain, t })),
        f.remediation ? h(DetailSection, { title: t('finding.remediation') }, h('p', null, f.remediation)) : null,
        f.note ? h(DetailSection, { title: t('finding.note') }, h('p', null, f.note)) : null)
    }

    // ── 复核控件 ────────────────────────────────────────────────────────────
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
            f.cwe?.length ? h('span', { className: 'al-small al-muted' }, Array.isArray(f.cwe) ? f.cwe.join(', ') : String(f.cwe)) : null),
          h('div', { className: 'al-ellipsis', title: f.message }, f.message),
          openFile ? h('button', { type: 'button', className: 'al-btn link al-loc', title: t('card.locate'), onClick: () => openFile(joinPath(cwd, f.file), { line: f.line }) }, loc) : h('span', { className: 'al-loc al-muted' }, loc),
          expanded ? h(FindingDetail, { f, t }) : null,
          showTriage ? h(TriageControls, { finding: f, onDone: onTriage, sessionId, t }) : null),
        h('button', { type: 'button', className: 'al-btn', onClick: () => setExpanded((v) => !v), 'aria-expanded': expanded, 'aria-label': expanded ? t('card.showLess') : t('card.more') }, expanded ? '▴' : '▾'))
    }

    // ── 审计透镜页签 ────────────────────────────────────────────────────────
    function AuditLensPage({ sessionSource, openInSidebar, t }) {
      const sessionId = useSessionKey(sessionSource)
      const { state, refresh } = useAuditStatus(sessionId)
      const [severity, setSeverity] = useState('all')
      const [statusFilter, setStatusFilter] = useState('all')
      const [page, setPage] = useState(null)
      // 游标只能向前翻页，保留走过的游标才能实现“上一页”。
      const [cursor, setCursor] = useState(null)
      const [trail, setTrail] = useState([])
      const [loading, setLoading] = useState(false)
      const [report, setReport] = useState({ busy: false, path: '', error: '', inline: '' })
      const audit = state.audit
      const cwd = state.cwd
      const auditId = audit?.auditId
      const triage = state.triage ?? {}
      const reviewed = (triage.confirmed ?? 0) + (triage.false_positive ?? 0) + (triage.accepted ?? 0)
      const reviewTotal = (triage.total ?? 0) - (triage.fixed ?? 0)
      const loadSeq = useRef(0)

      const load = useCallback(async () => {
        if (!sessionId) return
        const token = ++loadSeq.current
        setLoading(true)
        try {
          const params = new URLSearchParams({ session: sessionId, limit: String(PAGE_SIZE), floor: 'info' })
          if (auditId) params.set('audit', auditId)
          if (severity !== 'all') params.set('severity', severity)
          if (statusFilter !== 'all') params.set('status', statusFilter)
          if (cursor) params.set('cursor', cursor)
          const next = await api(`/findings?${params.toString()}`)
          if (token === loadSeq.current) setPage(next)
        } catch (error) {
          if (token === loadSeq.current) setPage({ items: [], total: 0, error: String(error?.message ?? error) })
        }
        if (token === loadSeq.current) setLoading(false)
      }, [sessionId, auditId, severity, statusFilter, cursor])

      useEffect(() => { void load() }, [load, auditId])
      useEffect(() => { setTrail([]); setCursor(null) }, [auditId, sessionId])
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

      const makeReport = async () => {
        if (!auditId) return
        setReport({ busy: true, path: '', error: '', inline: '' })
        try {
          const r = await post('/report', { auditId, format: 'markdown' })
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
      const statusTitle = !audit ? '' : audit.status === 'failed' ? t('scan.failed') : audit.status === 'in_progress' ? t('scan.inProgress') : t('scan.completed')
      const empty = !state.loading && !audit && !state.error

      const head = h('header', { className: 'al-page-head' },
        h('div', null,
          h('h2', { className: 'al-page-title' }, t('app.name')),
          h('p', { className: 'al-page-sub al-muted' }, t('panel.subtitle')),
          cwd ? h('p', { className: 'al-page-sub al-muted al-loc', title: cwd }, cwd) : null),
        h('div', { className: 'al-page-actions' },
          h('button', { type: 'button', className: 'al-btn', disabled: state.loading || !sessionId, onClick: () => refresh() }, t('panel.refresh')),
          h('button', { type: 'button', className: 'al-btn primary', disabled: report.busy || !auditId || !sessionId, onClick: makeReport }, report.busy ? t('report.generating') : t('panel.report'))))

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
                h('span', { className: 'al-dot', 'aria-hidden': 'true' }),
                h('strong', null, statusTitle),
                audit
                  ? h('span', { className: 'al-small al-muted', role: 'status' }, interpolate(t('dock.last'), { time: fmtTime(audit.startedAt), files: audit.findings ?? 0, critical: audit.counts?.critical ?? 0, high: audit.counts?.high ?? 0 }))
                  : null,
                audit
                  ? (reviewTotal > 0
                      ? h('span', { className: `al-chip ${reviewed >= reviewTotal ? 'ok' : 'idle'}` }, interpolate(t('dock.review'), { done: reviewed, total: reviewTotal }))
                      : (triage.total ?? 0) > 0 ? h('span', { className: 'al-chip ok' }, t('panel.allReviewed')) : null)
                  : null),
              h('div', { className: 'al-row', style: { gap: 6 } },
                state.strict ? h('span', { className: 'al-chip warn' }, t('dock.readonly')) : null,
                state.degraded ? h('span', { className: 'al-chip warn', title: t('dock.degraded') }, t('dock.degradedShort')) : null,
                audit ? h(Counts, { counts: audit.counts, t }) : null)))

      const severityOptions = [['all', t('panel.filter.all')]].concat(SEVS.map((s) => [s, t('sev.' + s)]))
      const statusOptions = [
        ['all', t('panel.filter.all')], ['open', t('status.open')], ['confirmed', t('status.confirmed')],
        ['false_positive', t('status.false_positive')], ['accepted', t('status.accepted')], ['fixed', t('status.fixed')],
      ]
      const noRows = page && page.items.length === 0 && !page.error

      return h('div', { className: 'al-root al-page' }, h(Styles), head,
        state.error ? h('div', { className: 'al-error al-small', role: 'alert' }, interpolate(t('dock.error'), { message: state.error })) : null,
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

    // ── 工具卡片 ────────────────────────────────────────────────────────────
    function AuditRecordCard(props) {
      const { phase, block, t, openPanel } = props
      if (phase !== 'result') return h('div', { className: 'al-root' }, h(Styles), h('div', { className: 'al-card al-muted' }, `${t('app.name')} · ${t('record.pending')}`))
      const meta = block.meta
      if (block.isError || !meta?.finding) {
        const text = (block.content ?? []).filter((c) => c.type === 'text').map((c) => c.text).join('\n')
        return h('div', { className: 'al-root' }, h(Styles), h('div', { className: 'al-card' }, h('pre', { className: 'al-snippet', style: { maxHeight: '14em' } }, text)))
      }
      const f = meta.finding
      return h('div', { className: 'al-root' }, h(Styles),
        h('div', { className: 'al-card' },
          h('div', { className: 'al-row between' },
            h('div', { className: 'al-row', style: { gap: 6 } }, h('span', { className: `al-chip ${sevClass(f.severity)}` }, t('sev.' + f.severity)), h('strong', null, t('record.title'))),
            h('button', { type: 'button', className: 'al-btn primary', onClick: openPanel }, t('card.openPanel'))),
          h('div', { className: 'al-ellipsis', title: f.message }, f.message),
          h('div', { className: 'al-row', style: { gap: 6 } }, h('span', { className: 'al-loc al-muted' }, `${f.file}:${f.line}`), meta.counts ? h(Counts, { counts: meta.counts, t }) : null)))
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
            r.written && r.path && openFile ? h('button', { type: 'button', className: 'al-btn primary', onClick: () => openFile(joinPath(cwd, r.path)) }, t('report.open')) : null),
          r.written ? null : h('div', { className: 'al-muted al-small' }, t('report.inline')),
          meta.counts ? h(Counts, { counts: meta.counts, t }) : null))
    }

    function AuditGenericCard(props) {
      const { phase, block, t } = props
      if (phase !== 'result') return h('div', { className: 'al-root' }, h(Styles), h('div', { className: 'al-card al-muted' }, `${t('app.name')}…`))
      const text = (block.content ?? []).filter((c) => c.type === 'text').map((c) => c.text).join('\n')
      return h('div', { className: 'al-root' }, h(Styles), h('div', { className: 'al-card' }, h('pre', { className: 'al-snippet', style: { maxHeight: '14em' } }, text)))
    }

    // ── 会话头部入口 ────────────────────────────────────────────────────────
    function AuditHeaderAction({ t, openPanel }) {
      return h('div', { className: 'al-root', 'data-audit-lens-header': 'true', title: t('panel.open') }, h(Styles),
        h('button', { type: 'button', className: 'al-btn icon al-headerbtn', 'aria-label': t('panel.open'), onClick: openPanel },
          h('svg', { width: 14, height: 14, viewBox: '0 0 36 36', 'aria-hidden': 'true' },
            h('path', { d: 'M18 4.5 28.5 8.3V16c0 7.1-4.4 12.8-10.5 15.2C11.9 28.8 7.5 23.1 7.5 16V8.3Z', fill: 'currentColor' }),
            h('circle', { cx: 16, cy: 15.5, r: 5.2, fill: 'none', stroke: 'var(--dsw-alias-bg-layer-2)', strokeWidth: 2.4 })),
          h('span', { className: 'al-header-label' }, t('panel.open'))))
    }

    // ── 设置页 ──────────────────────────────────────────────────────────────
    function AuditSettingsSection({ t, sessionId }) {
      const [draft, setDraft] = useState(null)
      const [status, setStatus] = useState('')
      const [errored, setErrored] = useState(false)
      const [busy, setBusy] = useState(false)
      useEffect(() => {
        api(`/config${sessionId ? `?session=${encodeURIComponent(sessionId)}` : ''}`)
          .then((d) => { setDraft(JSON.parse(JSON.stringify(d.config))) })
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
          setErrored(true); setStatus(interpolate(t('settings.error'), { message: e.message }))
        }
        setBusy(false)
      }
      const heading = h('div', null,
        h('h3', { style: { margin: 0 } }, t('settings.title')),
        h('p', { className: 'al-muted', style: { margin: '4px 0 0' } }, t('settings.description')))
      const floor = h('div', { className: 'al-field' },
        h('label', { htmlFor: 'al-floor' }, t('settings.floor')),
        h('select', { id: 'al-floor', className: 'al-select', value: draft.severityFloor, onChange: (e) => set('severityFloor', e.target.value) },
          SEVS.map((s) => h('option', { key: s, value: s }, t('sev.' + s)))))
      const reportDir = h('div', { className: 'al-field' },
        h('label', { htmlFor: 'al-reportdir' }, t('settings.reportDir')),
        h('input', { id: 'al-reportdir', className: 'al-input', value: draft.reportDir, onChange: (e) => set('reportDir', e.target.value) }))
      const skills = h('div', { className: 'al-field' },
        h('label', { className: 'al-switch' },
          h('input', { type: 'checkbox', checked: draft.skills?.suggest !== false, onChange: (e) => set('skills.suggest', e.target.checked) }),
          h('span', { className: 'knob', 'aria-hidden': 'true' }),
          t('settings.skills')),
        h('div', { className: 'al-small al-muted' }, t('settings.skillsHint')),
        h('label', { className: 'al-switch', style: { marginTop: 8 } },
          h('input', { type: 'checkbox', checked: draft.skills?.allowProjectSkills === true, onChange: (e) => set('skills.allowProjectSkills', e.target.checked) }),
          h('span', { className: 'knob', 'aria-hidden': 'true' }),
          t('settings.projectSkills')),
        h('div', { className: 'al-small al-muted' }, t('settings.projectSkillsHint')))
      const actions = h('div', { className: 'al-row' },
        h('button', { type: 'button', className: 'al-btn primary', disabled: busy, onClick: save }, busy ? t('settings.saving') : t('settings.save')),
        status ? h('span', { className: errored ? 'al-error' : 'al-muted al-small', role: 'status' }, status) : null)

      return h('div', { className: 'al-root al-settings' }, h(Styles), heading,
        h('div', { className: 'al-row', style: { gap: 18, alignItems: 'flex-end' } }, floor, reportDir), skills, actions)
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
          try { ctx.layout.selectPanel(PANEL_ID) } catch { /* 面板尚未挂载 */ }
        }
        // 页签是 root 作用域，跟随主视图当前 Session 绑定。
        const sessionSource = ctx.uiSession?.adapter?.current
        // 漏洞与报告在右侧 Sidebar 打开；没有该服务时只显示纯文本路径。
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
          () => ctx.slots.register({ name: 'tool.call.toolview', key: 'audit_record', locale: NS, inject: () => ({ openPanel }) }, AuditRecordCard),
          () => ctx.slots.register({ name: 'tool.call.toolview', key: 'audit_report', locale: NS }, AuditReportCard),
          () => ctx.slots.register({ name: 'tool.call.toolview', key: 'audit_findings', locale: NS }, AuditGenericCard),
          () => ctx.slots.register({ name: 'tool.call.toolview', key: 'audit_triage', locale: NS }, AuditGenericCard),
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

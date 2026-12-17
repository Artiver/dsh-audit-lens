// 斜杠命令：人的入口。全部调用 AuditService 的同一组方法，
// 因此结果与错误和工具、HTTP 路由完全一致。
import { truncate, formatMs } from './util.js'

/** @param {import('./service.js').AuditService} service @param {any} ctx */
export function defineCommands(service, ctx) {
  const cwdOf = async (agent) => {
    try {
      const dir = ctx.get('workingDirectory')?.get?.(agent.session)
      if (dir) return dir
    } catch { /* 继续回退 */ }
    return agent.session?.header?.cwd ?? ctx.get('workingDirectory')?.defaultDirectory ?? process.cwd()
  }

  /** @param {any} status @param {number} top */
  const summaryText = (status, top = 10) => {
    const audit = status.audit
    if (!audit) return '还没有审计记录。请让智能体阅读代码后调用 audit_record 登记漏洞。'
    const counts = audit.counts ?? {}
    const triage = status.triage ?? {}
    const lines = [
      `审计记录 ${audit.auditId}：${audit.status === 'completed' ? '已完成' : audit.status === 'in_progress' ? '进行中' : '失败'} · ${audit.findings} 条漏洞 · 用时 ${formatMs(Math.max(0, (audit.endedAt ?? Date.now()) - audit.startedAt))}`,
      `  严重 ${counts.critical ?? 0} · 高危 ${counts.high ?? 0} · 中危 ${counts.medium ?? 0} · 低危 ${counts.low ?? 0} · 提示 ${counts.info ?? 0}${audit.suppressed ? ` · 已抑制 ${audit.suppressed}` : ''}`,
      `  复核：待处理 ${triage.open ?? 0} · 已确认 ${triage.confirmed ?? 0} · 误报 ${triage.false_positive ?? 0} · 接受风险 ${triage.accepted ?? 0}`,
    ]
    if (audit.model) lines.push(`  分析模型：${audit.model}`)
    if (audit.suggestedSkills?.length) lines.push(`  建议技能：${audit.suggestedSkills.map(s => `${s.name}（${s.reason}）`).join('，')}`)
    lines.push('  用 audit_findings 查看详情，/audit-report 导出报告。')
    return lines.join('\n').slice(0, 8000)
  }

  return [
    {
      name: 'audit-report',
      description: '导出最近一次审计的中文报告（Markdown、SARIF 或 HTML）',
      input: { hint: '[md|sarif|html]' },
      async handler(invocation) {
        try {
          const raw = invocation.rawInput.trim().toLowerCase()
          const format = raw.startsWith('sarif') ? 'sarif' : raw.startsWith('html') ? 'html' : 'markdown'
          const cwd = await cwdOf(invocation.agent)
          const r = await service.report({ cwd, format })
          if (r.written) return { kind: 'success', text: `报告已写入 ${r.path}（${r.bytes} 字节）：${r.summary.findings} 条漏洞，严重 ${r.summary.counts.critical}，高危 ${r.summary.counts.high}${r.summary.truncated ? ' · 已按大小上限截断' : ''}。` }
          return { kind: 'success', text: truncate(`工作区不可写（${r.reason ?? '只读'}），报告正文如下：\n\n${r.inline ?? ''}`, 6000) }
        } catch (error) {
          return { kind: 'error', text: `报告生成失败：${error instanceof Error ? error.message : String(error)}` }
        }
      },
    },
    {
      name: 'audit-status',
      description: '显示最近一次审计的漏洞计数与复核进度',
      async handler(invocation) {
        try {
          const cwd = await cwdOf(invocation.agent)
          const status = await service.statusFor(invocation.agent.id, cwd)
          const mode = status.strict ? '\n只读审计模式已开启：write、edit、apply_patch 与 shell 工具被阻断。' : ''
          return { kind: 'success', text: summaryText(status) + mode }
        } catch (error) {
          return { kind: 'error', text: `状态读取失败：${error instanceof Error ? error.message : String(error)}` }
        }
      },
    },
    {
      name: 'audit-mode',
      description: '切换只读审计模式（阻断 write、edit、apply_patch 与 shell 工具）',
      input: { hint: '[readonly|off|status]' },
      async handler(invocation) {
        try {
          const arg = invocation.rawInput.trim().toLowerCase()
          if (arg === '' || arg === 'status') {
            const on = service.isStrict(invocation.agent.id)
            return { kind: 'success', text: on ? '只读审计模式已开启。/audit-mode off 恢复写入与 shell 工具。' : '只读审计模式未开启。/audit-mode readonly 会在本会话阻断 write/edit/apply_patch/shell 工具。' }
          }
          if (arg !== 'readonly' && arg !== 'on' && arg !== 'off') return { kind: 'error', text: '用法：/audit-mode readonly | off' }
          const on = arg !== 'off'
          await service.setStrict(invocation.agent.id, on)
          return { kind: 'success', text: on ? '只读审计模式已开启：write、edit、apply_patch 与 shell 工具在本会话被阻断。/audit-mode off 恢复。' : '只读审计模式已关闭：写入与 shell 工具恢复可用。' }
        } catch (error) {
          return { kind: 'error', text: `模式切换失败：${error instanceof Error ? error.message : String(error)}` }
        }
      },
    },
    {
      name: 'audit-trust-skills',
      description: '信任或取消信任本仓库的 .audit-lens/skills（项目技能本质是提示词）',
      input: { hint: 'on|off' },
      async handler(invocation) {
        try {
          const arg = invocation.rawInput.trim().toLowerCase()
          if (arg !== 'on' && arg !== 'off') return { kind: 'error', text: '用法：/audit-trust-skills on | off。仓库内的技能就是提示词，只信任你已审阅的仓库。' }
          const cwd = await cwdOf(invocation.agent)
          const roots = await service.trustSkills(cwd, arg === 'on')
          return { kind: 'success', text: arg === 'on' ? `已信任 ${cwd} 的项目技能。AuditLens 会重新加载配置，之后的审计会推荐 ${cwd}/.audit-lens/skills 中的技能。` : `已取消信任 ${cwd} 的项目技能。仍有 ${roots.length} 个受信任根目录。` }
        } catch (error) {
          return { kind: 'error', text: `信任设置失败：${error instanceof Error ? error.message : String(error)}` }
        }
      },
    },
  ]
}

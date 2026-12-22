// 每个会话生成的短系统提示：说明 AuditLens 是“LLM 分析 + 记录”工作流，
// 以及默认阈值与报告目录；方法论在 audit-lens-playbook 技能里。

/** @param {import('./service.js').AuditService} service @param {any} context AssembleContext */
export function buildPromptSection(service, context) {
  const sessionId = context?.session?.id
  const strict = sessionId !== undefined ? service.isStrict(sessionId) : service.config.strictModeDefault
  const lines = ['AuditLens（审计透镜）不包含本地静态扫描器：由你阅读代码完成安全分析，确认漏洞后用 audit_record 登记（必须给出漏洞片段代码、代码位置、漏洞原理、调用链），再按需复核并用中文导出报告。']
  lines.push('长时审计中每个步骤只登记一条漏洞并保持字段精简；完整报告用 audit_report 导出，不要在回复里重述。')
  if (strict) lines.push('本会话已开启只读审计模式：write、edit、apply_patch 与 shell 工具被阻断；只做分析与报告，直到用户关闭。')
  lines.push(`默认严重度阈值 "${service.config.severityFloor}"，报告写入 ${service.config.reportDir}。完整方法见 audit-lens-playbook 技能。`)
  return lines.join('\n')
}

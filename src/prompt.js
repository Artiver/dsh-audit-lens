// A short, stable system-prompt section generated per session: the mode and
// defaults the model must know before acting. Methodology lives in the skill.

/** @param {import('./service.js').AuditService} service @param {any} context AssembleContext */
export function buildPromptSection(service, context) {
  const sessionId = context?.session?.id
  const strict = sessionId !== undefined ? service.isStrict(sessionId) : service.config.strictModeDefault
  const lines = ['AuditLens (code audit) is available: audit_scan runs a static scan (no repository code is executed) and returns top findings with file:line; review each finding by reading the code before deciding, then record decisions with audit_triage.']
  if (strict) lines.push('Read-only audit mode is ON for this session: write, edit, apply_patch and shell tools are blocked until the user turns it off; analyze and report only.')
  lines.push(`Defaults: severity floor "${service.config.severityFloor}", reports in ${service.config.reportDir}. Load the audit-lens-playbook skill for the full method.`)
  return lines.join('\n')
}

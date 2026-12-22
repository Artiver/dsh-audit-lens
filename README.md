# AuditLens（审计透镜）— `dsh-audit-lens`

面向 DeepSeek Harness `0.3.0-rc.1` 的 LLM 驱动代码审计：**没有本地静态规则引擎，也没有外部扫描器**。由智能体（LLM）阅读代码完成分析，用 `audit_record` 登记每个漏洞的**漏洞片段代码、代码位置、漏洞原理、调用链**；插件负责持久化、复核状态与**全中文报告**（Markdown / SARIF 2.1.0 / 自包含 HTML），全部在独立的 **审计透镜** 页签里完成，不占用会话区域。

**LLM 负责分析，插件负责记录、复核与报告。**

## 安装

```
Plugins → Add plugin → /mnt/c/Users/Admin/Documents/Github/dsh-audit-lens
```

或让智能体执行 `plugin_manager` 的 `install_bundle`，目标为该目录。

## 使用

| 入口 | 作用 |
|---|---|
| “审计一下这个仓库” | 模型加载 `audit-lens-playbook` 技能，阅读代码后用 `audit_record` 逐条登记漏洞 |
| `audit_record` | 登记一条漏洞：片段代码、代码位置、漏洞原理、调用链（必填） |
| `audit_findings` | 分页查看已登记漏洞，含片段、原理、调用链与复核状态 |
| `audit_triage` | 记录复核决定：确认 / 误报 / 接受风险 / 重新打开 |
| `audit_report` | 导出中文报告（Markdown、SARIF 2.1.0、自包含 HTML） |
| `/audit-report [md\|sarif\|html]` | 导出最近一次审计的报告 |
| `/audit-status` | 查看漏洞计数与复核进度 |
| `/audit-mode readonly` / `off` | 本会话阻断 write/edit/apply_patch/shell 工具 |
| `/audit-trust-skills on\|off` | 信任（或取消信任）仓库内的 `.audit-lens/skills` |
| 审计透镜页签（侧边栏行 · 会话头部盾牌） | 按严重度与状态筛选、展开查看四段证据、复核、导出报告 |
| 设置 → 审计透镜 | 严重度阈值、报告目录、审计技能 |

工具：`audit_record`、`audit_findings`、`audit_triage`、`audit_report`。

## 报告固定内容

每一条漏洞在报告中都按同一顺序呈现，全程中文：

1. **漏洞片段代码** —— 带行号的代码围栏，凭据自动遮蔽；
2. **代码位置** —— `文件:行`（可含结束行、列号）；
3. **漏洞原理** —— 数据来源、缺失的校验、攻击者收益与后果；
4. **调用链** —— 从入口到危险点的有序步骤，每步带 `file:line`、符号与必要代码摘录。

另有修复建议、复核备注与 CWE 等辅助信息；`fixed` 由后续审计自动判定，不能手动设置。

## 长时审计与输出上限

长时审计如果出现“已达到输出 token 上限”，是 DSH 报告当前**单个模型步骤**触达了输出上限（不是会话总配额）：该步骤被截断，这一步里的 `audit_record` 等工具调用不会执行或写入，需要发送“继续”续跑。降低触发概率：

- **一步一条**：每个步骤只登记一条漏洞，字段按 playbook 预算保持精简；完整报告交给 `audit_report`，不要在回复里重述。
- **降低推理开销**：在模型菜单中选择较低的推理强度（推理 token 也计入输出上限），或换输出上限更高的模型。
- **控制上下文**：按目录/模块分批审计，每批导出报告后 `/compact` 或另开会话；读大文件用 `grep` + `read` 的 `offset`/`limit`。
- **校准路由能力**：把 profile 中该模型的 `contextWindow` / `maxTokens` 设成网关的真实能力，并让自动压缩更早触发。
- **触发之后**：先用 `audit_findings` 或 `/audit-status` 确认已写入的条目，再发送“继续”；未写入的重新登记即可（同一片段会合并并保留复核状态）。

## 目录结构

```
index.js, client.js     宿主与客户端（页签、工具卡片、头部入口、设置页）
src/findings.js         漏洞模型：严重度、置信度、类别、调用链归一化
src/service.js          工具、命令与 HTTP 路由共用的唯一实现
src/tools.js            audit_record / audit_findings / audit_triage / audit_report
src/commands.js         斜杠命令入口
src/report.js           全中文 Markdown / SARIF 2.1.0 / 自包含 HTML
src/store.js            storage domain `audit_lens`，不可用时退回 .audit-lens/db
src/http.js             /audit-lens/api/*（仅所有者）
src/redact.js           片段代码与凭据遮蔽
src/fingerprint.js      指纹与去重
src/ignore.js           内联指令与 .audit-lens/ignore.yml
src/skills.js           内置方法技能与项目技能
skills/playbook.md      审计方法论（注册为技能）
test/                   node:test：单元、服务、HTTP
```

抑制方式：`.audit-lens/ignore.yml` 与 `// audit-lens-disable-next-line <rule>` 注释（规则 ID 形如 `llm-injection`）。

运行测试：`node --test test/`。

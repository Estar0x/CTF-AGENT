---
theme: default
title: 基于 Agent 的 CTF Web 自动渗透测试系统设计与实现
info: 课程项目答辩
layout: cover
mdc: true
drawings: false
transition: slide-left
---

# 基于 Agent 的 CTF Web 自动渗透测试系统设计与实现

<div class="cover-subtitle">课程大作业汇报 / CTF Web / Agent</div>

<div class="cover-meta-row">
  <div class="cover-meta-card">
    <div class="cover-meta-label">组员</div>
    <div class="cover-meta-value">许恒珲 丁兆伦 李坤泽 陆皓诚</div>
  </div>
  <div class="cover-meta-card">
    <div class="cover-meta-label">课程</div>
    <div class="cover-meta-value">软件安全</div>
  </div>
  <div class="cover-meta-card">
    <div class="cover-meta-label">日期</div>
    <div class="cover-meta-value">2026 年 4 月</div>
  </div>
</div>

<style scoped>
.cover-subtitle {
  margin-top: 18px;
  display: inline-flex;
  align-items: center;
  padding: 10px 16px;
  border-radius: 999px;
  font-size: 22px;
  line-height: 1.35;
  color: rgba(255, 255, 255, 0.9);
  background: rgba(255, 255, 255, 0.06);
  border: 1px solid rgba(255, 255, 255, 0.12);
}

.cover-meta-row {
  margin-top: 36px;
  display: grid;
  grid-template-columns: 2.2fr 1.1fr 1.1fr;
  gap: 16px;
  max-width: 1180px;
}

.cover-meta-card {
  min-height: 118px;
  padding: 18px 20px;
  border-radius: 20px;
  background: rgba(255, 255, 255, 0.05);
  border: 1px solid rgba(255, 255, 255, 0.12);
  display: flex;
  flex-direction: column;
  justify-content: center;
}

.cover-meta-label {
  font-size: 14px;
  letter-spacing: 0.12em;
  text-transform: uppercase;
  opacity: 0.68;
  margin-bottom: 10px;
}

.cover-meta-value {
  font-size: 28px;
  line-height: 1.35;
  color: rgba(255, 255, 255, 0.96);
}
</style>

<style>
:global(.col-right.part3-mech) {
  padding-left: 30px;
  margin-left: 22px;
}

:global(.col-right.part3-mech .slidev-code-wrapper) {
  margin-top: 10px !important;
  overflow: auto !important;
  border-radius: 18px;
  border: 1px solid rgba(255, 255, 255, 0.12);
  background: rgba(255, 255, 255, 0.045);
}

:global(.col-right.part3-mech pre.slidev-code) {
  margin: 0 !important;
  padding: 16px 18px !important;
  font-size: 1em !important;
  line-height: 1.62 !important;
  background: transparent !important;
}

:global(.col-right.part3-mech p) {
  margin-top: 6px !important;
  font-size: 15.2px;
  line-height: 1.45;
  color: rgba(255, 255, 255, 0.86);
}

:global(.col-right.part3-loop .slidev-code-wrapper) {
  max-height: 336px !important;
}

:global(.col-right.part3-dual .slidev-code-wrapper) {
  max-height: 160px !important;
}

:global(.col-right.part3-single .slidev-code-wrapper) {
  max-height: 246px !important;
}

:global(.col-right.part3-guardrails .slidev-code-wrapper) {
  max-height: 332px !important;
}

:global(.col-right.part3-enrichment .slidev-code-wrapper) {
  max-width: 92% !important;
  margin-left: auto !important;
  margin-right: auto !important;
}

:global(.col-left.part3-loop .loop-note-panel) {
  margin-top: 10px;
  padding: 20px 18px 16px;
  border: 1px solid rgba(255, 255, 255, 0.12);
  border-radius: 16px;
  background: rgba(255, 255, 255, 0.045);
}

:global(.col-left.part3-loop .loop-note-list) {
  margin: 0;
  padding-left: 18px;
}

:global(.col-left.part3-loop .loop-note-list li) {
  margin-bottom: 12px;
  font-size: 1em;
  line-height: 1.7;
}

:global(.col-left.part3-loop .loop-note-list li:last-child) {
  margin-bottom: 0;
}

:global(.col-left.part3-mech .part3-note-panel) {
  margin-top: 10px;
  padding: 20px 18px 16px;
  border: 1px solid rgba(255, 255, 255, 0.12);
  border-radius: 16px;
  background: rgba(255, 255, 255, 0.045);
}

:global(.col-left.part3-mech .part3-note-list) {
  margin: 0;
  padding-left: 18px;
}

:global(.col-left.part3-mech .part3-note-list li) {
  margin-bottom: 12px;
  font-size: 1em;
  line-height: 1.68;
}

:global(.col-left.part3-mech .part3-note-list li:last-child) {
  margin-bottom: 0;
}

:global(.summary-outlook-slide .summary-grid) {
  margin-top: 26px;
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 22px;
}

:global(.summary-outlook-slide .summary-card) {
  min-height: 396px;
  padding: 22px 22px 18px;
  border-radius: 18px;
  border: 1px solid rgba(255, 255, 255, 0.12);
  background: rgba(255, 255, 255, 0.045);
}

:global(.summary-outlook-slide .summary-card h3) {
  margin: 0 0 14px;
  font-size: 28px;
  line-height: 1.25;
}

:global(.summary-outlook-slide .summary-card ul) {
  margin: 0;
  padding-left: 20px;
}

:global(.summary-outlook-slide .summary-card li) {
  margin-bottom: 12px;
  font-size: 1em;
  line-height: 1.68;
}

:global(.summary-outlook-slide .summary-card li:last-child) {
  margin-bottom: 0;
}
</style>

---

# 目录


<div class="toc-board">
  <div class="toc-card">
    <div class="toc-num">01</div>
    <div class="toc-main">
      <div class="toc-title">项目定位</div>
      <div class="toc-desc">问题背景、目标定义、项目范围</div>
    </div>
  </div>

  <div class="toc-card">
    <div class="toc-num">02</div>
    <div class="toc-main">
      <div class="toc-title">总体设计</div>
      <div class="toc-desc">生命周期、核心洞察、系统主链</div>
    </div>
  </div>

  <div class="toc-card">
    <div class="toc-num">03</div>
    <div class="toc-main">
      <div class="toc-title">关键机制</div>
      <div class="toc-desc">控制循环、工具接入、状态写回</div>
    </div>
  </div>

  <div class="toc-card">
    <div class="toc-num">04</div>
    <div class="toc-main">
      <div class="toc-title">样例验证</div>
      <div class="toc-desc">真实题目复盘、利用路径、结果展示</div>
    </div>
  </div>

  <div class="toc-card">
    <div class="toc-num">05</div>
    <div class="toc-main">
      <div class="toc-title">总结与展望</div>
      <div class="toc-desc">当前能力边界、项目结论、后续计划</div>
    </div>
  </div>
</div>

<style scoped>
.toc-kicker {
  margin-top: 18px;
  display: inline-flex;
  align-items: center;
  padding: 8px 14px;
  border-radius: 999px;
  font-size: 18px;
  letter-spacing: 0.08em;
  color: rgba(255, 255, 255, 0.78);
  background: rgba(255, 255, 255, 0.05);
  border: 1px solid rgba(255, 255, 255, 0.1);
}

.toc-board {
  margin-top: 28px;
  max-width: 1120px;
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 16px 18px;
}

.toc-card {
  min-height: 118px;
  padding: 18px 20px;
  border-radius: 20px;
  border: 1px solid rgba(255, 255, 255, 0.12);
  background: linear-gradient(135deg, rgba(255, 255, 255, 0.07), rgba(255, 255, 255, 0.03));
  display: grid;
  grid-template-columns: 70px 1fr;
  gap: 16px;
  align-items: center;
}

.toc-num {
  font-size: 28px;
  font-weight: 700;
  letter-spacing: 0.04em;
  color: rgba(255, 255, 255, 0.78);
}

.toc-main {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.toc-title {
  font-size: 32px;
  line-height: 1.15;
  font-weight: 700;
  color: rgba(255, 255, 255, 0.98);
}

.toc-desc {
  font-size: 18px;
  line-height: 1.45;
  color: rgba(255, 255, 255, 0.76);
}
</style>

---
layout: section
---

# 第一部分
## 项目定位

---

# 项目背景与动机：为什么选择 Web CTF

<div class="parallel-board">
  <div class="parallel-row">
    <div class="parallel-no">01</div>
    <div class="parallel-body">
      <div class="parallel-main">Web CTF 是一个边界清晰、反馈明确、结果可验证的安全任务</div>
      <div class="parallel-sub">适合作为课程项目的落地场景，也便于快速判断系统是否真正跑通</div>
    </div>
  </div>

  <div class="parallel-row">
    <div class="parallel-no">02</div>
    <div class="parallel-body">
      <div class="parallel-main">相比真实攻防环境，CTF 靶场风险更可控、题目更标准化、标准更统一</div>
      <div class="parallel-sub">这意味着它更容易复现、测试和课堂展示</div>
    </div>
  </div>

  <div class="parallel-row">
    <div class="parallel-no">03</div>
    <div class="parallel-body">
      <div class="parallel-main">它的流程天然包含页面侦察、接口发现、参数定位、漏洞验证、利用取证和结果汇报</div>
      <div class="parallel-sub">也就是说，这本身就是一个典型的多步决策任务</div>
    </div>
  </div>

  <div class="parallel-row">
    <div class="parallel-no">04</div>
    <div class="parallel-body">
      <div class="parallel-main">这类任务同时需要模型推理、工具调用和中间状态维护</div>
      <div class="parallel-sub">因此很适合用来验证 Agent runtime 的工程设计能力</div>
    </div>
  </div>
</div>

<style scoped>
.parallel-board {
  margin-top: 24px;
  display: grid;
  border-top: 1px solid rgba(255, 255, 255, 0.16);
}

.parallel-row {
  min-height: 92px;
  padding: 16px 0 18px;
  display: grid;
  grid-template-columns: 86px 1fr;
  gap: 26px;
  align-items: start;
  border-bottom: 1px solid rgba(255, 255, 255, 0.14);
}

.parallel-no {
  display: flex;
  align-items: center;
  justify-content: flex-start;
  padding-top: 2px;
  font-size: 26px;
  font-weight: 700;
  letter-spacing: 0.04em;
  color: rgba(255, 255, 255, 0.58);
}

.parallel-body {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.parallel-main {
  font-size: 23px;
  line-height: 1.48;
  font-weight: 700;
  color: rgba(255, 255, 255, 0.97);
}

.parallel-sub {
  font-size: 17px;
  line-height: 1.58;
  color: rgba(255, 255, 255, 0.72);
}
</style>

---

# 本项目要交付什么

<div class="delivery-board">
  <div class="delivery-row">
    <div class="delivery-key">系统目标</div>
    <div class="delivery-value">实现一个能面向 Web CTF 自动推进任务的 Agent 系统。</div>
  </div>

  <div class="delivery-row">
    <div class="delivery-key">运行能力</div>
    <div class="delivery-value">给定题目 URL 后，系统应能自主完成页面侦察、接口发现、参数定位、漏洞验证、利用取证和结果汇总。</div>
  </div>

  <div class="delivery-row">
    <div class="delivery-key">展示重点</div>
    <div class="delivery-value">课堂展示关注的是完整闭环，也就是系统能自己发现线索、自己调工具、自己沉淀结果。</div>
  </div>

  <div class="delivery-row">
    <div class="delivery-key">验证范围</div>
    <div class="delivery-value">选择 SQL 注入题作为验证场景，因为利用链完整、结果明确、便于展示</div>
  </div>

  <div class="delivery-row">
    <div class="delivery-key">最终产物</div>
    <div class="delivery-value">最终交付包括 Flag、利用路径、关键证据、中文报告和过程展示界面。</div>
  </div>
</div>

<style scoped>
.delivery-board {
  margin-top: 24px;
  display: grid;
  border-top: 1px solid rgba(255, 255, 255, 0.16);
}

.delivery-row {
  min-height: 82px;
  padding: 14px 0 16px;
  display: grid;
  grid-template-columns: 132px 1fr;
  gap: 22px;
  align-items: center;
  border-bottom: 1px solid rgba(255, 255, 255, 0.14);
}

.delivery-key {
  font-size: 17px;
  line-height: 1.3;
  font-weight: 700;
  letter-spacing: 0.04em;
  color: rgba(255, 255, 255, 0.62);
}

.delivery-value {
  font-size: 21px;
  line-height: 1.58;
  color: rgba(255, 255, 255, 0.84);
}
</style>

---
layout: section
---

# 第二部分
## 总体设计

---

# 请求生命周期


<div class="lifecycle-scroll" >
<pre class="lifecycle-pre">用户输入
  │
  ▼
┌──────────────────────────────────────────────────────────────┐
│  任务入口 (agent_app/app.py) [解析输入参数]                  │
│  ├── build_parser() - 解析 URL / hint / cookie / header      │
│  ├── build_challenge_input_from_args() - 组装 ChallengeInput │
│  └── build_run_config() - 组装预算、代理、TLS 配置            │
└─────────────┬────────────────────────────────────────────────┘
              │
              ▼
┌──────────────────────────────────────────────────────────────┐
│  运行准备层 (agent_app/run_service.py) [创建本次运行环境]    │
│  ├── environment_preflight() - 检查输出目录与外部命令        │
│  ├── prepare_run_directory() - 创建 run_id 与 artifacts/     │
│  ├── create_runtime() - 构造 registry / router / model       │
│  └── execute_agent_run() - 调用 run_agent_loop()             │
└─────────────┬────────────────────────────────────────────────┘
              │
              ▼
┌──────────────────────────────────────────────────────────────┐
│  Prompt Pipeline (runtime/prompt_pipeline.py) [准备本轮上下文]│
│  ├── DEFAULT_SYSTEM_PROMPT                                   │
│  ├── registry.tool_prompt_text()                             │
│  ├── build_state_summary()                                   │
│  └── compact_messages() - 压缩旧消息，保留最近 tail 窗口     │
└─────────────┬────────────────────────────────────────────────┘
              │
              ▼
┌──────────────────────────────────────────────────────────────┐
│  Agent Loop (runtime/loop.py → run_agent_loop) [核心决策循环]│
│  ┌────────────────────────────────────────────────────────┐  │
│  │ while True:                                           │  │
│  │   1. build_context()                                  │  │
│  │   2. retry_sync(model(...))                           │  │
│  │   3. assistant_message() 写入 conversation.messages   │  │
│  │   4. 若 stop_reason == "max_tokens"(输出截断)         │  │
│  │      -> continuation_message() 自动续写               │  │
│  │   5. 若 stop_reason == "tool_use"(需要调工具)         │  │
│  │      -> _dispatch_tool_call()                         │  │
│  │      -> _ingest_tool_result()                         │  │
│  │   6. should_stop_after_tool_batch()                   │  │
│  │      -> budget_exhausted / no_progress / flag_captured│  │
│  │   7. 若未停止则继续下一轮                             │  │
│  └────────────────────────────────────────────────────────┘  │
└─────────────┬────────────────────────────────────────────────┘
              │
              ▼
┌──────────────────────────────────────────────────────────────┐
│  工具执行层 (tools/router.py + tools/handlers/*) [真正调用工具]│
│  ├── PermissionManager.check_tool() - 权限检查               │
│  ├── ToolRouter.dispatch() - 分发到具体 handler              │
│  ├── _normalize_tool_result() - 归一化为 ToolResult          │
│  └── 代表性工具: fetch_url / parse_html / run_dirsearch      │
│      run_sqlmap / read_artifact / update_plan_state          │
└─────────────┬────────────────────────────────────────────────┘
              │
              ▼
┌──────────────────────────────────────────────────────────────┐
│  状态写回层 (runtime/loop.py::_ingest_tool_result) [结果回写]│
│  ├── apply_session_updates() - 更新 cookie / header / csrf   │
│  ├── artifact_from_mapping() - 写入 state.artifacts          │
│  ├── evidence_from_mapping() - 写入 state.evidence           │
│  ├── apply_result_enrichment() - 更新 phase / hypothesis     │
│  └── note_progress() / note_error() - 更新运行时信号         │
└─────────────┬────────────────────────────────────────────────┘
              │
              ▼
┌──────────────────────────────────────────────────────────────┐
│  结果收口层 (reporting/formatter.py + live_state.py) [生成产物]│
│  ├── build_final_output() - 汇总 flag / status / summary     │
│  ├── write_run_outputs() - 写 run.json / report.md           │
│  ├── _write_transcript() - 写 transcript.jsonl               │
│  └── write_live_state() - 写 live_state.json 供 UI 读取      │
└──────────────────────────────────────────────────────────────┘</pre>
</div>



<style scoped>
.lifecycle-scroll {
  margin-top: 10px;
  height: 410px;
  overflow: auto;
  padding: 14px 16px 28px;
  border-radius: 16px;
  border: 1px solid rgba(255, 255, 255, 0.14);
  background: rgba(255, 255, 255, 0.04);
  box-sizing: border-box;
}

.lifecycle-pre {
  margin: 0;
  padding-bottom: 18px;
  font-size: 16.8px;
  line-height: 1.56;
  white-space: pre;
  font-family: "JetBrains Mono", "Fira Code", "SFMono-Regular", monospace;
}

.lifecycle-notes {
  margin-top: 10px;
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}

.lifecycle-notes span {
  padding: 5px 10px;
  border-radius: 999px;
  font-size: 13px;
  line-height: 1.35;
  background: rgba(255, 255, 255, 0.05);
  border: 1px solid rgba(255, 255, 255, 0.12);
}

.lifecycle-files {
  margin-top: 8px;
  font-size: 13px;
  line-height: 1.45;
  opacity: 0.86;
}
</style>

---

# 核心洞察

在深入实现细节之前，先抓住四个最关键的认知：

<div class="insight-row">
  <div class="insight-card">
    <div class="insight-index">01</div>
    <div class="insight-title">Agent = While Loop + Tools</div>
    <div class="insight-text">`run_agent_loop()` 是系统的核心抽象。预算、重试、判停、结果收口，都是围绕这条显式循环逐层叠加的控制逻辑。</div>
  </div>

  <div class="insight-card">
    <div class="insight-index">02</div>
    <div class="insight-title">一切皆 Tool</div>
    <div class="insight-text">`fetch_url`、`parse_html`、`run_dirsearch`、`run_sqlmap`、`read_artifact`、`update_plan_state` 都统一注册成 `ToolSpec`，走同一套调度链。</div>
  </div>

  <div class="insight-card">
    <div class="insight-index">03</div>
    <div class="insight-title">工具结果必须写回状态</div>
    <div class="insight-text">工具输出不能只停留在日志里，而要进入 `_ingest_tool_result()`，继续写回 `session / evidence / artifacts / planning / runtime`。</div>
  </div>

  <div class="insight-card">
    <div class="insight-index">04</div>
    <div class="insight-title">结构化状态优于长对话</div>
    <div class="insight-text">`AgentState` 把 `session`、`planning`、`evidence`、`artifacts`、`runtime`、`conversation` 分层维护，避免所有信息都堆在聊天记录里。</div>
  </div>
</div>

<style scoped>
.insight-row {
  margin-top: 14px;
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.insight-card {
  width: 100%;
  min-height: 86px;
  padding: 13px 16px;
  border-radius: 18px;
  border: 1px solid rgba(255, 255, 255, 0.14);
  background: rgba(255, 255, 255, 0.05);
  display: grid;
  grid-template-columns: 48px 390px minmax(0, 1fr);
  column-gap: 6px;
  row-gap: 0;
  align-items: center;
}

.insight-index {
  font-size: 13px;
  letter-spacing: 0.1em;
  opacity: 0.72;
}

.insight-title {
  font-size: 24px;
  line-height: 1.15;
  font-weight: 700;
  white-space: nowrap;
}

.insight-text {
  font-size: 15.2px;
  line-height: 1.42;
  color: rgba(255, 255, 255, 0.92);
}
</style>

---
layout: section
---

# 第三部分
## 关键机制

---
layout: two-cols-header
class: part3-mech part3-loop
---

# 1 Agent Loop

::left::

<div class="loop-note-panel">
  <ul class="loop-note-list">
    <li>核心概念：Agent 不是一次性回答，而是在显式控制循环里持续推进任务。</li>
    <li>每一轮都会重复同一件事：读取当前状态、请求模型决策、执行工具、把结果写回，再判断是否继续。</li>
    <li>预算、重试和停止条件都由 runtime 独立维护，不把“什么时候停”交给模型自己判断。</li>

  </ul>
</div>

::right::

```python
while not should_stop(state):
    context = build_context(state)
    reply = call_model(context)

    if reply.needs_tools:
        results = run_tools(reply)
        write_back(state, results)
        continue

    finalize_output(state, reply)
    break
```

---
layout: two-cols-header
class: part3-mech part3-dual
---

# 2 Tools：把外部能力统一纳入系统

::left::

<div class="part3-note-panel">
  <ul class="part3-note-list">
    <li>系统里的工具不是零散脚本，而是先注册成统一对象，再由 runtime 负责调度、校验和回收结果。</li>
    <li>模型看到的是稳定的工具合同，因此决策层只需要考虑“什么时候调用什么能力”，不必感知底层实现差异。</li>
    <li>外部依赖会在工具层被显式声明和检查，像 sqlmap、dirsearch 这类 wrapper 缺失时不会拖到运行中途才暴露。</li>
    <li>这样接入新能力时，只要补一份工具合同和 handler，就能直接挂到现有 Agent Loop 上。</li>
  </ul>
</div>

::right::

```python
ToolResult = {
    "ok": bool,
    "tool": str,
    "summary": str,
    "execution_time_ms": int,
    "data": dict,
    "artifacts": list,
    "session_updates": dict,
    "progress_signal": bool,
    "error": dict | None,
}
```

```text
当前代表性工具
- fetch_url / manual_request
- parse_html / extract_indicators
- run_dirsearch / probe_common_files
- run_sqlmap / read_artifact
- record_finding / update_plan_state
```

落地代码：`agent_app/tools/registry.py`、`agent_app/tools/router.py`

---
layout: two-cols-header
class: part3-mech part3-dual
---

# 2.1 HTTP 侦察层：从页面内容走向攻击面信息

::left::

<div class="part3-note-panel">
  <ul class="part3-note-list">
    <li>HTTP 侦察层负责把“看网页”转成“识别攻击面”，这是很多 Web 题能否走通的第一步。</li>
    <li>它先统一处理 URL、cookie、header 和请求体，让所有请求共享同一会话视图，而不是每次重新猜环境。</li>
    <li>随后系统从 HTML 和脚本里抽取链接、表单、参数、候选接口和异常标记，把页面内容转成结构化线索。</li>
    <li>对前端脚本里的 fetch、axios 和硬编码 URL，工具会额外做端点提取，因此隐藏 API 也能进入后续利用链。</li>
  </ul>
</div>

::right::

```text
_FormAwareHTMLParser
- title
- links
- scripts
- forms
- params
```

```text
额外抽取信号
- quoted endpoint
- absolute URL
- query parameter names
- database error markers
- flag candidate text
```

落地代码：`agent_app/tools/handlers/http_tools.py`

---
layout: two-cols-header
class: part3-mech part3-dual
---

# 2.2 `sqlmap` 接入：把利用能力纳入运行时

::left::

<div class="part3-note-panel">
  <ul class="part3-note-list">
    <li>`sqlmap` 在这里不是独立命令，而是被包成 runtime 可以控制的利用能力。</li>
    <li>调用前会补齐目标 surface、共享 session 和必要配置，调用中则加入超时、重试和更稳妥的 blind SQLi 参数。</li>
    <li>一旦某个利用面已经被确认有效，系统会沿同一 surface 继续枚举，而不是退回外围页面重复试探。</li>
    <li>长终端输出不会原样塞给模型，而是先解析成注入点、数据库信息和候选结果，再写回后续决策。</li>
  </ul>
</div>

::right::

```text
sqlmap wrapper 关注点
- request normalization
- session reuse
- timeout floor
- retry on same surface
- parse stdout -> structured evidence
- save raw output as artifact
```

```text
典型结构化结果
- injection_points
- current_database
- tables_by_database
- columns_by_table
- suggested_switches
- enumeration_failures
```

落地代码：`agent_app/tools/handlers/exploit_tools.py`

---
layout: two-cols-header
class: part3-mech part3-single part3-guardrails
---

# 3 Guardrails：执行护栏、停止条件与恢复策略

::left::

<div class="part3-note-panel">
  <ul class="part3-note-list">
    <li>这层机制本质上是 Agent 的保险杠、刹车和故障处理规则，目的是避免系统乱做、乱试和乱停。</li>
    <li>第一，它限制不该做的事。比如工具准入检查会先判断当前动作能不能执行，不让模型随意乱调能力。</li>
    <li>第二，它阻止低价值重复。比如某个参数已经明显最可疑了，系统会阻断在外围页面上的反复试探，避免预算浪费。</li>
    <li>第三，它规定什么时候停、什么时候重试。瞬时失败可以有限重试，逻辑错误不能一直重试；有结果就收口，没进展太多轮也会停。</li>
  </ul>
</div>

::right::

```text
异常边界 -> 系统处理

工具不在准入范围
-> permission_denied

重复低价值页面试探
-> blocked_repeated_probe

疑似 SQLi 面还在手工反复试
-> 提示切到 run_sqlmap

模型瞬时失败
-> retry_sync(attempts=3)

响应被 max_tokens 截断
-> continuation_message()

连续 3 轮无进展
-> no_progress

达到 turns/tools 预算
-> budget_exhausted

拿到 verified flag
-> flag_verified
```

落地代码：`agent_app/guardrails/permissions.py`、`agent_app/runtime/transitions.py`

---
layout: two-cols-header
class: part3-mech part3-dual
---

# 4 Prompt Pipeline：模型每一轮到底看到什么

::left::

<div class="part3-note-panel">
  <ul class="part3-note-list">
    <li>模型每一轮看到的上下文，都是 runtime 经过筛选和压缩后的结果，而不是把所有原始数据直接灌进去。</li>
    <li>系统规则、工具说明、状态摘要、压缩历史和最近对话分别承担不同职责，避免 prompt 同时兼任规则、记忆和日志。</li>
    <li>大型 HTML、dirsearch 全量输出和 sqlmap 原始 stdout 不会直接进入上下文，否则很快就会把有效 token 挤掉。</li>
    <li>所以 prompt 在本项目中是控制面的一个输入层，但真正的稳定性来自 prompt 之外的运行时设计。</li>
  </ul>
</div>

::right::

```text
build_context(...)
├── system prompt
├── tool spec text
├── state summary
├── compacted history
└── recent transcript tail
```

```text
默认不直接进 prompt 的内容
- full HTML
- dirsearch 全量输出
- sqlmap raw stdout/stderr
- 二进制响应
- 大型 artifacts
```

落地代码：`agent_app/runtime/prompt_pipeline.py`、`agent_app/recovery/compact.py`

---
layout: two-cols-header
class: part3-mech part3-dual
---

# 5 State：让系统持续记住关键上下文

::left::

<div class="part3-note-panel">
  <ul class="part3-note-list">
    <li>真正让系统能连续推进的，不是聊天记录本身，而是被分层维护的 AgentState。</li>
    <li>会话状态、证据状态、规划状态、运行状态和对话历史各自有归属，避免所有信息都堆进一串 messages 里。</li>
    <li>这样 cookie、证据、预算和 flag 候选都不会因为模型改写总结而丢失，也不会依赖模型“自己记住”。</li>
    <li>分层 state 的价值，在于让 hardening、恢复、复盘和最终报告都建立在同一份真实运行状态上。</li>
  </ul>
</div>

::right::

```text
AgentState
├── challenge
├── session
├── planning
├── evidence
├── artifacts
├── runtime
└── conversation
```

```text
为什么这样分层
- session 不应埋在 prompt 文本里
- evidence 不应只存在 assistant 总结里
- runtime budget 不应依赖模型“自觉”
```

落地代码：`agent_app/runtime/state.py`

---
layout: two-cols-header
class: part3-mech part3-dual part3-enrichment
---

# 5.1 Planning Enrichment：让工具结果推动下一步决策

::left::

<div class="part3-note-panel">
  <ul class="part3-note-list">
    <li>工具调用结束后，系统不会只记一条日志，而是立刻把高价值结果转成下一轮可用的决策信号。</li>
    <li>enrichment 会更新题型判断、当前阶段、关键假设和下一步提示，让 Agent 沿着最新证据推进。</li>
    <li>当系统识别到真实接口或 `sqlmap confirmed` 之类的强信号时，会主动收敛到高价值利用链。</li>
    <li>这一步的意义，是把“工具输出”升级成“控制输入”，避免模型每一轮都从头猜下一步。</li>
  </ul>
</div>

::right::

```text
example: sqlmap-confirmed

ToolResult.data
  -> injection_points
  -> current_database
  -> tables_by_database
  -> columns_by_table

apply_result_enrichment()
  -> challenge_type_guess = sql_injection
  -> phase = exploitation
  -> hypothesis += sqli-confirmed
  -> next_action_hint =
     继续沿着 sqlmap 定向枚举链推进
```

```text
example: visible SQL + JS endpoint
  可见 SQL
  + 客户端脚本暴露真实接口
  -> 推断“这是主利用面”
```

落地代码：`agent_app/planning/enrichment.py`

---
layout: two-cols-header
class: part3-mech part3-dual
---

# 6 Protocol：工具调用还需要额外协议处理

::left::

<div class="part3-note-panel">
  <ul class="part3-note-list">
    <li>Agent 真正跑通，不只是 prompt 写得对，还要保证消息协议和工具调用格式能够严格闭环。</li>
    <li>内部 transcript 需要被正确序列化成 assistant tool_calls 和 role=tool 的结果，否则首轮工具后就可能直接断掉。</li>
    <li>因此每轮请求、响应和错误都会写入调试目录，协议兼容问题可以被真实定位，而不是停留在猜测层面。</li>
    <li>这也是项目早期 hardening 的重点之一：先把 harness 和协议层稳定下来，Agent Loop 才有执行基础。</li>
  </ul>
</div>

::right::

```text
internal transcript
  -> _serialize_messages_for_api()
      assistant + tool_calls
      user + tool_result list
  -> OpenAI-compatible messages
  -> DeepSeek /chat/completions
  -> _response_from_payload()
```

```text
调试文件
- turn-01-request.json
- turn-01-response.json
- turn-01-error.json
```

落地代码：`agent_app/model/deepseek_client.py`

---
layout: two-cols-header
class: part3-mech part3-dual
---

# 7 Observability：保留完整运行记录

::left::

<div class="part3-note-panel">
  <ul class="part3-note-list">
    <li>一次运行结束后，系统保留下来的不是一份孤立日志，而是一套面向不同目的的输出产物。</li>
    <li>`report.md` 用于展示结论，`transcript` 和 `artifacts` 用于回放与证据复盘，`protocol_debug` 用于排查协议问题。</li>
    <li>UI 使用的 `live_state` 也来自同一条运行主链，因此时间线、摘要卡和最终报告不会各说各话。</li>

  </ul>
</div>

::right::

```text
outputs/runs/<run_id>/
├── run.json
├── transcript.jsonl
├── live_state.json
├── report.md
├── artifacts/
└── protocol_debug/
```

```text
timeline event kinds
- input
- assistant_action
- assistant_summary
- tool_result
- system(continue)
```

落地代码：`agent_app/reporting/formatter.py`、`agent_app/live_state.py`

---
layout: two-cols-header
class: part3-mech part3-dual
---

# 8 Web UI：把运行过程可视化

::left::

<div class="part3-note-panel">
  <ul class="part3-note-list">
    <li>Web UI 的作用不是简单包一层页面，而是把 runtime 内部推进过程实时翻译成可读的演示界面。</li>
    <li>运行时间线、状态摘要和最终报告都来自同一份 `live_state`，因此展示口径和底层状态保持一致。</li>
    <li>能直接看到系统当前在做什么、刚刚调用了什么工具、为什么会走到这个结论。</li>
    <li>因此 UI 展示的不是“模型聊天记录”，而是一条可解释的 Agent 执行轨迹。</li>
  </ul>
</div>

::right::

```text
LiveRunObserver event
- run_started
- assistant_response
- tool_started
- tool_finished
- tool_batch_recorded
- continuation_requested
- run_finished
```

```text
UI 能讲清楚什么
- 当前在做哪一步
- 上一步用了什么工具
- 拿到过哪些关键证据
- 最终结论与报告口径
```

落地代码：`agent_app/web.py`

---
layout: section
---

# 第四部分
## 样例验证

---
layout: section
---

# 第五部分
## 总结与展望

---
class: summary-outlook-slide
---

# 总结与展望

<div class="summary-grid">
  <div class="summary-card">
    <h3>总结</h3>
    <ul>
      <li>单 Agent、单显式控制循环已经完成真实运行验证，核心链路能够稳定闭环。</li>
      <li>HTTP 侦察、HTML 解析、`sqlmap` wrapper、状态写回、中文报告和 Web UI 已经接成完整系统。</li>
      <li>简单 SQL 注入题已经能够自主完成页面发现、接口定位、工具调用、利用取证和结果输出。</li>
      <li>即使运行失败，系统通常也能留下足够的 transcript、artifacts 和协议日志用于 replay 与 hardening。</li>
    </ul>
  </div>
  <div class="summary-card">
    <h3>展望</h3>
    <ul>
      <li>目前主要验证的仍是较简单的 Web CTF 题，复杂前端、多步认证和更多题型还需要继续覆盖。</li>
      <li>当前系统仍处于“工程化 Agent 雏形”阶段，距离高覆盖率的通用自动渗透平台还有明显距离。</li>
      <li>下一阶段的重点会放在扩展题型、接入RAG、subagent开发等</li>
    </ul>
  </div>
</div>

---
layout: end
---

# 感谢聆听

欢迎老师和同学提问

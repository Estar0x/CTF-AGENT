# Current Issues

这份文档按 `agent-development` 的 hardening 工作流整理当前真实靶场验证中暴露的问题。

目标不是为某一道题写战术说明，而是把 agent 目前的失稳边界、证据、修复顺序和验收方式冻结下来，作为后续实现和复盘的执行基线。

## 1. Task Classification

当前任务类型：`hardening`

原因：

- 已经存在单 agent、单控制循环、工具路由、状态模型和外部工具 wrapper
- 本地单测和本地 smoke 基本稳定
- 在真实靶场 live 验证中暴露出协议兼容和环境兼容问题
- 当前最需要的不是新功能扩张，而是修复不稳定边界并建立真实验收链路

## 2. Frozen Agent Contract

在继续修复前，先冻结当前最小 contract。

### 2.1 Objective

- agent 自主完成 Web CTF 题目的侦察、参数发现、漏洞验证、利用和结果输出

### 2.2 Success Condition

- agent 能在不人工给题目答案的情况下，自主使用工具推进
- 至少完成一次真实的多轮闭环：
  `抓页面 -> 提取线索 -> 调工具 -> 回写结果 -> 再决策`
- 成功时产出：
  - 明确 flag 或可验证结果
  - 利用过程和关键证据
  - 可复盘 transcript / report / artifacts

### 2.3 Stop Condition

- 明确拿到并验证 flag
- 达到 turn / tool 预算上限
- 出现不可恢复错误并耗尽重试预算

### 2.4 Model Role

- 模型负责决策下一步动作
- 不直接访问外部环境，只通过注册工具行动
- 不允许靠 prompt 注入题目答案或人工探路结果“伪成功”

### 2.5 Allowed Tools

- HTTP 工具：`fetch_url`、`manual_request`、`parse_html`、`extract_indicators`
- Recon 工具：`probe_common_files`、`run_dirsearch`
- Exploit 工具：`run_sqlmap`
- 状态工具：`record_finding`、`update_plan_state`

### 2.6 Required State

- conversation state
- planning state
- evidence state
- artifact state
- runtime state
- session state

### 2.7 Expected Outputs

- `run.json`
- `transcript.jsonl`
- `report.md`
- 必要时的协议调试文件和工具 artifacts

### 2.8 Validation Path

- 单元测试
- 本地 smoke
- 真实靶场 live 试跑
- 失败时保留足够 artifacts 进行复盘

## 3. What Is Already Verified

以下结论来自真实执行，而不是主观判断：

- 本地测试基线正常：当前 `23` 个测试通过
- 目标靶场网络可达：`curl -k -I` 返回 `HTTP 200`
- `sqlmap` wrapper 可以 live 启动并返回受控结果
- `fetch_url` / `manual_request` 在该靶场上当前无法正常抓取首页
- 当前 agent live 运行不能稳定跨过第一次 tool result 回写

## 4. Layer Map

按 `agent-development` 的实现分层，把当前系统映射如下：

### 4.1 Control Loop

当前状态：

- 单一主循环已存在
- assistant 输出会写回 conversation
- tool result 会写回 conversation
- stop reason 有明确建模

当前风险：

- live 模式下，写回模型的 transcript 结构与目标模型 API 不兼容

### 4.2 Tool Plane

当前状态：

- 工具 schema 已注册
- handler 有统一 envelope
- `sqlmap` / `dirsearch` wrapper 已接通

当前风险：

- HTTP 工具层还不能稳定处理坏证书靶场
- 外部工具与 HTTP 工具的 HTTPS 行为还没有完全统一到同一运行时配置

### 4.3 State and Planning

当前状态：

- conversation、planning、evidence、artifact、runtime、session 已分层
- hypothesis / next action hint 已接入

当前风险：

- 当前 planner 还没有经过真实复杂前端页面的 live 压力测试

### 4.4 Prompt and Context

当前状态：

- system prompt、tool spec、state summary、transcript tail 已分层组装

当前风险：

- 问题不在“提示词不会做题”，而在“底层协议不兼容导致 live 闭环无法成立”

### 4.5 Validation

当前状态：

- 本地有 success-path、failure-path、recovery-path 基础覆盖

当前风险：

- 缺少针对真实模型协议的集成验收
- 缺少针对真实坏证书靶场的工具验收

## 5. Unstable Boundaries

### P0. DeepSeek Tool-Calling Transcript 不兼容

现象：

- agent live 运行时，在第一次 tool 调用回写后，DeepSeek API 返回 `HTTP 400`
- 关键报错：
  `messages[4]: missing field 'type'`

这说明什么：

- 当前系统的第一个真实失稳边界在“模型协议兼容层”，不是在解题策略层
- 在这个问题修好前，不能公平评估 agent 是否能自主发现接口和注入参数

高概率根因：

- assistant 的 `tool_calls` 消息与 tool result 消息未严格对齐 OpenAI-compatible 结构
- tool result 当前仍带有自定义 transcript 形态，而不是标准 `tool` 角色消息
- `tool_call_id` 与 assistant 发出的 tool call id 可能未完全按模型要求写回

为什么这是 P0：

- 该问题会导致主循环在第一轮工具后直接终止
- 它阻断的是“agent 是否能继续思考”，不是某个单独工具的能力

### P1. HTTP 工具无法处理坏证书靶场

现象：

- 靶场本身可访问
- `fetch_url` / `manual_request` 直接请求会触发 `SSLCertVerificationError`

这说明什么：

- 当前 HTTP 工具还没有达到 CTF 靶场的最低环境兼容要求
- agent 目前不能稳定抓取首页、脚本、表单和接口线索

为什么这是 P1：

- 它直接阻断“自主发现页面内容”这一步
- 即使模型协议修好，如果首页抓不到，agent 也无法公平推进

### P2. sqlmap Wrapper 可运行，但还没进入真实 agent 闭环

现象：

- `run_sqlmap` 单独测试可以启动并返回结果
- 但它还没有在真实 live 主循环中承接“页面发现 -> 参数定位 -> 再调用”的过程

这说明什么：

- 当前只能确认 exploit wrapper 基本可用
- 还不能说明 agent 已具备自主解题能力

### P3. 前端接口发现能力未经过复杂页面验证

现象：

- `parse_html` 目前能抽取表单、链接、参数和脚本引用
- 但还没有在“复杂前端 + 隐藏请求链路”的真实页面上证明有效

这说明什么：

- 即使 P0/P1 修复后，agent 仍可能停在“能抓首页，但找不到真正接口”

为什么不是当前第一优先级：

- 现在还没有到评估这一步的前提条件
- 必须先让 live 闭环能稳定运行，并且首页能被抓取

## 6. What We Should Not Do

当前阶段明确不做下面这些事情：

- 不把这道题的接口、参数、路径直接写进 prompt
- 不为了这道题临时增加题目特化逻辑
- 不因为前端复杂，就绕过 agent 的自主发现过程
- 不在 P0/P1 未修复时，用“模型理解力不足”来解释 live 失败

## 7. Fix Plan

### Step 1. 修 P0：模型协议兼容层

目标：

- 让 live 模式至少能稳定完成一轮：
  `assistant -> tool_calls -> tool result -> assistant`

改动方向：

- 对齐 assistant/tool 两类消息的 OpenAI-compatible transcript 结构
- 明确 tool result 回写时的最小合法字段集合
- 确保 `tool_call_id` 与 assistant 发出的 id 严格一致
- 增加协议调试落盘，例如：
  `outputs/<run_id>/protocol_debug.json`

验收：

- 真实模型不再因 transcript 结构返回 `HTTP 400`
- 至少能完成一次真实 tool round-trip

### Step 2. 修 P1：通用 TLS 访问能力

目标：

- 让 HTTP 工具在“默认安全”的前提下，支持显式切换到坏证书靶场兼容模式

改动方向：

- 在 `RunConfig` / CLI 中接通统一 TLS 校验配置
- 在 HTTP 请求层落实 SSL context 配置
- 审计 wrapper 层，确认哪些工具需要同步消费该配置

验收：

- 对坏证书靶场，`fetch_url` / `manual_request` 能抓到首页内容
- 对正常 HTTPS 目标，默认仍保持证书校验

### Step 3. 重跑真实题目，观察主循环停点

目标：

- 在不人工给答案的前提下，重新验证当前题目

运行时必须保留：

- transcript
- report
- tool outputs
- protocol debug

验收：

- 至少获得一份可复盘的真实运行结果
- 明确 agent 停在哪一层：
  - 页面抓取
  - 前端理解
  - 参数定位
  - SQLi 验证
  - flag 验证

### Step 4. 仅在必要时补页面探索能力

触发条件：

- P0/P1 修复后，agent 仍系统性停在页面理解或接口发现阶段

再考虑的方向：

- 脚本引用分析
- AJAX / API 路径候选提取
- 硬编码 URL / 参数模板提取

## 8. Acceptance Gates

在继续扩功能前，至少要通过下面这些 gate：

### Gate A. Protocol Gate

- 真实模型可完成一次 tool call 往返
- 失败时能落盘完整协议调试信息

### Gate B. Fetch Gate

- agent 可抓取坏证书靶场首页
- 可提取基础 HTML 内容

### Gate C. Live Replay Gate

- 对同一题目可稳定复现实验
- 成功或失败都能留下可复盘 artifacts

### Gate D. Strategy Gate

- 只有在 A/B/C 都通过后，才开始评估 agent 是否真的不会找接口或参数

## 9. Current Priority

当前优先级严格按下面顺序推进：

1. 修 DeepSeek tool-calling 协议兼容问题
2. 修通用 TLS 访问能力
3. 重跑当前题目做真实验证
4. 根据重跑结果，再决定是否需要补更完整的页面探索和参数发现能力

## 10. What Is Still Not Verified

以下内容目前还没有被真实证明：

- agent 是否能自主发现该题的真实请求接口
- agent 是否能自主定位 SQL 注入参数
- agent 是否能在真实复杂前端页面下稳定抽取有效线索
- agent 是否能在真实题目上稳定产出 flag 和完整证据链

## 11. Current Conclusion

当前 agent 不是“不会做这道题”，而是“还没具备公平做这道题的基础运行条件”。

当前真正的 blocker 是：

- 模型协议兼容性
- TLS 访问能力

只有这两个基础问题修完，后面关于页面理解、参数定位和 SQLi 推进的评估才有意义。

# CTF Web Agent Architecture

## 1. Document Goal

本文档用于冻结第一阶段 CTF Web Agent 的运行时架构，目标是让后续实现时有明确的模块边界、状态模型、控制循环与工具契约，而不是边写边发散。

本文档服务于以下目标：

- 保持一个显式、稳定、可测试的单 agent 控制循环
- 让所有能力都通过统一工具平面进入系统
- 将 session、planning、evidence、runtime 分层存储，避免状态混乱
- 对外部工具、上下文膨胀、频控、二进制响应这些高风险点提前做结构性约束
- 让日志、报告和 replay 从第一版就具备可用性

## 2. Non-Goals

第一阶段明确不做以下内容：

- 多 agent 协作
- MCP 接入
- 持久化长期记忆
- 浏览器自动化作为基础前提
- 工作树隔离
- 通用化到所有 Web 渗透场景

本项目是一个面向 CTF Web 题目的、单次运行可闭环的任务型 agent。

## 3. Top-Level System View

```text
User Input
  -> app.py
  -> runtime.state.init()
  -> runtime.loop.run()
      -> runtime.prompt_pipeline.build_context()
      -> model.deepseek_client.generate()
      -> tools.router.dispatch()
          -> guardrails.permissions.check()
          -> tools.handlers.*
          -> recovery.retry / recovery.errors
      -> runtime.transitions.apply()
      -> reporting.formatter.finalize()
  -> outputs/<run_id>/
```

系统中只有一个主控制循环。模型、工具、状态更新、恢复与最终报告都围绕这个循环发生。

## 4. Architecture Principles

### 4.1 One Explicit Loop

所有状态推进都必须回到同一个循环中处理。不能把“工具结果如何影响下一步”散落到多个 handler 的副作用里。

### 4.2 Tool Results Are State Writes

工具结果不是终端噪音。每次工具调用后，系统必须把结果写回：

- conversation history
- session state
- evidence state
- runtime state
- artifacts index

### 4.3 Model Plans, Runtime Owns Truth

模型负责提出假设和选择动作，但系统真相由运行时维护：

- cookie 由 session store 管理
- todo/hypothesis 由结构化状态更新管理
- artifacts 由落盘层管理
- stop reason 由 runtime/transitions 决定

### 4.4 Small Structured Payloads First

原始 HTML、大段命令输出、二进制文件内容不应直接进入 prompt。模型默认只看到：

- 结构化摘要
- 关键片段
- artifact 引用

### 4.5 Conservative First Version

第一版优先稳定与可解释：

- 工具串行执行
- 外部工具保守速率
- 明确 timeout
- 明确错误分类
- 明确 stop condition

## 5. Suggested Project Layout

```text
agent_app/
|-- app.py
|-- runtime/
|   |-- loop.py
|   |-- session.py
|   |-- state.py
|   |-- transitions.py
|   `-- prompt_pipeline.py
|-- model/
|   `-- deepseek_client.py
|-- tools/
|   |-- registry.py
|   |-- router.py
|   `-- handlers/
|       |-- http_tools.py
|       |-- recon_tools.py
|       |-- exploit_tools.py
|       `-- utility_tools.py
|-- planning/
|   |-- todo.py
|   `-- state_ops.py
|-- guardrails/
|   |-- permissions.py
|   `-- hooks.py
|-- recovery/
|   |-- retry.py
|   |-- compact.py
|   `-- errors.py
|-- reporting/
|   `-- formatter.py
`-- tests/
```

各模块职责如下：

- `app.py`
  - 读取输入参数与环境变量
  - 启动前执行环境预检，检查输出目录与必需 CLI 依赖
  - 初始化运行目录、模型客户端、router、permission manager
  - 启动主循环并输出最终结果
- `runtime/loop.py`
  - 主控制循环
  - 写回 assistant message、tool result、transition reason
  - 管理 turn budget 和 stop condition
- `runtime/session.py`
  - 统一维护 cookie jar、默认 header、认证状态、CSRF token
  - 提供对 HTTP 工具与外部 wrapper 的共享视图
- `runtime/state.py`
  - 定义 AgentState 及子状态结构
  - 提供初始化、序列化与状态快照接口
- `runtime/transitions.py`
  - 判断是否继续、切换阶段或结束
  - 识别 no-progress、flag-verified、budget-exhausted 等条件
- `runtime/prompt_pipeline.py`
  - 组装 system prompt、tool spec、state summary、transcript tail
  - 在需要时调用 `recovery/compact.py`
- `model/deepseek_client.py`
  - 封装 DeepSeek OpenAI-compatible API
  - 暴露统一的 `generate()` 接口
- `tools/registry.py`
  - 定义工具 schema 与注册逻辑
  - 保证工具名、输入 schema、handler 的一致性
- `tools/router.py`
  - 工具调度入口
  - 统一错误包装，不让异常直接穿透主循环
- `tools/handlers/*.py`
  - 负责执行具体工具
  - 不负责长期策略判断
- `planning/todo.py`
  - 定义 todo、hypothesis、phase 结构
- `planning/state_ops.py`
  - 对 planning state 做结构化修改
- `guardrails/permissions.py`
  - 在执行前做 allowlist 和参数级别检查
- `guardrails/hooks.py`
  - 预留日志、审计、拒绝前/后回调
- `recovery/retry.py`
  - 模型调用与部分 idempotent 请求的重试逻辑
- `recovery/compact.py`
  - 摘要旧历史、压缩工具输出
- `recovery/errors.py`
  - 定义错误分类与 recoverability
- `reporting/formatter.py`
  - 从最终状态与 artifacts 生成 `report.md` 和结构化输出

## 6. Core Data Model

第一版必须把“会话状态”“计划状态”“运行状态”“证据状态”拆开。推荐的数据模型如下。

### 6.1 Challenge Input

```python
@dataclass(slots=True)
class ChallengeInput:
    target_url: str
    description: str
    hints: list[str]
    initial_cookies: dict[str, str]
    initial_headers: dict[str, str]
```

### 6.2 Session State

```python
@dataclass(slots=True)
class SessionState:
    cookie_jar: dict[str, str]
    default_headers: dict[str, str]
    csrf_tokens: dict[str, str]
    auth_state: str | None
    last_set_cookie_keys: list[str]
```

说明：

- `cookie_jar` 是所有 HTTP 工具和外部 wrapper 的共享来源
- `default_headers` 用于 User-Agent、Referer 等基础 header
- `csrf_tokens` 允许后续从页面解析或响应中抽取 token
- `auth_state` 用于标记 `anonymous`、`logged_in`、`unknown`

### 6.3 Planning State

```python
@dataclass(slots=True)
class TodoItem:
    id: str
    content: str
    status: Literal["pending", "in_progress", "done", "dropped"]


@dataclass(slots=True)
class Hypothesis:
    id: str
    statement: str
    status: Literal["active", "supported", "rejected"]
    evidence_ids: list[str]


@dataclass(slots=True)
class PlanningState:
    phase: Literal["recon", "validation", "exploitation", "verification", "done"]
    challenge_type_guess: str | None
    todos: list[TodoItem]
    hypotheses: list[Hypothesis]
    next_action_hint: str | None
```

说明：

- planning state 只服务单次运行，不引入 durable task graph
- 模型不能通过自由文本“顺手改状态”，必须通过结构化工具或 runtime 写回修改

### 6.4 Evidence State

```python
@dataclass(slots=True)
class EvidenceItem:
    id: str
    source_tool: str
    summary: str
    tags: list[str]
    url: str | None
    artifact_ids: list[str]
    confidence: float
```

Evidence 的职责不是保存全量原文，而是保存后续推理真正需要的证据摘要。

### 6.5 Artifact State

```python
@dataclass(slots=True)
class ArtifactRecord:
    id: str
    kind: Literal["html", "stdout", "binary", "http_body", "report_fragment"]
    path: str
    mime_type: str | None
    size_bytes: int | None
    sha256: str | None
    source_tool: str
    summary: str
```

二进制响应、原始 HTML、长命令输出都应通过 artifact 引用，而不是直接塞进 prompt。

### 6.6 Runtime State

```python
@dataclass(slots=True)
class RuntimeState:
    turn_count: int
    tool_call_count: int
    consecutive_no_progress: int
    transition_reason: str | None
    last_error_code: str | None
    last_error_summary: str | None
    stop_reason: str | None
```

### 6.7 Message State

```python
Message = dict[str, Any]


@dataclass(slots=True)
class ConversationState:
    messages: list[Message]
    compacted_history: list[dict[str, Any]]
    pending_output_fragments: list[str]
```

### 6.8 Top-Level Agent State

```python
@dataclass(slots=True)
class AgentState:
    challenge: ChallengeInput
    session: SessionState
    planning: PlanningState
    evidence: list[EvidenceItem]
    artifacts: list[ArtifactRecord]
    runtime: RuntimeState
    conversation: ConversationState
```

## 7. Run Configuration

第一版建议把关键预算集中到一个配置结构中，而不是散落在多个 handler 里。

```python
@dataclass(slots=True)
class RunConfig:
    max_turns: int = 12
    max_tool_calls: int = 30
    model_attempts: int = 3
    context_tail_turns: int = 8
    max_consecutive_no_progress: int = 3
    http_proxy: str | None = None
    http_timeout_s: int = 15
    dirsearch_timeout_s: int = 60
    sqlmap_timeout_s: int = 180
```

说明：

- `max_turns` 与 `max_tool_calls` 双预算同时存在
- `context_tail_turns` 直接服务 compaction
- `http_proxy` 可用于统一调试和流量审计
- 工具 timeout 应能通过环境变量或 CLI 覆盖

### 7.1 Environment Preflight

在进入主循环前，`app.py` 应执行一次 fail-fast 环境预检：

- 检查输出目录是否可创建、可写
- 检查已注册外部工具对应的 CLI 是否存在于 `PATH`
- 缺失依赖时直接中止启动，而不是等主循环运行到对应工具时再报错

第一版至少应覆盖：

- `sqlmap`
- `dirsearch`

## 8. Control Loop Design

### 8.1 High-Level Flow

```text
init state
  -> build prompt context
  -> call model
  -> append assistant message
  -> if tool calls:
       permission check
       serial dispatch
       normalize tool result
       update session/evidence/runtime/artifacts
       append tool result message
       continue
     else:
       validate final output / flag candidate
       generate report
       stop
```

### 8.2 Why Serial Tool Execution

第一版工具调用采用串行执行，原因不是做不到并行，而是串行更适合当前项目目标：

- session 写回顺序明确
- 更容易做 429/backoff 控制
- 更容易复现和调试
- 更容易保证 transcript 与 artifacts 的顺序一致

### 8.3 Transition Reasons

`runtime/transitions.py` 应明确输出 transition reason，而不是让主循环隐式猜测。第一版推荐至少包括：

- `tool_result`
- `max_tokens_continue`
- `permission_denied`
- `tool_timeout`
- `rate_limited`
- `no_progress`
- `flag_verified`
- `budget_exhausted`
- `fatal_error`

### 8.4 Loop Pseudocode

```python
while True:
    check_turn_budget()
    context = build_context(state, config)
    response = retry_model_call(context)
    append_assistant_message(state, response)

    if response.stop_reason == "max_tokens":
        mark_transition(state, "max_tokens_continue")
        continue

    if response.stop_reason != "tool_use":
        final = validate_and_finalize(state, response)
        return final

    for tool_call in response.tool_calls:
        ensure_tool_budget(state)
        permission = permissions.check_tool(tool_call.name)
        if not permission.allowed:
            append_denied_result(...)
            continue

        result = router.dispatch(tool_call.name, tool_call.input, state)
        apply_tool_result(state, result)
        append_tool_result_message(state, result)

    if should_stop(state):
        return finalize_from_state(state)
```

## 9. Prompt Pipeline

prompt pipeline 由四层组成：

1. system prompt
2. tool spec
3. state summary
4. transcript tail

### 9.1 System Prompt

system prompt 只放稳定规则：

- 角色定义
- 只通过工具行动
- 必须基于证据决策
- 不得伪造 flag
- 必须维护 hypothesis 与 todo

### 9.2 Tool Spec

每个工具都需要有清晰的输入输出描述，重点强调：

- 这个工具什么时候该用
- 这个工具不会自动做什么
- 返回值里哪些字段最关键

### 9.3 State Summary

state summary 应从结构化状态生成，而不是从原始 transcript 拼出来。建议包含：

- 当前 phase
- 题型猜测
- 活跃 hypothesis
- 最近新增 evidence
- 最近错误
- 预算剩余
- 最近 artifacts 摘要

### 9.4 Transcript Tail

默认只保留最近 5-10 轮完整对话。更早内容通过 `recovery/compact.py` 压缩为摘要对象。

### 9.5 Compaction Rules

以下内容默认不直接进入 prompt：

- 完整 HTML
- 全量目录扫描结果
- 外部工具原始 stdout/stderr
- 二进制文件内容

compaction 的输出应优先是：

- 关键结论
- 高价值片段
- artifact 引用
- 明确的“已尝试/未成功”状态

## 10. Tool Control Plane

所有工具必须通过统一的 registry + router 进入系统。

### 10.1 Tool Registration Contract

每个工具都应注册：

- `name`
- `description`
- `input_schema`
- `handler`
- `risk_level`

### 10.2 Tool Result Envelope

推荐所有 handler 返回统一结构，而不是裸字符串：

```python
ToolResult = {
    "ok": bool,
    "tool": str,
    "summary": str,
    "execution_time_ms": int,
    "data": dict[str, Any],
    "artifacts": list[dict[str, Any]],
    "session_updates": dict[str, Any],
    "progress_signal": bool,
    "error": dict[str, Any] | None,
}
```

字段含义：

- `summary`
  - 写回 transcript 的主要内容
- `execution_time_ms`
  - 用于性能统计，也用于辅助识别时间盲注等依赖耗时差异的场景
- `data`
  - 小型结构化返回
- `artifacts`
  - 需要落盘的大对象索引
- `session_updates`
  - cookie、header、token 变更
- `progress_signal`
  - 本次调用是否带来新证据或新路径
- `error`
  - 错误码、摘要、recoverable 标记

### 10.3 Why Envelope Instead of Plain Text

统一 envelope 的收益：

- 便于 runtime 自动更新 session/evidence/runtime
- 便于 report generator 复用
- 便于 compaction 只抽取关键字段
- 便于测试时精确断言

## 11. HTTP and Session Architecture

### 11.1 Shared Session Store

所有 HTTP 相关工具共享同一份 session state：

- `fetch_url`
- `manual_request`
- `run_dirsearch`
- `run_sqlmap`
- 后续其他 exploit wrapper

工具不得要求模型每次手工拼 cookie。

### 11.2 Session Update Rules

- 如果响应带 `Set-Cookie`，则自动合并到 `cookie_jar`
- 如果 HTML 解析识别出 CSRF token，可写入 `csrf_tokens`
- 如果登录成功特征明显，可更新 `auth_state`
- 请求级自定义 headers 必须与 `default_headers` 做合并，调用参数优先，但会话相关头信息不能被静默丢失

### 11.3 Proxy Propagation

如果配置了 `RunConfig.http_proxy` 或运行环境提供了 `HTTP_PROXY` / `HTTPS_PROXY`，则：

- 所有底层 HTTP 请求默认继承该代理配置
- `run_dirsearch`、`run_sqlmap` 等外部 wrapper 也应继承同一代理
- 这样可以保证运行流量在调试和审计时具有一致性

### 11.4 Binary Response Policy

当 HTTP 层发现响应为以下类型之一时，不应强制当作文本处理：

- `application/zip`
- `application/octet-stream`
- `application/x-sqlite3`
- `application/vnd.tcpdump.pcap`
- 其他明显二进制响应

处理策略：

1. 落盘到当前 run 的 `artifacts/`
2. 计算大小、类型、hash
3. 返回一条结构化摘要
4. 在 state 中登记 artifact

### 11.5 Rate Limit and Backoff Policy

对可能触发频控的操作，第一版采用保守策略：

- 扫描类工具使用保守线程/并发默认值
- 对 HTTP 429、短暂 5xx、连接重置等错误允许有限次退避重试
- 退避只用于幂等请求或显式可重试操作

推荐退避模式：

- 第 1 次重试等待 1 秒
- 第 2 次重试等待 2 秒
- 第 3 次重试等待 4 秒

超过预算后，将 `rate_limited` 或 `transient_http_failure` 写入 runtime state。

## 12. External Tool Wrapper Architecture

### 12.1 Wrapper Rules

所有外部工具 wrapper 都必须：

- 使用非交互参数
- 使用明确 timeout
- 自动继承共享 cookie 和默认 header
- 自动继承统一 proxy 配置
- 将长输出保存为 artifact
- 返回结构化 `execution_time_ms`
- 只把结构化摘要返回给模型

### 12.2 `run_dirsearch`

职责：

- 目录与备份文件发现
- 返回发现的关键路径、状态码分布、可疑文件列表

注意事项：

- 默认低线程数
- 结果按“最有价值路径优先”排序
- 全量结果可落盘为 artifact

### 12.3 `run_sqlmap`

职责：

- 在已识别参数上进行 SQL 注入验证与利用摘要

注意事项：

- 默认 `--batch`
- 保守 delay / threads
- 自动注入 cookie
- 输出解析后只保留注入类型、数据库枚举结果、关键表/字段、flag 线索

### 12.4 `try_lfi_payloads`

职责：

- 对路径穿越 / 文件包含场景进行规则化探测

注意事项：

- payload 模板集应固定在 handler 中
- 返回高价值命中，不返回所有失败 payload 的原始回显

## 13. Guardrails and Permissions

第一版 guardrails 不追求复杂，但必须存在前置执行检查。

### 13.1 Permission Check Timing

权限检查必须发生在 tool handler 执行前，而不是执行后补救。

### 13.2 Minimum Policy

最小策略包括：

- 工具 allowlist
- 外部命令参数白名单或模板化生成
- 下载 artifact 的目录约束
- run 目录之外禁止任意写文件

### 13.3 Hook Points

建议预留以下 hook：

- before_model_call
- after_model_call
- before_tool_call
- after_tool_call
- on_error
- on_finalize

第一版即使只做日志，也值得把这些 lifecycle 点定义出来。

## 14. Recovery Architecture

### 14.1 Error Classification

第一版不要把所有失败都当成一个异常。推荐区分：

- `model_error`
- `tool_timeout`
- `permission_denied`
- `rate_limited`
- `parse_error`
- `http_error`
- `binary_saved`
- `budget_exhausted`
- `no_progress`
- `fatal_error`

### 14.2 Retry Policy

建议仅对以下场景自动重试：

- 模型调用的暂时性失败
- 幂等 HTTP 请求的瞬时网络错误
- 明确可重试的 429 / 5xx

不应自动重试：

- 权限拒绝
- 非幂等表单提交
- 参数 schema 错误
- 明显的逻辑错误

### 14.3 No-Progress Stop Rule

如果连续若干轮满足以下条件，可触发 no-progress：

- 没有新增 evidence
- 没有新增 artifact 价值
- hypothesis 没有变化
- 只是在重复同类失败请求

这类停止不算系统崩溃，而是任务失败的一种正常结束。

## 15. Reporting and Output Artifacts

每次运行应至少生成以下目录结构：

```text
outputs/runs/<run_id>/
|-- run.json
|-- transcript.jsonl
|-- report.md
`-- artifacts/
```

### 15.1 `run.json`

记录：

- challenge input
- final status
- flag candidate / verified flag
- final stop reason
- tool metrics
- 关键 evidence 摘要

### 15.2 `transcript.jsonl`

记录：

- assistant message
- tool call
- tool result summary
- transition reason

### 15.3 `report.md`

面向人类阅读，至少包含：

- 题目概况
- 题型判断
- 利用路径
- 关键请求与关键响应摘要
- flag 或失败原因

### 15.4 `artifacts/`

保存：

- 原始 HTML 快照
- 外部工具长输出
- 下载的备份包或数据库
- 其他不适合注入模型上下文的内容

## 16. Final Output Assembly

最终对用户返回的结构应来自 `state + artifacts + validation`，而不是直接照抄模型最后一句话。

推荐结构：

```json
{
  "final_status": "success",
  "flag": "ctfshow{...}",
  "challenge_type": "sql_injection",
  "summary": "...",
  "attack_path": ["recon", "parameter discovery", "sqlmap validation", "flag extraction"],
  "timeline": [],
  "artifacts": []
}
```

如果 flag 未验证成功：

- `final_status` 必须是 `failed`
- `flag` 应为空
- `summary` 写清失败原因
- `stop_reason` 应可追溯到 runtime state

## 17. Testing Matrix

第一阶段测试建议按以下顺序补齐：

1. loop success path
2. permission denied path
3. model retry path
4. session write-back path
5. binary artifact save path
6. compaction path
7. tool timeout path
8. 429/backoff path

题型级 smoke test 至少要覆盖：

- 目录泄露题 1 道
- SQL 注入题 1 道
- LFI/文件读取题 1 道

## 18. Frozen Decisions

当前版本先冻结以下架构决策：

- 单 agent
- 单控制循环
- 串行工具执行
- 结构化 planning state
- 统一 tool result envelope
- 统一 session store
- artifact-first 大对象处理
- 第一版就带 compaction 与 recovery 边界

## 19. Immediate Build Target

第一阶段实现完成后，系统至少应能做到：

1. 接收一个题目 URL 和题目描述
2. 调用 DeepSeek 做多轮工具决策
3. 通过 `fetch_url`、`parse_html` 和至少一个 exploit wrapper 打通闭环
4. 自动维护 cookie/session
5. 把大输出和二进制保存为 artifact
6. 生成最终结构化结果和 `report.md`

达到这一步后，再去扩更多题型、UI 或 benchmark，会更稳。

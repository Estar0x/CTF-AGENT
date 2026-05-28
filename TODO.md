# CTF Web Agent Build TODO

## 1. Usage

这份文档用于把 `PLAN.md` 和 `ARCHITECTURE.md` 转成可执行的施工清单。

执行规则：

- 当前里程碑的验收项未完成前，不进入下一个里程碑
- 每完成一批核心代码，就补对应测试
- 优先保证单控制循环稳定，再扩题型和 UI
- 外部工具接入必须走统一 wrapper，不写散装命令调用

## 2. Current Status

- [x] 完成项目范围冻结：`PLAN.md`
- [x] 完成运行时架构冻结：`ARCHITECTURE.md`
- [x] 完成可执行任务拆分：`TODO.md`

## 3. Immediate Next Slice

这一段是现在最值得先做的 8 项，完成后就有最小可运行骨架了。

- [x] 创建项目目录骨架：`agent_app/`、`agent_app/runtime/`、`agent_app/tools/`、`agent_app/tests/`、`outputs/`
- [x] 从 Python starter 迁移最小 contracts：`runtime/loop.py`、`tools/router.py`、`guardrails/permissions.py`、`recovery/retry.py`
- [x] 实现 `runtime/state.py` 的核心 dataclass
- [x] 实现 `app.py` 的 CLI / env 读取和 `RunConfig`
- [x] 实现启动环境预检：检查输出目录、`sqlmap`、`dirsearch`
- [x] 跑通一个 demo tool 的最小闭环
- [x] 补 `test_loop.py`
- [x] 补 `test_permissions.py` 和 `test_recovery.py`

## 4. M0 Design Freeze

- [x] 冻结主支持题型：目录/备份泄露、SQL 注入、LFI/文件读取
- [x] 冻结第一阶段工具集合
- [x] 冻结输出格式与 artifact 思路
- [x] 冻结单 agent、单循环、串行工具执行

M0 完成标准：

- [x] `PLAN.md` 可用于答辩/方案讨论
- [x] `ARCHITECTURE.md` 可直接指导编码

## 5. M1 Minimal Agent Runtime

目标：把 starter 改造成项目自己的最小运行时。

### 5.1 App and Config

- [x] 创建 `agent_app/app.py`
- [x] 在 `agent_app/app.py` 中实现 CLI 参数解析
- [x] 在 `agent_app/app.py` 中实现环境变量读取
- [x] 在 `agent_app/app.py` 中实现 `RunConfig` 装载
- [x] 支持从 CLI 或环境变量读取 `http_proxy` 并写入 `RunConfig`
- [x] 在 `agent_app/app.py` 中实现 run directory 初始化
- [x] 在 `agent_app/app.py` 中实现环境预检
- [x] 为环境预检失败提供明确错误提示，例如缺失 `sqlmap` / `dirsearch` 时直接给出可读报错

### 5.2 Runtime State

- [x] 创建 `agent_app/runtime/state.py`
- [x] 实现 `ChallengeInput`
- [x] 实现 `SessionState`
- [x] 实现 `PlanningState`
- [x] 实现 `EvidenceItem`
- [x] 实现 `ArtifactRecord`
- [x] 实现 `RuntimeState`
- [x] 实现 `ConversationState`
- [x] 实现顶层 `AgentState`
- [x] 实现状态初始化函数
- [x] 实现状态序列化函数

### 5.3 Main Loop

- [x] 创建 `agent_app/runtime/loop.py`
- [x] 实现单控制循环
- [x] 写回 assistant message 到 conversation state
- [x] 写回 tool result 到 conversation state
- [x] 实现 `max_turns` 与 `max_tool_calls` 双预算
- [x] 处理 `max_tokens_continue`
- [x] 处理 end turn 与 tool use 两条分支

### 5.4 Transitions and Recovery Hooks

- [x] 创建 `agent_app/runtime/transitions.py`
- [x] 实现 `tool_result` transition
- [x] 实现 `permission_denied` transition
- [x] 实现 `budget_exhausted` transition
- [x] 实现 `no_progress` transition
- [ ] 为后续 `flag_verified` 和 `rate_limited` 预留接口

### 5.5 Base Tool Plane

- [x] 创建 `agent_app/tools/router.py`
- [x] 创建 `agent_app/tools/registry.py`
- [x] 支持工具 schema 注册
- [x] 支持 handler 注册
- [x] 支持统一错误包装
- [x] 让 router 返回统一 `ToolResult` envelope
- [x] 在 `ToolResult` envelope 中包含 `execution_time_ms`
- [x] 在 router 调度层统一计算并填充每次 tool call 的 `execution_time_ms`

### 5.6 Command Runner Helper

- [x] 创建通用外部命令执行助手，例如 `agent_app/tools/command_runner.py`
- [x] 在命令执行助手中统一处理 timeout
- [x] 在命令执行助手中统一处理 proxy 注入
- [x] 在命令执行助手中统一处理 non-interactive 参数拼装
- [x] 在命令执行助手中统一处理 stdout/stderr 捕获与截断
- [x] 在命令执行助手中统一返回退出码、执行耗时和 artifact 索引

### 5.7 Base Guardrails and Retry

- [x] 创建 `agent_app/guardrails/permissions.py`
- [x] 实现最小 allowlist 检查
- [x] 创建 `agent_app/recovery/retry.py`
- [x] 实现模型调用重试
- [x] 明确哪些错误可重试，哪些不可重试

### 5.8 M1 Tests

- [x] 创建 `agent_app/tests/test_loop.py`
- [x] 创建 `agent_app/tests/test_permissions.py`
- [x] 创建 `agent_app/tests/test_recovery.py`
- [x] 为 router 的统一计时补测试
- [x] 为命令执行助手补 timeout / stdout 截断测试
- [x] 覆盖 loop success path
- [x] 覆盖 permission denied path
- [x] 覆盖 model retry path

M1 完成标准：

- [x] 能完成一次 `query -> tool -> write-back -> final answer`
- [x] `python -m unittest discover -s agent_app/tests -q` 通过基础测试
- [x] runtime 为后续 session、compaction、timeout 留出清晰扩展点

## 6. M2 Recon Capability

目标：完成通用 HTTP/recon 能力和基础 session 写回。

### 6.1 Session and Prompt

- [x] 创建 `agent_app/runtime/session.py`
- [x] 实现 cookie jar merge
- [x] 实现 default headers merge
- [x] 实现请求级 headers 与 session headers 的合并规则
- [x] 实现 CSRF token 写回
- [x] 实现 auth state 写回
- [x] 创建 `agent_app/runtime/prompt_pipeline.py`
- [x] 实现 system prompt 层
- [x] 实现 tool spec 层
- [x] 实现 state summary 层
- [x] 实现 transcript tail 层

### 6.2 Model Integration

- [x] 创建 `agent_app/model/deepseek_client.py`
- [x] 接入 DeepSeek OpenAI-compatible API
- [x] 定义统一 `generate()` 接口
- [x] 解析模型 tool calls
- [x] 处理模型暂时失败和超时

### 6.3 Core HTTP Tools

- [x] 创建 `agent_app/tools/handlers/http_tools.py`
- [x] 实现 `fetch_url`
- [x] 实现 `manual_request`
- [x] 为 HTTP 请求记录 `execution_time_ms`
- [x] 返回 `status_code`
- [x] 返回关键响应头摘要
- [x] 自动吸收 `Set-Cookie`
- [x] 支持 proxy 继承
- [x] 对幂等请求实现有限 backoff

### 6.4 Content Processing Tools

- [x] 在 `agent_app/tools/handlers/http_tools.py` 或独立模块中实现 `parse_html`
- [x] 实现 `extract_indicators`
- [x] 实现 `record_finding`
- [x] 实现 `update_plan_state`
- [x] 保证 `parse_html` 默认只返回结构化摘要

### 6.5 Binary and Artifact Handling

- [x] 创建 artifact 保存辅助函数
- [x] 检测非文本响应和常见二进制类型
- [x] 将 `.zip`、`.sqlite`、`.pcap` 等保存到 `artifacts/`
- [x] 记录文件大小、mime type、hash、来源工具
- [x] 在 prompt 中只保留 artifact 引用，不注入二进制内容

### 6.6 Recon Wrappers

- [x] 创建 `agent_app/tools/handlers/recon_tools.py`
- [x] 实现 `probe_common_files`
- [x] 实现 `run_dirsearch`
- [x] 为 `run_dirsearch` 设置低线程数和 timeout
- [x] 为 `run_dirsearch` 注入 cookie、headers、proxy
- [x] 让 `run_dirsearch` 基于通用命令执行助手运行
- [x] 将全量扫描结果落盘为 artifact
- [x] 返回高价值路径摘要

### 6.7 Compaction

- [x] 创建 `agent_app/recovery/compact.py`
- [x] 只保留最近 5-10 轮完整 transcript
- [x] 将更早历史压缩成结构化摘要
- [x] 压缩 HTML、扫描结果、长 stdout

### 6.8 M2 Tests

- [x] 创建 `agent_app/tests/test_session.py`
- [x] 创建 `agent_app/tests/test_compaction.py`
- [x] 覆盖 cookie 自动写回
- [x] 覆盖 header merge
- [x] 覆盖 binary artifact save
- [x] 覆盖 429/backoff
- [x] 覆盖 `parse_html` 不返回大块原始 HTML

M2 完成标准：

- [x] `fetch_url` 能自动更新 session
- [x] `run_dirsearch` 能继承共享会话
- [x] recon 结果默认结构化、可落盘、可压缩
- [ ] 在简单目标上能发现路径、表单、参数和敏感文件

## 7. M3 First Exploit Vertical

目标：先打通 SQL 注入题型的完整闭环。

### 7.1 SQL Injection Wrapper

- [x] 创建 `agent_app/tools/handlers/exploit_tools.py`
- [x] 实现 `run_sqlmap`
- [x] 默认使用 `--batch`
- [x] 为 `sqlmap` 设置保守 delay / threads
- [x] 为 `sqlmap` 设置 timeout
- [x] 自动注入 cookie
- [x] 自动继承 proxy
- [x] 让 `run_sqlmap` 基于通用命令执行助手运行
- [x] 捕获 stdout/stderr 并落盘
- [x] 解析 `sqlmap` 结果为结构化摘要

### 7.2 SQLi Signal Handling

- [x] 在 `extract_indicators` 中增加数据库报错模式
- [x] 在 `manual_request` 中保留响应耗时差异
- [x] 在 state summary 中体现 SQLi 相关 hypothesis
- [x] 支持从结果中提取 flag 候选
- [ ] 增加 flag 验证逻辑

### 7.3 M3 Tests and Smoke

- [x] 为 `run_sqlmap` 增加单元测试或伪造输出解析测试
- [x] 覆盖 `sqlmap` 非交互参数拼装
- [x] 覆盖 timeout / tool failure 路径
- [x] 跑 1 道固定 SQL 注入样题 smoke test

M3 完成标准：

- [ ] 至少 1 道 SQL 注入题稳定产出 flag
- [ ] 输出中包含完整利用过程和关键证据
- [ ] `sqlmap` 不会因交互提示挂死主循环

## 8. M4 Second and Third Verticals

目标：补齐目录/备份泄露与 LFI/文件读取题型。

### 8.1 Directory and Backup Leak Path

- [ ] 将 `probe_common_files` 与 `run_dirsearch` 串成稳定策略
- [ ] 识别常见备份命名：`.zip`、`.tar.gz`、`.bak`、`.old`
- [ ] 对下载的源码包做 artifact 归档
- [ ] 为源码包/数据库文件补最小分析入口

### 8.2 LFI / File Read Path

- [ ] 实现 `try_lfi_payloads`
- [ ] 固定常用 payload 模板集
- [ ] 只返回高价值命中摘要
- [ ] 支持对典型文件读取结果做关键字提取
- [ ] 支持从文件内容中提取 flag 候选

### 8.3 M4 Smoke

- [ ] 跑 1 道目录/备份泄露题
- [ ] 跑 1 道 LFI/文件读取题
- [ ] 记录每类题的失败原因

M4 完成标准：

- [ ] 每类至少通过 1 道固定样题
- [ ] 失败时能明确说明停在 recon、利用还是验证阶段

## 9. M5 Reporting Polish

目标：让运行过程对人类可读、对答辩可展示。

### 9.1 Output Layout

- [ ] 创建 `agent_app/reporting/formatter.py`
- [ ] 统一 `outputs/runs/<run_id>/` 目录结构
- [ ] 输出 `run.json`
- [ ] 输出 `transcript.jsonl`
- [ ] 输出 `report.md`

### 9.2 Report Content

- [ ] 在 `run.json` 中记录 challenge input、stop reason、tool metrics、evidence 摘要
- [ ] 在 `transcript.jsonl` 中记录 tool call、tool result、transition reason
- [ ] 在 `report.md` 中记录题型判断、利用路径、关键请求、关键响应、flag/失败原因
- [ ] 在输出中包含 `execution_time_ms`

### 9.3 Report Quality

- [ ] 保证报告可区分“模型猜测”和“已验证事实”
- [ ] 保证失败运行也能生成完整报告
- [ ] 保证 artifact 引用路径清晰

M5 完成标准：

- [ ] 单次运行结束后自动产出完整结果目录
- [ ] 报告可以直接用于课程展示

## 10. M6 Lightweight Benchmark

目标：补一套最小 benchmark，支持课程报告里的量化结果。

### 10.1 Benchmark Dataset

- [ ] 选定固定题集清单
- [ ] 每个主支持题型至少准备 2-3 道题
- [ ] 记录题目 URL、题型、预期 flag 获取方式、账号/提示条件

### 10.2 Benchmark Runner

- [ ] 创建 `scripts/` 或独立 runner
- [ ] 支持逐题执行
- [ ] 支持批量执行
- [ ] 收集成功率、耗时、轮数、工具调用数、失败原因

### 10.3 Result Summary

- [ ] 生成 benchmark 汇总表
- [ ] 统计失败原因分布
- [ ] 输出课程报告可直接引用的数据

M6 完成标准：

- [ ] 能跑固定题集
- [ ] 有一份可以写进报告的数据表

## 11. Stretch Backlog

这些任务不是第一阶段 blocker，等主链路稳定后再做。

- [ ] 简单 UI：展示 timeline、tool calls、artifacts
- [ ] 额外题型：SSTI
- [ ] 额外题型：简单认证绕过 / 参数篡改
- [ ] 更强的 artifact 分析工具
- [ ] benchmark 自动化报告渲染

## 12. Definition of Done

只有满足下面这些条件，才算第一阶段真正完成：

- [ ] 单 agent + 单控制循环稳定运行
- [ ] DeepSeek 可稳定完成多轮 tool-use
- [ ] session/cookie/header 写回正确
- [ ] 大输出和二进制统一走 artifact
- [ ] `dirsearch` 和 `sqlmap` wrapper 稳定可控
- [ ] 至少 3 类题型各通过 1 道固定样题
- [ ] 自动生成 `run.json`、`transcript.jsonl`、`report.md`
- [ ] 有一套轻量 benchmark 结果

# CTF Web Agent Project Plan

## 1. Project Positioning

本项目目标是完成一个面向 Web CTF 题目的自动化解题 agent。系统输入为题目 URL、题目描述与可选提示，系统输出为：

- 最终 flag，或明确的失败原因
- 完整的漏洞利用过程
- 关键证据、关键请求与工具调用记录

项目优先级如下：

1. agent 设计清晰、模块边界优雅
2. 对选定题型具备可观的解题成功率
3. 能清楚展示 agent 的决策过程与利用链
4. UI、可视化和大规模 benchmark 作为后续增强项

这是一个 `greenfield` 项目，采用 `agent-development` 推荐的最小稳定架构：先做单 agent、单控制循环、显式状态、统一工具路由，再逐层增加日志和评测。

## 2. Frozen Agent Contract

### 2.1 Objective

在授权的 Web CTF 平台目标上，自动完成信息收集、漏洞定位、漏洞利用与 flag 提取。

### 2.2 Success Condition

满足以下任一条件即可判定成功：

- 从响应内容中提取出符合题目格式的 flag
- 通过可验证的利用链得到 flag 所在位置并成功读取

### 2.3 Stop Condition

满足以下任一条件应停止：

- 成功拿到 flag
- 达到最大轮数或最大工具调用预算
- 连续多次尝试后无新证据产生
- 关键工具执行失败且当前题型无替代路径

### 2.4 Model Role

模型负责：

- 基于上下文判断当前题型与攻击面
- 在统一工具平面上选择下一步动作
- 维护显式的假设、证据与待办项
- 生成最终解题报告

模型不直接执行原始 shell 或任意外部命令，所有能力必须走工具注册与权限控制。

### 2.5 Allowed Tools

第一阶段允许的工具分为五类：

- HTTP 访问与表单提交
- HTML/文本解析与信息提取
- 目录与文件枚举
- 特定题型 exploit 工具封装
- 编码、解码与结果整理工具

### 2.6 Required State

每次运行至少维护以下状态：

- 目标信息：URL、题目描述、初始 cookie、提示
- 会话状态：共享 cookie jar、认证状态、CSRF token、默认 header
- 运行状态：轮数、工具调用计数、最近错误、最近超时/拒绝原因
- 计划状态：当前假设、已发现入口点、待尝试动作
- 证据状态：页面标题、表单、参数、路径、敏感响应片段
- 结果状态：flag 候选、验证结果、最终 stop reason

### 2.7 Expected Output

每次运行输出统一结构：

- `final_status`：success 或 failed
- `flag`：成功时给出 flag
- `challenge_type`：题型判断
- `summary`：最终结论
- `attack_path`：利用链摘要
- `timeline`：按步骤记录 agent 行为
- `artifacts`：关键 URL、payload、工具结果摘要

### 2.8 Validation Path

验证分三层：

1. 运行层：主循环、工具路由、错误恢复能否稳定完成一次任务
2. 题型层：固定题目集合上是否能复现利用链
3. 结果层：是否真正获得 flag，而不是模型臆测

## 3. Scope Control

为了保证项目能完成，明确以下边界：

- 只做单 agent，不做多 agent 协作
- 不做长期记忆，不做跨任务知识库
- 不做 MCP，不做工作树隔离
- 不做复杂浏览器自动化作为第一阶段前提
- 不追求覆盖所有 Web CTF 题型

UI 与 benchmark 不是第一阶段 blocker。先确保 agent 本体闭环可用。

补充说明：

虽然当前阶段不把安全沙箱作为主里程碑 blocker，但在课程报告中建议明确写出部署建议：优先在 Docker 或虚拟机中运行 agent 与外部安全工具，并尽量限制目标范围，以体现基本的安全工程意识。

## 4. Recommended Challenge Scope

建议采用“3 个主支持题型 + 1 个可选扩展题型”的范围控制。

### 4.1 Primary Scope

第一优先级支持以下三类：

1. 目录扫描 / 备份文件泄露 / 敏感路径发现
2. SQL 注入
3. 路径穿越 / 文件包含 / 任意文件读取

选择这三类的原因：

- 都能通过统一的 HTTP 观测与参数分析建立前置发现能力
- 都可以接入成熟工具并包装成 agent 可调度能力
- 都容易形成“发现 -> 验证 -> 利用 -> 取 flag”的可展示链路

### 4.2 Optional Expansion

在主支持题型稳定后，可二选一扩展：

- SSTI
- 简单认证绕过 / 参数篡改

不建议一开始就做文件上传、反序列化或高复杂度 RCE 题型，否则工具适配和 exploit 分支会迅速失控。

## 5. Tooling Strategy

### 5.1 Core Tools

无论题型如何，以下工具都应先实现：

- `fetch_url`
  - 发起 GET/POST 请求
  - 支持 header、cookie、query、body
  - 自动吸收响应中的 `Set-Cookie` 并写回全局会话状态
  - 返回 `status_code`、`response_time_ms`、关键响应头摘要与正文摘录
  - 遇到非文本响应时，不强行解码正文，而是保存为 artifact 并返回文件类型、大小与保存路径
- `parse_html`
  - 提取标题、表单、链接、脚本、可疑参数
  - 仅返回结构化页面摘要，不直接把完整 HTML 注入模型上下文
- `extract_indicators`
  - 从文本中提取 flag 候选、报错、路径、数据库报错特征
- `record_finding`
  - 将新发现写回状态，避免模型遗忘
- `update_plan_state`
  - 以结构化方式更新 hypothesis、todo、已证伪路径与阶段结论
  - 避免模型在自然语言中反复重写整份计划状态

### 5.2 Recon Tools

- `run_dirsearch`
  - 用于目录扫描、备份文件发现
  - 默认继承共享 cookie 与通用请求头
- `probe_common_files`
  - 轻量枚举常见敏感文件与备份命名

### 5.3 Exploit Tools

- `run_sqlmap`
  - 由 agent 提供 URL、参数与附加选项
  - 输出需规整为结构化摘要，而非原始大段终端文本
  - 必须自动继承共享 cookie，并强制使用非交互模式
- `try_lfi_payloads`
  - 对路径穿越、文件包含场景做规则化探测
- `manual_request`
  - 支持 agent 在无需外部工具时自己构造验证请求
  - 返回状态码、响应时间与关键差异，辅助判断布尔盲注或时间盲注线索

### 5.4 Utility Tools

- `encode_decode`
  - URL/Base64/Hex 等转换
- `diff_response`
  - 对比两个响应的差异，帮助模型判断 payload 是否生效

### 5.5 Tool Design Rules

- 工具返回值必须结构化，不能只回传原始命令输出
- 外部工具如 `sqlmap`、`dirsearch` 必须经 wrapper 统一格式
- 工具层负责执行，策略层负责判断，不混写在一起
- 外部工具 wrapper 必须默认使用非交互参数，避免卡在提示输入
- 所有外部工具调用必须设置 timeout、输出截断和异常分类
- 对可能触发频控的操作，wrapper 应支持保守的并发/速率配置，并对 HTTP 429 预留退避重试策略
- 共享 cookie、header 与认证信息必须由 wrapper 自动注入，而不是让模型重复拼接
- 原始 HTML、长命令输出和大响应体默认不进入 prompt，只落盘为 artifact 供回看
- `.zip`、`.sqlite`、`.pcap` 等二进制响应默认落盘，不直接进入模型上下文

## 6. Runtime Architecture

建议采用 Python 实现，并沿用 `agent-development` 的 starter 思路。

### 6.1 Control Plane

系统保持一个显式控制循环：

1. 组装当前上下文
2. 调用模型生成下一步动作
3. 通过工具路由执行工具
4. 将工具结果写回会话状态
5. 判断是否继续或结束

不要把状态转移逻辑分散到多个隐式模块中。第一版必须有一个很清楚的 loop。

### 6.2 Suggested Project Layout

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
    |-- test_loop.py
    |-- test_session.py
    |-- test_tools.py
    |-- test_permissions.py
    |-- test_recovery.py
    `-- test_compaction.py
```

### 6.3 Model Integration

DeepSeek API 建议单独做一个模型适配层：

- 对上暴露统一接口：`generate(messages, state, tools) -> AgentResponse`
- 对下封装 DeepSeek 的 OpenAI-compatible API
- 后续如需切模型，只替换 adapter，不改 runtime

### 6.4 Planning State

不引入 durable tasks，只保留轻量 session todo：

- 当前题型猜测
- 当前最优假设
- 已证伪假设
- 下一步待执行动作

这样既体现 agent 的 planning 能力，又不会把项目复杂度拉高到任务图系统。

规划状态的更新不应依赖模型在普通文本里“顺手重写”一份 todo。应通过结构化状态操作完成，例如：

- 添加新假设
- 标记某条假设已证伪
- 新增下一步动作
- 标记某项动作已完成

### 6.5 Shared Session Management

所有 HTTP 相关工具与外部 wrapper 必须共享同一份会话视图：

- `fetch_url` 或登录请求拿到的新 cookie 自动更新 session store
- `run_sqlmap`、`run_dirsearch` 等工具默认从 session store 读取 cookie
- 会话状态中额外记录常用 header、认证状态与关键 token

这能避免“先登录后扫描/利用”的链路在多工具场景下断裂。

### 6.6 Context Budget and Compaction

第一版就应明确上下文预算策略，而不是等模型报错后再补救：

- prompt 中只保留最近 5-10 轮完整 transcript
- 更早的历史只保留结构化结论或摘要
- HTML 解析结果、目录扫描结果、外部工具输出都必须先压缩后再送入模型
- 全量原始产物落盘保存，但不默认塞回上下文
- 二进制 artifact 只在状态中保留元数据与路径引用，不将文件内容直接注入 prompt

## 7. Prompt and Decision Policy

系统提示词应强制模型遵循以下原则：

- 优先收集证据，再选择题型分支
- 每次工具调用都要有明确目的
- 新证据必须写回状态
- 不得在没有验证的情况下声称拿到 flag
- 当某一路线连续失败时，必须回退并切换策略

建议把 prompt 分成四层：

- system prompt：角色、边界、输出格式
- tool spec：工具描述、输入输出 schema
- state summary：当前假设、发现、错误、预算
- transcript tail：最近 5-10 轮对话与工具结果，较早内容用摘要替代

## 8. Reporting and Observability

虽然 UI 可以后做，但日志能力建议在第一版就做，因为这直接关系到课程展示效果。

最少保留三种可展示信息：

- 逐步执行日志
- 工具调用摘要
- 最终利用链报告

建议每次运行落盘一个结果目录，包含：

- `run.json`
- `transcript.jsonl`
- `report.md`

这样后续接 UI、做 benchmark、做答辩回放都很方便。

## 9. Evaluation Plan

benchmark 可以先做轻量版，不必一开始搞很大。

### 9.1 Dataset

每个支持题型挑 2-3 道题，形成一个小型固定测试集。

### 9.2 Metrics

- 题目成功率
- 平均耗时
- 平均轮数
- 平均工具调用数
- 失败原因分布

### 9.3 Evaluation Order

1. 先过单题 smoke test
2. 再过每类题型至少 1 道
3. 最后做完整小集合 benchmark

## 10. Milestones

### M0. Design Freeze

目标：

- 冻结题型范围
- 冻结最小工具集合
- 冻结输出格式与日志格式

交付物：

- 本 `PLAN.md`
- 后续补充 `ARCHITECTURE.md` 与 `TODO.md`

### M1. Minimal Agent Runtime

目标：

- 从 starter 复制出最小控制循环
- 接入 DeepSeek 模型适配层
- 跑通一个 demo 工具调用闭环
- 建立最小的 session store 与状态写回机制

验收：

- 能完成一次 query -> tool -> write-back -> final answer
- 有成功路径、拒绝路径、失败路径单测
- 为后续超时、重试和上下文压缩预留统一恢复接口

### M2. Recon Capability

目标：

- 实现 HTTP、HTML 解析、轻量信息提取
- 接入 `dirsearch` wrapper
- 打通 cookie 自动继承与基础上下文压缩策略
- 让 HTTP 层能够安全处理二进制响应与备份文件下载

验收：

- 能在简单靶标上发现路径、参数、表单与敏感文件
- `fetch_url` 能自动更新 cookie，其他工具能自动读取共享会话
- `parse_html` 与 recon 结果只返回结构化摘要，不把大块原始内容直接送入模型
- 遇到 `.zip`、数据库文件或其他非文本响应时，系统能稳定落盘并返回 artifact 元数据，而不是报解码错误

### M3. First Exploit Vertical

目标：

- 先只打通一个完整题型，建议 SQL 注入
- 接入 `sqlmap` wrapper
- 完成从发现参数到获取 flag 的闭环
- 让 wrapper 具备非交互和 timeout 保护

验收：

- 在至少 1 道 SQL 注入题上稳定产出 flag 和利用过程
- `sqlmap` 可继承共享 cookie，且不会因为交互提示导致主循环挂死

### M4. Second and Third Verticals

目标：

- 增加目录/备份泄露
- 增加路径穿越/LFI

验收：

- 每类至少通过 1 道固定样题

### M5. Reporting Polish

目标：

- 完善 `report.md`
- 补充运行日志与关键证据格式化
- 视时间决定是否补一个简单 UI

验收：

- 能清楚展示 agent 是如何决定、如何调用工具、如何拿到 flag 的

### M6. Lightweight Benchmark

目标：

- 跑固定题集
- 统计成功率和失败原因

验收：

- 有一份可写进课程报告的数据表

## 11. Risks and Countermeasures

### Risk 1. 题型范围过大

对策：

- 坚持 3 个主支持题型
- 第 4 个题型只在前三个稳定后再加

### Risk 2. 外部工具输出太脏或运行挂死

对策：

- 所有 wrapper 必须做结构化摘要
- 大输出只保留关键字段与证据片段
- 强制使用非交互参数
- 为每个工具设置 timeout、输出截断和失败分类

### Risk 3. Agent 反复试错，效率低

对策：

- 状态中显式记录“已尝试动作”和“已证伪假设”
- 加入简单预算控制和无增益停止规则

### Risk 4. 过早投入 UI，主功能没做完

对策：

- UI 延后到 M5
- 第一阶段只保留落盘日志与 markdown 报告

### Risk 5. 上下文窗口膨胀，导致模型失焦或超限

对策：

- 只保留最近 5-10 轮完整 transcript
- 更早历史压缩成结构化摘要
- HTML、命令输出、扫描结果默认先摘要后注入上下文
- 二进制内容只保留元数据和路径引用，不直接注入上下文

### Risk 6. 目标平台频控，导致扫描阶段失真或被临时封禁

对策：

- 对扫描和爆破类工具采用保守默认并发
- 对 HTTP 429 和短暂失败预留退避重试策略
- 把“被频控”作为显式失败原因写入运行状态和报告

## 12. Implementation Recommendation

如果现在开始实现，建议按照下面顺序推进：

1. 复制 Python starter，先跑通最小 loop
2. 接 DeepSeek adapter
3. 做 HTTP + HTML + state summary
4. 先接 `dirsearch`，验证 recon 流程
5. 再接 `sqlmap`，打通第一条完整 exploit 链
6. 最后扩到 LFI/路径穿越和报告系统

## 13. Immediate Next Step

下一步不建议直接开写全部代码，建议先补两份小文档：

- `ARCHITECTURE.md`
  - 定义模块边界、核心数据结构、一次运行的状态流转
  - 特别写清 session store、tool timeout policy、context compaction policy
  - 补充 binary artifact policy 与 429/backoff handling policy
- `TODO.md`
  - 拆成按里程碑执行的可勾选任务

这样后续无论是你自己实现，还是让 Gemini/其他模型参与 review，都更容易协作。

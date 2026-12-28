# 0xSY-Agent BUG 文档（2026-12-28）

本文件只记录**当前仍然存在**的 BUG。审查方式为代码级审查（Agent 核心层、前端、Web API 与数据层三部分），未做运行时实测（审查时线上实例未运行）。

## 基线

- 前端 `npm run typecheck`、`npm run lint` 均通过。
- Rust `cargo test --lib --bins`：1471 个测试中 1469 通过、**2 失败**（见 BUG-01）。README 写的「1465 全绿」不成立。
- 本轮未发现 P0。

## 严重度说明

- **P1**：功能错误、安全边界可被绕过、不可逆误操作、会话卡死或持续消耗 token。
- **P2**：健壮性、边界情况、体验问题。
- 「待验证」表示结论来自代码推演，尚未实际复现。

---

## P1

### BUG-01 `PUT /api/config` 删不掉单个模型的 `model_limits`

- 位置：`src/web/config_api.rs:787-808`（`effective_config_from_maps`）、`src/config.rs:195-215`（`merge_model_limits`）
- 现象：先用 `PUT /api/config` 给某模型设置 `model_limits`，再提交一份不含该模型的 `model_limits`，磁盘上已清除，但运行时快照仍保留旧值，直到进程重启。
- 根因：`effective_config_from_maps` 以上一次 PUT 后的运行时快照为底（`config_api.rs:1014`、`:1036`），而 `merge_model_limits` 只增不删。
- 影响：`GET /api/config` 回显的 `model_limits` 不等于实际写入的值；已删除的覆盖值继续压过目录值，压缩阈值无法通过设置页还原。
- 关联测试：`put_config_model_limits_clear_keeps_catalog_metadata`、`put_config_model_limits_replace_clear_roundtrip_and_hot_reload_ctx`。
- 修法：合并各层之前先把 `cfg.model_limits` 清空，再按用户、项目、环境变量的顺序合并；或改用启动时的覆盖集合作为底。

### BUG-02 内联 skill 的 `allowed-tools` 永久留在会话权限里

- 位置：`src/tools/skill.rs:219-232`、`src/permissions.rs:966-984`、`src/agents/runtime.rs:698,802`
- 现象：用户审批一次带 `allowed-tools` 的内联 skill 后，该规则在会话剩余时间内对所有子 Agent 的匹配调用都免审批。
- 根因：`dynamic_allow` 只能追加规则，没有按 skill 作用域退出的机制。
- 影响：用户只审批了这一次 skill 调用，后续的放行既不知情也不可撤销。
- 修法：`allowed-tools` 只在本次 skill 展开的后续工具调用内生效，或改走 `ApprovalBroker` 的 `allow_session` 让用户显式选择。

### BUG-03 备用模型的自动压缩阈值按主模型计算

- 位置：`src/core/agent_loop.rs:1488-1492`、`:336-362`
- 现象：主模型故障切到备用模型后，自动压缩阈值仍按主模型的上下文窗口计算。
- 影响：备用模型窗口更小时，会话会在该模型的上限处反复返回 400。
- 修法：按当前实际使用的模型（`run_effective_model`）解析压缩阈值。

### BUG-04 自动续跑没有次数上限

- 位置：`src/web/runner.rs:1040-1041`、`1096-1104`
- 现象：主 Agent 每次自动续跑时再派一个后台子 Agent，子 Agent 完成后又触发续跑，循环持续消耗 token。
- 修法：记录自动续跑的深度或时间，超过上限后停止并提示用户。

### BUG-05 打开历史会话可能触发自动续跑

- 位置：`src/session_meta.rs:628-636`
- 现象：尾部是系统注入消息（如 `<task-notification>`）的会话会被判为「被中断」，前端随即自动续跑并发出模型请求。
- 修法：判定中断时跳过以 `<task-notification>`、`<system-reminder>` 开头的合成消息。

### BUG-06 后台子 Agent 的轮数上限可被放大到 9 倍

- 位置：`src/agents/runtime.rs:2083`、`2192-2209`
- 现象：后台子 Agent 每次续跑都从 0 重新计轮数，总轮数最多可到 `max_turns × 9`。
- 影响：`recon` 等子 Agent 的轮数预算在续跑中失效。
- 修法：续跑时传入剩余轮数预算，耗尽后拒绝续跑。

### BUG-07 `bash` 的 Scope 检查只认带 `http(s)://` 的字面地址

- 带 scheme 的字面 URL 会经过 Scope 检查，走本地代理的请求和重定向也会逐跳校验；但以下情况不经过检查：
  - 不带 scheme 的地址（如 `curl example.com`）
  - 用变量或命令替换拼出的地址
  - 不走代理的直连（如 `curl --noproxy`）
- 位置：`src/scope.rs:268-280`、`src/tools/bash.rs:179-184`
- 影响：README 已写明这一限制，但 SRC 模式的边界仍可被一条命令越过。
- 修法：让 `bash` 的出网请求强制经过带 Scope 校验的本地代理。

### BUG-08 `DELETE /api/traffic` 不带参数就清空全部项目的抓包

- 位置：`src/web/traffic_api.rs:319-322`
- 现象：该接口不读任何参数，直接清空全部流量。
- 对比：`DELETE /api/vulns` 已要求显式参数（`src/web/vuln_api.rs:702-722`），流量端点没有同步。
- 修法：对齐 `clear_vulns` 的参数校验，要求 `project_id`、`session_id` 或 `all=true`。

### BUG-09 重连后错误提示消失

- 位置：`web/src/components/chat/chat-page.tsx:1173-1188`、`web/src/lib/stream.ts:1092-1136`
- 现象：模型报错或用户点停止后，只要事件流重连一次，界面上的失败原因就消失。
- 根因：`error` 和「已停止生成」提示不写入会话历史，重连后用历史全量替换界面时无处恢复。
- 修法：重连对账时保留时间戳晚于历史最后一条的 `error` / `notice` 项。

### BUG-10 子 Agent 报告的防伪造包装原样显示

- 位置：`web/src/lib/subagent.ts:33-69`、`183-207`、`412-427`；`web/src/components/chat/tool-call-card.tsx:358`
- 现象：子 Agent 抽屉的最终报告顶部显示一段英文防注入声明，正文每行缩进两个空格（在 Markdown 中会被渲染成代码块）。
- 根因：后端在 `src/tasks.rs:234-270` 给报告加了 `[Subagent report]` 包装，前端没有对应的剥离逻辑。
- 修法：前端去掉首行声明和缩进，并把 `[PARTIAL OUTPUT — task did not finish]` 显示为中文状态标识。

### BUG-11 后端事件 `model_anomaly_warning` 前端没有处理

- 位置：后端 `src/web/api.rs:1863-1876`；前端 `web/src/lib/types.ts`、`web/src/lib/stream.ts:1000`
- 现象：模型循环、重复工具调用等异常告警不会显示在界面上。
- 修法：把该事件加入前端事件类型，并按 `llm_retry` 的方式显示为横幅。

### BUG-12 删除会话没有二次确认

- 位置：`web/src/components/nav-sessions.tsx:91`、`231-241`
- 现象：会话菜单里「删除」紧挨「重命名」，点击后直接删除整个会话（含附件、记忆）。
- 修法：参照项目删除的做法，增加确认对话框。

### BUG-13 MCP 页面不能新增、编辑或删除服务器

- 位置：`src/web/mcp_api.rs:36-38`（只有 list、reconnect、toggle）、`web/src/components/pages/mcp-page.tsx`、`web/src/components/mcp/empty-mcp.tsx:84`
- 现象：页面只能重连和启停服务器，新增或修改仍需手改 `settings.json`。
- 修法：后端补 `POST`、`PATCH`、`DELETE /api/mcp/servers`，前端增加对应表单。

---

## P2

### BUG-14 fork 子 Agent 与父 Agent 共用工具激活状态

- 位置：`src/agents/runtime.rs:749`、`src/tools/registry.rs:135-142`
- 现象：一方通过 `tool_search` 激活的工具会出现在另一方的工具列表里。
- 修法：fork 子 Agent 使用独立的激活状态，或让激活状态按调用方区分。

### BUG-15 每次派生子 Agent 都同步执行一次 git 子进程

- 位置：`src/agents/runtime.rs:991-999`
- 现象：`build_child_system_prompt` 每次都调用 `is_git_repo(cwd)`，批量派发时会阻塞异步工作线程。
- 修法：按 cwd 缓存结果。

### BUG-16 9–12 字符的密钥只遮住中间几位

- 保留前 4 位和后 4 位：9 字符的值会露出 8 位，12 字符露出 8 位。
- 位置：`src/jsintel/secrets.rs:132-146`
- 影响：与 README 第 123、314 行「只存掩码」的说法不符。
- 修法：按长度分档，短值只保留前 2 位和后 2 位或整体遮住。

### BUG-17 Rust 端不识别 6to4 地址里嵌套的私网地址

- 位置：`src/browser/policy.rs:217-220`（Rust）、`browser/oxsy_browser/security.py:75-83`（Python 会拦截）
- 现象：Python 端会还原并拦截 `2002:0a00:0001::` 这类地址，Rust 端不会；`traffic_replay` 只经过 Rust 校验。
- 待验证：能否被实际利用取决于系统是否走 6to4。
- 修法：Rust 端增加 6to4 嵌套地址展开。

### BUG-18 运行中事件流重置后同一段文本可能显示两遍

- 位置：`web/src/lib/stream.ts:1148-1158`、`157-165`
- 现象：运行中收到事件流重置后，同一轮里快照已有的文本后面可能再出现一份全文。
- 待验证：需要制造事件流丢帧才能复现。
- 修法：对账时给最后一个助手文本块标记当前轮次，或按位置回退匹配。

### BUG-19 子 Agent 的实时文本不显示

- 位置：`web/src/lib/stream.ts:402`
- 现象：非流式网关下，子 Agent 的文本不会实时显示，只能等工具结果返回。
- 修法：把子 Agent 内层的 `assistant_message` 加入转发的事件类型。

### BUG-20 拓扑面板为每个会话多开一条事件连接

- 位置：`web/src/components/sitemap/topology-panel.tsx:165`
- 现象：拓扑面板单独开一条事件流，只为接收主聊天流已经收到的 `topology` 事件。
- 修法：由聊天页把 `topology` 事件写入共享状态。

### BUG-21 `chat-page.tsx` 体积过大

- 位置：`web/src/components/chat/chat-page.tsx`（约 3300 行）
- 现象：事件处理、发送、自动续跑、人机接管、拖拽都在一个组件里，时序问题难以排查。
- 修法：按职责拆成多个 hook。

### BUG-22 用量页指标卡文字截断

- 位置：`web/src/components/usage/usage-kpi-cards.tsx`
- 现象：仍有 3 处数值被截断显示。

### BUG-23 流量表和漏洞表部分表头为英文

- 位置：`web/src/components/traffic/traffic-table.tsx:266`、`web/src/components/pages/vulns-page.tsx:1106`
- 现象：表头显示为 `Time` / `Method` / `Host` / `Path`，与界面其余部分不一致。

### BUG-24 投屏按钮的可访问名称依赖 `title` 属性

- 位置：`web/src/components/browser-view-sheet.tsx`
- 现象：5 个图标按钮没有 `aria-label`，屏幕阅读器的支持不一致。

---

## 文档与代码不符

- `README.md` 第 619 行写「1465 全绿」，实际 1471 个测试中 2 个失败。
- `README.md` 第 123、314 行称 `intel:secrets`「只存掩码」，与 BUG-16 不符。
- `DELETE /api/traffic` 的全量清空行为未在 README 说明（BUG-08）。

## 建议修复顺序

1. BUG-02：用户只审批一次，后续放行不可撤销。
2. BUG-08、BUG-12：一次点击即不可逆。
3. BUG-01：同时恢复测试全绿，并更正 README 的测试数量。
4. BUG-09、BUG-10：用户在界面上直接能看到。
5. BUG-03、BUG-04、BUG-05：会导致会话卡死或持续消耗 token。
6. BUG-07：改动面最大，需要让 `bash` 出网强制经过带 Scope 校验的代理。

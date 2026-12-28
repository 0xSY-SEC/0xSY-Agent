# 变更记录

本文件记录项目的重要变更，按日期倒序排列。来源为开发设计文档各批次记录与 README 的 Roadmap。

## 2026-12-28

- 对话页 AI 输出前端参考 Alma（`yetone/alma`）风格重做（零新增 npm 依赖）：助手正文无头像通栏阅读排版、用户柔和灰气泡（圆角 `24px 4px 24px 24px`）与仅本地新发送的 floatIn/sheen 入场、跨轮按消息分组的工具活动轨（自然语言摘要行 + 细竖轨单行动词/宾语工具行 + Bash `$` 详情 / Edit 行级 diff）、思考面板流光与延迟 1s 平滑收起、纯 TS 4 色低饱和代码高亮、流式平滑吐字与词级 320ms 渐显、LoadingOrb 3D 点阵球指示器、运行中 Composer 流光弧、居中圆形回到底部按钮；支持 `prefers-reduced-motion` 降级（详见 `docs/design/05-Web控制台与API.md`）。
- 浏览器外部 `cdp_url` discovery 加固（借鉴 Bloodwright 的外部 CDP 校验思路）：`/json/version` 禁止跟随重定向、响应上限 64 KiB；校验 `webSocketDebuggerUrl` 语法、同源 authority 一致性与 `https`→`wss` 约束；新增 `browser/test_cdp_discovery_unit.py`。
- 完成 Bloodwright 与现有 browser-use 0.13.14 sidecar 的对比评估：Bloodwright 为 pre-alpha Playwright 启动器/薄封装，缺少被动 HTTP/WS 抓包、多 Agent 标签隔离与 stale 保护、人机接管投屏、Scope/SSRF 策略硬门与密钥脱敏，不替换现有浏览器栈（详见 `docs/design/06-浏览器与流量.md`）。
- 提示词体系强化：统一授权渗透身份；主 Agent 与执行 Agent 提示词分流；子 Agent 报告加防伪造包装；上下文压缩改为 9 段摘要并保留尾部原文。
- 攻击面测绘与 JS 强化：
  - 项目与会话的授权范围（Scope）硬门。
  - `js_analyze` 工具（第 25 个内置工具）。
  - `traffic_replay` 批量探测。
  - `recon` 子 Agent 与 `js-attack-surface` Skill。
  - 路径图新增「JS 情报」视图。
- 安全加固：权限审批闭环（Web 审批卡片与 CLI 提示）、Web 访问令牌与强制令牌模式、CLI Ctrl-C 协作取消、导出警告与流量流重同步。
- 网络拓扑自动绘制与画布 v2。
- 采用窗口相对的压缩阈值（按模型目录解析上下文窗口与输出上限）。

## 2026-12-27

- 界面改为磨砂玻璃风格，适配移动端与平板。
- 全量 BUG、健壮性与安全审查及修复。

## 2026-12-26

- 双模式工作流：红队模式（默认）与 SRC 模式（逐路径安全评审，含覆盖台账）。
- 上下文压缩与计量修复。
- 漏洞库支持可直接复现的 PoC。

## 2026-12-25

- 主 Agent 任务计划（`update_plan`）与网络拓扑（`update_topology`）。
- 会话共享黑板（`blackboard`）。
- 后台子 Agent 实时状态；当前项目文件浏览（`/files/`）。
- Agent 流量接入流量库；前端流式渲染与投屏性能优化。
- 修复会话刷新与跨项目跳转后历史丢失的问题。
- 子 Agent 轮数可配置。

## 2026-12-24

- 项目化工作区：项目作为一等容器，数据按项目隔离与筛选。
- AI Token 用量监测（逐次调用账本与 `/usage/` 看板）。
- 长期记忆自动化。
- 模型异常兜底（空完成重试、重复调用提醒）。
- 漏洞标注支持无抓包记录的 url 模式。

## 2026-12-23

- JS URL 路径路线图（`src/sitemap/`）：从浏览器抓到的 JS 自动提取隐藏接口。
- 流量漏洞标注（`traffic_annotate`）与漏洞库页面。
- 联网搜索与网页抓取子系统。
- 主 Agent 默认只负责调度。
- 浏览器实时画面的地址栏与标签页管理。

## 2026-12-22 及更早

- Rust 主循环、子 Agent、工具编排、权限与 Hook、上下文压缩。
- Next.js 控制台。
- 浏览器 sidecar、多 Agent 标签隔离、人机接管。
- HTTP 抓包、Repeater、HAR 与 cURL 导出。
- 模型重试与故障切换、OpenAI 兼容通道、结构化输出。
- MCP（stdio 与 Streamable HTTP）、Skill、后台 Bash 与任务看板、附件上传。

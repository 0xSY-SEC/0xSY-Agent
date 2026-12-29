# AGENTS.md

本文件是开发者与 AI Agent 的项目入口。先读本页，再按指引去对应文档。

## 项目是什么

0xSY-Agent 是面向已授权渗透测试的 AI Agent 平台。主 Agent 负责规划与调度，子 Agent 并行执行；内置隔离浏览器、HTTP 抓包与重放、漏洞库、JS 路径路线图与攻击面测绘、授权范围硬门、人机接管、Token 用量账本。

- 技术栈：Rust（axum + tokio）后端、Next.js 16 / React 19 / shadcn 前端（静态导出，由后端同源托管）、Python 浏览器 sidecar。
- 当前已知问题见 [BUG文档.md](./BUG文档.md)。

## 文档地图

| 要做什么 | 看哪里 |
|---|---|
| 了解功能、安装、配置 | [README.md](./README.md) |
| 查已知 BUG 与修复顺序 | [BUG文档.md](./BUG文档.md) |
| 写后端代码 | [docs/开发规范/后端开发规范.md](./docs/开发规范/后端开发规范.md) |
| 写前端代码 | [docs/开发规范/前端开发规范.md](./docs/开发规范/前端开发规范.md) |
| 跑测试、写测试 | [docs/开发规范/测试指南.md](./docs/开发规范/测试指南.md) |
| 查 HTTP 接口 | [docs/参考/API参考.md](./docs/参考/API参考.md) |
| 查内置工具的参数 | [docs/参考/内置工具参考.md](./docs/参考/内置工具参考.md) |
| 查环境变量与配置项 | [docs/参考/配置参考.md](./docs/参考/配置参考.md) |
| 了解架构与某模块的设计 | [开发设计文档.md](./开发设计文档.md)（索引，分册在 `docs/design/`） |
| 查某功能的施工规格书 | `docs/plans/` |
| 了解近期改了什么 | [CHANGELOG.md](./CHANGELOG.md) |
| 提交代码前的流程 | [CONTRIBUTING.md](./CONTRIBUTING.md) |
| 浏览器 sidecar 细节 | [browser/README.md](./browser/README.md) |

## 硬性约束

1. **不要覆盖线上前端**：审查或测试时禁止执行 `npm run build` / `npm run build:static`，会覆盖正在使用的 `web/out`。前端改动验证用 `npm run typecheck` 和 `npm run lint`。
2. **Rust 测试在 WSL 中跑**，并使用独立的构建目录：

   ```bash
   cd /mnt/d/开发/0xSY-Agent && export PATH=/root/.cargo/bin:$PATH
   CARGO_TARGET_DIR=/root/oxsy-audit-target cargo test --lib --bins --offline
   ```

   Windows 侧直接 `cargo test` 会卡住；不要覆盖正在运行的 `/root/oxsy-target-main`。
3. **内置工具只能在末尾追加**：`src/tools/builtin.rs` 的工具顺序是 Prompt Cache 前缀，新增工具追加到末尾并同步修改该文件的单测与 README。
4. **出网必须过 Scope 与 URL 策略**：任何新的网络请求（含重定向的每一跳）都要先校验 `ToolContext::scope()`，再过 `src/browser/policy.rs`。
5. **批量删除必须有范围**：清空类接口必须要求 `project_id`、`session_id` 或 `all=true`。
6. **跨项目隔离**：读写会话、流量、漏洞等资源的接口与工具必须校验归属。
7. **不写入用户目录、不访问真实模型**：测试使用 `ScriptedProvider` 与 `TempDir`。
8. **文档放对位置**：根目录不新增文档；设计内容写入 `docs/design/` 对应分册，规格书写入 `docs/plans/`。
9. **修复 BUG文档中的条目后，从该文档删除对应条目。**

## 目录结构

```
src/            Rust 后端
  core/           Agent 主循环与上下文
  agents/         子 Agent 定义与运行时
  tools/          内置工具、Tool trait、编排器
  context/        token 估算与压缩
  prompts/        系统提示词
  providers/      模型客户端与重试
  web/            HTTP API、SSE、会话管理
  traffic/        抓包、重放、捕获代理
  sitemap/        路径路线图
  jsintel/        JS 情报引擎
  browser/        浏览器池与 sidecar 客户端
  scope.rs        授权范围硬门
web/            Next.js 前端（源码在 web/src，静态产物在 web/out）
browser/        Python sidecar（源码在 browser/oxsy_browser）
scripts/        验收脚本与 mock 服务
docs/
  design/         设计分册
  plans/          已落地功能的施工规格书
  开发规范/       前后端规范与测试指南
  参考/           API 参考、内置工具参考、配置参考
  screenshots/    README 截图
```

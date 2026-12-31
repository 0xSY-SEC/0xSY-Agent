# 0xSY-Agent BUG 文档（2026-12-31）

本文件只记录**当前仍然存在**的 BUG。

## 当前状态

- **当前已知未修复问题：6 项（BUG-71 ~ BUG-76）**，详见下文「已知问题」。
- 2026-12-28 审查批次（`审查-2026-12-28/` 下 agent / 功能 / 前端三份专项只读报告合并去重）发现的 P0 4 项（BUG-25 ~ BUG-28）、P1（BUG-01 ~ BUG-13、BUG-29 ~ BUG-47）、P2（BUG-14 ~ BUG-22、BUG-48 ~ BUG-70）、UI-1 ~ UI-6、P3/细节与文档不符项，已于 2026-12-28 ~ 2026-12-29 全部修复并验证，按「只记录当前仍然存在」原则从本文件移出。
- 更早复查确认代码已修复并移出的条目：BUG-23、BUG-24。
- 如需追溯已修复条目的原始上下文、修复方案与验证记录，见 git 历史（本文件旧版）与 [CHANGELOG.md](./CHANGELOG.md) 的「2026-12-29」条目。

## 基线（2026-12-31）

- Rust：`cargo test --lib --bins --offline` = **1951 lib + 6 bin = 1957 全绿**（1 个编译 warning：`src/assets/ce_sources/transport.rs` 的 `is_trusted_host` 未使用，见 BUG-73）。
- Python sidecar 单元测试：`.venv/bin/python -m unittest discover -s . -p "test_*_unit.py"` = **112 通过**。
- 前端：`npm run test` = **65 通过**；`npm run typecheck`（`tsc --noEmit`）通过；`npm run lint`（`biome check .`）0 error / 2 个既有 warning（`web-auth.ts` 的 `useOptionalChain`）。
- `cargo clippy` 未执行：WSL 工具链当前未安装 clippy 组件。
- 以上测试均将 `HOME` 指向隔离的空临时目录运行。

## 严重度说明（后续新增条目沿用）

- **P0**：安全红线可被绕过、上下文窗口失效导致会话报废、跨项目越权。
- **P1**：功能错误、安全边界可被绕过、不可逆误操作、会话卡死或持续消耗 token。
- **P2**：健壮性、边界情况、体验问题。
- **UI**：明显影响使用/视觉/交互的缺陷。
- 「待验证」表示结论来自代码推演，尚未实际复现；「待复核」表示修复已写入当前工作树，但尚未经过独立复核与部署验证。

**编号说明**：历史编号已使用至 BUG-76；后续新增条目从 BUG-77 起编号，避免与旧版记录和外部引用冲突。

## 已知问题（BUG-71 ~ BUG-76）

### BUG-71 [P2] 一键全量收集第 7 步「JS 接口提取」不抓取站点 JS，仅复用已有数据

- **位置**：`src/assets/full_collect.rs`（第 7 步 `js_endpoint_extraction`）
- **现象**：该步骤只读取项目中已有的 `endpoint` 资产，以及 `TrafficStore` 中最近最多 2000 条流量里 MIME 为 JavaScript / `resource_type=script` 或路径含 `/api` 的 URL，把它们写入 `endpoint` 资产；不会打开目标站点、不会下载页面引用的 JS，也不会调用 `js_analyze` 分析 JS 文件内容。没有历史流量时结果基本为空，有流量时也只是 URL 列表而非真正从 JS 中提取的接口。
- **备注**：任务描述给出的原因「现有 JS 分析不支持批量调用」与当前代码不符——`js_analyze` 已提供 `batch` 动作（最多 10 个入口页面 URL）。但一键收集尚未接入该能力，问题本身仍然存在。

### BUG-72 [P2] 日志中心的测绘平台返回只保存解析摘要（每平台单次查询最多 200 条），不是原始响应

- **位置**：`src/assets/domain.rs`（测绘平台来源 `fofa` / `quake` / `yingtu` / `shodan` 的查询日志）
- **现象**：`platform_raw_response` 日志事件的 `raw_response` 实际是由解析后的候选域名构造的数组（字段为 `domain` / `source` / `detail` / `summary` / `attributes` / `resolved_ips`），每平台单次查询最多保留前 200 条，超出部分仅以 `truncated` 和 `total` 标示；平台 HTTP 原始响应体、分页信息和未解析字段均未保存。
- **影响**：日志中心无法用来核对测绘平台返回的原始字段或排查解析遗漏，需要重新查询/抓包。

### BUG-73 [P2] `is_trusted_host` 未使用导致编译警告

- **位置**：`src/assets/ce_sources/transport.rs`（`pub(crate) fn is_trusted_host`）
- **现象**：该函数只在测试代码中被调用（`fofa.rs`、`transport.rs`、`company.rs` 的单测），非测试构建触发 `warning: function is_trusted_host is never used`；`cargo test --lib --bins --offline` 基线即包含这 1 个 warning。
- **影响**：不阻塞构建，但污染编译输出；启用 `-D warnings` 或严格 CI 时会失败。

### BUG-74 [P1] 授权范围检查的已知局限（bash 文本预检与本地代理只能尽力而为）

- **位置**：`src/scope.rs`（`check_bash_command` 的静态检查边界）、`README.md`「安全边界与护栏」
- **现状**：`bash` 的范围强制依赖命令文本预检 + 注入 `HTTP_PROXY` / `HTTPS_PROXY` 指向本地捕获代理；以下场景不在静态检查或代理覆盖范围内：
  1. 通过 shell 别名（alias）展开执行的命令不会被展开检查；
  2. 先把命令/脚本内容写入文件，再执行该文件；
  3. 直接执行磁盘上已有的脚本文件；
  4. 内联 Python / Node / Perl 等解释型脚本（如 `python -c`、`node -e`）内部生成的网络请求；
  5. `~/.ssh/config` 中的 `ProxyCommand` / `ProxyJump`（静态检查只拒绝显式 `ssh -F`，不解析默认用户 ssh 配置）；
  6. 不读取代理环境变量的网络工具（原始 socket、部分 `nc` / `nmap` / DNS 工具等）。
- **影响**：在启用项目 Scope 且允许 `bash` 的会话中，仍可能通过这些方式发起范围外请求。高安全场景应禁用 `bash`（使用 SRC 模式或 `recon` 等无 shell 子 Agent），并在网络层做出口隔离。

### BUG-75 [P1][待复核] 临时目录脚本执行（stdin 重定向 / 管道 / `bash -c`）与经符号链接写入的闸门绕过

- **状态**：修复已写入当前工作树（见 `src/tools/risk.rs`、`src/permissions.rs` 中 `round2_stdin_pipeline_and_non_ln_symlink_forms_are_flagged` 等用例），尚未经独立复核与部署，按要求登记并标记「待复核」。
- **位置**：`src/tools/risk.rs`、`src/permissions.rs`
- **问题**：
  1. 先在临时目录写入脚本，再通过 stdin 重定向（`bash < file`、`bash -s < file`）、管道（`cat file | bash`）、`bash -c` 或直接执行临时脚本等方式运行时，可能不触发危险操作闸门的确认；
  2. 通过 `cp -s` / `cp --symbolic-link` 或内联脚本（`os.symlink`、`symlinkSync`、`File.symlink` 等）创建符号链接后立即经该链接写入文件，可能写入工作目录之外的敏感目标，而临时写入豁免未触发确认。
- **待办**：独立复核修复覆盖范围（是否遗漏等价命令变体）、在部署环境中验证闸门确认与临时目录豁免边界。

### BUG-76 [P1][待复核] 日志敏感信息遮盖遗漏：单引号包裹的值与 3 层及以上反斜杠转义的嵌套 JSON

- **状态**：修复已写入当前工作树（见 `src/logs/redact.rs` 中 `review_round2_single_quoted_values_are_masked`、`review_round2_multi_backslash_escaped_json_is_masked` 用例），尚未经独立复核与部署，按要求登记并标记「待复核」。
- **位置**：`src/logs/redact.rs`
- **问题**：日志写入与导出前的敏感信息遮盖对以下两类输入存在漏遮风险：
  1. 单引号包裹的敏感值（如 `password='...'`、`api_key='...'`）；
  2. 嵌套 JSON 中使用 3 层及以上反斜杠转义引号的敏感键值对（如 `\\\"password\\\":\\\"...\\\"`）。
- **待办**：独立复核遮盖规则、误遮与幂等性，部署后确认日志写入与导出两条路径均不再泄露明文。

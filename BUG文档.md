# 0xSY-Agent BUG 文档（2026-12-29）

本文件只记录**当前仍然存在**的 BUG。

## 当前状态

- **当前无已知 BUG。**
- 2026-12-28 审查批次（`审查-2026-12-28/` 下 agent / 功能 / 前端三份专项只读报告合并去重）发现的 P0 4 项（BUG-25 ~ BUG-28）、P1（BUG-01 ~ BUG-13、BUG-29 ~ BUG-47）、P2（BUG-14 ~ BUG-22、BUG-48 ~ BUG-70）、UI-1 ~ UI-6、P3/细节与文档不符项，已于 2026-12-28 ~ 2026-12-29 全部修复并验证，按「只记录当前仍然存在」原则从本文件移出。
- 更早复查确认代码已修复并移出的条目：BUG-23、BUG-24。
- 如需追溯已修复条目的原始上下文、修复方案与验证记录，见 git 历史（本文件旧版）与 [CHANGELOG.md](./CHANGELOG.md) 的「2026-12-29」条目。

## 基线（2026-12-29）

- Rust：`cargo test --lib --bins --offline` = **1554 lib + 6 bin = 1560 全绿**。
- Python sidecar 单元测试：`.venv/bin/python -m unittest discover -s . -p "test_*_unit.py"` = **88 通过**。
- 前端：`npm run typecheck`（`tsc --noEmit`）通过；`npm run lint`（`biome check .`）0 error / 2 个既有 warning（`web-auth.ts` 的 `useOptionalChain`）。
- `cargo clippy` 未执行：WSL 工具链当前未安装 clippy 组件。

## 严重度说明（后续新增条目沿用）

- **P0**：安全红线可被绕过、上下文窗口失效导致会话报废、跨项目越权。
- **P1**：功能错误、安全边界可被绕过、不可逆误操作、会话卡死或持续消耗 token。
- **P2**：健壮性、边界情况、体验问题。
- **UI**：明显影响使用/视觉/交互的缺陷。
- 「待验证」表示结论来自代码推演，尚未实际复现。

**编号说明**：历史编号已使用至 BUG-70；后续新增条目建议从 BUG-71 起编号，避免与旧版记录和外部引用冲突。

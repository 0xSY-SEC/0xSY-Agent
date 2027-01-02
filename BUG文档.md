# 0xSY 平台 BUG 文档（2027-01-01 修复批次）

> 当前唯一有效的问题清单，覆盖 **0xSY-Agent** 与 **0xSY-Recon** 两个平台及 Recon 同步集成。
> 2027-01-01 审查发现 82 条（P0 2 / P1 27 / P2 53），当日已派发修复 Agent 完成修复并部署验收；本文件按“只记录当前仍存在”的约定，仅保留残余项/后续项与验收新发现。

## 一、修复与验收基线（2027-01-01）

### 自动化测试

| 项目 | 检查 | 结果 |
|---|---|---|
| 0xSY-Agent | WSL `cargo test --lib --bins --offline` | **1952 lib + 6 bin 全绿** |
| 0xSY-Agent web | `npm run typecheck` / `npm test` | 通过 / **65 passed** |
| 0xSY-Recon | WSL `cargo test --lib --bins --offline` | **202 lib + 3 bin 全绿** |
| 0xSY-Recon web | `npm run typecheck` / `npm test` | 通过 / **64 passed** |
| Python sidecar | unittest（WSL venv） | 144 tests OK（含新增 WS/CDP 策略测试） |

### 部署状态

- 前端：`web/out` 双端已用 `npm run build:static` 重建；Agent `check:web-out` 校验通过。
- 二进制：WSL 重新构建并替换
  `/root/oxsy-release/oxsy`、`/root/oxsy-recon-release/oxsy-recon`（旧版保留 `.bak-*`），systemd 重启 `oxsy-web`（18080）与 `oxsy-recon`（18090）均为 active。
- 快速验证：`GET /api/health`、`GET /api/meta` 200；Recon Host 守卫 `Host: evil.com` 返回 403、loopback Host 200。

### 前端验收（4 个只读 Playwright Agent，线上 18080/18090）

- 0xSY-Agent 核心页 `/`、`/chat/`、`/projects/`、`/settings/`：**PASS**；Recon 同步对话框成功加载线上 Recon 项目“讯飞”；「替换」警告与资产/私网 IP 联动正常；F-04 设置页未保存修改切换 Tab 原生 confirm 拦截生效（取消后草稿保留）；`recon_base_url` 设置项存在且值正确。
- 0xSY-Agent 业务页 `/tasks/`、`/traffic/`、`/vulns/`、`/files/`、`/intercepts/`、`/mcp/`、`/logs/`、`/agents/`、`/skills/`、`/tools/`、`/usage/`：**全部 PASS**，0 console/page error、0 HTTP ≥400（除预期 404 测试）、0 写请求；F-03 失效项目筛选归一为“全部项目”且不再带旧 ID。
- 0xSY-Recon 页面 `/`、`/assets/`（8 tabs）、`/sites/<id>`、`/sites/nonexistent-id`、`/tasks/`、`/tasks/<id>`、`/dicts/`、`/providers/`、`/settings/`、`/logs/`：**功能 PASS**。U-01 概览证书统计显示派生总数 5 且与 `/api/certificates` 一致，证书 tab 导出按钮禁用并有派生说明；U-10 placeholder 文案正确；U-06 404 文案清晰无重试。验收首轮发现的动态详情页 `React #418` hydration 报错与 404 冗余请求已当场修复并复验（`/tasks/<id>`、`/sites/<id>` pageerror=0，404 仅 1 次预期请求）。
- Recon 交互：U-03 字典三态选择器、U-08 数字控件 min/max 与后端口径一致、U-09 resolvers/dict/JS URL 字段级校验、U-12 刷新保持页签/页码/日志、U-05 导入注释行/超长/控制字符校验均 **PASS**（0 写请求）。

---

## 二、仍需跟进 / 残余项

### 原审查条目残余

1. **A-23 残余（浏览器截图归属）**：`/api/tool-files/browser/{filename}` 已支持 `project_id`/`session_id` 校验且默认不跨项目返回，但前端 `screenshot_url` 尚未附带范围参数；非默认项目截图需前端补 `?project_id=<id>&session_id=<sid>`。
2. **A-33 残余（Sitemap 隔离）**：HTTP API 与读取路径已按 project/session 隔离 endpoint/script/snippet/param_hints/owners；但 `src/sitemap/tool.rs` 的 `site_map` 工具（`list_endpoints`/`endpoint_context`）仍直接读取站点快照，不接收范围参数；`nav_summary_line` 仍是站点级统计；旧快照无归属字段在共享站点 fail-closed。
3. **X-05 残余（资产同步降级）**：已实现错误分类（HTTP/deadline/8 MiB/分页）、单页超限自适应缩小 `limit`（2000→1000→500→200）；仍无“仅落盘 scope、资产失败降级”的显式开关（失败仍整单回滚）。
4. **X-07 残余**：准备/校验/域名映射/IP 分类/去重已移出项目写锁；最终持久化合并仍在 `modify_project` 写锁内做单遍 O(N) HashSet。
5. **X-02 残余**：Recon 已加 Host/Origin/`Sec-Fetch-Site` 守卫与非 loopback 告警；未引入可选访问令牌；为兼容 oneshot 测试放行无 Host 且无 Origin 的请求（真实浏览器必带 Host）；loopback Host 未限端口但 Origin 校验要求端口一致。
6. **R-07 残余**：`redact_text` 已覆盖引号值、Cookie/Set-Cookie 整行、`key`/`session`/`sid` 与 URL query；`scrub_key`（`collectors/space_search`）对非 `name=value` 上下文的裸 percent-encoded key 仍为精确替换。
7. **R-13 残余**：站点/证书聚合已按 kind 做 SQL 过滤、evidence `IN` 分批（500），但派生仍在请求内全量完成，未加缓存/分组分页。
8. **R-14 残余**：URL 归一化保留 `https://host` 与 `https://host/` 两种键（兼容既有 collector 测试）；`JsFile` 保留 fragment（`#inline-N` 语义）。
9. **R-16 残余**：证书 identity 采用 `CN(subject)+CN(issuer)+排序 SAN` 兜底与 serial 拆分；非标准 DN/无 CN 极端情况仍可能分多条；同 `subject/issuer/SAN` 多 serial 且缺失 serial 的记录独立成行。
10. **R-17 残余**：任务 SSE（`tasks_api`/`sse.rs`）已修复订阅竞态、Lagged 重同步与终态断流；`asset_event_stream` 对 `Lagged/Closed` 仍直接忽略。
11. **R-18 残余**：取消/删除已协作等待最多 2 秒再 abort+join；`upsert_asset` 仍未校验任务状态（宽限期内 collector 仍可能写库），项目删除与并发新建 task 间无跨 store 创建门锁。
12. **U-11 残余**：后端 `/api/export` 仍仅支持 `project_id/kind/format`；前端已明确提示“导出当前项目该类型全部资产，忽略任务/来源/关键词筛选”。
13. **A-05 残余**：CLI `session_allows` 无 LRU 容量上限（空键/空白键保护已完成）。
14. **A-29 残余**：外部 CDP 仅在 `block_private` 或强制 Scope 时 fail-closed 拒绝；仅配置 `allow_domains`/`block_domains` 时 Chromium 二次解析窗口仍在（代码注释已说明）。
15. **A-11 说明**：无 Scope 基线额外阻断 `127.0.0.0/8`（与 IPv6 `::1/128` 对齐），比原文档更严格；若环境依赖容器经宿主 127/8 转发需留意。
16. **A-12 残余**：未配置自定义 `base_url` 的默认 REST provider 仍使用共享 no-proxy client，未逐请求 DNS pin（自定义端点与全部 MCP 调用已固定）。
17. **A-06 行为变更提示**：默认 `bypassPermissions` 下工具级 `Ask` 现在先于 bypass 生效——`browser evaluate_js`/提交表单/上传、带 `allowed-tools` 的 Skill、未声明只读的 MCP 会弹确认卡片（已同步 README 与权限测试）。
18. **文档同步欠账**：`0xSY-Agent/docs/参考/API参考.md` 与 `配置参考.md` 仍描述旧 Recon 同步行为（域名 `*.d` 映射、新封禁段/DNS 固定/no_proxy、`scope.ips`/unsafe CIDR 过滤、`ip_counts` 口径、400/404/504/409 摘要、自适应分页）；Recon README 仍写 M0 骨架且无 sync 契约文档。

### 2027-01-01 前端验收新发现（未修，低/中）

1. **[中/性能] Recon 字典导入大文本**：5 万行（约 339KB）粘贴时，输入事件已不阻塞（`useDeferredValue` + 超限快速判断），但 Chromium 对超大 `<textarea>` 的布局仍耗时约 11–22 秒才显示「字典条目超过上限」提示（headless 实测；已加固定高度/`fieldSizing: fixed` 仍受浏览器文本布局限制）。后续可考虑超长文本改用预览/虚拟滚动或文件导入直读，不把全量文本放进 DOM 文本域。
2. **[低/UI] Agent `/usage/` 调用明细表横向裁切**：1280–1920 宽度下右侧列（缓存读/缓存写/轮次）被卡片裁切；横向滚动条位于 50 行表格底部，首屏不可见（`web/src/components/usage/usage-records-table.tsx`）。建议减少 `xl` 列数/调整列宽或做粘性横向滚动。
3. **[低/UX] Agent `/usage/` 项目下拉包含已删除历史项目**（4 个，含与当前项目同名的旧项），选中后归一为「全部项目」并正常请求（F-03 修复有效），但用户观感像“选了没生效”；建议过滤或加历史标识。
4. **[信息] 首屏范围未就绪多一轮请求**：Agent `/usage/`、`/traffic/`、`/vulns/` 初始先发一次无范围请求再带项目 ID 重发（首个被 abort，最终 200 正确）；可在项目 store 就绪后再发首轮。
5. **[低] Recon 站点详情/404 面包屑**显示“控制台”，未映射到「资产库 > 站点详情」。
6. **[低/无障碍] Agent 对话框关闭按钮** `sr-only` 文案为英文 `Close`；`/` 标题缺少品牌后缀（Recon `/` 已修复为 `概览 · 0xSY Recon`）。
7. **[低/UX] Recon 新建字典对话框**：名称校验错误在继续编辑条目时仍保留，直到再次点保存才刷新（次要）。
8. **[信息] 非终态任务 SSE 轮询兜底未在真机验证**：线上 3 个 Recon 任务全部 completed；仅确认终态不发 SSE、`/events` snapshot 正常。

### 仓库卫生

- `.b21_key.py` 未跟踪且未被 `.gitignore` 忽略，内含硬编码 key，建议移出仓库根目录或加入忽略。

---

## 三、已修复清单（2027-01-01，82 条）

| 分区 | 已修复 ID | 残余 |
|---|---|---|
| 跨平台集成（X，10） | X-01、X-02、X-03、X-04、X-06、X-08、X-09、X-10 | X-05、X-07（见上） |
| 0xSY-Agent 后端（A，33） | A-01 ~ A-22、A-24 ~ A-32 | A-23、A-33（见上） |
| 0xSY-Agent 前端（F，6） | F-01 ~ F-06 | — |
| 0xSY-Recon 后端（R，21） | R-01 ~ R-06、R-08 ~ R-12、R-15、R-19 ~ R-21 | R-07、R-13、R-14、R-16、R-17、R-18（见上） |
| 0xSY-Recon 前端（U，12） | U-01 ~ U-12 | U-11 后端筛选支持未做（前端已说明） |

### 修复要点索引

- **X**：Recon 域名同步转为 Agent `*.d` 等价规则并补子域授权测试；`recon_base_url` 自定义 DNS resolver 连接期解析/封禁固定 IP + `.no_proxy()` + 扩充保留段；`scope.ips`/unsafe CIDR 过滤与 `ip_counts` 最终口径；结构化错误与 4xx/409 摘要；counts 缺键回退；准备阶段移出写锁。
- **A**：precompact 归档按需写入；OpenAI 移除 120s 总超时改空闲超时；后台子 Agent resume 事件恢复；grep/glob 项目目录限制 + 输出脱敏；CLI 空会话键保护；工具级 Ask 先于 bypass；hooks/permissions 热更新整体替换；日志 clear 协调 writer 句柄；Windows 尾随空格/点路径段与保留设备名拒绝；browser `host:port` 端口约束 + 私有地址豁免收紧；project_env 无 Scope 基线阻断元数据/link-local/CGNAT；搜索端点异步 DNS 固定 + no_proxy + 响应 2 MiB 上限；外部 CDP fail-closed；MCP stderr 有界；WS 单帧/连接字节配额；流量 URL 脱敏；Sitemap JS 元数据归属隔离；Web API 配置/锁/日志/文件/上传/搜索/截屏归属/MCP 路径与回滚等 11 项；前端 F-01~F-06 + X-09。
- **R**：`check_query` 拒绝否定/OR 越界并入库前逐候选复核 Scope；`snippet_at` 字符边界修复；四处 qps 下界 0.01 + limiter 防 panic；采集器 panic `catch_unwind` + TaskGuard；js snippet 剥离 URL userinfo；`global_concurrency` 调度器热更新；日志脱敏引号/Cookie/key/session/sid/percent-encoding；put_scope 取消运行中任务；TLS/JS/解析派生资产 Scope 复核；space_search 禁重定向 + 16 MiB 流式上限；删除任务清理 sources_json/evidence 并统一 source 过滤；evidence 复用与属性数组并集；聚合 SQL 过滤与分批 IN；URL/域名归一化；FOFA 配额判定收敛；证书 identity 合并；任务 SSE 竞态/Lagged；取消/删除 abort+join；sync `since` 闭区间；字典导入逐行有界 + BoundedEntries；配置加载/env 统一校验；Recon Host/Origin 守卫。
- **U**：证书导出禁用与概览派生统计；provider 测试超时 25s；域名爆破字典三态 `dict_name`；项目切换清理筛选；字典注释/上限/长度校验；详情 404 文案；任务详情 SSE 轮询兜底 + 刷新保持 tab/页码/日志；表单 max 对齐；resolvers/dict/URL 字段校验；筛选 placeholder 与导出说明；另修复验收发现的详情页 hydration 报错与 404 冗余请求。

# 资产页面 ARL 布局重做施工方案

状态：待施工。本文是资产页面按 ARL（资产灯塔）布局改版的施工规格书，按批次派工时以本文为准。
上游文档：[资产收集功能施工方案](./资产收集功能施工方案.md)、[资产收集二期与日志中心施工方案](./资产收集二期与日志中心施工方案.md)。

---

## 1. 目标与不做的内容

### 1.1 目标

1. 资产页面外层改为**任务列表**：每一次收集（域名收集、域名爆破、HOST 碰撞、端口扫描、一键完整收集、一键尽调）是一条任务记录。
2. 点击任务进入**任务详情**，详情内按标签页展示该任务产出的资产：
   - 站点
   - 域名
   - IP
   - 证书
   - 接口
3. 资产能按任务归属：同一标识值在任务 A 与任务 B 中各有一条记录，任务详情只看本次任务的产出。
4. 借本次改版拆掉前端 4 个已超 500 行的资产组件，新组件文件一律 ≤500 行。

### 1.2 不做的内容

| 不做 | 原因 |
|---|---|
| 站点截图 | 用户明确排除；现有代码也没有截图能力（`src/sitemap/` 只有 origin / 路径 / 脚本 / 端点） |
| 操作系统识别 | 用户明确排除；`port_scan.rs` 只写端口、协议、状态，没有指纹字段，本次不引入 |
| 新建 `站点` 资产类别（`AssetKind::Site`） | 站点由现有资产**投影**得到（见 §4.2），避免改动 `AssetKind` 枚举与既有 dedupe 语义 |
| 把 sitemap 站点并入任务归属 | `PersistSite` 只有 `project_ids` / `session_ids`（`src/sitemap/persist.rs`），没有 task 维度；把它改造成任务归属属于路线图/站点地图模块的独立改造，本次只在 §3.5 记为已知缺口 |
| 任务重跑 / 任务对比 / 任务导出合并 | 本次只做列表 + 详情 + 清空 |
| 修改 `AssetKind` / `AssetSource` 枚举取值顺序 | Prompt Cache 前缀与前端 `ASSET_KINDS` 顺序相关，本次只**追加**字段，不动枚举成员 |

---

## 2. 现状

### 2.1 资产数据模型（`src/assets/mod.rs`）

- `AssetKind`（10 种）：`domain`、`subdomain`、`ip`、`port_service`、`certificate`、`company`、`person`、`endpoint`、`virtual_host`、`due_diligence_report`（`AssetKind::ALL`）。
- `AssetSource`（13 种）：`dns`、`certificate_transparency`、`mapping_platform`、`company_info`、`js_analysis`、`port_scan`、`host_collision`、`whois`、`existing_data`、`manual`、`domain_brute`、`due_diligence`、`project_scope`。
- `AssetNode` 字段：`id`、`kind`、`value`、`label`、`attributes: Map<String, Value>`、`project_id`、`session_id`、`first_seen`、`last_seen`、`sources: Vec<AssetSourceRecord>`。
- **`AssetNode` 没有 `task_id`**。去重键是 `asset_key(kind, value, project_id, session_id)`（`src/assets/mod.rs` 的 `asset_key` + `AssetStore::upsert`），所以**同一项目下多次任务的同名资产会被合并成一条**，任务维度天然丢失。
- `AssetFilter` 字段：`kind`、`q`、`project_id`、`session_id`、`unassigned`、`offset`、`limit`。**没有 `task_id`，也没有按来源渠道过滤**。
- `AssetScope` 字段：`project_id`、`session_id`、`unassigned`（用于 `AssetStore::summary` 与 SSE）。
- 归属匹配：`asset_matches_scope(node, project_id, session_id, unassigned)`。
- 清空/删除：`clear_matching`、`clear_project`、`clear_session`、`remove_matching`、`remove_by_project`、`remove_by_session`。**没有按任务删除**。
- 持久化：`<oxsy_home>/assets/assets.jsonl`（`default_assets_persist_path`），JSONL 追加 + `ASSET_PERSIST_REWRITE_AFTER_APPENDS` / `ASSET_PERSIST_REWRITE_BYTES` 触发快照重写。

各类资产实际写入的字段（施工时按此做列）：

| kind | 写入点 | 关键 attributes |
|---|---|---|
| `domain` / `subdomain` | `src/assets/domain.rs`（`collect_domain_report_with_progress` 内的 `write_entry`）、`src/assets/brute.rs` | `status`（`accessible` / `resolved_no_response` / `dns_only`）、`resolved_ips`、`http_status`、`error`、`whois`（仅 apex）、`internal_address*`（`address_policy::mark_internal_attributes`）、爆破附加 `probed`、`generated_by`、`probe_skipped_reason` |
| `ip` | `src/assets/full_collect.rs`（地址解析步骤）、`src/assets/project_scope.rs` | `resolved_by`、`in_scope` / `out_of_scope` / `scope_entry` / `scope_value` |
| `port_service` | `src/assets/port_scan.rs` | `ip`、`port`、`protocol`、`status`（`open` / `closed` / `unverified`）、`verified`、`open`、`import_source`、`imported_at`、`last_verified_at`、`in_scope`、`verified_out_of_scope` |
| `virtual_host` | `src/assets/host_collide.rs` | `target`、`ip`、`scheme`、`port`、`status`、`body_size`、`body_hash`、`redirect_target`、`cert_domains`、`title`、`keywords`、`differences`、`headers`、`paths`、`methods`、`baseline`、`features` |
| `endpoint` | `src/assets/full_collect.rs`（JS 接口提取步骤）、`src/assets/brute.rs`、`src/assets/domain.rs` | `extracted_by` |
| `company` / `person` | `src/assets/company.rs` | `source_dimension`、`node_key`、`role`、`properties` |
| `due_diligence_report` | `src/assets/due_diligence.rs` | `report_id`、`company_entid`、`company_name`、`risk_rating`、`risk_score`、`report`、`markdown` |
| **`certificate`** | **无写入点** | 全仓库只有 `AssetKind::Certificate` 的枚举定义与 `AssetKind::parse`，**没有任何代码写证书资产**（`TlsCertFetcher` 只把 DER 里的域名交给 `extract_certificate_domains`） |

### 2.2 任务记录在哪里

- 任务注册表：`src/assets/http.rs` 的 `AssetCollectRegistry` / `CollectRegistryInner`，内存 `HashMap<String, AssetCollectTask>` + `order: Vec<String>`，落盘到 `<session_dir>/asset_collect_tasks.json`（`COLLECT_TASKS_FILE`）。
- 进程重启时未终态任务被标 `failed` + `TASK_RESTART_ERROR`（`AssetCollectRegistry::load`）。
- 保留上限：`COLLECT_TASK_MAX_RETAINED = 200`，超限时淘汰最早的**终态**任务（`AssetCollectRegistry::insert`）。
- `AssetCollectTask` 字段：`id`、`status`（`AssetCollectStatus`：`pending|running|completed|failed|cancelled`）、`progress`（`done`/`total`/`percent`/`message`）、`domain`（目标展示串）、`error`、`created_at`、`updated_at`、`project_id`、`session_id`、`sources`、`status_probe`、`whois`、`kind`、`candidates`、`steps`（`full_collect` 的 7 步）、`logs`。
- `AssetCollectTask::snapshot_json()` **不返回 `kind` / `project_id` / `session_id`**（注释说明是为了两种任务共用同一快照结构）；`steps`、`candidates` 只在有值时出现。
- 任务 `kind` 取值（`src/assets/http.rs`）：`domain_collect`、`domain_brute`、`port_scan`、`host_collide`、`due_diligence`、`full_collect`。
- 归属校验：`validate_owner_scope(state, raw_project, raw_session, require_project_exists)` —— 要求 `project_id` / `session_id` 至少一个；项目不存在 400；会话格式非法 400；会话不属于该项目 403；`AssetCollectTask::matches_owner` 做快照级过滤。
- 注册表访问入口：`collect_registry(state)`（`http.rs` 内私有，Weak 缓存，按 `state.session_dir` 分桶）。
- **没有任何"列出任务"的接口**。前端 `asset-collect-panel.tsx`（注释里写明"后端没有任务列表接口"）用本地 `TrackedAssetTask[]` 只在本次打开页面后记录，刷新即丢。

### 2.3 已有接口（`src/assets/http.rs::router()`，挂在 `src/web/mod.rs::build_app_router`）

| 方法与路径 | 说明 |
|---|---|
| `GET /api/assets` | 列表，参数 `kind`、`q`、`project_id`、`session_id`、`unassigned`、`offset`、`limit`（默认 100，上限 1000） |
| `GET /api/assets/summary` | `{ok, total, by_kind}`，同一套归属过滤 |
| `GET /api/assets/{id}` | 单条资产，越权与不存在同样回 `404 asset not found` |
| `DELETE /api/assets` | 必须 `project_id` / `session_id` / `all=true`，`all=true` 不能与范围混用 |
| `GET /api/assets/stream` | SSE，`hello` / `new` / `update` / `delete` / `clear` |
| `GET /api/assets/providers/status` | 测绘平台与风鸟 Key 配置状态（只回布尔值） |
| `POST /api/assets/collect/domain`、`/collect/full`、`/brute/domain`、`/scan/port`、`/collide/host`、`/due-diligence` | 启动任务，统一返回 `AssetCollectTask::snapshot_json()` |
| `GET .../{task_id}`、`POST .../{task_id}/cancel` | 统一复用 `get_domain_collect_task` / `cancel_domain_collect_task` |
| `GET /api/assets/export` | 导出 JSON / CSV |
| `GET /api/assets/due-diligence/{report_id}`（及 `/export`） | 尽调报告 |
| `GET/POST/DELETE /api/assets/dictionary*`（`src/assets/dictionary_api.rs`） | 字典与提取明细 |

`src/web/mod.rs::validate_asset_scope_middleware` 对 `GET /api/assets` 与 `GET /api/assets/export` 额外做项目存在 / 会话格式 / 会话归属校验（400 / 403）。

### 2.4 已有前端组件（`web/src/components/assets/`）

| 文件 | 行数 | 现状 |
|---|---|---|
| `assets-workspace.tsx` | 116 | 项目内的 3 个 tab：`资产` / `一键收集` / `字典` |
| `asset-data-tab.tsx` | **809** | 资产总览容器：筛选栏 + `AssetCategoryView` + `AssetTable` + `AssetDetailSheet` + 清空对话框 + SSE + 导出；**单组件塞了 5 类职责** |
| `asset-category-view.tsx` | 341 | `ASSET_CATEGORY_GROUPS` 分组折叠视图（域名与子域名 / IP 与端口 / 证书 / 接口 / 企业与人员 / 虚拟主机 / 尽调报告） |
| `asset-table.tsx` | 401 | 列表表格：当前页排序、项目与会话列、分页、空/错/骨架态 |
| `asset-summary-cards.tsx` | 124 | 按 kind 的计数卡片（可点击筛选） |
| `asset-collect-panel.tsx` | 215 | 任务启动中心（5 种任务表单 tab）+ 本地 `TrackedAssetTask` 任务列表 |
| `asset-task-list.tsx` | 325 | 本地任务项：进度条、取消、尽调候选企业选择 |
| `asset-task-shared.tsx` | 94 | `StartedAssetTask`、`TaskPill`、`TaskFormError`、`splitTokenList` 等 |
| `asset-detail-sheet.tsx` | 311 | 资产详情抽屉（属性 + 来源记录 + 尽调报告面板） |
| `asset-dictionary-tab.tsx` | **1032** | 字典 + 提取明细 + 增删导出，单组件全包 |
| `asset-full-collect-tab.tsx` | **726** | 目标确认、7 步进度、取消，含 `isValidIpv4`/`isValidIpv6`/`isValidDomain`/`validateTarget`/`buildProjectTargets`/`detailEntries`/`formatDetailValue`/`StepStatusIcon`/`previewSteps` 一堆工具函数与状态映射表 |
| `due-diligence-report-view.tsx` | **646** | 尽调报告：基础信息、风险信息、股权/人员/投资/变更四张表 + 列定义常量 |
| `asset-*-form.tsx`（5 个） | 161–324 | 各任务启动表单 |
| `asset-provider-status.tsx` | 161 | 测绘平台配置状态面板 |
| `asset-badges.tsx` | 53 | `AssetTypeIcon`、`AssetTypeBadge`、`AssetSourceChannelBadge` |

数据层：`web/src/lib/assets.ts` **2170 行**（类型、normalize、API 调用、任务类型与路径、字典、导出、SSE、展示辅助全在一个文件）。
状态 hook：`web/src/hooks/use-full-collect.ts`（只用本地 task，不查询任务列表）。

### 2.5 缺口清单（本方案要解决的）

| 编号 | 缺口 | 影响 |
|---|---|---|
| G1 | 资产没有 `task_id`，去重键不含任务；`AssetFilter` / `AssetScope` 也不支持任务 | 任务详情无法回答"这次任务出了什么" |
| G2 | 没有任务列表接口，前端任务列表刷新即丢 | ARL 布局的外层无从渲染 |
| G3 | 任务快照不含 `kind` / `project_id` / `session_id` | 任务列表里分不出任务类型 |
| G4 | `AssetCollectRegistry` / `collect_registry` 是 `http.rs` 私有项 | 新接口文件无法复用 |
| G5 | 没有按任务清空的能力 | 用户无法单独丢弃某次任务的产出 |
| G6 | 没有任何代码写 `AssetKind::Certificate` 资产 | "证书"标签页必然永远为空 |
| G7 | 前端 `ASSET_TASK_KINDS` 只有 5 种，缺 `full_collect`；`ASSET_TASK_PATHS` 也就没有它 | 任务列表的类型徽标与取消入口对一键收集不可用 |
| G8 | 4 个前端组件超 500 行；`lib/assets.ts` 2170 行 | 违反前端开发规范 §3 |
| G9 | `asset-collect-panel.tsx` 的本地任务列表与新任务列表重复 | 需要收敛到一处 |

---

## 3. 后端改动

### 3.1 资产按任务归属（解决 G1）

1. `src/assets/mod.rs`
   - `AssetNode` 追加字段：`#[serde(default)] pub task_id: Option<String>`（放在 `session_id` 之后，`#[serde(default)]` 保证旧 `assets.jsonl` 可加载）。
   - `AssetDraft` 追加 `pub task_id: Option<String>`，新增构造辅助 `pub fn with_task_id(mut self, task_id: Option<String>) -> Self`（与现有 `with_owner` 同风格，空串归一为 `None`）。
   - `asset_key` 追加第 5 段：
     ```rust
     fn asset_key(kind: AssetKind, value: &str, project_id: Option<&str>, session_id: Option<&str>, task_id: Option<&str>) -> String
     ```
     `task_id` 为 `None` 时仍拼空串，**因此非任务来源的资产（`project_scope.rs` 的项目范围同步、工具直接写入）行为与去重结果完全不变**；`AssetDraft::new` 默认 `task_id: None`，所以现有调用点不传就维持原语义。
   - `asset_key` 的调用点（`upsert`、`clear_matching`、`detach_project_or_session`、`remove_matching`、`evict_locked`）同步补 `node.task_id.as_deref()`。
   - `AssetFilter` 追加：
     ```rust
     pub task_id: Option<String>,
     pub source: Option<AssetSource>,   // 按来源渠道过滤（供应商/渠道徽标筛选）
     ```
     `AssetStore::list` 增加两条 `.filter(...)`：`task_id` 精确匹配（`filter.task_id.as_deref()` 为 `Some` 时要求 `node.task_id.as_deref() == Some(tid)`），`source` 要求 `node.sources.iter().any(|r| r.source == src)`。
   - `AssetScope` 追加 `pub task_id: Option<String>`，`AssetStore::summary` 改用新增的 `asset_matches_scope_with_task(node, project_id, session_id, unassigned, task_id)`（把现有 `asset_matches_scope` 扩成带 `task_id` 的版本，**保留 `asset_matches_scope` 作为 `task_id = None` 的薄包装**，避免既有调用点与测试全改）。
   - 新增按任务删除：
     ```rust
     /// 物理删除归属于 (task_id, project_id, session_id) 的资产（三者同时作用，task_id 必填）。
     pub fn remove_task(&self, task_id: &str, project_id: Option<&str>, session_id: Option<&str>) -> usize
     ```
     实现复用 `remove_matching` 的「收集 id → 移除 → `rewrite_snapshot_locked` → 逐条发 `delete` 事件」流程，只多一条 `node.task_id` 条件；`task_id` 为空直接返回 0（不做无条件全清，满足 AGENTS.md 硬性约束 5）。

2. `task_id` 的写入传播（**每一条资产写入路径都要带**）：

| 文件 | 改动 |
|---|---|
| `src/assets/domain.rs` | `collect_domain_report_with_progress` 的 `write_entry` 内：`AssetDraft::new(...).with_owner(...)` 后追加 `.with_task_id(ctx.options.task_id.clone())`（`DomainCollectOptions::task_id` 已存在，目前只用于日志） |
| `src/assets/brute.rs` | `DomainBruteOptions` 追加 `pub task_id: Option<String>`（`Default` 为 `None`）；`run_domain_brute` 写节点处（`AssetKind::Subdomain` / `AssetKind::Endpoint` 两处）追加 `.with_task_id(options.task_id.clone())` |
| `src/assets/host_collide.rs` | `HostCollideOptions` 追加 `pub task_id: Option<String>`；写 `VirtualHost` 节点处追加 `.with_task_id(options.task_id.clone())` |
| `src/assets/port_scan.rs` | `PortScanOptions` 追加 `pub task_id: Option<String>`；4 处 `AssetDraft::new(AssetKind::PortService, ...)`（导入、open、closed 等）全部追加 `.with_task_id(options.task_id.clone())` |
| `src/assets/full_collect.rs` | 地址解析步骤（`AssetKind::Ip`）与 JS 接口提取步骤（`AssetKind::Endpoint`）追加 `.with_task_id(ctx.options.task_id.clone())`；嵌套调用处补齐：`DomainCollectOptions { task_id: ctx.options.task_id.clone(), .. }`（已传）、`DomainBruteOptions { task_id: ctx.options.task_id.clone(), .. }`（新增）、`PortScanOptions { task_id: ctx.options.task_id.clone(), .. }`（新增） |
| `src/assets/http.rs` | `run_domain_collect_task` / `run_domain_brute_task` / `run_port_scan_task` / `run_host_collide_task` / `run_full_collect_task` 把各自的 `task_id: String` 放进对应 `*Options.task_id`（`run_domain_collect_task` 已在 `options.task_id = Some(task_id.clone())` 设置） |

3. `tools` 侧：`asset_query` 工具（`src/assets/tool.rs`）的输入新增可选 `task_id`，透传给 `AssetFilter.task_id`；**不得放宽调用者归属**（沿用现有"显式传入的 `project_id`/`session_id` 与调用者不一致即报错"的做法）。工具名、数量、顺序不变，`src/tools/builtin.rs` 的单测与 `README.md` 不需要改。

4. 已知取舍（写作注释 + 本文档留存）：同一标识值出现在多个任务时会各存一条节点，`/api/assets?project_id=...`（不带 `task_id`）会同时列出多条同值记录。本次不做跨任务去重合并；若后续需要，再加 `dedupe=value` 参数，不在本方案范围。

### 3.2 证书资产写入（解决 G6）

新增 `src/assets/cert_node.rs`（新模块，在 `src/assets/mod.rs` 中 `pub mod cert_node;`）：

- 复用 `src/assets/host_collide.rs` 现有的 DER 解析辅助（`read_tlv`、`tlv_children`、`extract_certificate_domains`）。施工时把 `read_tlv` / `tlv_children` 从私有提升为 `pub(crate)`（**只改可见性，不改实现**），或把三个函数搬进 `cert_node.rs` 再由 `host_collide.rs` `use` 回来——二选一，避免两份 TLV 解析。
- 新增 `pub struct CertificateFacts { sha256: String, domains: Vec<String>, issuer: Option<String>, not_before: Option<String>, not_after: Option<String> }` 与 `pub fn parse_certificate(der: &[u8]) -> CertificateFacts`：
  - `sha256` 用已有依赖 `sha2`（`Cargo.toml` 已列）对 DER 求十六进制指纹；
  - `domains` 复用 `extract_certificate_domains`;
  - `issuer` 取 TBSCertificate 的 issuer RDN 中 CN（`0x55 0x04 0x03`），与现有 subject CN 的取值方式一致；
  - `not_before` / `not_after` 取 `validity` 两个 UTCTime/GeneralizedTime，格式化为 `YYYY-MM-DD`（**解析失败返回 `None`，不得让整张证书写入失败**）。
- 新增 `pub fn write_certificate_node(store: &AssetStore, der: &[u8], host: &str, port: u16, project_id: Option<String>, session_id: Option<String>, task_id: Option<String>, source: AssetSourceRecord) -> Option<u64>`：值用 `sha256` 指纹（`kind = AssetKind::Certificate`），`label = {host}:{port}`，attributes 写 `sha256`、`domains`、`issuer`、`not_before`、`not_after`、`host`、`port`。
- 调用点：
  - `src/assets/full_collect.rs` 的证书查询步骤：`TlsCertFetcher::fetch` 目前只返回 `Vec<String>`。为不破坏 `CertFetcher` trait 与既有测试，**保留 `fetch` 签名不变**，在 `TlsCertFetcher` 上新增 `async fn fetch_facts(&self, host: &str, ctx: &CertFetchContext) -> Result<(CertificateFacts, Vec<String>), String>`（内部走同一个 `scoped_http_request`），`fetch` 改为调用 `fetch_facts` 并只取域名；`full_collect` 步骤里 `downcast` 不必要——改为：当 `ctx.options.cert_fetcher` 为 `None`（默认路径）时用 `TlsCertFetcher::fetch_facts` 并写证书节点；注入了自定义 `CertFetcher`（测试）时只走域名分支，不写证书节点，测试断言据此分开写。
  - 证书节点 attributes 追加 `extracted_by: "full_collect"`，`AssetSourceRecord` 用 `AssetSource::CertificateTransparency` + `detail: Some("tls")`，summary 写 `TLS 证书：{host}:{port}`。
- 出网约束不变：取证书仍需过 `ToolContext::scope()` / `ScopePolicy` 与 `src/browser/policy.rs`，每一跳都要校验，本次不新增任何出网路径，只读取既有 `scoped_http_request` 已带回的 `tls_cert_der`。

### 3.3 任务列表接口（解决 G2、G3、G4）

新建 `src/assets/task_api.rs`，在 `src/assets/http.rs::router()` 末尾 `.merge(super::task_api::router())`（与现有 `super::dictionary_api::router()` 的合并写法一致）。

为避免 `http.rs` 继续变长（现 6680 行），把注册表访问**提升可见性**而不是搬家：

- `http.rs` 内：`AssetCollectTask`、`AssetCollectStatus`、`AssetCollectProgress`、`CollectRegistryInner`、`AssetCollectRegistry`、`collect_registry`、`clean_query`、`parse_usize_query`、`parse_query_bool`、`json_error` 改 `pub(crate)`；`AssetCollectTask` 的 `kind`、`project_id`、`session_id`、`steps`、`logs` 字段本就是结构体字段，`pub(crate)` 结构体下可直接读。
- `AssetCollectRegistry` 新增两个方法：
  ```rust
  /// 按归属 / 类型 / 状态 / 关键字 / 时间窗过滤任务，按 created_at 倒序分页。返回 (页, 总匹配数)。
  pub(crate) fn list(&self, filter: &TaskListFilter) -> (Vec<AssetCollectTask>, usize);

  /// 删除一个终态任务记录（非终态返回 Err，由调用方回 409）。返回被删任务。
  pub(crate) fn delete_terminal(&self, id: &str) -> Result<AssetCollectTask, DeleteTaskError>;
  ```
  `TaskListFilter { project_id: Option<String>, session_id: Option<String>, kind: Option<String>, status: Option<AssetCollectStatus>, q: Option<String>, since: Option<u64>, until: Option<u64>, offset: usize, limit: usize }`。归属匹配复用现有 `AssetCollectTask::matches_owner`。
- 新增 `pub(crate) fn task_json(task: &AssetCollectTask) -> Value`：在 `snapshot_json()` 的基础上补 `kind`、`project_id`、`session_id`（**不改 `snapshot_json` 本身**，既有启动/取消响应与前端 `normalizeCollectTask` 保持兼容）。

### 3.4 任务详情聚合与站点投影

- `GET /api/assets/tasks/{task_id}` 返回 `{task, counts, steps, logs, assets_attributed}`：
  - `task`：`task_json`（含 `kind`、`status`、`progress`、`domain`、`error`、`created_at`、`updated_at`、`project_id`、`session_id`）；
  - `counts`：`store.summary(&AssetScope { task_id: Some(task_id), project_id, session_id, unassigned: false })` → `{total, by_kind}`；
  - `steps`：`task.steps`（仅 `full_collect` 有值）；
  - `logs`：`task.logs`（仅 `full_collect` 有值，其它类型为 `null`）；
  - `assets_attributed`：`counts.total > 0 || task.status` 判定为 `true` 时表示该任务的资产已按 `task_id` 归属；对**本方案上线前创建的旧任务**（资产无 `task_id`）返回 `false`，前端据此显示提示「该任务创建于任务归属上线前，资产请在「项目全部资产」中查看。」
- `GET /api/assets/tasks/{task_id}/sites`：站点投影（**只读投影，不采集**）。
  - 取该任务下 `virtual_host`、`domain`、`subdomain` 三类资产，构造统一行：
    | 站点字段 | `virtual_host` 来源 | `domain` / `subdomain` 来源（仅 `attributes.status == "accessible"`） |
    |---|---|---|
    | `url` | `{attrs.scheme}://{value}:{attrs.port}` | `{value}`（无 scheme 时不拼，展示为 `//{value}` 语义的"域名站点"） |
    | `host` | `value` | `value` |
    | `ip` | `attrs.ip` | `attrs.resolved_ips[0]` |
    | `port` | `attrs.port` | `null` |
    | `scheme` | `attrs.scheme` | `null` |
    | `status_code` | `attrs.status` | `attrs.http_status` |
    | `title` | `attrs.title` | `null` |
    | `redirect_target` | `attrs.redirect_target` | `null` |
    | `source` | 首个来源渠道 | 首个来源渠道 |
    | `asset_id` | `node.id` | `node.id` |
  - 返回 `{sites: [...], total, offset, limit, has_more, truncated}`，`truncated` 在任务资产超过内部扫描上限（5000 条）时为 `true`。扫描写在 `task_api.rs` 单个函数里，用 `AssetFilter { task_id, kind, limit: 5_000, .. }` 逐 kind 取。
  - **不含截图字段、不含操作系统字段**（本文档 §1.2）。

### 3.5 分页、筛选与归属校验

- `GET /api/assets` 新增 query：`task_id`（字符串，非空才生效）、`source`（`AssetSource::parse` 解析，非法 400，与现有 `kind` 的 `parse_kind_query` 同风格）。`offset`/`limit` 语义不变（默认 100，上限 1000）。
- `GET /api/assets/summary` 新增 query：`task_id`。
- `GET /api/assets/stream` 新增 query：`task_id`（`event_matches` 增加任务条件，服务端过滤）。
- 归属校验：三个新路由统一调用 `validate_owner_scope(&state, project_id, session_id, false)`（**不要求项目必须存在**，因为任务历史可能属于已删除项目——与现有任务查询接口一致；但项目存在性由 `validate_asset_scope_middleware` 对 `GET /api/assets` 覆盖）：
  - `project_id` 与 `session_id` 都缺 → `400`（措辞沿用 `` `project_id` or `session_id` is required ``）；
  - 任务不存在或不属于该范围 → `404 task not found`（与现有 `get_domain_collect_task` 一致，不泄露越权存在性）；
  - 会话与项目冲突 → `403`。
- `src/web/mod.rs::validate_asset_scope_middleware` 的路径白名单扩展为精确匹配集合：`/api/assets`、`/api/assets/export`（现有）+ `/api/assets/tasks`（新增列表）。

### 3.6 清空与删除的范围约束（AGENTS.md 硬性约束 5、6）

| 接口 | 范围约束 | 行为 |
|---|---|---|
| `DELETE /api/assets`（现有） | 必须 `project_id` / `session_id` / `all=true`，`all=true` 不能与范围混用 | 行为不变。补充说明：**不会中断正在运行的任务**；运行中的任务后续写入的资产仍带 `task_id`，会重新出现在列表里 |
| `DELETE /api/assets/tasks/{task_id}`（新增） | 必须 `project_id` 或 `session_id`，且任务必须属于该范围 | 非终态任务（`pending` / `running`）→ `409`；只删除 `node.task_id == task_id` 且归属匹配的资产（`AssetStore::remove_task`），再 `delete_terminal` 移除任务记录；返回 `{ok, deleted, task_id}`。不做无条件清空 |
| 项目删除 / 归档（现有 `src/web/project_api.rs`） | 不变 | `remove_by_project` / `clear_project` 会连任务资产一起处理；**任务记录文件 `asset_collect_tasks.json` 目前不随项目删除清理** —— 本次不修，记为已知缺口 G10（后续可在 `project_api.rs` 删除分支追加清理） |
| 字典清空（现有 `dictionary_api.rs`） | 不变 | 与本次无关 |

### 3.7 后端不改的东西

- 不动 `AssetKind` / `AssetSource` 枚举成员与顺序。
- 不动 `snapshot_json()` 的字段集合。
- 不新增内置工具（`src/tools/builtin.rs` 顺序与数量单测不动）。
- 不改 `AssetStore` 的持久化格式（只在 JSONL 行里多一个 `#[serde(default)] task_id` 字段，旧文件照常加载）。

---

## 4. 前端组件拆分

### 4.1 页面结构与导航

```
web/src/components/pages/assets-page.tsx（64 行，不改）
└── AssetsWorkspace（assets-workspace.tsx，116 行）
    ├── tab 任务      → AssetTaskBoard（新增）
    │                    ├── 点击任务行 → AssetTaskDetail（新增，覆盖列表，URL ?task=<id>）
    │                    └── 页头按钮「项目全部资产」→ AssetInventoryView（从 asset-data-tab 拆出）
    ├── tab 一键收集  → AssetFullCollectTab（拆分后）
    └── tab 字典      → AssetDictionaryTab（拆分后）
```

- 任务详情用**页内视图切换 + URL 参数**，不加新路由（静态导出，`web/src/app/assets/page.tsx` 不动）。读参数的写法沿用 `web/src/components/pages/logs-page.tsx` 的「客户端读 `window.location.search`，不用 `useSearchParams` 以免要 Suspense 边界」。
- 进入详情时把 `?task=<task_id>` 写回地址栏（`history.replaceState`），刷新或分享链接能回到同一任务详情。

### 4.2 五个标签页与数据来源

| 标签页 | 组件 | 数据来源 | 列 |
|---|---|---|---|
| 站点 | `asset-sites-tab.tsx` | `GET /api/assets/tasks/{task_id}/sites`（§3.4 投影） | URL、标题、状态码、IP、端口、来源、最后更新 |
| 域名 | `asset-domains-tab.tsx` | `GET /api/assets?task_id=&kind=domain` 与 `kind=subdomain` 合并视图（用一次请求 + 前端合并两个响应，或分别请求后合并分页总数，二选一，施工时选"分别请求、总数相加、按 last_seen 归并"的简单实现） | 标识值、状态徽标（`accessible` / `resolved_no_response` / `dns_only`）、解析 IP、HTTP 状态、来源、最后更新 |
| IP | `asset-ips-tab.tsx` | `kind=ip` + `kind=port_service` | IP、端口、协议、状态（`open` / `closed` / `unverified`）、是否在范围内、是否已验证、来源 |
| 证书 | `asset-certificates-tab.tsx` | `kind=certificate` | 指纹（短）、域名列表（截断）、颁发者、有效期、来源主机 |
| 接口 | `asset-endpoints-tab.tsx` | `kind=endpoint` | URL / 标识值、来源渠道、首次发现、最后更新 |

五个标签页都**复用**同一套壳：

- `asset-task-asset-table.tsx`：表格外壳（列配置驱动）—— 复用 `components/ui/table.tsx`、`components/ui/empty.tsx`、`components/ui/skeleton.tsx`、`components/ui/badge.tsx`，带"当前页排序、分页、加载骨架、错误 + 重试、空态"四种状态，点击行打开 `AssetDetailSheet`。
- `asset-task-tab-filters.tsx`：每个标签页共用的一条筛选栏（搜索框 + 来源渠道下拉 + 隐藏 `out_of_scope` 复选），防抖 300ms（与 `asset-data-tab.tsx` 的 `SEARCH_DEBOUNCE_MS` 一致）。
- `asset-badges.tsx` 的 `AssetTypeBadge` / `AssetSourceChannelBadge` 直接复用。

### 4.3 新增组件（每个 ≤500 行）

| 文件 | 预估行数 | 职责 |
|---|---|---|
| `web/src/components/assets/asset-task-board.tsx` | ≤300 | 外层任务列表容器：筛选状态、分页、请求（`listAssetTasks`）、SSE 刷新节流、空态/错误态/骨架屏；点击行回调 `onOpenTask(id)` |
| `web/src/components/assets/asset-task-filters.tsx` | ≤180 | 任务筛选栏：状态、类型、搜索框、重置 |
| `web/src/components/assets/asset-task-table.tsx` | ≤260 | 任务表格：类型徽标、目标、状态徽标、进度条、资产数、创建时间、操作（进入/取消/删除） |
| `web/src/components/assets/asset-task-progress.tsx` | ≤120 | 进度条 + 7 步清单（从 `asset-full-collect-tab.tsx` 抽出 `StepStatusIcon`、`STEP_STATUS_LABELS`、`STEP_STATUS_CLASSES`、`fallbackStepLabel`） |
| `web/src/components/assets/asset-task-detail.tsx` | ≤300 | 任务详情容器：返回按钮、任务头信息、进度、取消/删除按钮、汇总计数、5 个标签页切换、`Out of scope` 旧任务提示 |
| `web/src/components/assets/asset-task-tabs.ts` | ≤80 | 标签页定义（`TASK_DETAIL_TABS`：key / label / kinds / 数据端点），纯常量 + 类型，无 JSX |
| `web/src/components/assets/asset-task-asset-table.tsx` | ≤320 | 标签页共用的表格外壳（列配置、排序、分页、空/错/骨架、行点击） |
| `web/src/components/assets/asset-sites-tab.tsx` | ≤240 | 站点标签页（列配置 + 站点特有徽标） |
| `web/src/components/assets/asset-domains-tab.tsx` | ≤240 | 域名标签页（状态徽标映射、解析 IP 展示） |
| `web/src/components/assets/asset-ips-tab.tsx` | ≤240 | IP 标签页（端口/协议/状态/范围内外） |
| `web/src/components/assets/asset-certificates-tab.tsx` | ≤200 | 证书标签页（指纹截断 + 域名字段） |
| `web/src/components/assets/asset-endpoints-tab.tsx` | ≤200 | 接口标签页 |
| `web/src/components/assets/asset-inventory-view.tsx` | ≤340 | 「项目全部资产」视图容器（原 `asset-data-tab.tsx` 的筛选 + 分类 + 表格 + 清空 + 导出，去掉任务启动面板） |
| `web/src/components/assets/asset-inventory-filters.tsx` | ≤220 | 全部资产视图的筛选栏（类型、会话、搜索、隐藏范围外、导出、清空、重置） |
| `web/src/components/assets/asset-inventory-clear-dialog.tsx` | ≤120 | 清空确认对话框（原 `asset-data-tab.tsx` 内联的 `Dialog`） |
| `web/src/hooks/use-asset-inventory.ts` | ≤260 | 全部资产视图的列表/汇总/SSE/分页状态（把 `asset-data-tab.tsx` 前半段的 8 个 `useRef` + 4 个 `fetch*` 抽出来） |
| `web/src/hooks/use-asset-tasks.ts` | ≤220 | 任务列表与任务详情的加载、分页、轮询（活跃任务 1500ms，与 `asset-task-list.tsx` 的 `POLL_INTERVAL_MS` 一致）、取消/删除 |
| `web/src/lib/asset-tasks.ts` | ≤420 | 任务类型与 normalize、`listAssetTasks` / `getAssetTaskDetail` / `getTaskSites` / `deleteAssetTask`、标签页端点常量 |
| `web/tests/asset-tasks.test.ts` | ≤400 | 前端单测（见 §8） |

### 4.4 现有组件拆分（借机修掉超 500 行）

| 原文件（行数） | 拆成 | 每个行数 |
|---|---|---|
| `asset-data-tab.tsx`（809） | `asset-inventory-view.tsx` + `asset-inventory-filters.tsx` + `asset-inventory-clear-dialog.tsx` + `hooks/use-asset-inventory.ts`；**原文件删除**（其 `AssetDataTab` 引用点只有 `assets-workspace.tsx`） | ≤340 / ≤220 / ≤120 / ≤260 |
| `asset-dictionary-tab.tsx`（1032） | `asset-dictionary-tab.tsx`（容器 + 工具栏）→ `asset-dictionary-entries.tsx`（词条表格 + 分页）→ `asset-dictionary-extractions.tsx`（提取明细列表）+ `asset-dictionary-helpers.ts`（`parseWordInput` / `dictionaryScopeLabel` / `extractionChannelLabel` / `sourceSummary`） | ≤320 / ≤320 / ≤260 / ≤90 |
| `asset-full-collect-tab.tsx`（726） | `asset-full-collect-tab.tsx`（容器）→ `asset-full-collect-targets.tsx`（目标勾选 + 校验，含 `isValidIpv4` / `isValidIpv6` / `isValidDomain` / `validateTarget` / `buildProjectTargets`）→ `asset-task-progress.tsx`（7 步清单，与任务详情共用）+ `asset-full-collect-helpers.ts`（`detailEntries` / `formatDetailValue` / `previewSteps`） | ≤300 / ≤240 / ≤120 / ≤100 |
| `due-diligence-report-view.tsx`（646） | `due-diligence-report-view.tsx`（容器）→ `due-diligence-report-tables.tsx`（`RecordTable` + 四组列定义常量） | ≤300 / ≤260 |
| `asset-collect-panel.tsx`（215） | 保留文件；**移除「任务列表」区块**（`data-testid="asset-tasks-section"` 那段）与本地 `tasks` state，`onStarted` 改为回调通知父级刷新任务列表（解决 G9）。`asset-task-list.tsx`（325）与 `asset-task-shared.tsx`（94）保留给「本次打开页面后刚启动的任务」即时反馈，仍 ≤500 行 | ≤320 |

其余保持不动：`assets-workspace.tsx`（116）、`asset-category-view.tsx`（341）、`asset-table.tsx`（401）、`asset-summary-cards.tsx`（124）、`asset-detail-sheet.tsx`（311）、`asset-provider-status.tsx`（161）、`asset-badges.tsx`（53）、5 个 `asset-*-form.tsx`（161–324）。

### 4.5 前端数据层拆分

- `web/src/lib/assets.ts`（2170 行）：
  - `AssetListParams` / `AssetScopeParams` 追加 `task_id?: string | null`、`source?: string | null`，`buildListQuery` / `buildScopeQuery` 同步追加参数；
  - 末尾追加具名再导出（沿用 `web/src/lib/browser-view.ts` 的写法）：
    ```ts
    export { ASSET_TASK_KINDS, assetTaskKindLabel, listAssetTasks, getAssetTaskDetail, getTaskSites, deleteAssetTask, normalizeAssetTaskSummary } from "./asset-tasks";
    ```
    并把现有 `ASSET_TASK_KINDS` / `ASSET_TASK_KIND_LABELS` / `ASSET_TASK_PATHS` / `AssetTaskKind` / `assetTaskKindLabel` **搬到** `asset-tasks.ts`（避免循环依赖，`assets.ts` 只做再导出），行为不变。
  - 顺带修 G7：`ASSET_TASK_KINDS` 增加 `"full_collect"`，`ASSET_TASK_KIND_LABELS.full_collect = "一键完整收集"`，`ASSET_TASK_PATHS.full_collect = { start: "/api/assets/collect/full", task: "/api/assets/collect/full" }`。
- `AssetCollectTask` 类型补 `kind`（可选，`normalizeCollectTask` 里 `normalizeAssetTaskKind` 校验；缺失时给 `"domain_collect"` 以兼容既有响应）。

### 4.6 视觉与规范约束

- 全部沿用 `globals.css` 档位：控件高度 `h-control` / `h-control-sm`、图标 `size-icon`、圆角 `rounded-md` / `rounded-lg`，间距只用 4px 倍数，不新增渐变或装饰阴影（前端开发规范 §6）。
- 每个图标按钮都要 `aria-label`；标签页用 `role="tablist"` / `role="tab"` / `aria-selected`，与现有 `assets-workspace.tsx` 的写法一致。
- 每个新组件加 `data-testid`，命名沿用现有约定：`asset-task-table`、`asset-task-row-<id>`、`asset-task-detail`、`asset-task-tab-<key>`、`asset-task-panel-<key>`、`asset-site-row-<id>`。
- 深色 / 浅色、1280 / 768 / 390 三个宽度都要成立；窄屏表格横向滚动（`overflow-x-auto`）。

---

## 5. 接口定义

### 5.1 `GET /api/assets/tasks`（新增）

Query：

| 参数 | 类型 | 说明 |
|---|---|---|
| `project_id` | string | 项目归属过滤（与 `session_id` 至少给一个，否则 400） |
| `session_id` | string | 会话归属过滤 |
| `kind` | string | `domain_collect` / `domain_brute` / `host_collide` / `port_scan` / `full_collect` / `due_diligence`，非法值 400 |
| `status` | string | `pending` / `running` / `completed` / `failed` / `cancelled`，非法值 400；省略 = 全部 |
| `q` | string | 大小写不敏感子串，匹配 `id` / `domain`（目标串） / `kind` |
| `since` / `until` | u64 毫秒 | 匹配 `created_at`，含边界 |
| `offset` / `limit` | usize | 默认 `offset=0`、`limit=50`，上限 `1000` |

响应 `200`：

```json
{
  "tasks": [
    {
      "id": "7f0c…",
      "kind": "full_collect",
      "status": "completed",
      "progress": { "done": 7, "total": 7, "percent": 100, "message": "一键收集完成" },
      "domain": "baidu.com,10.0.0.0/24",
      "error": null,
      "created_at": 1700000000000,
      "updated_at": 1700000060000,
      "project_id": "proj-1",
      "session_id": "sess-1",
      "steps": [
        { "name": "source_query", "label": "来源查询", "status": "completed",
          "started_at": 1700000001000, "finished_at": 1700000010000,
          "result_count": 2915, "error": null, "details": {}, "round": 1 }
      ]
    }
  ],
  "total": 12,
  "offset": 0,
  "limit": 50,
  "has_more": false
}
```

- `steps` 仅在 `kind == "full_collect"` 时有值，其它类型为 `null`。
- 排序：`created_at` 倒序，同值按 `id` 倒序。
- 注意：注册表只保留最多 `COLLECT_TASK_MAX_RETAINED`（200）条任务，超限时最早的终态任务会被淘汰；`total` 反映的是注册表当前保留的数量。

### 5.2 `GET /api/assets/tasks/{task_id}`（新增）

Query：`project_id`（可选）、`session_id`（可选），至少给一个。

响应 `200`：

```json
{
  "task": { "...同 §5.1 单个任务对象..." },
  "counts": {
    "total": 128,
    "by_kind": {
      "domain": 1, "subdomain": 41, "ip": 9, "port_service": 22,
      "certificate": 6, "company": 0, "person": 0, "endpoint": 47,
      "virtual_host": 2, "due_diligence_report": 0
    }
  },
  "steps": [ "...同 task.steps，非 full_collect 为 null..." ],
  "logs": [ "...task.logs，非 full_collect 为 null..." ],
  "assets_attributed": true
}
```

错误：`400`（缺归属范围 / `session_id` 格式非法）、`403`（会话不属于该项目）、`404 task not found`（不存在或越权）。

### 5.3 `GET /api/assets/tasks/{task_id}/sites`（新增）

Query：`project_id` / `session_id`（至少一个）、`q`（匹配 `url` / `host` / `title`）、`source`（来源渠道，非法 400）、`offset`、`limit`（默认 50，上限 500）。

响应 `200`：

```json
{
  "sites": [
    {
      "asset_id": 123,
      "kind": "virtual_host",
      "url": "https://admin.example.test:8443",
      "host": "admin.example.test",
      "ip": "10.0.0.8",
      "port": 8443,
      "scheme": "https",
      "status_code": 403,
      "title": "管理后台",
      "redirect_target": null,
      "source": "host_collision",
      "first_seen": 1700000001000,
      "last_seen": 1700000002000
    },
    {
      "asset_id": 124,
      "kind": "subdomain",
      "url": "www.example.test",
      "host": "www.example.test",
      "ip": "10.0.0.9",
      "port": null,
      "scheme": null,
      "status_code": 200,
      "title": null,
      "redirect_target": null,
      "source": "certificate_transparency",
      "first_seen": 1700000001000,
      "last_seen": 1700000002000
    }
  ],
  "total": 43,
  "offset": 0,
  "limit": 50,
  "has_more": false,
  "truncated": false
}
```

- 排序：`status_code` 有值的在前，其次 `last_seen` 倒序。
- 只有 `attributes.status == "accessible"` 的 `domain` / `subdomain` 才进站点列表。

### 5.4 `DELETE /api/assets/tasks/{task_id}`（新增）

Query：`project_id` / `session_id`（至少一个）。

响应 `200`：`{ "ok": true, "task_id": "7f0c…", "deleted": 128 }`
错误：`400`（缺归属）、`403`（会话/项目冲突）、`404 task not found`、`409 task is still running`（`pending` / `running`）。

### 5.5 既有接口的增量

| 接口 | 新增 Query | 说明 |
|---|---|---|
| `GET /api/assets` | `task_id`、`source` | `task_id` 非空时只返回该任务归属的资产；`source` 非法 400 |
| `GET /api/assets/summary` | `task_id` | 统计按任务收窄 |
| `GET /api/assets/stream` | `task_id` | 事件与重发快照按任务过滤 |

响应体字段**不变**（`{assets, total, offset, limit, has_more}` / `{ok, total, by_kind}`），只是资产对象多一个可选 `task_id` 字段（`#[serde(default)]`，缺省为 `null`）。

---

## 6. 施工顺序与分工

接口契约以本文 §5 为准，**先冻结契约再并行**：前端用 §5 的示例 JSON 写死 mock 数据开发界面，后端按契约实现；两边互不修改对方目录（后端 `src/`，前端 `web/src`、`web/tests/`）。

### 第 1 批（可并行）

| 轨道 | 内容 | 主要文件 |
|---|---|---|
| 后端 B1 | `AssetNode` / `AssetDraft` / `asset_key` / `AssetFilter` / `AssetScope` 加 `task_id`；`remove_task`；6 条写入路径传播 `task_id`；`GET /api/assets` 加 `task_id` / `source` 过滤 | `src/assets/mod.rs`、`domain.rs`、`brute.rs`、`host_collide.rs`、`port_scan.rs`、`full_collect.rs`、`tool.rs`、`http.rs` |
| 前端 F1 | `lib/asset-tasks.ts`（类型 + normalize + 5 个 API 函数 + 标签页常量）；`assets.ts` 补 `task_id` / `source` 参数并再导出；修 G7 | `web/src/lib/asset-tasks.ts`、`web/src/lib/assets.ts`、`web/tests/asset-tasks.test.ts` |

### 第 2 批（后端 B1、前端 F1 完成后）

| 轨道 | 内容 | 主要文件 |
|---|---|---|
| 后端 B2 | 任务注册表可见性提升 + `list` / `delete_terminal` + `task_json`；`src/assets/task_api.rs` 三个路由（列表 / 详情 / 删除）；`validate_asset_scope_middleware` 加 `/api/assets/tasks` | `src/assets/http.rs`、`src/assets/task_api.rs`（新建）、`src/web/mod.rs` |
| 前端 F2 | `use-asset-tasks.ts`、`asset-task-board.tsx`、`asset-task-filters.tsx`、`asset-task-table.tsx`、`asset-task-progress.tsx`；`assets-workspace.tsx` 把「资产」tab 换成「任务」tab | `web/src/hooks/use-asset-tasks.ts`、`web/src/components/assets/asset-task-*.tsx`、`assets-workspace.tsx` |

### 第 3 批

| 轨道 | 内容 | 主要文件 |
|---|---|---|
| 后端 B3 | 证书资产写入（`cert_node.rs` + `TlsCertFetcher::fetch_facts` + `full_collect` 证书步骤）；站点投影端点 `GET /api/assets/tasks/{task_id}/sites` | `src/assets/cert_node.rs`（新建）、`src/assets/full_collect.rs`、`src/assets/host_collide.rs`（函数可见性）、`src/assets/task_api.rs` |
| 前端 F3 | 任务详情容器 + 5 个标签页 + 共用表格外壳 | `asset-task-detail.tsx`、`asset-task-tabs.ts`、`asset-task-asset-table.tsx`、`asset-sites-tab.tsx`、`asset-domains-tab.tsx`、`asset-ips-tab.tsx`、`asset-certificates-tab.tsx`、`asset-endpoints-tab.tsx` |

### 第 4 批

| 轨道 | 内容 | 主要文件 |
|---|---|---|
| 后端 B4 | 文档：`docs/参考/API参考.md` 补 §5 全部接口；`docs/design/05-Web控制台与API.md` 补任务归属说明 | 文档 |
| 前端 F4 | 「项目全部资产」视图（原 `asset-data-tab.tsx` 拆分，删原文件）；`asset-collect-panel.tsx` 移除本地任务列表（G9）；借机拆 `asset-dictionary-tab.tsx`、`asset-full-collect-tab.tsx`、`due-diligence-report-view.tsx` | 见 §4.4 |
| 复核 | 逐条核对 §7 验收标准 + 行数上限（`wc -l` 每个新组件 ≤500）+ 归属校验用例 | 全量改动 |

---

## 7. 验收标准

每条都可测（给出验证手段）。

1. **任务列表可见**：在有 ≥2 个历史任务的项目上打开资产页面，默认 tab 显示任务表格，行数与 `GET /api/assets/tasks?project_id=<id>&limit=50` 的 `total` 一致；刷新页面后任务仍在（对比改动前刷新即丢）。
2. **任务类型与状态可辨**：一行 `full_collect` 任务的类型列显示「一键完整收集」，状态徽标与 `status` 字段一致；`running` 任务行有进度条且百分比等于 `progress.percent`。
3. **进入任务详情**：点击任意任务行，页面切换到任务详情，地址栏出现 `?task=<task_id>`；直接打开该 URL 能回到同一任务详情。
4. **五个标签页齐全**：详情内依次有「站点 / 域名 / IP / 证书 / 接口」五个标签页，`GET /api/assets/tasks/{id}` 的 `counts.by_kind` 与域名 / IP / 证书 / 接口四个标签页展示的分页总数一致；站点标签页总数与 `GET /api/assets/tasks/{id}/sites` 的 `total` 一致。
5. **任务归属生效**：对同一项目连续执行两次同目标收集后，任务 A 的资产列表不含任务 B 独有的标识值；`GET /api/assets?task_id=<A>` 与任务 A 详情各标签页总数一致。
6. **越权被拒**：用项目 B 的 `project_id` 去查项目 A 的任务，`GET /api/assets/tasks/{id}`、`GET .../sites`、`DELETE ...` 全部返回 `404 task not found`；不带 `project_id` / `session_id` 返回 `400`。
7. **删除有范围**：对 `running` 任务调用 `DELETE /api/assets/tasks/{id}` 返回 `409`，任务与资产都还在；对 `completed` 任务调用返回 `{ok:true, deleted:n}`，`n` 等于该任务资产数，删除后任务从列表消失、`GET /api/assets?task_id=<id>` 返回 `total: 0`，且**其它任务与其它项目的资产数量不变**。
8. **旧任务不误导**：本方案上线前创建的任务，详情返回 `assets_attributed: false`，界面显示「该任务创建于任务归属上线前，资产请在「项目全部资产」中查看。」，不显示空白表格。
9. **证书标签页有数据**：对同一台本地模拟 TLS 服务走一次一键完整收集，`kind=certificate` 返回至少 1 条，attributes 含 `sha256`、`domains`、`host`、`port`，`domains` 与证书 SAN 一致；指纹为 64 位十六进制。
10. **站点标签页有数据**：任务内既有 HOST 碰撞命中又有 `status=accessible` 子域名时，站点标签页同时列出两类行，前者有 `url`（含 scheme 与端口）与 `title`，后者 `port` / `title` 为空；列表不含任何截图或操作系统字段。
11. **不做的东西没有出现**：全量搜索前端资产组件，不出现截图相关文案或图片渲染、不出现「操作系统」列或文案。
12. **项目范围资产不丢**：项目授权范围同步产生的资产（`AssetSource::ProjectScope`，无 `task_id`）在「项目全部资产」视图可见，且清空该视图仍按 `project_id` 生效。
13. **行数上限**：`wc -l` 检查 §4.3 / §4.4 列出的每个组件文件均 ≤500 行；`asset-data-tab.tsx`、`asset-dictionary-tab.tsx` 等原超大文件已按 §4.4 拆分（原文件不残留超 500 行的）。
14. **四种状态齐全**：任务列表与每个标签页都能看到骨架屏（加载中）、空态（无数据，含"下一步做什么"说明）、错误态（含重试按钮，断开后端即可复现）、正常态。
15. **机器检查全绿**：WSL 中 `CARGO_TARGET_DIR=/root/oxsy-audit-target cargo test --lib --bins --offline` 通过；`web` 目录下 `npm run typecheck`、`npm run lint`、`npm run test` 通过；**未执行** `npm run build` / `npm run build:static`。
16. **文档同步**：`docs/参考/API参考.md` 已列出 `GET /api/assets/tasks`、`GET /api/assets/tasks/{task_id}`、`GET /api/assets/tasks/{task_id}/sites`、`DELETE /api/assets/tasks/{task_id}` 与 `task_id` / `source` 查询参数。

---

## 8. 测试要求

### 8.1 Rust（`src/assets/mod.rs`、`src/assets/http.rs`、`src/assets/task_api.rs` 的 `#[cfg(test)] mod tests`）

运行方式（AGENTS.md 硬性约束 2，Windows 侧不要直接 `cargo test`）：

```bash
cd /mnt/d/开发/0xSY-Agent && export PATH=/root/.cargo/bin:$PATH \
  && CARGO_TARGET_DIR=/root/oxsy-audit-target cargo test --lib --bins --offline
```

测试夹具（沿用现状，不得写用户目录、不得访问真实模型或外网）：

- `crate::agents::testing::TempDir` 作临时根目录；
- `crate::agents::testing::ScriptedProvider` 构造 `WebState`（照抄 `src/assets/http.rs` 测试模块现有 `make_state(dir)` 的写法：建两个项目 `proj_a` / `proj_b`，`install_assets_store` 挂到 `TempDir/assets-data/assets.jsonl`）；
- 路由测试用 `tower::ServiceExt::oneshot` + `http_body_util::BodyExt`（复用现有 `send` / `get` / `delete` 辅助）；
- 任务用例直接构造 `AssetCollectTask` 结构体并插入 `AssetCollectRegistry`（或用 `registry.insert(task, Arc::new(AtomicBool::new(false)))` 后再 `mark_running` / `complete_if_active` / `fail_if_active` 推到终态），不启动真实收集；
- 证书用例用注入的 `CertFetcher` 假实现（或直接调用 `cert_node::parse_certificate` 喂固定 DER 字节），不连真实 TLS 服务。

必写用例：

| 用例 | 断言 |
|---|---|
| `assets_task_attribution_splits_dedupe_by_task` | 同 `(kind, value, project, session)`、不同 `task_id` 的两次 `upsert` 得到两个不同 `id`；同 `task_id` 重复 `upsert` 合并到同一 `id`；`task_id = None` 的两次 `upsert` 仍合并（非任务资产行为不变） |
| `assets_filter_and_summary_by_task_id` | `AssetFilter { task_id: Some(t) }` 只返回该任务节点；`AssetScope { task_id: Some(t), .. }` 的 `summary.by_kind` 与逐 kind 列表条数一致 |
| `assets_filter_by_source_channel` | `AssetFilter { source: Some(AssetSource::CertificateTransparency) }` 只返回 `sources` 里含该渠道的节点；`GET /api/assets?source=ct` 同结果；`?source=nope` 回 `400` |
| `remove_task_deletes_only_that_task` | 三任务各 2 条资产，`remove_task(t2, ..)` 返回 2，剩余 4 条不含 t2；传空 `task_id` 返回 0 且不删任何数据 |
| `tasks_list_filters_scope_kind_status_and_paginates` | 5 个任务分属两项目：`project_id=proj_a` 只回 A 的；`kind=full_collect` 生效；`status=completed` 生效；`limit=2&offset=2` 分页与 `has_more` 正确；`created_at` 倒序 |
| `tasks_list_requires_owner_scope` | 不带 `project_id` / `session_id` 回 `400`；`session_id` 格式非法回 `400` |
| `task_detail_returns_counts_and_hides_out_of_scope_tasks` | 详情返回 `task.kind`、`counts.by_kind`（10 个 kind 键齐全）、`assets_attributed`；用 `proj_b` 查 `proj_a` 的任务回 `404`；用冲突的 `session_id` 回 `403` |
| `task_sites_projection_builds_rows_from_virtual_host_and_accessible_subdomains` | 种子：1 条 `virtual_host`、1 条 `status=accessible` 的 `subdomain`、1 条 `status=dns_only` 的 `subdomain`；`sites.total == 2`，`dns_only` 不出现，`virtual_host` 行的 `url` / `port` / `title` 与 attributes 一致，`subdomain` 行的 `port` / `title` 为 `null` |
| `delete_task_route_rejects_running_and_deletes_terminal` | `running` 任务 `DELETE` 回 `409` 且资产仍在；`completed` 任务回 `200 {ok:true, deleted:n}`，之后 `GET /api/assets/tasks/{id}` 回 `404`、`GET /api/assets?task_id=` 的 `total` 为 0，另一项目任务资产数不变 |
| `certificate_node_written_from_tls_facts` | `parse_certificate` 对固定 DER 返回 64 位 `sha256`、SAN 域名、`issuer`、`not_before` / `not_after`（缺失时为 `None`，不 panic）；`write_certificate_node` 落一条 `kind=certificate` 节点且带 `task_id` |
| 既有用例回归 | `src/assets/http.rs`、`mod.rs`、`domain.rs`、`full_collect.rs`、`port_scan.rs` 现有测试全部仍需通过（尤其 `assets_list_summary_and_detail_enforce_filters_and_scope`、`full_collect` 的取消与证书用例） |

### 8.2 前端

```bash
cd web && npm run typecheck && npm run lint && npm run test
```

**禁止** `npm run build` / `npm run build:static`（AGENTS.md 硬性约束 1）。

`web/tests/asset-tasks.test.ts`（沿用 `web/tests/assets-phase2.test.ts` 的 `node:test` + `stubFetch` 写法）：

| 用例 | 断言 |
|---|---|
| `listAssetTasks` 请求构造 | 走 `/api/assets/tasks?project_id=…&kind=…&status=…&q=…&offset=0&limit=50`，`project_id` / `session_id` 正确编码 |
| `listAssetTasks` 响应归一 | 解析 `tasks` / `total` / `has_more`；缺字段、`status` 非法、`id` 为空的任务被丢弃；`steps` 缺失时为 `null` |
| `getAssetTaskDetail` | 解析 `task` / `counts.by_kind`（10 个 kind 键补齐为数字）/ `assets_attributed` |
| `getTaskSites` | 解析站点行；`status_code` / `port` 缺失为 `null`；`truncated` 透传 |
| `deleteAssetTask` | 走 `DELETE /api/assets/tasks/{id}?project_id=…`，回 `{ok, deleted}`；409 抛 `ApiError` |
| `normalizeAsset` 透传 `task_id` | 资产对象含 `task_id` 时保留，缺失时 `null` |
| `ASSET_TASK_KINDS` 含 `full_collect` | 长度 6，`assetTaskKindLabel("full_collect") === "一键完整收集"`，`ASSET_TASK_PATHS.full_collect.task === "/api/assets/collect/full"` |
| `TASK_DETAIL_TABS` 契约 | 五个 key 顺序为 `sites` / `domains` / `ips` / `certificates` / `endpoints`，每个都有 `label` 与端点配置 |

既有前端测试（`assets-normalize.test.ts`、`assets-phase2.test.ts`、`assets-batch3.test.ts`）必须继续通过；若因 `ASSET_TASK_KINDS` 增加 `full_collect` 导致断言数量变化，同步更新那处断言而不是放宽断言。

### 8.3 手工 UI 验收（不构建，用开发模式）

`cd web && npm run dev` 后逐条核对：深色与浅色主题、1280 / 768 / 390 三个宽度无横向溢出、键盘可 Tab 到任务行并回车进入详情、图标按钮有可访问名称、五个标签页的空态与错误态可见。

---

## 9. 约束清单（施工时逐条自查）

1. 只写代码与文档，不提交 git、不执行 `npm run build` / `npm run build:static`（本方案本身只产出文档）。
2. 清空 / 删除类接口必须带范围：`task_id` 必填 + `project_id` / `session_id` 至少一个；不得出现无条件全清。
3. 新接口与新工具参数都不得放宽调用者的项目 / 会话归属。
4. 不新增内置工具；`src/tools/builtin.rs` 的顺序、数量单测与 `README.md` 保持不变。
5. 取证书不新增出网路径；任何出网仍先过 `ScopePolicy` 再过 `src/browser/policy.rs`。
6. 测试只用 `TempDir` 与 `ScriptedProvider`，不写用户目录、不访问真实模型或外网。
7. 不做站点截图、不做操作系统识别。
8. 文档只写 `docs/plans/`（本文）与 `docs/参考/API参考.md`、`docs/design/05-Web控制台与API.md`，不在根目录新增文档。

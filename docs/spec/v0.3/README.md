# DataCon v0.3 增量规范

**版本** v0.3  
**日期** 2026-12-17  
**状态** 草案基线（T16 规范冻结稿）  
**适用范围** CVE-only 自动发现与上游物化、多生态工具链（`c_cpp` + `python`）、可插拔差分 Oracle、统一 Driver 发现/草拟冻结、有界构建诊断循环、Evidence v3、B05 基准与 Release v2/v3 Smoke

## 1. 版本声明

v0.3 是叠加在 v0.1 与 v0.2 之上的增量规范，不是对前两代文档的改写。v0.1 的十二份文档（[`docs/spec/`](../) 根目录）与 v0.2 的十二份文档（[`docs/spec/v0.2/`](../v0.2/)）均保持字节级冻结；本目录只新增十二份文件：

- [README.md](README.md)
- [adr/ADR-007-cve-intake-ecosystem-routing.md](adr/ADR-007-cve-intake-ecosystem-routing.md)
- [adr/ADR-008-pluggable-differential-oracle.md](adr/ADR-008-pluggable-differential-oracle.md)
- [adr/ADR-009-multi-ecosystem-toolchain-deps.md](adr/ADR-009-multi-ecosystem-toolchain-deps.md)
- [adr/ADR-010-unified-driver-draft-freeze.md](adr/ADR-010-unified-driver-draft-freeze.md)
- [adr/ADR-011-bounded-build-diagnose-loop.md](adr/ADR-011-bounded-build-diagnose-loop.md)
- [adr/ADR-012-evidence-v3-b05-release-v2.md](adr/ADR-012-evidence-v3-b05-release-v2.md)
- [srs-delta.md](srs-delta.md)
- [interface-contract-delta.md](interface-contract-delta.md)
- [security-design-delta.md](security-design-delta.md)
- [test-plan-delta.md](test-plan-delta.md)
- [tasks.md](tasks.md)

T16 只交付规范与 CI 门禁路径作用域改动，不修改业务代码、数据库迁移、工作流、执行器、证据实现、示例或根 README。本目录中的“实现”均指 T17–T22 的后续工作。

## 2. 与 v0.1 / v0.2 的关系与冲突规则

| 情形 | 适用文本 |
| --- | --- |
| v0.3 delta 明确覆盖的条款 | 以 v0.3 为准 |
| v0.3 未覆盖但 v0.2 覆盖的条款 | 以 v0.2 为准，并继续冻结 |
| v0.3 与 v0.2 均未覆盖的条款 | 以 v0.1 为准，并继续冻结 |
| T17 及之后的新工作 | 以 v0.3 为准 |
| T17 落地前的既有行为 | 以 v0.2 / v0.1 为准 |
| 同一编号需求的跨代修订 | 编号不变，按最新版本修改条款执行 |

补充规则：

1. v0.3 不得回溯修改 v0.1 或 v0.2 的任何文件；发现冲突时先更新 v0.3 delta，再按上表解释。
2. 既有 v1 与 v2 任务、计划、审核与证据包只读兼容：可查询、可导出、可离线校验；不得用 v3 语义重跑或在线回填。
3. **跨代读取边界与回滚前提（`≥ v0.2.1`）**。v1 控制面只承诺读取 v1 时代数据，v2 控制面只承诺读取 v1/v2 时代数据；回滚后 v3 终态证据通过已归档的不可变 v3 镜像执行离线只读 `verify-bundle`/`export`，不在旧代控制面代码中混入 v3 解析。已核实冻结的 `v0.2.0` 在 `state._locked_job` 覆盖入口、`expire_review`/`record_attempt`/`close_abandoned_attempts`/`assert_archive_fence`/`finalize_workflow`/`prepare_deadline_passed`/`record_family_archive_failure`、`status()`（`_family_status()` 与 `_job_status_payload()` 两分支）、`execution._load_context`/`_budget_family_id`/`_build_report`、`store.submit` 与 `_ACTIVE_SLOT_SQL` 上对 `job_contract_version = 3` 存在静默落入 v1 分支或漏计活跃槽的风险，且 `execution.record_blocked` + `state.record_blocked_evidence` 会将 v3 `BLOCKED` 行破坏性覆写为 `FAILED/EVIDENCE_WRITE_FAILED`；因此**升级 v0.3 的前置条件**是先完成 **`T17-pre`（`v0.2.1` 加固补丁）**并将回滚目标下限设为 **`≥ v0.2.1`**，由 `v0.2.1` 在上述全部读写入口显式拒绝 `NOT IN (1, 2)` 行、`status()` 两分支均返回只读 `"unsupported_contract_version"` 视图、`_ACTIVE_SLOT_SQL` 计入全部非 `1/2` 非终态行；并由 v0.3 T17a 将 `014_*.sql` 及其精确 sha256 登记进 v0.3 的 `release.ROLLBACK_COMPATIBLE_MIGRATIONS`。
4. **发布与排空边界演进**。回滚排空门禁覆盖 `job_contract_version IN (2, 3)` **前移至 T17a** 与 `014_*.sql` 同任务落地，消除 T17a–T21 真空窗口；T17a–T21 期间发布 manifest 维持 `contract_version = 1` 兼容路径不变；T22 正式将 [CI/CD 规范](../ci-cd.md) 的 release smoke 扩展至 v2/v3 family 端到端路径（并自动校验回滚目标镜像 `≥ v0.2.1` 对 v3 终态测试行执行 `status`/`claim` 显式拒绝），发布 manifest 升级至 `contract_version = 2`（含多工具链镜像与 SBOM/Trivy 绑定），同时保留 B03 历史回归与排空/回滚演练。
5. **契约预留边界**。v0.3 在契约中预留 `artifact_source.kind`（非 `git_commit_pair`）、`DriverSpec.topology`（非 `single_container`）、`ToolchainProfile.sandbox_backend`（非 `docker_ephemeral`）、`OracleSpec.kind`（`http_differential`/`oob_canary`/`resource_exhaustion`）以及 `security_canary.canary_kind`（`file_write_sentinel`/`command_exec_sentinel`）枚举位，为 v0.4/v0.5 扩展生态、服务型 CVE、二进制逆向、写/执行哨兵与 VM 后端预留接口；v0.3 对未实装值一律 fail-closed。

## 3. 文档地图

| v0.3 文档 | 覆盖的前代章节或主题 |
| --- | --- |
| [ADR-007](adr/ADR-007-cve-intake-ecosystem-routing.md) | [v0.2 ADR-001](../v0.2/adr/ADR-001-plan-identity-child-job.md) 的 Request/Job 身份；[SRS](../srs.md) REQ-01、REQ-02 |
| [ADR-008](adr/ADR-008-pluggable-differential-oracle.md) | [v0.2 ADR-002](../v0.2/adr/ADR-002-exploration-envelope.md) 的签名集合；[SRS](../srs.md) REQ-07；[v0.2 SRS](../v0.2/srs-delta.md) REQ-12 |
| [ADR-009](adr/ADR-009-multi-ecosystem-toolchain-deps.md) | [v0.2 ADR-005](../v0.2/adr/ADR-005-build-provenance.md) 的工具链与构建溯源；[SRS](../srs.md) REQ-06；[v0.2 SRS](../v0.2/srs-delta.md) REQ-15 |
| [ADR-010](adr/ADR-010-unified-driver-draft-freeze.md) | [v0.2 ADR-003](../v0.2/adr/ADR-003-hypothesis-experiment-spec.md) 的模型边界；[SRS](../srs.md) REQ-03、REQ-09；[v0.2 SRS](../v0.2/srs-delta.md) REQ-12 |
| [ADR-011](adr/ADR-011-bounded-build-diagnose-loop.md) | [v0.2 ADR-004](../v0.2/adr/ADR-004-budget-ledger.md) 的预算扣减；[v0.2 ADR-005](../v0.2/adr/ADR-005-build-provenance.md) 的构建诊断；[v0.2 SRS](../v0.2/srs-delta.md) REQ-14、REQ-15 |
| [ADR-012](adr/ADR-012-evidence-v3-b05-release-v2.md) | [v0.2 ADR-006](../v0.2/adr/ADR-006-evidence-v2-versioning.md) 的证据分派与发布边界；[SRS](../srs.md) REQ-08、REQ-10；[v0.2 SRS](../v0.2/srs-delta.md) REQ-16 |
| [srs-delta.md](srs-delta.md) | 新增 REQ-17..22，修改 REQ-01/02/03/06/07/08/09/10/12/13/15/16 |
| [interface-contract-delta.md](interface-contract-delta.md) | Request v3、IntakeManifest、Plan v3、Envelope v3、OracleSpec、ToolchainProfile、DriverSpec、BuildPatch、持久化、Evidence v3、Release Manifest v2、CLI 与原因码增量 |
| [security-design-delta.md](security-design-delta.md) | `safe_http` 准备期受控外网物化、审前零容器静态初筛与人审防线、`file_read_token` Canary 威胁边界、BuildPatch 封闭允许列表 |
| [test-plan-delta.md](test-plan-delta.md) | TC-17..22 映射、T16–T22（含 T17-pre / T17a / T17b / T17c）失败测试坐标、多生态确定性替身、B05 基准指标/抽样规则与 CI 约束 |
| [tasks.md](tasks.md) | T16–T22（含 T17-pre 与 T17a/b/c 拆分）依赖图、验收条件与明确不做边界 |

## 4. REQ/TC 编号规则

- v0.1 需求编号为 REQ-01..REQ-10，测试用例编号为 TC-01..TC-10，均已冻结。
- v0.2 新增需求为 REQ-11..REQ-16，测试用例为 TC-11..TC-16，均已冻结。
- v0.3 新增需求从 REQ-17 起至 REQ-22，新增测试用例从 TC-17 起至 TC-22，一一对应。
- 修改既有需求保留原编号：REQ-01、REQ-02、REQ-03、REQ-06、REQ-07、REQ-08、REQ-09、REQ-10、REQ-12、REQ-13、REQ-15、REQ-16；对应 TC-01/02/03/06/07/08/09/10/12/13/15/16 在 v0.3 扩展覆盖并保留全部历史断言。
- 路径作用域：`docs/spec/` 根目录只允许 `01..10`；`docs/spec/v0.2/` 只允许 `01..16`；`docs/spec/v0.3/` 与仓库其余 Markdown（根 README、`tests/` 笔记等）允许并集 `01..22`。门禁由 [ci_gates.py](../../../src/datacon/ci_gates.py) 强制执行。

## 5. 目标编排图（T21 验收出处）

T21 必须保留冻结的 v0.2 `build_v2_graph`（14 节点/26 边）回归不变，同时独立新增 `build_v3_graph`（`contract_version=3`，16 节点/31 边），落地 `intake`、`driver_prepare` 节点及扩展后的生态路由与 `BuildPatch` 诊断边；节点与边必须可枚举并与下表逐条一致。

**双轨定位与一致性约束（基于代码核实）**：当前 `src/datacon/orchestration.py:build_v2_graph` 开头 `del dsn, case_root`、不依赖 `state`/`execution`，且 `src/datacon/workflow.py:run_worker` 只编译 v1 的 2 节点图、v2 任务走命令式状态机循环（`_prepare_v2_first_plan`、`_run_execution_claim`、`_sync_v2_claim`），不存在与图共享的真实节点函数。因此 v0.3 明确约定：
- **`workflow.py:run_worker`（命令式 PostgreSQL 状态机）是唯一的执行真相源**；
- **`orchestration.py:build_v3_graph` 是拓扑契约**（冻结节点名、边号、条件与原因码）；
- **强制一致性校验**：下表核心生命周期边与 `audit_events`/`attempts` 投影关系冻结于 [接口 §7.3](interface-contract-delta.md)；T21 必须提供自动化测试，按该节点级/生命周期事件投影规则从真实 `run_worker` 跑出的 `audit_events` 与 `attempts` 序列反推边序列，并断言其属于 `build_v3_graph` 的合法路径（不隐式要求为纯内存内部步骤造假事件）。

```mermaid
flowchart TD
    prepare["prepare"] -->|"1: child job 且 cve_auto 请求"| intake["intake"]
    prepare -->|"2: child job 且 registered_case 或 v2 请求"| intel["intel"]
    prepare -->|"3: job_kind = family（最高优先级）"| aggregating["AGGREGATING"]
    prepare -->|"4: 材料缺失 / 请求非法 / 阻断"| archive["archive"]
    aggregating -->|"5: 全部 child 结束 / 预算耗尽 / 终止"| archive
    intake -->|"6: 物化与依赖锁完成"| intel
    intake -->|"7: 未支持生态 / 无法定位 / 许可或抓取阻断"| archive
    intel -->|"8: 快照可用且无冲突"| version["version"]
    intel -->|"9: 快照缺失 / 来源冲突"| archive
    version -->|"10: 两版 Git OID 已解析"| route{"route"}
    version -->|"11: 版本不可解析 / 超时"| archive
    route -->|"12: c_cpp / python：patch"| patch["patch"]
    route -->|"13: c_cpp / python：source"| source["source"]
    route -->|"14: reverse / 未支持生态兜底"| archive
    patch -->|"15: 补丁根因与锚点"| hypothesis_aggregator["hypothesis_aggregator"]
    source -->|"16: 源码符号与调用点"| hypothesis_aggregator
    hypothesis_aggregator -->|"17: 候选 ExperimentSpec、补丁锚点与初步 Oracle 提示"| driver_prepare["driver_prepare"]
    driver_prepare -->|"18: 静态初筛并冻结 DriverSpec+OracleSpec+Plan/Envelope 或只读复用通过"| review["review"]
    driver_prepare -->|"19: 静态初筛拒绝 / Oracle 无法派生 / 复用不符 / 无驱动"| archive
    review -->|"20: 人批信封与首份计划"| build["build"]
    review -->|"21: 轮次内 policy 自动准入"| build
    review -->|"22: 拒绝 / 过期 / 越界 / 驱动未批"| archive
    build -->|"23: 构建或复用校验完成"| build_diagnose["build_diagnose"]
    build_diagnose -->|"24: infra 重试或允许列表 BuildPatch"| build
    build_diagnose -->|"25: campaign job：fuzz_campaign"| campaign["campaign"]
    build_diagnose -->|"26: targeted_repro / fixed / 复用 validation"| verify["verify"]
    build_diagnose -->|"27: 预算耗尽 / 重试或尝试耗尽 / 溯源或修订失败"| archive
    campaign -->|"28: guided 产生候选 seed（family 级派生）"| hypothesis_aggregator
    campaign -->|"29: campaign 搜索结束 / fuzz 预算耗尽"| archive
    verify -->|"30: 结论成立或到达终止条件"| archive
    verify -->|"31: 验证迭代（family 级派生下一轮）"| hypothesis_aggregator
```

### 新增与升级节点

| 节点 | 责任 | 禁止事项 |
| --- | --- | --- |
| `intake` | 仅由 `cve_auto` 首份 child 进入：经扩展 `safe_http` 查 NVD/OSV/GHSA 并归一化出 `ecosystem` 与提交对（可配置 Git 主机白名单默认 `github.com`/`gitlab.com`；多提交修复/backport 链/monorepo 子目录阻断 `INTAKE_FAILED`）；若生态未实装，或 `ecosystem_hint == null` 时归一化出 `ecosystem == "python"` 且 `exploration.mode == "guided"`，均**在拉取 Git 与依赖前即刻阻断**（分别返 `UNSUPPORTED_ECOSYSTEM` / `POLICY_DENIED`[`GUIDED_UNSUPPORTED_FOR_ECOSYSTEM`]，不写入 `intake_records` 也不产出 `intake/manifest.json`）；否则经纯 Python Git Smart HTTP v2（带宿主解压总字节硬限防 zip/delta bomb）物化只读 Git bundle，Python 走三步协议物化离线 wheelhouse；按 `UNIQUE(family_id)` 幂等落库 `intake_records`，分步 checkpoint 复用 `attempts` 表（`stage='prepare'`），短租约（`lease_seconds < prepare_seconds`）下以 `generation` fencing 与 `prepare_deadline_at` 止损上限执行租约续期心跳 | 不允许外部 `git`/`pip` 绕过 `safe_http`；宿主机零执行 git hooks/submodules/fsmonitor/`setup.py` |
| `intel` | `cve_auto` 路径下仅离线读取 `intake` 已落盘的多源公告响应并组装 v3 多源 `intel/snapshot.json` 与 `report.intel`；`registered_case` 保持 v0.2 `intel` 行为 | `cve_auto` 路径下严禁发起任何网络请求（守不变量 #22） |
| `route` | 按 `(target.kind, ecosystem)` 分派至 `c_cpp`/`python` 的 `patch`/`source` 路径；对 `registered_case` 及纵深兜底拦截 `UNSUPPORTED_ECOSYSTEM`/`UNSUPPORTED_TARGET` 及 `python + guided`（`POLICY_DENIED`） | 未实装生态或 `python + guided` 不进入分析与构建 |
| `driver_prepare` | 首份 child 按 P1（修复提交测试 diff）→ P2（仓库/OSS-Fuzz 入口）→ P3（T14 `driver_draft` 受控草拟）产出驱动并按 [接口 §3.1](interface-contract-delta.md) 确定性派生完整 `OracleSpec`，仅执行纯静态初筛（Python `ast.parse` + AST 白名单子集，区分驱动禁调与载荷传参；C/C++ Tree-sitter 语法与签名检查），随后通过 `freeze_plan` 单事务冻结 `DriverSpec`、`OracleSpec`、Envelope v3（`family_envelopes` `status='pending'`）与首份 Plan v3；后续派生轮次仅做只读复用核对（绑定链尾信封摘要，不重新草拟） | **人工 `review` 前严格零容器执行**（无审前编译/dry-run）；未获人批的驱动不进入构建、campaign 或 verify |
| `build` | 按钉定 `ToolchainProfile` 在 `--network none` 容器内构建两版（C/C++ 含 Autotools `bootstrap` 与 `configure` 后清空 `cc-shim` 分片并采集项目预探测选项集；Python 按受控两步协议先以系统 Python `pip wheel --no-index --no-build-isolation --no-deps --wheel-dir /work/target-wheel` 编译目标 wheel，再经 `venv --copies --without-pip /work/venv` 与系统 `pip --python /work/venv/bin/python install --no-index` 纯 wheel 离线安装并打包确定性单文件 `build/{version}/python-env.tar`）或复用同 family 已过核对面的 `campaign`/`round 1` 制品 | 构建容器禁止外网；不跳过哈希校验 |
| `build_diagnose` | 核对编译核对面或依赖溯源；瞬时错误由 `_run_step` 记 `attempts.status="infra_error"`，每轮每版 `infra_retry ≤ 1`（合法进入同轮 `build:<ver>:r<k>` 的 `attempt_no=2`）；配置错误在 `max_build_diagnose_rounds`（硬上限 3）内生成经加固允许列表与双版本预探测交集 `probed_options` 校验的对称 `BuildPatch`（下一轮用 `build:<ver>:r<k+1>`，执行期独立写 `diagnose_r{k}.log` 防覆写）并落盘至 `build_diagnose_patches`（不修改已冻结 `Plan v3`/`plan_digest`） | 不修改源码/驱动、不写自由 shell、不越出允许列表、不改写已冻结 `plan_digest` |
| `verify` | 按冻结 `OracleSpec`（`sanitizer_crash` / `exception_differential` / `security_canary:file_read_token`）执行双版本六次回放与确定性判定（单入口回放，不支持 `make check`/整套 pytest），并归档 `verify/oracle_trace.json` | 不采纳模型推测或驱动自报字符串作为结论 |

其余既有节点（`prepare`、`AGGREGATING`、`version`、`patch`、`source`、`hypothesis_aggregator`、`review`、`campaign`、`archive`）继续遵守 [v0.2 README §5](../v0.2/README.md) 责任与禁令。

### 完整边集（连续编号 `1..31`，与上图逐条一一对应）

| # | 边 | 条件 | 循环上限与说明 |
| --- | --- | --- | --- |
| 1 | `prepare → intake` | `job_kind ∈ {"campaign", "round"}` 且 `target.mode == "cve_auto"` | 仅首份 child 首次物化；首份 child 崩溃重入及后续派生轮次读取上游材料时按 `intake_records.family_id` 幂等复用 |
| 2 | `prepare → intel` | `job_kind ∈ {"campaign", "round"}` 且 `target.mode == "registered_case"`（或 v2 兼容请求） | 保持 v0.2 离线零外网路径 |
| 3 | `prepare → AGGREGATING` | `job_kind == "family"`（**最高优先级**，优先于边 1/2） | family 只聚合，永不直接执行 `intake`/build/replay |
| 4 | `prepare → archive` | 材料缺失、请求非法或准备阻断（含 `cve_auto` 下 `ecosystem_hint == "python"` 且 `mode == "guided"`，或 `registered_case` 下 `python + guided`） | 保留原因码（`python + guided` 为 `POLICY_DENIED` / `GUIDED_UNSUPPORTED_FOR_ECOSYSTEM`） |
| 5 | `AGGREGATING → archive` | 全部 child 结束、预算耗尽或收到终止条件 | family 落盘 `family.json` 后收敛 `COMPLETED` |
| 6 | `intake → intel` | `IntakeManifest`、Git bundle 与离线依赖锁物化完成 | 单次进入；准备阶段复用 `attempts(stage='prepare')` 分步 checkpoint 与 `generation` fencing 租约心跳；`cve_auto` 下后续 `intel` 仅纯离线消费 `intake` 已落盘的多源公告响应（严禁外网） |
| 7 | `intake → archive` | 识别出未支持生态（在拉取 Git/依赖前即刻阻断）、`ecosystem_hint == null` 时归一化出 `ecosystem == "python"` 且 `mode == "guided"`（在拉取 Git/依赖前即刻阻断，不写 `intake_records` 也不产出 `intake/manifest.json`）、无法定位唯一修复提交、多提交/backport 链/monorepo 子目录、许可拒绝、Python 构建后端不支持、依赖锁不可比或抓取阻断 | `UNSUPPORTED_ECOSYSTEM` / `INTAKE_FAILED` / `POLICY_DENIED`（含 `GUIDED_UNSUPPORTED_FOR_ECOSYSTEM`） / `SOURCE_CONFLICT` / `DEPENDENCY_MISMATCH` |
| 8 | `intel → version` | 快照可用且无冲突（`cve_auto` 下由 `intel` 纯离线组装 `intake` 已落盘的多源公告响应为 v3 `intel/snapshot.json` 与 `report.intel`，零网络请求；`registered_case` 保持 v0.2 行为） | 单次进入 |
| 9 | `intel → archive` | 快照缺失或来源冲突 | `MATERIAL_MISSING` / `SOURCE_CONFLICT` |
| 10 | `version → route` | 两版完整 Git 对象 ID 已解析 | 单次进入 |
| 11 | `version → archive` | 版本不可解析或时限耗尽 | 保留已有证据 |
| 12 | `route → patch` | `ecosystem ∈ {c_cpp, python}` 且存在补丁 | 单次进入 |
| 13 | `route → source` | `ecosystem ∈ {c_cpp, python}` 且走源码分析 | 单次进入 |
| 14 | `route → archive` | `reverse` 占位、二进制目标、未支持生态或 `python + guided`（`registered_case` 与纵深兜底） | `UNSUPPORTED_TARGET` / `UNSUPPORTED_ECOSYSTEM` / `POLICY_DENIED` |
| 15 | `patch → hypothesis_aggregator` | 产生候选根因、补丁锚点与证据引用 | 不产生判定 |
| 16 | `source → hypothesis_aggregator` | 产生候选符号、调用点与证据引用 | 不产生判定 |
| 17 | `hypothesis_aggregator → driver_prepare` | 产出候选 `ExperimentSpec`、补丁 `target_anchors` 与初步 Oracle 类型路由提示 | 不扩大信封；完整 `OracleSpec` 由 `driver_prepare` 组装冻结 |
| 18 | `driver_prepare → review` | 首份 child 静态初筛通过，按 [接口 §3.1](interface-contract-delta.md) 组装冻结 `DriverSpec` 与完整 `OracleSpec`，并在 `freeze_plan` 单事务中与 Envelope v3（`pending`）及首份 Plan v3 一并落库；后续派生轮次只读复用核对链尾摘要通过 | 审前零容器执行；`llm_drafted` 带风险标注 |
| 19 | `driver_prepare → archive` | 静态初筛拒绝、`OracleSpec.params` 无法确定性派生、只读复用摘要不符、未支持 Oracle/Canary 枚举或无可用驱动 | `DRIVER_INVALID` / `HARNESS_REJECTED` / `UNSUPPORTED_ORACLE` / `MATERIAL_MISSING`（含 `ORACLE_PARAMS_UNRESOLVABLE`） |
| 20 | `review → build`（首份计划） | 人批准信封、驱动摘要与首份计划（`guided` 为 campaign，`fixed`/`targeted_repro` 为 `round 1`） | 仅一次人批；换信封/换驱动须重新人批 |
| 21 | `review → build`（轮次内） | `admission-v2` policy 准入通过且 `admissions` 已落库（`admissions.seed_digest` 绑本轮候选输入/驱动种子） | 每轮一条 admission；不写 `reviews` |
| 22 | `review → archive` | 拒绝、过期、越界、准入拒绝、驱动未批或摘要篡改 | `REVIEW_REJECTED` / `REVIEW_EXPIRED` / `ENVELOPE_VIOLATION` / `ADMISSION_DENIED` / `HARNESS_REJECTED` / `DRIVER_UNAPPROVED` |
| 23 | `build → build_diagnose` | 两版构建/依赖安装完成，或复用同 family `campaign`/`round 1` 构建校验完成 | 单次进入 |
| 24 | `build_diagnose → build` | `infra_retry`（每轮每版 ≤ 1 次，占同 `build:<ver>:r<k>` 第 2 次 attempt）或对称允许列表 `BuildPatch`（≤ `max_build_diagnose_rounds`，硬上限 3，进入 `build:<ver>:r<k+1>`） | 轮次独立 `step_key`（`build:vulnerable:r<k>`/`build:fixed:r<k>`/`build:diagnose:r<k>`）兼容 `MAX_ATTEMPTS_PER_STEP=2` 与 `budget_charges` 幂等键；不改写 `plan_digest` |
| 25 | `build_diagnose → campaign` | `job_kind=campaign` 且 `execution_mode=fuzz_campaign` | campaign 只产 candidate seed 与 campaign bundle |
| 26 | `build_diagnose → verify` | `targeted_repro`、`fixed` 或复用 validation | 进入六次回放与 `OracleSpec` 判定 |
| 27 | `build_diagnose → archive` | 预算不足、诊断轮次耗尽、单步尝试耗尽、溯源失败、复用失配、依赖不一致或非法 `BuildPatch` | `FAILED/BUDGET_EXHAUSTED` / `FAILED/BUILD_FAILED` / `INCONCLUSIVE/RUN_INCOMPLETE`（`round`）或 `FAILED/RUN_INCOMPLETE`（`campaign`） / `BUILD_PROVENANCE_MISSING` / `REUSE_MISMATCH` / `DEPENDENCY_MISMATCH` / `BUILD_PATCH_REJECTED` |
| 28 | `campaign → hypothesis_aggregator` | `guided` 模式产生下一轮候选 seed | family 级派生新 round child；campaign 自己归档 `COMPLETED` |
| 29 | `campaign → archive` | campaign 搜索结束或到达 fuzz 预算 | 保存 campaign bundle；按 family 转移决策点（`after_round_no=0`）记录 `no_next_round` 后收敛 |
| 30 | `verify → archive` | 结论为 `REPRODUCED`、`NOT_REPRODUCED` 或到达终止条件（含 `targeted_repro` 在 `campaign_job_id=null` 决策点记录 `no_next_round`） | 终态不可回退 |
| 31 | `verify → hypothesis_aggregator` | 六次回放未形成结论且仍有 `max_rounds` 与预算余额 | family 级派生下一轮 child（支持 `guided` 与 `targeted_repro`），仍保持单执行槽位串行 |

## 6. 决策登记索引（续接 v0.2 的 D1–D44）

| 决策 | 落点 |
| --- | --- |
| D45 Request v3 与 `cve_auto`/`registered_case` 双模式 | [ADR-007](adr/ADR-007-cve-intake-ecosystem-routing.md)、[interface-contract-delta.md](interface-contract-delta.md) §1 |
| D46 `intake` 节点多源归一化、可配置 Git 白名单、来源边界与经 `safe_http` 不可变 Git 物化 | [ADR-007](adr/ADR-007-cve-intake-ecosystem-routing.md)、[security-design-delta.md](security-design-delta.md) §2 |
| D47 `intake` 前置生态阻断、两级生态路由与 `UNSUPPORTED_ECOSYSTEM` | [ADR-007](adr/ADR-007-cve-intake-ecosystem-routing.md)、[srs-delta.md](srs-delta.md) REQ-17 |
| D48 三项未来契约预留位（`artifact_source.kind`/`topology`/`sandbox_backend`） | [ADR-007](adr/ADR-007-cve-intake-ecosystem-routing.md)、[interface-contract-delta.md](interface-contract-delta.md) §2/§5 |
| D49 可插拔 `OracleSpec` 契约、封闭 `REPRODUCED` 原因码与预留枚举 fail-closed | [ADR-008](adr/ADR-008-pluggable-differential-oracle.md)、[interface-contract-delta.md](interface-contract-delta.md) §3/§10 |
| D50 `sanitizer_crash` 补丁锚点归因（预展开 `target_anchors`、UBSan 选项）与 `exact` 兼容 | [ADR-008](adr/ADR-008-pluggable-differential-oracle.md)、[srs-delta.md](srs-delta.md) REQ-18 |
| D51 `exception_differential` 托管异常差分判据（禁根异常、可选 `message_pattern`） | [ADR-008](adr/ADR-008-pluggable-differential-oracle.md)、[interface-contract-delta.md](interface-contract-delta.md) §3 |
| D52 `security_canary` 仅实装只读 `file_read_token`（写/执行哨兵预留 fail-closed）与离线一致性边界 | [ADR-008](adr/ADR-008-pluggable-differential-oracle.md)、[security-design-delta.md](security-design-delta.md) §4 |
| D53 钉定 `ToolchainProfile` 注册表、`c_cpp-clang19-v2` / `python-3.12-v1` 与单入口沙箱适配 | [ADR-009](adr/ADR-009-multi-ecosystem-toolchain-deps.md)、[interface-contract-delta.md](interface-contract-delta.md) §4 |
| D54 `c_cpp` 自动构建系统探测（CMake → Autotools → Make）与 `BuildSpec.kind` 扩展 | [ADR-009](adr/ADR-009-multi-ecosystem-toolchain-deps.md)、[srs-delta.md](srs-delta.md) REQ-19 |
| D55 Python 构建边界（受控两步 `pip wheel` + `pip --python` 离线安装 / 阻断 `setup.py`-only、非白名单 PEP 517 后端与无 `.git` VCS 插件）与 PEP 691 三步物化 | [ADR-009](adr/ADR-009-multi-ecosystem-toolchain-deps.md)、[security-design-delta.md](security-design-delta.md) §2 |
| D56 统一 `DriverSpec`、首份信封同事务提议与 `targeted_repro` 关键控制面锚点 | [ADR-010](adr/ADR-010-unified-driver-draft-freeze.md)、[interface-contract-delta.md](interface-contract-delta.md) §5/§7.3 |
| D57 `driver_prepare` 三层发现优先级（补丁测试 diff → 仓库入口 → 受控草拟）与后续轮次只读复用 | [ADR-010](adr/ADR-010-unified-driver-draft-freeze.md)、[srs-delta.md](srs-delta.md) REQ-20 |
| D58 审前零容器纯静态初筛（区分驱动禁调与载荷传参）+ 人审冻结源码最终防线 + `llm_drafted` 风险标注 | [ADR-010](adr/ADR-010-unified-driver-draft-freeze.md)、[security-design-delta.md](security-design-delta.md) §3 |
| D59 有界 `build_diagnose`（轮次 `step_key` `build:<ver>:r<k>` 兼容 `MAX_ATTEMPTS_PER_STEP=2` 与三终态映射） | [ADR-011](adr/ADR-011-bounded-build-diagnose-loop.md)、[interface-contract-delta.md](interface-contract-delta.md) §6 |
| D60 `BuildPatch` 确定性允许列表（两版预探测选项集交集 + 三类 `add_env_flag` + `apply_build_patch` 确定性重放）、解耦不可变 `Plan v3` 与来源计数 | [ADR-011](adr/ADR-011-bounded-build-diagnose-loop.md)、[interface-contract-delta.md](interface-contract-delta.md) §6、[security-design-delta.md](security-design-delta.md) §5 |
| D61 三代证据显式分派（`SCHEMA_VERSION_V3 = 3`）、三处 `_ref` 同步收紧与 45 角色全集 | [ADR-012](adr/ADR-012-evidence-v3-b05-release-v2.md)、[interface-contract-delta.md](interface-contract-delta.md) §8/§11 |
| D62 B05 多生态真实 CVE 基准（100% 验包 + 0% 误报 + 冻结集零退化硬门槛 + 授权 lab 抽样观测基线与公开选排规则） | [ADR-012](adr/ADR-012-evidence-v3-b05-release-v2.md)、[test-plan-delta.md](test-plan-delta.md) §4 |
| D63 T17a 排空门禁前移、Release Manifest `contract_version = 2` 与 `datacon release smoke` | [ADR-012](adr/ADR-012-evidence-v3-b05-release-v2.md)、[interface-contract-delta.md](interface-contract-delta.md) §9、[tasks.md](tasks.md) T17a/T22 |
| D64 v0.3 路径作用域门禁（`REQ-01..22` / `TC-01..22`） | 本 README §4、[test-plan-delta.md](test-plan-delta.md) §5 |
| D65 `T17-pre`（`v0.2.1` 回滚加固补丁，确立 `≥ v0.2.1` 下限）与 T17a/b/c 任务拆分及准备期 `attempts` checkpoint/`generation` 租约心跳 | [ADR-012](adr/ADR-012-evidence-v3-b05-release-v2.md)、[interface-contract-delta.md](interface-contract-delta.md) §7.4、[tasks.md](tasks.md) |
| D66 `OracleSpec` 确定性派生规则与 `build_v3_graph` 拓扑契约/审计轨迹一致性约束 | 本 README §5、[interface-contract-delta.md](interface-contract-delta.md) §3.1、[ADR-011](adr/ADR-011-bounded-build-diagnose-loop.md) |

## 7. 新增与修订不变量（叠加于 v0.2 不变量 1–21，并显式修订 v0.2 #4、#5 与 #6）

> **对 v0.2 不变量 #4、#5 与 #6 的显式修订**：① **修订 v0.2 不变量 #4**：v0.3 将模型受控出口从仅输出 `hypothesis` 扩展为三类封闭结构化输出（`hypothesis`、`driver_draft`、`build_patch_suggestion`，按类型冻结输入白名单与响应 Schema），均须写入 v3 多调用 `model/audit.json` 并受确定性校验器拦截，`driver_draft` 仍须先冻结后经人工 `review` 批准，确定性事实与最终 `verdict` 仍不经模型出口；② **修订 v0.2 不变量 #5**：v0.2 原文为“fuzz harness 与 build recipe 同级冻结；模型合成后不得直接执行”。v0.3 保留对驱动（harness）的审前冻结与人工 `review` 强制底线，但在构建配方（build recipe）上**仅允许经加固确定性允许列表与两版预探测选项集交集 `probed_options` 校验的 `BuildPatch` 在人批后的构建容器内执行**（模型与规则来源走同一允许列表并在 `report.build_diagnose` 区分计数，不改写已冻结 `Plan v3`/`plan_digest`，补丁链独立归档于 `build/diagnose_patches.json`）；③ **修订 v0.2 不变量 #6**：六回放确定性判定从单一 ASan 精确签名泛化为可插拔 `OracleSpec`（`sanitizer_crash`/`exception_differential`/`security_canary:file_read_token`），v3 的 `cve_auto` 模式（含 `cve_auto + fixed` 与 `cve_auto + targeted_repro`）的 `normal` 对照与 `candidate_clean` 均不强制字节级 `expected_stdout` 匹配（仅 `registered_case` 保留）。

22. **外网仅限 `intake` 准备窗且强制走 `safe_http`**。所有公告、纯 Python Git Smart HTTP v2（带宿主解压总字节硬限防 zip/delta bomb，可配置 Git 主机白名单默认 `github.com`/`gitlab.com`）与 PyPI PEP 658/691 包元数据及下载只能发生在 `intake` 内并强制经扩展后的 `safe_http` 校验（不假设外部 `git`/`pip` 子进程自动继承 socket 防护）；宿主机严禁执行不可信源码钩子（git hooks、submodules、fsmonitor、`setup.py`）；`intake` Python 元数据提取容器与所有 `build`/`campaign`/`verify` 容器一律 `--network none`。
23. **审前零容器、草拟先冻后审**。`driver_prepare` 在人工 `review` 前严格零容器执行（Python 仅做 `ast.parse` + AST 白名单子集，C/C++ 仅做 Tree-sitter 语法与签名检查），静态初筛仅作低成本前置过滤，**人工审批冻结的驱动源码才是最终安全防线**；完整 `DriverSpec` 与 `OracleSpec` 冻结纳入 `Plan v3`（38 键输入/37 键哈希），未获 `datacon review` 批准的驱动一律阻断为 `DRIVER_UNAPPROVED`；`llm_drafted` 待审视图强制通过 `_family_status()` 展示 `risk_banner="LLM_DRAFTED_DRIVER"` 与完整源码（对 `_job_status_payload()` 与非待审状态隐藏），`freeze_plan` 将 `driver_draft_audit` 与准备期 `model_audit` 写入 `plans.summary` 隐藏键以打通跨进程 `REVIEW_REJECTED`/`REVIEW_EXPIRED` `child` 级阻断归档；离线验包以 `plan.driver_spec.origin == "llm_drafted" and plan.parent_approval_digest is None` 为判定 `driver/draft_audit.json` 条件必需的唯一权威来源，后续派生轮次仅只读复用、豁免该角色（细则见 [接口 §5/§7.2/§8.1](interface-contract-delta.md)）。
24. **Canary 不可预测、只读挂载、零写 bind mount 与离线一致性边界**。v0.3 `security_canary` 仅实装 `file_read_token`（`file_write_sentinel` 与 `command_exec_sentinel` 移入预留 fail-closed 枚举，推迟至后续版本）。令牌每次回放独立以 `secrets.token_hex(32)` 生成，靠随机令牌防猜测、靠人审冻结驱动与静态禁令防按版本作弊；宿主以只读挂载映射到 `/canary/<canary_mount_path>`，沿用既有 `replay()`（`artifact=False`、目标 PID 1、`docker wait` 退出码与 `docker start --attach` 实时流采集），不需要容器保活或 `/canary-out` tmpfs。令牌仅在短命 `--network none` 容器内一次性有效、销毁后失效，容器销毁后将当次 `canary_token` 与 `canary_token_digest` 归档至 `verify/oracle_trace.json`；离线验包器基于冻结在 `plan.json` 内的 `plan.oracle_spec`、`verify/oracle_trace.json` 与 6 次回放日志独立重算全部三类 Oracle 判定规则与内部一致性，触发事实依赖宿主采集与人审冻结驱动。
25. **所有 Oracle 均守六回放确定性底线**。无论 `sanitizer_crash`、`exception_differential` 还是 `security_canary`，都必须完成每版 normal×1 + candidate×2 共六次回放并按确定性优先级（含 [接口 §3](interface-contract-delta.md) 写死的 `security_canary` `candidate` 三段顺序）与封闭原因码出结论，模型假设永不改写 `verdict`。
26. **诊断修订解耦不可变计划、对称且允许列表封闭**。`Plan v3` / `plan_digest` 审批后终身不可变，运行期 `BuildPatch` 链独立落盘至 `build/diagnose_patches.json`（含 `probed_options` 数组与摘要及非覆写失败日志摘要），`build/{version}/metadata.json.build_recipe_digest` 在 v3 记录当轮实际构建的 `effective_build_spec_digest`；复用轮按 [接口 §6/§7.3/§8.1](interface-contract-delta.md) 必填 `reuse_origin.source_plan_digest`、原样透传两版 `staged_materials` 与 `reused_from.source_plan_digest`（Python 复用轮增补并离线核验 `dependency_provenance_digest` 与 `build/{version}/dependency_provenance.json`），源构建含补丁时原样只读拷贝 `build/diagnose_patches.json` 且复用轮 `report.build_diagnose` 计数固定记 `0`；`BuildPatch` 必须对称作用于两版并满足 [接口 §6](interface-contract-delta.md) 封闭允许列表、两版预探测交集 `probed_options` 与 `apply_build_patch` 确定性重放；每轮诊断使用独立 `step_key`（`build:vulnerable:r<k>`/`build:fixed:r<k>`/`build:diagnose:r<k>`）兼容 `MAX_ATTEMPTS_PER_STEP=2` 与 `budget_charges` 幂等键，预算/轮次/尝试耗尽按 [接口 §6](interface-contract-delta.md) 精确映射终态。
27. **三代证据显式版本分派**。`verify_bundle` 显式分派 `manifest.schema_version ∈ {1, 2, 3}`，任何未知版本一律 fail-closed（禁止回落 v1）；v1/v2 历史包与任务只读兼容，不在线迁移；回滚后 v3 证据由已归档不可变 v3 镜像离线只读验包与导出。
28. **单执行槽位、跨代身份同代守卫、排空前移与 `≥ v0.2.1` 回滚底线**。v3 family 仍保持 child 串行单执行槽位；`014_*.sql` 重建 `jobs_parent_guard` 触发器监听 `BEFORE INSERT OR UPDATE OF parent_job_id, job_contract_version` 并在 `datacon_jobs_parent_demotion_guard()` 强制 `NEW.job_contract_version IS DISTINCT FROM OLD.job_contract_version` 并登记进 `release.ROLLBACK_COMPATIBLE_MIGRATIONS`；回滚排空门禁自 T17a 起覆盖 `job_contract_version IN (2, 3)` 全部非终态任务，且升级前须先发布 `v0.2.1` 加固补丁（`T17-pre`）确立回滚目标下限 `≥ v0.2.1`。

## 8. 验收与门禁

T16 完成后应满足：

- `uv run python -m datacon.ci_gates --root .` 返回 `ok: true`，`errors` 为空，`checked_markdown` 为 39（原有 27 份 + 本目录 12 份，且集合包含本目录 12 份）。
- `uv run pytest tests/contract/test_ci_gates.py` 48 项全绿（原有 43 项 + 新增 5 条 v0.3 路径作用域用例）。
- 本目录所有相对链接可解析；REQ/TC 引用落在允许集合内（`docs/spec/` 仅 `01..10`，`docs/spec/v0.2/` 仅 `01..16`，`docs/spec/v0.3/` 与仓库其他文档允许 `01..22`）。
- 6 份 ADR 文件（`ADR-007`–`ADR-012`）总行数（含空行）均在 60–120 行，且均含标题、`Status`、`Date` 与 6 个标准二级节。
- T16 不修改业务代码、数据库迁移、`examples/`、根 README、v0.1 文档或 v0.2 文档；不新增 T17–T22 的业务测试代码，不新增 `xfail`/`skip`。

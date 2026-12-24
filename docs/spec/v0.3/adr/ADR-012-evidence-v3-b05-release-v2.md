# ADR-012 Evidence v3、B05 多生态真实 CVE 基准与 Release v2/v3 Smoke

**Status** Accepted  
**Date** 2026-12-17

## Context

v0.2 完成了 Evidence v2 分派与 family 聚合导出，但在发布与评测层面显式留待后续两项重要收口：其一，[v0.2 README §2](../../v0.2/README.md) 约定 release smoke 与 B03 继续走 v1 兼容路径，发布 manifest `contract_version` 固定为 `1`，尚未覆盖 v2/v3 family 控制面与多工具链镜像绑定，且已核实冻结的 `v0.2.0` 对 `job_contract_version = 3` 行在多处入口静默走 v1 分支或漏计活跃槽；其二，公开真实 CVE 验收仍停留在单个预登记案例 B03（`CVE-2019-13224`），缺乏多生态、带公开抽样与回归门禁的真实基准（B05）。

与此同时，v0.3 新增了 CVE 上游物化、多生态离线依赖溯源、可插拔 Oracle 判定轨迹、驱动草拟审计与运行期构建诊断补丁链五类关键证据，不能塞进冻结的 v2 manifest 结构中破坏 v2 离线验包器的严格封闭集合校验。

## Decision

1. **三代证据显式分派（`SCHEMA_VERSION_V3 = 3`）与 v3 体积上限**。保留 `SCHEMA_VERSION_V1 = 1` 与 `SCHEMA_VERSION_V2 = 2` 的冻结分支、测试向量及冻结体积常量（`MAX_FILE_BYTES = 128 MiB`、`MAX_TOTAL_BYTES = 256 MiB`），新增 `SCHEMA_VERSION_V3 = 3` 及 v3 体积常量 **`MAX_FILE_BYTES_V3 = 256 MiB`** 与 **`MAX_TOTAL_BYTES_V3 = 640 MiB`**（容纳双版本各 256 MiB `python-env.tar` + 128 MiB 日志/报告/清单余量），在 `_read_artifact`、`write_bundle`、`_validate_entry` 与 `_read_listed_files` 中按 `schema_version` 分派（T17b）。`verify_bundle` 显式分派 `manifest.schema_version ∈ {1, 2, 3}`，任何未知整数版本一律 fail-closed（禁止回落 v1 分支）。v1/v2 历史包与任务继续只读兼容，不做在线迁移。
2. **Evidence v3 新增字段、45 角色全集与 `family.json` v3（11 键，归属 `T17b`）**。
   - `manifest` 在 v2 基础上新增 5 字段（`ecosystem`/`toolchain_profile`/`oracle_spec_digest`/`driver_digest`/`intake_digest`），完整可空契约、v3 继承的 `partial_execution` 豁免、45 角色条件矩阵与 `child` vs `family` 级 `BLOCKED` 包分流统一冻结于 [接口 §8 / §8.1](../interface-contract-delta.md)。
   - **离线单包自包含闭环**：`Plan v3`（38 键输入/37 键哈希）冻结纳入完整 `oracle_spec` 与 `driver_spec` 正文，离线 `verify_bundle` v3 校验其摘要绑定、以 `plan.driver_spec.origin == "llm_drafted" and plan.parent_approval_digest is None` 为判定 `driver/draft_audit.json` 条件必需的唯一权威来源，并基于 `plan.oracle_spec`、`verify/oracle_trace.json` 与 6 次回放日志独立重算全部三类 Oracle 判定规则与内部一致性；对 Python 复用轮额外强制校验 `build/{version}/dependency_provenance.json` 原始字节 SHA-256 等于 `build_ref.artifacts.<version>.dependency_provenance_digest`（不等报 `REUSE_MISMATCH`）；对 `build/{version}/metadata.json.build_recipe_digest` 按当轮重放 `effective_build_spec_digest` 校验。
   - **`family.json`（`schema_version=3`）封闭 11 键契约（归属 `T17b`）**：保留 v2 全部 9 键并新增 `ecosystem`（`"c_cpp" | "python"`）与 `intake_digest`（`cve_auto` 必填、`registered_case` 固定 `null`）；`evidence.py` 的 `build_family_index`/`validate_family_index`/`load_family_index`/`finalize_family_index`/`export_family` 显式分派 `schema_version ∈ {2, 3}`，保持 v2 9 键冻结行为不变（先于 `T17a`/`T20` 的 `state.archive_family` 调用）。
3. **B05 多生态真实 CVE 基准与指标重定义（公开选排规则）**。
   - 建设结构化冻结基准集 `B05`（6–10 个经许可与授权核查的公开开源 CVE，样本选择规则与排除规则完整公开于 [测试计划 §4](../test-plan-delta.md)），覆盖 `c_cpp`（3–5 例，含 CMake/Autotools/Make 与 `patch_anchored`）、`python`（3–5 例，覆盖 `exception_differential` 与 `security_canary:file_read_token` 路径穿越/任意文件读取类 CVE，不含已推迟的写/执行哨兵）及控制组（≥ 1 例修复后/正常负例 + 2 例未支持生态/形态阻断用例）。
   - 发布指标分列硬门槛与观测指标：① 离线验包通过率 **100%**（硬门槛）；② 控制组负例误报率 **0%**（硬门槛）；③ **B05 冻结集回归逐案对比首次冻结基线不允许退化**（硬门槛）；④ **授权 lab 抽样复现率**（从公开 CVE 按事先公布的抽样规则抽取，v0.3 首个版本只记录实测基线作为观测指标，每周及发版前 60 分钟 SLA）。
4. **`T17-pre`（`v0.2.1` 回滚加固补丁）、排空门禁与 Release Manifest `contract_version = 2`**。
   - **回滚前置责任落位（`T17-pre`）**：鉴于冻结 `v0.2.0` 对 `job_contract_version = 3` 行在 `state._locked_job` 覆盖入口、`status()`（`_family_status()` 与 `_job_status_payload()`）、`record_attempt`/`close_abandoned_attempts`/`assert_archive_fence`/`finalize_workflow`/`prepare_deadline_passed`/`record_family_archive_failure`、`execution._load_context`/`_budget_family_id`/`_build_report` 与 `store.submit` 静默走 v1 或漏计 `_ACTIVE_SLOT_SQL`，且 `execution.record_blocked` + `state.record_blocked_evidence` 会破坏性覆写 v3 `BLOCKED` 行为 `FAILED/EVIDENCE_WRITE_FAILED`，升级前须先发布 **`v0.2.1` 加固补丁**在上述全部入口显式拒绝 `NOT IN (1, 2)` 并将回滚下限设为 **`≥ v0.2.1`**；`014_*.sql` 登记进 `ROLLBACK_COMPATIBLE_MIGRATIONS` 对 `v0.2.1` 透明兼容。
   - `job_contract_version IN (2, 3)` 排空门禁前移至 **T17a** 与 `014_*.sql` 同任务落地，消除 T17a–T21 真空窗口。
   - T22 正式升级 Release Manifest 至 `contract_version = 2`（按 [接口 §9.1](../interface-contract-delta.md) 冻结多工具链 SBOM/Trivy 命名与生态参数化校验，并将 `ReleaseStore.latest_evidence_bundle` 参数化为 `contract_versions`/`require_review_bundle` 且由 `release.archived_bundle_preflight` 在有卷与无卷两条分支均透传，区分 promote 与 rollback 至 `v0.2.1` 防回滚死锁），新增 `datacon release smoke` 覆盖 B03、v2/v3 family 闭环与 `≥ v0.2.1` 目标镜像拒 v3 终态行检查。回滚后 v3 终态证据通过归档不可变 v3 镜像离线只读 `verify-bundle`/`export`。

## Alternatives considered

- **直接把 v3 字段作为可选字段塞进 `SCHEMA_VERSION_V2`**。会破坏 v2 封闭字段集与条件必需校验，让旧 v2 验包器无法识别缺失的新证据角色。
- **在缺乏实测基线前对公开 CVE 硬设固定比例复现率阻断线**。要么迫使事后挑选易过样本失去客观性，要么造成发布死锁；改为“冻结集逐案零退化硬门槛 + 按公开抽样规则的授权 lab 复现率观测基线”更科学透明。
- **不发 `v0.2.1` 补丁、仅口头要求人工确认旧版本拒绝 v3 行**。冻结的 `v0.2.0` 代码已核实会在多处入口静默走 v1 分支，单靠文档前提无人负责；新增 `T17-pre` 发布 `v0.2.1` 并在 release smoke 自动断言彻底闭合风险。
- **把排空门禁延后到 T22 才覆盖 `job_contract_version = 3`**。会在 T17a–T21 期间留下回滚时未排空 v3 任务的窗口；前移至 T17a 落地彻底堵住隐患。
- **继续推迟 v2/v3 release smoke 或只在 Release Manifest 绑定单镜像**。会使多生态工具链镜像脱离发布供应链门禁，必须随 `contract_version = 2` 统一纳入。

## Consequences

- `verify_bundle` 显式维护 v1/v2/v3 三个独立只读分派分支并拒绝未知版本，通过共享底层 `fileio.py` 控制重复代码。
- 证据引用语法新增结构化 `verify/oracle_trace#<version>:<phase>` 与 `intake/manifest#<field>`，仅在 v3 校验器与解析器解释；T17b 同步收紧 `contracts._evidence_ref`、`experiment_spec._ref` 与 `agent_contracts._ref` 三处校验器（v1/v2 仅放行真实前缀全集 `git:`/`patch:`/`source/`/`source:`/`material/`/`intel/`/`log/build:`/`log/fuzz:`）并改造 `evidence.resolve_evidence_ref` 支持 `schema_version ∈ {2, 3}` 及 v3 两新前缀。
- B05 兼顾 CI 确定性回归（100% 验包 + 0% 误报 + 冻结集零退化）与授权 lab 公开抽样客观观测基线。
- Release Manifest `contract_version = 2` 将 `c_cpp-clang19-v1`、`c_cpp-clang19-v2` 与 `python-3.12-v1` 的镜像摘要、SBOM 与 Trivy 报告统一纳入发布不可变绑定。
- 回滚前置由 `T17-pre`（`v0.2.1`）明确担责并纳入自动化 smoke，回滚目标下限 `≥ v0.2.1`；`latest_evidence_bundle` / `archived_bundle_preflight` 通过 `contract_versions` 与 `require_review_bundle` 参数严格区分 promote（v1/v2/v3 child）与 rollback 至 `v0.2.1`（仅含 `review.json` 的 v1/v2 非 `BLOCKED` 人批包），杜绝归档 v3 包或 policy 准入包后回滚死锁；排空门禁自 T17a 起覆盖 `job_contract_version IN (2, 3)` 全部非终态；回滚后历史 v3 证据由归档不可变 v3 镜像离线只读验包/导出。
- `family.json`（`schema_version=3`）继续保持独立 family 索引定位，不混入 `bundle_kind` 分派，也不重写单轮 manifest 摘要。
- T17a–T21 期间发布工作流保持现行 `contract_version = 1` 兼容路径不变，直到 T22 具备完整多生态闭环后再统一切换至 `contract_version = 2`。

## 对应 REQ

- [REQ-22 Evidence v3、B05 基准与 Release v2/v3 Smoke](../srs-delta.md)
- 修改后的 [REQ-08 报告与证据导出](../srs-delta.md)
- 修改后的 [REQ-10 CI/CD 与发布门禁](../srs-delta.md)
- 修改后的 [REQ-16 证据 v2 与 family 导出](../srs-delta.md)

## 测试坐标

- 三代显式分派：`tests/contract/test_evidence_v3.py::test_verify_bundle_dispatches_v1_v2_and_v3_independently`
- 三处 `_ref` 收紧：`tests/contract/test_evidence_v3.py::test_three_evidence_ref_validators_reject_unknown_and_v3_prefixes_in_v1_v2`
- v3 45 角色与条件矩阵：`tests/contract/test_evidence_v3.py::test_v3_bundle_enforces_intake_dependency_oracle_and_driver_roles`
- `family.json` v3 11 键与分派：`tests/contract/test_evidence_v3.py::test_family_index_v3_closed_11_keys_and_export_dispatch`
- v1/v2 冻结回归：`tests/contract/test_evidence_v3.py::test_v1_and_v2_frozen_vectors_unchanged_by_v3`
- B05 回归硬门槛与观测基线：`tests/contract/test_b05_benchmark.py::test_b05_eval_enforces_zero_false_positive_and_100pct_verify`
- Release v2/v3 Smoke：`tests/contract/test_release_v2.py::test_release_manifest_v2_smoke_and_v3_drain_gate`
- `v0.2.1` 回滚加固守卫（`T17-pre`）：`tests/integration/test_v021_rollback_guard.py::test_v021_control_plane_rejects_v3_rows_and_counts_active_slots`
- `v0.2.1` 回滚拒 v3 断言：`tests/integration/test_release_rollback_v3.py::test_rollback_target_image_v021_rejects_v3_terminal_row`
- 用例映射：[TC-22](../test-plan-delta.md)、[TC-08](../test-plan-delta.md)、[TC-10](../test-plan-delta.md)、[TC-16](../test-plan-delta.md)

以上坐标为 T17-pre/T17b/T22 计划测试（T17a 排空门禁坐标见 [ADR-007](ADR-007-cve-intake-ecosystem-routing.md)），T16 不创建代码。实现须先看到对应断言失败，再补最小行为。

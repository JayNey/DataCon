# 测试与评估计划增量（v0.3）

本文件是 [v0.1 测试计划](../test-plan.md) 与 [v0.2 测试计划增量](../v0.2/test-plan-delta.md) 的增量。未列出的 TC-04、TC-05、TC-11、TC-14 继续按前代执行。完整字段表、公式、45 角色条件矩阵、原因码表与控制面关键锚点以 [接口契约增量](interface-contract-delta.md) 为唯一真相源（SSOT）。

## 1. TC-17..TC-22 与需求映射

| 测试用例 | 对应需求 | 核心验证范围（细则按 [接口契约增量](interface-contract-delta.md) 对应章节校验） |
| --- | --- | --- |
| **TC-17** | REQ-17（及 REQ-01/02/10/13） | `T17-pre` `v0.2.1` 全入口拒 v3 写、`status()`（含 `_STATUS_ROW_QUERY`/`probe` 补出 `job_contract_version`）与活跃槽计数（§7.4）；Request v3 双模式互斥、限额三表与 `memory_mib - scratch_mib >= 512`（§1）；`safe_http` 缺口补齐、可配置 Git 白名单、多源消歧、前置生态/三类不支持来源阻断与纯 Python Git Smart HTTP v2（§2）；扩展位 fail-closed；`014_*.sql` 约束/触发器、`ROLLBACK_COMPATIBLE_MIGRATIONS`、全仓版本收口（含 `workflow.py` 准备期阻断白名单与 `_family_terminal_state`）与 T17a `IN (2, 3)` 排空门禁（§7.3–§7.4）；三处 `_ref` 收紧与 `resolve_evidence_ref`（§11）；准备期 `attempts` checkpoint 与 `generation` 心跳及实容器集成 |
| **TC-18** | REQ-18（及 REQ-07/12） | `OracleSpec` 三类实装判定器、§3.1 确定性派生（不可派生返 `ORACLE_PARAMS_UNRESOLVABLE`）与 3 个新 `REPRODUCED` 原因码；`OracleSpec` 冻结纳入 `Plan v3.oracle_spec` 及离线基于 `plan.oracle_spec` + `verify/oracle_trace.json` + 6 次回放日志的独立重算；`sanitizer_crash` 预展开 `target_anchors` 与 UBSan `exitcode=86`；`exception_differential` 禁根异常/`message_pattern`/`guarded_exception`；`security_canary` 仅实装只读 `file_read_token` 并严格校验 `candidate` 三段判定优先级（① 信号终止 `exit_code < 0`/`>= 128` 或 Sanitizer 诊断 → `other`[`INCONCLUSIVE/OTHER_CRASH`]；② 否则命中当次随机令牌 → `triggered`；③ 否则未命中且 `0..127` → `clean`）；写/执行哨兵与预留 Oracle fail-closed；v3 `cve_auto` 免字节级 `expected_stdout`（§3） |
| **TC-19** | REQ-19（及 REQ-06/15） | `ToolchainProfile` 钉定注册表与 `pytest_wheels_digest`/封闭 5 项 PEP 517 后端（§4.1）；`BuildSpec.kind`（`autotools` 含 `bootstrap` + `configure` 后清空 `cc-shim` + `./configure` 校验；`python_wheelhouse` 受控两步构建、`python-env.tar` 仅放行内部单跳相对符号链接、两遍安全解包与 `/work/venv/bin/python -I -B` 单入口回放，§4.2）；`sandbox.py`/`execution.py`/`evidence.py` 全链路 `128/256 MiB` 体积分派与 `probe()`/`replay()` 去硬编码；C++ 自动探测；Python PEP 658/691 三步物化、不支持后端阻断 `UNSUPPORTED_PYTHON_BUILD_BACKEND` 与双版本 `dependency_provenance` 哈希锁可比性（§4.3） |
| **TC-20** | REQ-20（及 REQ-03/09/12/13） | 7 键 `DriverSpec` 冻结入 `Plan v3.driver_spec`（38 键输入/37 键哈希，§5/§7.2）；审前零容器纯静态初筛（区分驱动禁调与载荷传参）、P1→P2→P3 与 T14 `driver_draft` 封闭 Schema；`freeze_plan` 单事务锁序与 `plans.summary`（隐藏键 `driver_draft_audit`/`model_audit` 纳入 `_HIDDEN_PLAN_SUMMARY_KEYS`、`driver_source` 仅对待审首份计划通过 `_family_status()` 暴露）；**跨进程 `REVIEW_REJECTED`/`REVIEW_EXPIRED` + `llm_drafted` 的 `child` vs `family` `BLOCKED` 包归档与离线验包**（§7.3/§8.1）；后续派生轮次豁免 `driver/draft_audit.json`；`python + guided` 阻断；`ExperimentSpec v3`、`admission-v2`、`reuse_origin v3`（含 Python 复用 `dependency_provenance_digest` 与原样拷贝 `dependency_provenance.json`）、`round 2..N` 确定性派生、无 campaign 转移决策及 §7.3 关键控制面锚点（含 `_family_archive_disposition` `rounds_used >= 1` 查 `no_next_round`、`workflow.py` 去重 `_POLICY_DENIED_REASONS`、首轮 `BLOCKED` 立即收敛 family；T20 不依赖 T21） |
| **TC-21** | REQ-21（及 REQ-09/14/15） | 复用 T17b `apply_build_patch` 与 `BuildPatch` 允许列表校验器，验证容器内双版本 `probed_options` 预探测交集、对称应用与不可变 `Plan v3`/`plan_digest` 解耦（§6）；`build/{version}/metadata.json.build_recipe_digest == effective_build_spec_digest` 离线校验；复用含 `source="model"` 补丁源构建与 Python 复用轮（`dependency_provenance_digest` + `build_inputs_digest` 重算）离线验包；`execution.py` 轮次 `step_key`（`build:<ver>:r<k>`/`build:diagnose:r<k>`）、`infra_error`、崩溃恢复与 `round`/`campaign` 终态区分；`build_v3_graph` 16 节点/31 边与按 §7.3 投影规则校验真实 `run_worker` `audit_events`/`attempts` 合法路径 |
| **TC-22** | REQ-22（及 REQ-08/10/16） | Evidence v1/v2/v3 显式分派（未知版本 fail-closed、v3 `256/640 MiB` 限额）、45 角色条件矩阵、可空与 `partial_execution` 豁免、`Plan v3`（38 键/37 键哈希）离线绑定、**`REVIEW_REJECTED`/`REVIEW_EXPIRED` + `llm_drafted` 跨进程 `child` vs `family` `BLOCKED` 验包**、Python 复用 `dependency_provenance_digest`、**`family.json` v3（11 键，T17b）与 `evidence.py` `{2, 3}` 分派及 `export_family` 同代校验**（§8/§8.1）；v1/v2 冻结向量零回归；B05 三项硬门槛与观测基线（§4）；Release Manifest v2（含 `release.archived_bundle_preflight` 在有卷与无卷两条分支均透传 `contract_versions` 与 `require_review_bundle`，§9.1）与 `datacon release smoke`（含 `≥ v0.2.1` 拒 v3 终态行断言） |

## 2. T16–T22 计划中的失败测试坐标

每项实现任务必须先按坐标写出失败测试（RED），留存失败证据后再写最小实现（GREEN）。marker 组严格遵循 [v0.2 测试计划增量 §5](../v0.2/test-plan-delta.md) 的四组冻结规则。

### T16 v0.3 增量规范与 CI 门禁（已在 T16 落地）

| 坐标 | marker 组 | 断言要点 |
| --- | --- | --- |
| `tests/contract/test_ci_gates.py::test_req_scope_rejects_v3_reference_in_v01_spec_root` | `contract` | v0.1 根目录文档引用 `REQ-17` 报错 |
| `tests/contract/test_ci_gates.py::test_req_scope_rejects_v3_reference_in_v02_spec` | `contract` | v0.2 目录文档引用 `REQ-17`/`TC-22` 报错 |
| `tests/contract/test_ci_gates.py::test_req_scope_accepts_v3_reference_under_v03_spec` | `contract` | v0.3 目录文档引用 `REQ-17`/`TC-22` 通过 |
| `tests/contract/test_ci_gates.py::test_req_scope_rejects_unknown_reference_under_v03_spec` | `contract` | v0.3 目录引用超出 01..22 上界的未知需求或用例编号报错 |
| `tests/contract/test_ci_gates.py::test_req_scope_accepts_v3_reference_in_tests_notes` | `contract` | `tests/` 笔记引用 `REQ-22`/`TC-22` 通过 |

### T17-pre `v0.2.1` 回滚加固前置补丁

| 坐标 | marker 组 | 断言要点 |
| --- | --- | --- |
| `tests/integration/test_v021_rollback_guard.py::test_v021_control_plane_rejects_v3_rows_and_counts_active_slots` | `postgres` | 按 [接口 §7.4](interface-contract-delta.md) 校验 `v0.2.1` 对 `job_contract_version NOT IN (1, 2)` 全部写入口、`claim_next` 与 `execution.record_blocked`/`state.record_blocked_evidence` 显式拒绝（v3 `BLOCKED` 行不被改写为 `FAILED`）；`status()` 两分支（含 `_STATUS_ROW_QUERY` 与 `probe` 补出 `job_contract_version`）返回只读 `"unsupported_contract_version"`；`store.submit` 拒绝 `schema_version=3`；`_ACTIVE_SLOT_SQL` 计入非 `1/2` 非终态行 |

### T17b v3 核心契约、Evidence v3 骨架、`family.json` v3、三处 `_ref` 收紧与 `verdict.py` v3（先置契约底座）

| 坐标 | marker 组 | 断言要点 |
| --- | --- | --- |
| `tests/contract/test_request_v3.py::test_cve_auto_request_accepts_cve_id_without_case_id` | `contract` | 按 [接口 §1 / §7.2](interface-contract-delta.md) 校验 Request v3 双模式互斥、限额三表与 `memory_mib - scratch_mib >= 512`（同步覆盖 `ResourceLimits.validate()`）、`targeted_repro` 默认值与 **`Plan v3` 38 键输入/37 键哈希**（含 `oracle_spec`/`driver_spec` 正文及摘要绑定不变量） |
| `tests/contract/test_intake.py::test_reserved_topology_backend_and_source_kinds_fail_closed` | `contract` | 非 `git_commit_pair`/`single_container`/`docker_ephemeral` 一律 fail-closed |
| `tests/contract/test_evidence_v3.py::test_verify_bundle_dispatches_v1_v2_and_v3_independently` | `contract` | `verify_bundle` 显式分派 `{1, 2, 3}` 且未知版本 fail-closed；多调用 `model/audit.json` 与 `report.model_audit`、`cve_auto` 多源 `intel` 双向绑定；`verdict.py` `V3_*` 原因码表 |
| `tests/contract/test_evidence_v3.py::test_three_evidence_ref_validators_reject_unknown_and_v3_prefixes_in_v1_v2` | `contract` | 按 [接口 §11](interface-contract-delta.md) 校验 `contracts._evidence_ref`、`experiment_spec._ref`、`agent_contracts._ref` 在 v1/v2 仅放行真实前缀全集并拒绝未知与 v3 前缀；`evidence.resolve_evidence_ref` 支持 `{2, 3}` 与 v3 两新前缀 |
| `tests/contract/test_evidence_v3.py::test_v3_bundle_enforces_intake_dependency_oracle_and_driver_roles` | `contract` | 按 [接口 §6 / §7.3 / §8 / §8.1](interface-contract-delta.md) 校验：① 纯契约 `apply_build_patch` 与 `BuildPatch` 静态允许列表校验器；② 45 角色条件矩阵、可空契约与 `partial_execution` 豁免（覆盖 `python` 审前 `blocked` 与构建期失败包）；③ 基于 `plan.driver_spec.origin` 判定 `driver/draft_audit.json` 条件必需（含 `llm_drafted` 派生轮次豁免，以及 `REVIEW_REJECTED`/`REVIEW_EXPIRED` `child` vs `family` `BLOCKED` 分流）；④ `metadata.json.build_recipe_digest == effective_build_spec_digest`、复用含 `source="model"` 补丁源构建与 Python 复用轮 `dependency_provenance_digest` 校验（不等报 `REUSE_MISMATCH`）；⑤ `evidence.py` 按 `schema_version` 分派 `128/256 MiB`（v1/v2）与 `256/640 MiB`（v3） |
| `tests/contract/test_evidence_v3.py::test_family_index_v3_closed_11_keys_and_export_dispatch` | `contract` | 按 [接口 §8](interface-contract-delta.md) 校验 `family.json` v3 封闭 11 键（v2 9 键 + `ecosystem` + `intake_digest`）与 `evidence.py` `build_family_index`/`validate_family_index`/`load_family_index`/`finalize_family_index`/`export_family` 显式分派 `{2, 3}`（v2 9 键冻结不变，`export_family` 拒绝 `family.json` 与子包跨代混搭） |
| `tests/contract/test_evidence_v3.py::test_v1_and_v2_frozen_vectors_unchanged_by_v3` | `contract` | 既有 v1/v2 冻结证据向量校验结果零变化 |

### T17a 版本收口、迁移 `014_*.sql` 与排空门禁（依赖 `T17b`）

| 坐标 | marker 组 | 断言要点 |
| --- | --- | --- |
| `tests/integration/test_migrations.py::test_v3_job_contract_version_and_intake_records_constraints` | `postgres` | 按 [接口 §7.3–§7.4](interface-contract-delta.md) 校验 `001..014` 双跑幂等与 `ROLLBACK_COMPATIBLE_MIGRATIONS`、`jobs_identity_check`/`jobs_parent_guard`/`jobs_parent_demotion_guard` 拒绝跨代插入与 `UPDATE job_contract_version`、`intake_records` `UNIQUE(family_id)` + sha256 `CHECK`；`state.py`（含 `record_family_archive_failure` 与 `_family_terminal_state` `V3_FAILED_REASONS \| {"ANALYSIS_ERROR", "RUN_INCOMPLETE"}`）/`store.py`/`workflow.py`（FIFO 领取 `(2, 3)` 与准备期阻断白名单）/`execution.py`（`archive_blocked`/`record_blocked` 支持 `{1, 2, 3}`）收口；`_ACTIVE_SLOT_SQL` 覆盖 `IN (2, 3)` |

### T17c `intake` 上游物化、`safe_http` 缺口补齐与准备期租约（依赖 `T17a`）

| 坐标 | marker 组 | 断言要点 |
| --- | --- | --- |
| `tests/contract/test_intake.py::test_ecosystem_router_dispatches_cpp_and_python_and_blocks_others` | `contract` | 未实装生态在拉取 Git/依赖前阻断 `UNSUPPORTED_ECOSYSTEM`（不写 `intake_records`/不产 `intake/manifest.json`，`report.detected_ecosystem` 与 `audit_events.detail.detected_ecosystem` 记录生态名）；`route` 分派与兜底（[接口 §2](interface-contract-delta.md)） |
| `tests/contract/test_intake.py::test_intake_normalizes_nvd_osv_ghsa_and_detects_conflict` | `contract` | 可配置 Git 白名单、`intake-v1` 消歧与许可优先级；多提交/backport 链/monorepo 子目录阻断 `INTAKE_FAILED` 对应 `sub_reason`；真冲突返 `SOURCE_CONFLICT` |
| `tests/contract/test_intake.py::test_git_materializer_disables_hooks_submodules_and_bounds_size` | `contract` | `safe_http` 补齐 chunked/多 IP/timeout 透传/`POST` 仅 `307`/`308`；纯 Python Git Smart HTTP v2 带解压硬限；离线 `git` 清理 `GIT_*`/`*PROXY*` 与配置锁定；超 256 MiB/120s 阻断 |
| `tests/integration/test_intake_lease.py::test_prepare_phase_attempts_checkpoint_and_generation_heartbeat` | `postgres` | 准备期 `attempts(stage='prepare')` checkpoint；短租约心跳强制 `prepare_deadline_at IS NOT NULL AND prepare_deadline_at > clock_timestamp()`，`RETURNING` 0 行中止，杜绝自我吊销与无限续期（[接口 §7.4](interface-contract-delta.md)） |
| `tests/integration/test_intake_live_sandbox.py::test_intake_git_smart_http_and_safe_http_end_to_end_against_local_container` | `postgres` + `docker` | 双标；针对本地隔离容器实测真实 `safe_http`（含 chunked）+ 纯 Python Git Smart HTTP v2 打包只读 `source-repo.bundle` 与 `intake_records` 重入幂等 |

### T18 可插拔差分判定器（`OracleSpec`，依赖 `T17b`）

| 坐标 | marker 组 | 断言要点 |
| --- | --- | --- |
| `tests/contract/test_oracle.py::test_sanitizer_patch_anchored_matches_stack_within_depth` | `contract` | `patch_anchored` 预展开 `target_anchors` 匹配产出 `SANITIZER_PATCH_ANCHORED_MATCHED`；UBSan 固定 `exitcode=86` 与 ASan 对齐 |
| `tests/contract/test_oracle.py::test_sanitizer_exact_mode_preserves_v2_five_tuple_strictness` | `contract` | `exact` 模式保持 v2 五元组与 `ASAN_SIGNATURE_MATCHED` 零回归 |
| `tests/contract/test_oracle.py::test_exception_differential_distinguishes_vuln_crash_from_fixed_guard` | `contract` | 禁根异常、支持 `message_pattern`，互斥匹配产出 `EXCEPTION_DIFFERENTIAL_MATCHED`；`guarded_exception` 允许修复版受控非零退出且不误判 `OTHER_CRASH` |
| `tests/contract/test_oracle.py::test_security_canary_file_read_token_and_reserved_sentinels` | `contract` | `file_read_token` 只读挂载 `/canary/<rel>`、沿用 `replay()` 实时流采集产出 `SECURITY_CANARY_TRIGGERED`；**严格验证 `candidate` 三段判定优先级**：① 信号终止（`exit_code < 0`/`>= 128`）或 Sanitizer 诊断 → `other`（`INCONCLUSIVE/OTHER_CRASH`）；② 否则命中当次随机令牌 → `triggered`；③ 否则未命中且 `0..127` → `clean`；`file_write_sentinel`/`command_exec_sentinel` 返 `UNSUPPORTED_ORACLE`（`RESERVED_CANARY_KIND`） |
| `tests/contract/test_oracle.py::test_oracle_spec_deterministic_derivation_and_unresolvable_block` | `contract` | 按 [接口 §3.1](interface-contract-delta.md) 验证 P1/P2/P3 与三类 Oracle 的确定性派生，无法派生阻断 `ORACLE_PARAMS_UNRESOLVABLE` |
| `tests/contract/test_oracle.py::test_reserved_oracle_kinds_fail_closed` | `contract` | `http_differential`/`oob_canary`/`resource_exhaustion` 返回 `UNSUPPORTED_ORACLE` |
| `tests/contract/test_evidence_v3.py::test_oracle_trace_verifies_internal_consistency_offline` | `contract` | 离线 `verify_bundle` v3 凭冻结在 `plan.json` 内的 `plan.oracle_spec`（`plan.oracle_spec_digest == digest_json(plan.oracle_spec)`）、`verify/oracle_trace.json` 与 6 次回放日志独立重算全部 3 类 Oracle 判定规则与内部一致性，篡改即失败 |

### T19 多生态工具链 Profile 与离线依赖物化（契约/C++ 依赖 `T17b`，Python 物化依赖 `T17c`）

| 坐标 | marker 组 | 断言要点 |
| --- | --- | --- |
| `tests/contract/test_toolchain_profile.py::test_unregistered_or_unpinned_profile_is_rejected` | `contract` | 未登记 Profile 或 `image_ref`/`image_digest` 摘要缺失/不符在计划冻结前拒绝 |
| `tests/contract/test_build_discovery.py::test_cpp_detector_generates_build_spec_for_cmake_autotools_make` | `contract` | 按优先级探测 CMake/Autotools（`bootstrap` + `configure` 后清空 `cc-shim` + `./configure` 参数校验）/Make，校验 `BuildSpec.kind` 与核对面（[接口 §4.2](interface-contract-delta.md)） |
| `tests/contract/test_python_deps.py::test_python_wheelhouse_requires_hashes_and_forbids_host_setup_exec` | `contract` | 按 [接口 §4.2–§4.3](interface-contract-delta.md) 验证三步物化协议、受控两步构建、`python-env.tar` 归档与两遍安全解包校验、`sandbox.py`/`execution.py` 全链路 `128/256 MiB` 分派，以及五类不支持的 Python 构建后端在 `intake` 阻断 `UNSUPPORTED_PYTHON_BUILD_BACKEND` |
| `tests/contract/test_python_deps.py::test_mismatched_dependency_lock_between_versions_returns_dependency_mismatch` | `contract` | 两版第三方依赖哈希或解释器标志不等阻断 `DEPENDENCY_MISMATCH` |
| `tests/integration/test_toolchain_image.py::test_cpp_v2_and_python_v1_profiles_enforce_isolation_and_tools` | `postgres` + `docker` | 双标；实测 `c_cpp-clang19-v2`（含 Autotools `conftest.c` 清理）与 `python-3.12-v1`（受控两步构建、`/opt/datacon-pytest-wheels`、`python-env.tar` 放行内部 `lib64 -> lib`、`256 MiB` 分派、`/work/venv/bin/python -I -B` 单入口回放且不注 `ASAN_OPTIONS`）、去硬编码 `probe()`/`replay()` 与 `memory_mib - scratch_mib >= 512` |

### T20 统一测试驱动与发现/草拟冻结（集成验收依赖 `{T17a, T17c, T18, T19}`，不依赖 T21 `build_diagnose`）

| 坐标 | marker 组 | 断言要点 |
| --- | --- | --- |
| `tests/contract/test_driver_prepare.py::test_fix_commit_test_diff_extracted_without_production_patch` | `contract` | 仅提取修复提交测试 diff，不夹带生产源码修复 |
| `tests/contract/test_driver_prepare.py::test_driver_prepare_prefers_repo_tests_over_llm_draft` | `contract` | P1→P2 优先于 P3；**断言审前 `driver_prepare` 全程零容器调用**；后续派生轮次只读复用不重草拟 |
| `tests/contract/test_driver_prepare.py::test_llm_draft_static_gate_rejects_disallowed_constructs` | `contract` | Python AST 白名单子集与 C/C++ Tree-sitter 静态初筛区分驱动禁调与载荷传参，拦截越权/canary 路径直接访问/版本分叉，返 `DRIVER_INVALID`（`STATIC_POLICY_VIOLATION`） |
| `tests/contract/test_driver_prepare.py::test_unapproved_drafted_driver_blocked_with_driver_unapproved` | `contract` | 未批驱动阻断 `DRIVER_UNAPPROVED`；验证 T14 `driver_draft` 封闭 Schema 与 v3 多调用 `model/audit.json`、`ExperimentSpec v3`、`admission-v2`、`python + guided` 阻断 `GUIDED_UNSUPPORTED_FOR_ECOSYSTEM` |
| `tests/contract/test_cli_status.py::test_pending_plan_highlights_llm_drafted_driver_and_source` | `contract` | 按 [接口 §7.2](interface-contract-delta.md) 验证 `plans.summary` 隐藏键 `driver_draft_audit`/`model_audit` 纳入 `_HIDDEN_PLAN_SUMMARY_KEYS` 对 `status()` 隐藏；`llm_drafted` 待审首份计划强制经 `_family_status()` 展示 `risk_banner="LLM_DRAFTED_DRIVER"` 与 ≤256 KiB `driver_source`，而对 `_job_status_payload()` 与非待审状态隐藏 |
| `tests/integration/test_targeted_repro.py::test_targeted_repro_runs_six_replays_without_campaign` | `postgres` + `docker` | 双标（不依赖 T21）：按 [接口 §7.2–§7.3 / §8.1](interface-contract-delta.md) 验证 `freeze_plan` 单事务锁序与首份信封、`targeted_repro` 首轮人批与 `round >= 2` 复用 `INCONCLUSIVE + archived` `round 1` 构建（含 Python 复用解耦 `PARSER_OUTPUT`、源/复用计划一致性校验、透传两版 `staged_materials`/`reused_from.source_plan_digest`、原样拷贝 `dependency_provenance.json` 并校验 `dependency_provenance_digest`）、确定性输入派生、`audit_events` JSONB `campaign_job_id=null` 转移决策（含 `_family_archive_disposition` `rounds_used >= 1` 按 `campaign_job_id=None` 查 `no_next_round` 与 `workflow.py` 去重 `_POLICY_DENIED_REASONS`）、`llm_drafted` 派生轮次免 `driver/draft_audit.json` 与双生态六次回放离线验包；**负向断言**：① `targeted_repro(max_rounds>1)` 首轮 `round 1` 落 `BLOCKED` 立即收敛 family 不阻塞 `_ACTIVE_SLOT_SQL`；② **跨进程 `REVIEW_REJECTED`/`REVIEW_EXPIRED` + `llm_drafted` 归档时，`child` 级 `BLOCKED` 包从 `plans.summary` 隐藏键恢复并同时归档 `driver/draft_audit.json`（`approved_by_review_digest=null`）与 `model/audit.json`（`report.model_audit` 非空），`family` 级 `BLOCKED` 包不携带两者且按 `intake_records` 条件归档 `intake/manifest.json`，两包均通过 `verify_bundle` v3** |

### T21 有界结构化构建诊断修复循环与编排图拓扑契约（全图验收依赖 `{T17a, T17c, T18, T19, T20}`）

| 坐标 | marker 组 | 断言要点 |
| --- | --- | --- |
| `tests/contract/test_build_diagnose.py::test_build_patch_allowlist_and_preprobed_options_intersection` | `contract` | 按 [接口 §6](interface-contract-delta.md) 复用 T17b `apply_build_patch` 与允许列表校验器，验证容器内双版本 `probed_options` 预探测交集、三类 `add_env_flag`（不改写 `declared_compile_flags`）、`select_build_target`、`FORBIDDEN_BUILD_ENV_KEYS` 增补与 Python 5 项白名单；全部越界负向用例返 `BUILD_PATCH_REJECTED` |
| `tests/contract/test_build_diagnose.py::test_build_patch_applies_symmetrically_to_both_versions` | `contract` | 按 [接口 §6 / §7.3 / §8.1](interface-contract-delta.md) 验证双版本对称应用且不改写 `Plan v3`/`plan_digest`、`build/{version}/metadata.json.build_recipe_digest == effective_build_spec_digest`（不与不可变 `plan.build_recipe_digest` 强比）、`build/diagnose_patches.json` 非覆写日志摘要与复用轮原样只读拷贝（含 `source="model"` 补丁源构建、`report.build_diagnose` 计数固定 `0` 与 Python 复用 `dependency_provenance_digest`），及单包离线重算 `build_ref.build_inputs_digest`（篡改任一锚点报 `REUSE_MISMATCH`） |
| `tests/unit/test_orchestration_graph.py::test_build_v3_graph_topology_and_run_worker_audit_conformance` | `contract` | 枚举 `build_v3_graph` 16 节点/31 边（`1..31`，边 3 优先于边 1/2）且冻结 `build_v2_graph` 14 节点/26 边零回归；验证诊断达上限收敛 `FAILED/BUILD_FAILED` |
| `tests/integration/test_runtime_budget.py::test_build_diagnose_step_keys_terminals_and_audit_path` | `postgres` | 验证轮次 `step_key`（`build:<ver>:r<k>`/`build:diagnose:r<k>`）、`_run_step` `infra_error`、60s 诊断短超时、跨 generation 最大轮次续跑与崩溃恢复重建、`round`/`campaign` 三终态映射；并按 [接口 §7.3](interface-contract-delta.md) 冻结投影规则从真实 `run_worker` `audit_events`/`attempts` 反推边序列属于 `build_v3_graph` 合法路径 |
| `tests/unit/test_orchestration_graph.py::test_build_diagnose_reentry_with_same_attempt_is_noop` | `contract` | 同 `(job_id, step_key, attempt_no)` 重入不重复构建或重复扣费 |

### T22 B05 多生态真实 CVE 基准与 Release v2/v3 Smoke

| 坐标 | marker 组 | 断言要点 |
| --- | --- | --- |
| `tests/contract/test_b05_benchmark.py::test_b05_eval_enforces_zero_false_positive_and_100pct_verify` | `contract` | B05 评测汇总校验三项硬门槛（100% 离线验包、0% 负例误报、冻结集逐案对比首次基线零退化）并独立输出授权 lab 抽样复现率观测基线 |
| `tests/contract/test_release_v2.py::test_release_manifest_v2_smoke_and_v3_drain_gate` | `contract` | 按 [接口 §9](interface-contract-delta.md) 验证 Release Manifest `contract_version=2`（`sbom-<profile_id>.cdx.json`/`trivy-<profile_id>.json`、`verify_sbom_report` 生态参数化、`verify_manifest_evidence` 逐项核验、`ReleaseStore.latest_evidence_bundle` 参数化及 **`release.archived_bundle_preflight` 在有卷与无卷两条分支均透传 `contract_versions` 与 `require_review_bundle`**，区分 promote 与 rollback 至 `v0.2.1`）、`datacon release smoke` 退出码、`IN (2, 3)` 排空门禁与回滚目标下限 `≥ v0.2.1` |
| `tests/integration/test_release_rollback_v3.py::test_rollback_target_image_v021_rejects_v3_terminal_row` | `postgres` + `docker` | 双标（依赖 `T17-pre`）：① 目标回滚镜像（`≥ v0.2.1`）对 v3 终态测试行执行 `status`/`claim` 返回只读不支持视图/显式拒绝；② 同时存在 v3 child 包、v2 `BLOCKED`/policy 准入包与 v2 人批首轮/v1 非 `BLOCKED` 包时，`archived_bundle_preflight(..., contract_versions=(1, 2), require_review_bundle=True)`（覆盖有卷与无卷分支）准确选中含 `review.json` 的 v1/v2 包并通过 `v0.2.1` 镜像校验 |

## 3. 多生态确定性测试策略

1. **网络替身**：所有 `contract`/`unit` 的 `intake` 测试通过注入假 `safe_http` 替身（含 chunked/`POST`/多 IP 场景）返回固定 NVD/OSV/GHSA、Git Smart HTTP 与 PEP 691 响应，零外网依赖。
2. **Canary 确定性注入**：测试支持注入固定随机源验证 `canary_token` 与 `canary_token_digest` 在 `verify/oracle_trace.json` 中的离线复算稳定性；生产路径强制使用 `secrets.token_hex(32)`。
3. **跨生态单槽位不变**：单个 family 内 child 仍串行执行；并发测试仅验证 PostgreSQL 事务、同代触发器与预算锁原子性。
4. **回放与验包独立**：CI 对 B05 离线冻结快照的每轮证据包均单独执行 `datacon verify-bundle`，再对 family 聚合导出校验一次。

## 4. B05 多生态真实 CVE 基准规格

B05 独立于 v0.1 的 B01–B03 与 B04-A/B04-H，不替换任何既有基准或发布门禁：

- **样本规模**：6–10 个经开源许可（SPDX 白名单）与授权实验环境核查的公开 CVE，全部冻结离线快照用于 CI 回归，并保留授权 lab 在线物化验收脚本。
- **公开样本选择规则与排除规则**：
  - **选择规则**：从公开 NVD/OSV/GHSA 近 5 年披露记录中按以下客观条件筛选并经确定性排序/抽样入库，首次冻结后禁止为凑指标事后增删替换：① 属于 `c_cpp`（CMake/Autotools/Make 构建）或 `python`（纯 Python 或具 `linux/amd64` 预编译 wheel 且兼容 Python 3.12）；② 单提交公开修复且位于可配置主机白名单内；③ 许可证在 SPDX 白名单内；④ 漏洞类型匹配 v0.3 已实装三类 Oracle（`sanitizer_crash`、`exception_differential`、`security_canary:file_read_token`）。
  - **排除规则**：多提交修复、backport 链、monorepo 子目录项目、需外网服务/多容器/特权内核、非 CMake/Autotools/Make 的 C/C++ 项目、Python `setup.py`-only / `pyproject.toml` 含封闭集合 `{"setuptools", "wheel", "flit_core", "hatchling", "poetry-core"}` 外 PEP 517 后端 / 依赖 `setuptools_scm`/`hatch-vcs`/`versioneer` 且导出树无 `.git` / 需 `distutils` 或 C 编译器 / 无 wheel 第三方传递 sdist，以及依赖未实装写/执行哨兵（`file_write_sentinel`/`command_exec_sentinel`）的命令注入或任意文件写入类 CVE。
- **生态与漏洞分布**：
  - `c_cpp`（3–5 例）：覆盖 CMake、Autotools、Make；包含 `sanitizer_crash` 的 `patch_anchored` 归因与有/无现成 harness 场景。
  - `python`（3–5 例）：聚焦符合上述支持边界的纯 Python 或预编译 wheel CVE，覆盖 `exception_differential`（未捕获异常/边界缺陷）与 `security_canary:file_read_token`（路径穿越/任意文件读取类敏感信息泄露）。
  - 控制组：≥ 1 例修复后/正常输入负例 + 2 例未支持生态/形态阻断用例（如 Java → `UNSUPPORTED_ECOSYSTEM`、Binary → `UNSUPPORTED_TARGET`）。
- **三项发布硬门槛（任一不达标即阻断发布）**：
  1. **离线验包通过率**：**100%**（每轮包与 family 聚合包全量通过 `datacon verify-bundle`）。
  2. **控制组负例误报率**：**0%**（任一负例误判 `REPRODUCED` 直接阻断）。
  3. **B05 冻结集回归零退化**：首次冻结时记录逐案复现基线（覆盖 `c_cpp` 与 `python` 正例），后续每次变更与首次冻结基线**逐案对比，不允许任何已通过案例退化**。
- **观测基线指标（独立记录，不设武断通过线）**：
  - **授权 lab 抽样复现率**：从公开 CVE 列表按上述**事先公布的抽样规则**抽取，v0.3 首个版本如实记录实测复现率作为后续演进基线（观测指标）。
  - 构建一次/自愈通过率、P1/P2/P3 驱动来源占比首轮冻结为 v0.3 基线，后续版本下降超过 5 个百分点告警。
- **授权 lab 在线物化验收周期与 SLA**：
  - **周期**：每周一次定时回归 + 每个 `v0.3.x` 正式发布标签创建前强制执行一次；
  - **SLA**：单次全量在线物化与复现验收须在 **60 分钟**内完成；硬门槛保持 100% 验包与 0% 负例误报，并独立记录抽样复现率观测基线；若遇上游托管/PyPI 瞬态 5xx 或限流，须与代码逻辑回归分列统计，允许 24 小时内最多复跑 1 次。

## 5. CI 约束

1. **路径作用域门禁**：T16 后仓库 Markdown 固定为 **39 份**（原有 27 份 + `docs/spec/v0.3/` 12 份）；`python -m datacon.ci_gates --root .` 必须返回 `ok: true`，`v0.1` 仅 `01..10`、`v0.2` 仅 `01..16`、`v0.3` 与仓库其余 Markdown 允许 `01..22`。
2. **四组 `skipped=0` 与双标延续**：继续遵守 `postgres`、`docker`（必须 `postgres`+`docker` 双标）、`asan`（禁叠 `postgres`）、`contract` 四组互斥完备约束，零 `xfail`/`skip`。
3. **镜像供应链与依赖锁门禁**：T17b 前置引入 **`tree-sitter-python`、`tree-sitter-cpp`、`packaging` 与 `resolvelib`**（同步更新 `uv.lock`），T19 引入 `c_cpp-clang19-v2` 与 `python-3.12-v1` 钉定镜像，全部镜像纳入 Trivy CycloneDX SBOM（`c_cpp` 校验 `pkg:deb/`，控制面与 `python` 校验 `pkg:deb/`+`pkg:pypi/`）与 HIGH/CRITICAL 漏洞扫描门禁。
4. **回滚前置、排空前移与发布演进隔离**：`T17-pre` 先发布 `v0.2.1` 加固补丁确立回滚目标下限 `≥ v0.2.1`；T17a 随 `014_*.sql` 落地 `job_contract_version IN (2, 3)` 排空门禁并登记至 `ROLLBACK_COMPATIBLE_MIGRATIONS`；T17a–T21 期间发布 manifest 保持 `contract_version = 1` 不破坏；T22 统一升级至 `contract_version = 2` 并通过 `datacon release smoke` 完成 `internal-lab` 推广与回滚演练。

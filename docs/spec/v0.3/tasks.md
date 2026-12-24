# 开发任务清单增量（v0.3）

本文件只登记 T16–T22。v0.1 的 T01–T08 与 v0.2 的 T09–T15 已完成并发布 `v0.2.0`，不在此重复。每项任务均按 Red → Green → Refactor 推进；T16 不创建 T17–T22 的业务测试代码。所有字段表、公式、45 角色条件矩阵、原因码表与控制面关键锚点以 [接口契约增量](interface-contract-delta.md) 为唯一真相源（SSOT）。

## 依赖与并行

- **回滚前置加固**：`T16 → T17-pre`（在 v0.2 维护分支发布 `v0.2.1` 加固补丁，确立升级 v0.3 的回滚目标下限 `≥ v0.2.1`，可与 T17b 并行开发）。
- **契约与底座阶段（T17 按真实依赖串行拆分）**：
  - `T16 → T17b`（纯数据契约底座：Request/Plan[38 键输入/37 键哈希，含冻结 `oracle_spec`/`driver_spec`]/Envelope/ExperimentSpec v3、限额三表与零 swap 约束、纯契约 `apply_build_patch` 与 `BuildPatch` 静态校验器、Evidence v3 骨架与 `family.json` v3[11 键]及 `evidence.py` `{2, 3}` 分派、三处 `_ref` 收紧与 `resolve_evidence_ref`、`verdict.py` `V3_*`、依赖锁定）；
  - `T17b → T17a`（迁移 `014_*.sql` + `ROLLBACK_COMPATIBLE_MIGRATIONS` + 按 [接口 §7.3](interface-contract-delta.md) 关键锚点收口 `state.py`/`store.py`/`workflow.py`/`execution.py` 版本分支与 `IN (2, 3)` `_ACTIVE_SLOT_SQL` 排空门禁）；
  - `T17a → T17c`（`safe_http` 缺口补齐 + `intake` 归一化/Git 物化 + 准备期 `attempts` checkpoint 与防自我吊销 `generation` 租约心跳）。
- **模块并行阶段**：
  - **`T18`**（可插拔 Oracle）仅依赖 **`T17b`**；
  - **`T19`**（多生态 Toolchain 与离线依赖）：Profile 契约、沙箱适配与 C++ 自动探测依赖 **`T17b`**，Python PEP 691 离线依赖物化依赖 **`T17c`**；
  - **`T20`**（统一 Driver 与审前纯静态初筛）：契约/单测依赖 **`T17b`**，控制面与 `targeted_repro` 集成验收依赖 **`{T17a, T17c, T18, T19}`**，**显式不依赖 T21 的 `build_diagnose`**。
- **全图与发布阶段**：
  - **`T21`**（有界构建诊断与拓扑契约）：配置诊断单元开发依赖 `{T17b, T19}`，全图拓扑契约与 `run_worker` 审计轨迹联调依赖 **`{T17a, T17c, T18, T19, T20}`**；
  - **`{T17-pre, T18, T20, T21} → T22`**（B05 多生态基准与 Release Manifest `contract_version = 2` 最终切换）。
- 全程保持单执行槽位（family child 串行）、审前零容器执行（`driver_prepare`）与“外网仅限 `intake` 且强制走 `safe_http`、构建/执行期 100% `--network none`”边界。

## T16 v0.3 增量规范与 CI 门禁

- **目标**。在 `docs/spec/v0.3/` 建立并冻结十二份增量规范文档（D45–D66）；扩展 [ci_gates.py](../../../src/datacon/ci_gates.py) 与 [test_ci_gates.py](../../../tests/contract/test_ci_gates.py) 的路径作用域门禁支持 `REQ-01..22` / `TC-01..22`。不修改业务代码。
- **依赖**。`v0.2.0` 冻结；现有 CI 门禁全绿。
- **验收**。
  - `docs/spec/v0.3/` 十二份文件齐全，6 份 ADR（`ADR-007`–`ADR-012`）总行数均在 60–120 行且含标题、`Status`、`Date` 与 6 个标准二级节。
  - [README.md](README.md) 含版本声明、三代冲突规则、文档地图、REQ/TC 规则、v0.3 编排图（Mermaid + `1..31` 边表）、`D45–D66` 索引与不变量 22–28（并显式修订 v0.2 #4/#5/#6）。
  - `uv run python -m datacon.ci_gates --root .` 返回 `ok: true`、`errors: []`、`checked_markdown: 39`；`uv run pytest tests/contract/test_ci_gates.py` 48 项全绿。
  - 不修改业务代码、数据库迁移、`examples/`、根 README、v0.1 或 v0.2 冻结文档；不新增 `xfail`/`skip`。
- **明确不做**。不编写 T17-pre/T17a–T22 的业务代码与业务测试；不提交、不推送。

## T17-pre `v0.2.1` 回滚加固前置补丁

- **目标**。落地 D65 回滚安全前置条件（细则见 [接口 §7.4](interface-contract-delta.md)），在 v0.2 维护分支发布 `v0.2.1` 并确立回滚目标下限 `≥ v0.2.1`：
  1. 在 `state._locked_job` 覆盖入口、`state.record_blocked_evidence`、`execution.record_blocked`、`state.record_attempt`/`close_abandoned_attempts`/`assert_archive_fence`/`finalize_workflow`/`prepare_deadline_passed`/`expire_review`/`claim_next`/`record_review`/`propose_envelope`/`archive_family`/`record_family_archive_failure` 及 `execution._load_context`/`_budget_family_id`/`_build_report` 对 `job_contract_version NOT IN (1, 2)` 全部显式拒绝（彻底阻断对 v3 `BLOCKED` 行的破坏性覆写）。
  2. `state.status()` 在 `_family_status()` 与 `_job_status_payload()` 两分支均加版本守卫（**同步在 `_STATUS_ROW_QUERY` 与 `probe` 查询补出 `job_contract_version`**），返回只读 `"unsupported_contract_version"` 视图；`store.submit` 拒绝 `schema_version NOT IN (1, 2)`。
  3. `_ACTIVE_SLOT_SQL` 将任何非 `1/2` 版本的非终态行（含未同步 `BLOCKED`）全部计为 active。
- **依赖**。T16（可与 T17b 并行，须在首次 v0.3 升级及 T22 回滚 smoke 前发布不可变 `v0.2.1` 镜像）。
- **关联需求与用例**。REQ-10、REQ-17；TC-10、TC-17。
- **验收**。
  - 对人工插入的 `job_contract_version = 3` 终态/非终态/`BLOCKED` 测试行，全部写入口、`claim_next` 与 `record_blocked`/`record_blocked_evidence` 均显式拒绝且不改写行状态，`status()` 两分支返回只读不支持视图，`_ACTIVE_SLOT_SQL` 准确计数，`store.submit` 拒绝 `schema_version = 3`。
  - 全部 v0.2 既有回归测试零退化。
- **明确不做**。不在 `v0.2.1` 混入任何 v3 业务解析或执行逻辑。

## T17b v3 核心契约、Evidence v3 骨架、`family.json` v3、三处 `_ref` 收紧与 `verdict.py` v3

- **目标**。先置冻结跨模块纯数据契约与离线校验骨架，解除 T17a/T18/T19/T20/T21 的契约阻塞：
  1. **Request/Plan/Envelope/ExperimentSpec v3 与零 swap 约束**：按 [接口 §1 / §7.1–§7.2](interface-contract-delta.md) 落地 `Request v3` 双模式互斥、`targeted_repro` 默认值、`datacon submit --cve`、v3 限额三表与 `memory_mib - scratch_mib >= 512`（同步写入 `ResourceLimits.validate()`）；落地 **`Plan v3`（38 键输入/37 键哈希，冻结纳入完整 `oracle_spec` 与 `driver_spec` 正文及摘要绑定不变量）**、`plan_summary` v3、`Envelope v3`（15 键）、`ExperimentSpec v3`（10 键）与预留扩展位 fail-closed。
  2. **三处 `_ref` 收紧与 `resolve_evidence_ref`**：按 [接口 §11](interface-contract-delta.md) 同步收紧 `contracts._evidence_ref`、`experiment_spec._ref` 与 `agent_contracts._ref`（v1/v2 仅放行既有真实前缀全集、拒绝未知与 v3 前缀），并改造 `evidence.resolve_evidence_ref` 支持 `schema_version ∈ {2, 3}` 及 v3 两新前缀。
  3. **纯契约 `apply_build_patch`、Evidence v3 骨架与 `family.json` v3（11 键）**：
     - 落地无状态纯数据算子 `apply_build_patch(build_spec, op) -> BuildSpec` 与 `BuildPatch`/`build/diagnose_patches.json` 静态结构及允许列表校验器（[接口 §6](interface-contract-delta.md)）；
     - 按 [接口 §8 / §8.1](interface-contract-delta.md) 改造 `evidence.py`：`verify_bundle` 显式分派 `{1, 2, 3}`（未知版本 fail-closed）、按 `schema_version` 分派 `128/256 MiB`（v1/v2）与 `MAX_FILE_BYTES_V3 = 256 MiB` / `MAX_TOTAL_BYTES_V3 = 640 MiB`（v3）、45 角色条件矩阵、可空契约与 `partial_execution` 豁免、`child` vs `family` `BLOCKED` 包分流、基于 `plan.driver_spec.origin` 的 `driver/draft_audit.json` 条件必需与基于 `plan.oracle_spec` 的离线三类 Oracle 重算、多调用 `model/audit.json`、复用轮单包 `build_inputs_digest` 重算（含 `metadata.json.build_recipe_digest == effective_build_spec_digest` 及 Python 复用 `dependency_provenance_digest` 校验）；
     - **正式落地 `family.json`（`schema_version=3`）封闭 11 键契约与 `evidence.py` `{2, 3}` 分派**（`build_family_index`/`validate_family_index`/`load_family_index`/`finalize_family_index`/`export_family`，保持 v2 9 键冻结不变，先于 `T17a`/`T20` 的 `state.archive_family` 调用）；
     - 落地 `verdict.py` `V3_*` 原因码表，并在 `pyproject.toml`/`uv.lock` 前置锁定 `tree-sitter-python`、`tree-sitter-cpp`、`packaging`、`resolvelib`。
- **依赖**。T16（可与 T17-pre 并行）。
- **关联需求与用例**。REQ-17、REQ-21、REQ-22、REQ-01、REQ-08、REQ-13、REQ-16；TC-17、TC-21、TC-22、TC-01、TC-08、TC-13、TC-16。
- **验收**。
  - Request/Plan（38 键输入/37 键哈希）/Envelope/ExperimentSpec v3、限额三表与 `memory_mib - scratch_mib >= 512`、`plan_summary` v3 与预留位 fail-closed 全绿。
  - 三处 `_ref` 按真实前缀全集拦截未知/v3 前缀，`resolve_evidence_ref` 兼容 `{2, 3}`。
  - 纯契约 `apply_build_patch`、`BuildPatch` 校验器、`verify_bundle` `{1, 2, 3}` 分派与 `256/640 MiB` 体积分派、45 角色条件矩阵（含 `partial_execution`、`child`/`family` `BLOCKED`、Python 复用 `dependency_provenance_digest`、`metadata.json.build_recipe_digest`、含补丁复用轮与 `llm_drafted` 派生轮）及 `family.json` v2（9 键）/v3（11 键）与 `export_family` 同代校验全部通过，v1/v2 冻结向量零变化。
- **明确不做**。不改动数据库迁移、不实现网络物化、Oracle 或执行期构建诊断循环。

## T17a 版本收口、迁移 `014_*.sql` 与排空门禁前移

- **目标**。在 T17b 契约就绪后落地 D45/D63/D65 数据库与控制面版本收口底座：
  1. **迁移 `014_*.sql`**：按 [接口 §7.4](interface-contract-delta.md) 幂等重建 4 项约束与触发器（`jobs_job_contract_version_check`、`jobs_identity_check`、`jobs_parent_guard` 含 `BEFORE INSERT OR UPDATE OF parent_job_id, job_contract_version`、`datacon_jobs_parent_demotion_guard` 精确判据 `NEW.job_contract_version IS DISTINCT FROM OLD.job_contract_version`），`jobs` 增可空列 `ecosystem`/`toolchain_profile`/`intake_digest`，建 `intake_records` 表（`UNIQUE(family_id)` + sha256 `CHECK`），保证 `001..014` 连续双跑幂等并登记至 `release.ROLLBACK_COMPATIBLE_MIGRATIONS`。
  2. **全仓版本收口与排空门禁前移**：按 [接口 §7.3](interface-contract-delta.md) 关键改造锚点将 `state.py`（含 `_family_terminal_state` 的 `V3_FAILED_REASONS | {"ANALYSIS_ERROR", "RUN_INCOMPLETE"}`、`record_family_archive_failure` 对称收口、`archive_family` 调用 T17b `evidence.build_family_index`）、`store.py`、`workflow.py`（`run_worker` FIFO 领取 `(2, 3)` 与准备期业务阻断归档白名单覆盖全部 v3 准备期 `BLOCKED` 原因码）与 `execution.py`（含 `archive_blocked`/`record_blocked` `{1, 2, 3}` 分派及 `child` vs `family` 阻断包分流）收口为 `is_family_contract(v)` / `IN (2, 3)`；`_ACTIVE_SLOT_SQL` 排空门禁前移覆盖 `IN (2, 3)` 全部非终态；`ReleaseStore.latest_evidence_bundle` 在 T17a–T21 保持 `= 1` 不变。
- **依赖**。T17b。
- **关联需求与用例**。REQ-17、REQ-10；TC-17、TC-10。
- **验收**。
  - `001..014` 双跑幂等，`release._verify_rollback_migrations` 校验 `014_*.sql` 通过；跨代父子绑定、`UPDATE job_contract_version` 篡改与非法 `intake_records` 摘要均被拒绝。
  - 全仓版本分支收口后 v3 行不静默落入 v1 分支，`child`/`family` 阻断归档与 `_ACTIVE_SLOT_SQL` `IN (2, 3)` 排空门禁生效。
- **明确不做**。不实现 `safe_http` 扩展、`intake` 抓取、Oracle、驱动或发布 manifest `contract_version=2`。

## T17c `intake` 上游物化、`safe_http` 缺口补齐与准备期租约

- **目标**。落地 D46–D47 准备期受控外网物化与短租约容错（细则见 [接口 §2 / §7.4](interface-contract-delta.md) 与 [安全 §2](security-design-delta.md)）：
  1. **`safe_http` 缺口补齐**：补齐流式 chunked、多 IP 回退、`connect_timeout`/`read_timeout` 透传 `socket_factory`、参数化体积/超时上限、`POST /git-upload-pack` 仅 `307`/`308` 且不跨跳透传凭证头及可配置 Git 主机白名单（默认 `github.com`/`gitlab.com`）。
  2. **多源归一化、前置阻断与纯 Python Git Smart HTTP v2**：实现 NVD/OSV/GHSA `intake-v1` 消歧与许可优先级；未支持生态或 `ecosystem_hint == null` 下 `python + guided` 在拉取 Git/依赖前即刻阻断（不写 `intake_records`、不产 `intake/manifest.json`）；三类不支持来源形态阻断 `INTAKE_FAILED`；经 `safe_http` 的纯 Python Git Smart HTTP v2 带宿主机解压字节硬限与离线 `git` 环境清理/配置锁定，按 `UNIQUE(family_id)` 幂等落库 `intake_records`。
  3. **准备期 checkpoint 与防自我吊销心跳**：复用 `attempts(stage='prepare')` 分步 checkpoint；新增准备期 `generation` fencing 租约续期心跳（`WHERE` 强制 `prepare_deadline_at IS NOT NULL AND prepare_deadline_at > clock_timestamp()`，`RETURNING` 0 行即中止）。
- **依赖**。T17a（传递依赖 T17b）。
- **关联需求与用例**。REQ-17、REQ-02；TC-17、TC-02。
- **验收**。
  - 契约测试覆盖 `safe_http` 缺口、多源消歧、可配置 Git 白名单、前置生态/来源阻断、Git 禁令与 `attempts`/`generation` 心跳。
  - 至少一条 `postgres` + `docker` 双标集成测试实测真实 `safe_http` + Git Smart HTTP v2 打包与 `intake_records` 幂等重入。
- **明确不做**。不支持多提交/backport 链/monorepo 子目录；不实现 Python wheelhouse 物化（T19）、Oracle（T18）或驱动草拟（T20）。

## T18 可插拔差分判定器（`OracleSpec`）

- **目标**。按 [接口 §3 / §3.1](interface-contract-delta.md) 落地 D49–D52 与 D66：
  1. 落地 `OracleSpec` 三类实装判定器（`sanitizer_crash` 含 UBSan `exitcode=86` 与预展开 `target_anchors`、`exception_differential` 含禁根异常/`message_pattern`/`guarded_exception`、`security_canary` 仅实装只读 `file_read_token` 并严格实现 `candidate` 三段判定顺序：信号/Sanitizer → `other`[`INCONCLUSIVE/OTHER_CRASH`]、命中令牌 → `triggered`、否则 `0..127` → `clean`）与 3 个封闭 `REPRODUCED` 原因码。
  2. 落地 [接口 §3.1](interface-contract-delta.md) 确定性派生规则（不可派生阻断 `ORACLE_PARAMS_UNRESOLVABLE`），将完整 `OracleSpec` 冻结写入 `Plan v3.oracle_spec`，并实现离线 `verify_bundle` v3 基于 `plan.oracle_spec`、`verify/oracle_trace.json` 与 6 次回放日志的独立重算。
  3. 落地 v3 `cve_auto` 免字节级 `expected_stdout` 规则及写/执行哨兵、三类预留 Oracle fail-closed。
- **依赖**。T17b。
- **关联需求与用例**。REQ-18、REQ-07、REQ-12；TC-18、TC-07、TC-12。
- **验收**。
  - 三类实装 Oracle 均严格运行于六次回放并产出对应封闭 `REPRODUCED` 原因码；删改 hypothesis 不改变判定。
  - `patch_anchored`、UBSan `exitcode=86`、`exception_differential`（含 `guarded_exception`）、`file_read_token`（零可写 bind mount、三段 `candidate` 判定优先级）与基于 `plan.oracle_spec` 的离线独立重算全绿；预留哨兵与预留 Oracle 均返 `UNSUPPORTED_ORACLE`；不可派生阻断 `ORACLE_PARAMS_UNRESOLVABLE`。
- **明确不做**。不实现 `file_write_sentinel`、`command_exec_sentinel`、网络服务差分、OOB 回调或 ReDoS 时间基准 Oracle。

## T19 多生态工具链 Profile 与离线依赖物化

- **目标**。按 [接口 §4](interface-contract-delta.md) 与 [安全 §2.3](security-design-delta.md) 落地 D53–D55：
  1. 建立钉定摘要的 `ToolchainProfile` 注册表（保留 `c_cpp-clang19-v1`，新增 `c_cpp-clang19-v2` 与 `python-3.12-v1` 含钉定 `/opt/datacon-pytest-wheels` 与封闭 5 项 PEP 517 后端），双镜像接入 Trivy CycloneDX SBOM（按生态参数化）与扫描门禁，更新 `.github/workflows/ci.yml` 预拉取列表。
  2. 实现 C/C++ 自动构建探测（CMake → Autotools → Make）与 Python PEP 658/691 三步离线物化协议（零宿主 `setup.py` 执行、前置拦截不支持的 Python 构建后端返 `UNSUPPORTED_PYTHON_BUILD_BACKEND`），以及两版 `dependency_provenance` 哈希锁可比核对（`dependency_provenance.json` 纳入保留路径）。
  3. 适配 `BuildSpec.kind`（`autotools` 含受控 `bootstrap` + `configure` 后清空 `cc-shim` + `./configure` 校验；`python_wheelhouse` 受控两步构建：镜像系统 Python `pip wheel` + `venv --copies --without-pip` + 系统 `pip --python` 纯 wheel 断网安装并打包确定性 `python-env.tar`，回放两遍校验安全解包至 `/work/venv` 后执行 `/work/venv/bin/python -I -B`）；解除 `sandbox.py` `probe()`/`replay()` 硬编码，在 `sandbox.py`（`build_with_spec`/`replay`）与 `execution.py`（构建/回放/归档/复用路径，解除 `/parser` 硬编码，对 `python` 不注 `ASAN_OPTIONS`）按生态/制品全链路分派 `128/256 MiB` 上限。
- **依赖**。Profile 契约、沙箱适配与 C++ 自动探测依赖 T17b；Python PEP 691 离线依赖物化依赖 T17c。
- **关联需求与用例**。REQ-19、REQ-06、REQ-15；TC-19、TC-06、TC-15。
- **验收**。
  - 未登记或无摘要 Profile 被拒绝；`c_cpp-clang19-v1` 与 B01/B02/B03 零回归。
  - C/C++ 自动探测通过核对面；Python 三步物化与受控两步构建（零 `BackendUnavailable`/零 `No module named pytest`）、不支持后端阻断与 `DEPENDENCY_MISMATCH` 断言全绿。
  - `postgres` + `docker` 双标集成测试实测双镜像去硬编码 `probe()`/`replay()`、`python-env.tar` 内部相对符号链接放行、全链路 `128/256 MiB` 分派与 `memory_mib - scratch_mib >= 512` 隔离基线全绿。
- **明确不做**。不支持 `make check`、整套 `pytest` 或多进程服务回放；不接入其他语言 Profile；不在构建容器开放外网。

## T20 统一测试驱动与发现/草拟冻结

- **目标**。按 [接口 §5 / §7.1–§7.3 / §8.1](interface-contract-delta.md) 落地 D56–D58 与 `targeted_repro` 控制面：
  1. 实现统一 7 键 `DriverSpec` 与 `driver_prepare`（P1→P2→P3，**审前严格零容器执行**，Python AST 白名单区分驱动禁调与载荷传参、C/C++ Tree-sitter 语法与签名初筛；后续派生轮次只读复用），组装冻结完整 `DriverSpec` 与 `OracleSpec` 写入 `Plan v3`（38 键输入/37 键哈希）。
  2. `state.freeze_plan` 单事务遵循 `family → child` 锁序写入 `plans`、首份 `pending` Envelope v3 与 `plans.summary`（含待审展示字段、≤256 KiB `driver_source` [**仅通过 `_family_status()` 对待审首份计划暴露，对 `_job_status_payload()` 与非待审状态隐藏**] 及纳入 `_HIDDEN_PLAN_SUMMARY_KEYS` 的 `driver_draft_audit` 与准备期 v3 多调用 `model_audit` 隐藏键），并打通 `execution.record_blocked`/`archive_blocked` 跨进程 `REVIEW_REJECTED`/`REVIEW_EXPIRED` `child` vs `family` `BLOCKED` 归档分流。
  3. 落地 `ExperimentSpec v3`、`admission-v2`、`python + guided` 阻断、`targeted_repro` 多轮控制面（`round 2..N` 确定性输入派生、`audit_events` JSONB `campaign_job_id=null` 转移决策、`reuse_origin v3` 复用 `INCONCLUSIVE + archived` `round 1` 构建）及 [接口 §7.3](interface-contract-delta.md) `state.py`/`workflow.py`/`execution.py` 关键锚点（含排除人审首轮的 `_is_policy_denied_round`、`workflow.py` 去重 `_POLICY_DENIED_REASONS`、`_family_archive_disposition` 首轮阻断收敛及 `rounds_used >= 1` 无 campaign 查 `no_next_round`；复用路径按生态/制品解耦 `PARSER_OUTPUT`、校验源/复用计划一致性字段、透传两版 `staged_materials` 与 `reused_from.source_plan_digest`，并按生态原样拷贝 `build/{version}/dependency_provenance.json` 绑定 `dependency_provenance_digest`）。
- **依赖**。契约与单测依赖 T17b；**集成验收依赖 `{T17a, T17c, T18, T19}`，显式不依赖 T21 的 `build_diagnose`**。
- **关联需求与用例**。REQ-20、REQ-03、REQ-09、REQ-12、REQ-13；TC-20、TC-03、TC-09、TC-12、TC-13。
- **验收**。
  - P1/P2 优先于 P3 且 P1 不夹带生产修复；**断言审前 `driver_prepare` 零容器启动**；后续派生轮次豁免 `driver/draft_audit.json`；首份信封与计划同事务落库且遵循 `family → child` 锁序。
  - 静态初筛阻断违规返 `DRIVER_INVALID`；未批返 `DRIVER_UNAPPROVED`；`status` 仅经 `_family_status()` 对待审首份计划暴露 `llm_drafted` 源码且隐藏 `driver_draft_audit`/`model_audit`；跨进程 `REVIEW_REJECTED`/`REVIEW_EXPIRED` + `llm_drafted` 的 `child` 与 `family` `BLOCKED` 包均通过离线验包。
  - `postgres` + `docker` 集成测试（不依赖 T21）验证 `targeted_repro` 多轮复用（含 Python `dependency_provenance_digest` 与原样拷贝 `dependency_provenance.json`）、`admission-v2`、无 campaign 转移决策、首轮 `round 1` 落 `BLOCKED` 立即收敛 family 不阻塞 `_ACTIVE_SLOT_SQL` 及双生态六次回放离线验包全绿。
- **明确不做**。不允许审前容器执行或跳过人审执行 `llm_drafted`；不支持 `make check`/整套 `pytest`；不新增 AFL++。

## T21 有界结构化构建诊断修复循环与编排图拓扑契约

- **目标**。按 [接口 §6 / §7.3](interface-contract-delta.md) 与 [README §5](README.md) 落地 D59–D60、D66 与 16 节点/31 边编排图拓扑契约：
  1. 在 `execution.py` 新增真实 `build_diagnose` 与 `infra_retry` 执行路径，扩展 T14 模型出口支持 `build_patch_suggestion`（写入 v3 多调用 `model/audit.json` 并持久化于 `build:diagnose:r<k>` `attempts.result` 与 HMAC journal 供崩溃恢复）。
  2. 复用 T17b `apply_build_patch` 与 `BuildPatch` 静态允许列表校验器，落地容器内双版本 `probed_options` 预探测采集、执行期双版本对称应用与 `FORBIDDEN_BUILD_ENV_KEYS` 增补；保持 `Plan v3`/`plan_digest` 不可变，独立归档 `build/diagnose_patches.json`，确保 v3 `build/{version}/metadata.json.build_recipe_digest` 记录当轮 `effective_build_spec_digest`，复用含补丁源构建原样只读拷贝 `build/diagnose_patches.json`（Python 复用同步拷贝 `dependency_provenance.json` 并绑定 `dependency_provenance_digest`）以支持单包离线验包闭环。
  3. 完成 `execution.py` 轮次 `step_key`（`build:vulnerable:r<k>`/`build:fixed:r<k>`/`build:diagnose:r<k>`）、`_run_step` `infra_error` 状态、`_persist_build`/`_archive_only*` 轮次恢复、跨 generation 最大轮次续跑、60s 诊断短超时、非覆写 `diagnose_r{k}.log` 与 `round`/`campaign` 三终态映射。
  4. 新增 `orchestration.py:build_v3_graph`（16 节点/31 边拓扑契约，保持 `build_v2_graph` 零回归），并新增自动化测试按 [接口 §7.3](interface-contract-delta.md) 冻结的生命周期事件投影规则校验真实 `run_worker` `audit_events`/`attempts` 属于 `build_v3_graph` 合法路径。
- **依赖**。配置诊断单元开发依赖 `{T17b, T19}`；全图拓扑契约与 `run_worker` 联调依赖 **`{T17a, T17c, T18, T19, T20}`**。
- **关联需求与用例**。REQ-21、REQ-09、REQ-15、REQ-14；TC-21、TC-09、TC-15、TC-14。
- **验收**。
  - `build_v3_graph` 16 节点与 `1..31` 边与 [README §5](README.md) 逐条一致，`build_v2_graph` 零回归；真实 `run_worker` 产出的 `audit_events`/`attempts` 按投影规则属于 `build_v3_graph` 合法路径。
  - 合法允许列表 `BuildPatch` 对称修复两版且不改写 `plan_digest`，离线验包重放 `build/diagnose_patches.json`、校验 `metadata.json.build_recipe_digest == effective_build_spec_digest` 及复用场景通过；越界建议一律返 `BUILD_PATCH_REJECTED`。
  - 轮次 `step_key` 不撞 `MAX_ATTEMPTS_PER_STEP=2`，全部终态映射与崩溃恢复准确，同 `(job_id, step_key, attempt_no)` 重入 no-op。
- **明确不做**。不修改目标业务源码；不解除 family child 串行单执行槽位；不把 `build_v3_graph` 强行改写为 `run_worker` 运行时引擎。

## T22 B05 多生态真实 CVE 基准与 Release v2/v3 Smoke

- **目标**。按 [接口 §9](interface-contract-delta.md) 与 [测试计划 §4](test-plan-delta.md) 落地 D62–D63 与 D65 验收：
  1. 建设 6–10 个公开开源 CVE 的 B05 基准（公开选排规则）及离线冻结快照回归 / 授权 lab 在线验收脚本，落实三项硬门槛（100% 离线验包、0% 控制组负例误报、冻结集逐案零退化）与授权 lab 抽样复现率观测基线（60 分钟 SLA）。
  2. 升级 Release Manifest 至 `contract_version = 2`（多工具链 `sbom-<profile_id>.cdx.json`/`trivy-<profile_id>.json`、`verify_sbom_report` 生态参数化、`verify_manifest_evidence` 逐项核验、`ReleaseStore.latest_evidence_bundle` 参数化且 **`release.archived_bundle_preflight` 在有卷与无卷两条分支均透传 `contract_versions` 与 `require_review_bundle`**），新增 `datacon release smoke` 接入 `release.yml`，同步更新 `.github/workflows/ci.yml` 预拉取列表与版本断言，覆盖 B03、v2/v3 family 闭环、`IN (2, 3)` 排空门禁、`≥ v0.2.1` 目标镜像拒 v3 终态行检查与回滚后 v3 离线只读验包演练。
- **依赖**。`T17-pre`、T18、T20、T21。
- **关联需求与用例**。REQ-22、REQ-10、REQ-08、REQ-16；TC-22、TC-10、TC-08、TC-16。
- **验收**。
  - B05 离线冻结快照回归在 CI 全绿，三项硬门槛全部达标；授权 lab 留存抽样观测基线报告。
  - Release Manifest `contract_version = 2` 校验、`latest_evidence_bundle`/`archived_bundle_preflight` 双口径与双分支透传、`datacon release smoke`（含 `≥ v0.2.1` 目标镜像拒 v3 行检查）与排空门禁在 CI 与 `internal-lab` 全绿。
  - `internal-lab` 完成构建、B03 + B05 验收、推广、回滚至 `≥ v0.2.1` 与回滚后 v3 离线只读验包演练记录。
- **明确不做**。不以 B05 替换 B01–B03 或 B04-A/B04-H 发布门禁；不支持回滚至未加固的 `v0.2.0`。

## 后续（不进 v0.3，留待 v0.4 / v0.5）

- **v0.4**：沿 v0.3 插件契约横向扩展 `javascript`（Node.js）/ `go` / `java` / `rust` `ToolchainProfile`；接入 **CodeQL**（跨语言数据流/调用图）与 **AFL++**；接入远端对象存储（S3/MinIO 接口）与跨任务向量检索。
- **v0.5**：基于预留的 `topology`、`artifact_source.kind` 与 `sandbox_backend` 扩展位，落地多容器隔离私网（Web/Daemon 网络服务型 CVE 与 `http_differential`/`oob_canary` Oracle）、**Ghidra** 二进制逆向分析子图，以及一次性 **VM** 执行后端（内核/特权类 CVE）。

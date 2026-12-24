# ADR-011 有界结构化构建诊断修复循环

**Status** Accepted  
**Date** 2026-12-17

## Context

在总架构主流程图中，“构建成功？→ 否 → 构建诊断与有限重试 → 环境构建”是一条显式闭环。**已核实当前代码现状**：`src/datacon/execution.py` 中目前既没有 `infra_retry`，也没有 `build_diagnose` 步骤，构建失败直接抛出 `ExecutionFailed("BUILD_FAILED")`（`run_execution` 与 `_run_campaign`）；`_run_step` 在跨 generation 历史尝试数达到 `MAX_ATTEMPTS_PER_STEP (=2)` 时抛 `ExecutionFailed("RUN_INCOMPLETE")`；`budget_charges` 幂等键为 `UNIQUE(job_id, step_key, attempt_no)`（`migrations/010`）。`build_diagnose` 仅存在于 `src/datacon/orchestration.py` 的内存图中（`build_v2_graph` 开头 `del dsn, case_root`，不 import `state`/`execution`），而 `workflow.py:run_worker` 只编译 v1 的 2 节点图，v2 任务走命令式状态机循环，当前不存在可与图共享的真实节点函数。

面对 CVE-only 入口自动探测生成的 `BuildSpec`，真实开源项目初次构建经常因缺少可选 CMake 开关或宏定义失败；但如果放任自由 shell、依赖黑名单过滤，或把运行期才生成的 `BuildPatch` 反向写进已冻结的 `Plan v3`（破坏 `plan_digest` 不可变性与 `plans(job_id)` 唯一键），又会击穿构建溯源（REQ-15）与 v0.2 不变量 #5。同时，v0.2 不变量 #19 的离线比较面仅覆盖 7 类选项 `{-I,-L,-l,-D,-U,-isystem,-include}`，无法看见被遗漏的编译器/配置开关。因此需要一套**真正封闭允许列表、双版本预探测对称校验、与不可变 `Plan v3` 解耦、兼容 `MAX_ATTEMPTS_PER_STEP = 2`** 的诊断机制。

## Decision

1. **在 `execution.py` 落地有界诊断、轮次 `step_key` 与全路径改造（解决 `_run_step` / `MAX_ATTEMPTS_PER_STEP = 2` 冲突）**。
   - `build_diagnose` 区分 `infra_retry`（每轮每版至多 1 次，不改 `BuildSpec`）与 `config_diagnose`（在 `max_build_diagnose_rounds` 内，默认 2、硬上限 3，应用 `BuildPatch` 后重构）；轮次 `k`（`k=0` 首轮，`k=1..max_build_diagnose_rounds` 重构轮）使用独立 `step_key`：**`build:vulnerable:r<k>`、`build:fixed:r<k>`、`build:diagnose:r<k>`**。
   - `_run_step` 对瞬时构建失败（`status ∈ {"infra_error", "timeout", "resource_limited"}`）记录 `attempts.status = "infra_error"`（**不得记 `"completed"`**），使 `infra_retry` 合法进入同一 `step_key` 的 `attempt_no = 2` 而避开 `RUN_INCOMPLETE`；`_persist_build`/`_archive_only`/`_archive_only_campaign` 解除 `f"build:{version}"` 硬编码，按 `build:<ver>:r<k>` 持久化并按最终成功轮次恢复，且 `input_digest` 绑定当轮 `effective_build_spec_digest`；跨 generation 重启进入构建循环前先扫描已完成 `build:diagnose:r<k>` 直接从最大有效轮次续跑；`_default_step_timeout_seconds` 将 `build:diagnose:r<k>` 拆出独立短超时（60s，不复用 300s `BUILD_TIMEOUT`）；`build:diagnose:r<k>` 将 `BuildPatch` 与 `model_audit` 调用持久化于 `attempts.result` 与 HMAC journal 供崩溃恢复重建。
   - 多轮诊断失败日志按 `build/{version}/diagnose_r{k}.log` 隔离落盘防覆盖，每条 `BuildPatch` 内嵌 `failed_build_log_digest` 与脱敏 `failed_build_log_excerpt`，严禁 `evidence_refs` 以 `log/build:vulnerable#L...` 指向被覆盖后的最终 `build.log`。
2. **`BuildPatch` 加固封闭允许列表（详情见 [接口 §6](../interface-contract-delta.md) 与 [安全 §5](../security-design-delta.md)）**。
   - **`c_cpp` 配置参数（结构化字段）**：`add_configure_arg`/`remove_configure_arg` 采用结构化 `{"op", "option", "value"}`（CMake 渲染 `-D<option>=<value>`，Autotools 覆盖 `--enable-*`/`--disable-*`/`--with-*`/`--without-*`，`make` 禁用配置操作且 `probed_options=null`）；选项须同时落入两版预探测交集 `probed_options`（CMake 优先缓存 `-LH` 回退静态解析 `CMakeLists.txt`，Autotools 在 `bootstrap` 后解析 `./configure --help`，排除 `CMAKE_*`/`FETCHCONTENT_*` 及 `SANITIZ`/`ASAN`/`UBSAN`/`FUZZ`/`DEBUG`/`ASSERT`），值域首字符禁止 `-`/`.` 且禁 `..`；`build/diagnose_patches.json` 同时归档 `probed_options` 数组与 `probed_options_digest` 实现真离线复核。
   - **`c_cpp` 编译标志、目标与环境**：`add_env_flag`（`CFLAGS`/`CXXFLAGS`/`CPPFLAGS`）仅允许 `-D<ident>[=<int>]`（禁 `-D<ident>=<ident>` 符号劫持，禁 `_`/`__` 前缀、`NDEBUG`、`_FORTIFY_SOURCE`）、`-U<ident>`（禁 `_`/`__` 保留宏及 `Plan.compile_flags` 已声明宏）、`-Wno-<warn>`/`-Wno-error=<warn>`（显式排除 `warning-name == "error"`，**严禁注入 `-Werror`**，兼容 Clang 19），且仅更新 `effective_build_spec["env"][name]`、**不改写 `declared_compile_flags`**（避免跨 C/C++ 编译单元触发 `verify_build_provenance` 的 `declared ⊆ effective` 误报，由 `effective_build_spec["env"]` 进入 `build_inputs_digest` 与两版共同编译单元有序参数相等双重闭合）；`select_build_target` 限 `^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$` 且禁 `..`（封堵 `"-i"`/`"-n"`/`"-t"`）；`FORBIDDEN_BUILD_ENV_KEYS` 增补 `UBSAN_OPTIONS`/`PYTHON*`/`PIP_*`。
   - **`python` 修订**：移除与 `--no-deps` 矛盾的 `select_optional_extra`，仅保留封闭 5 项 `set_env_flag` 白名单（禁 `PYTHON*`/`PIP_*`/`LD_*`/`PATH`/`HOME`/`TMPDIR`）。
   - **显式修订 v0.2 不变量 #5（[README §7](../README.md)）**：驱动先冻后审；模型来源与规则来源 `BuildPatch` 走同一允许列表、不二次人审，在非复用源构建的 `report.build_diagnose` 区分计数（复用轮中 `effective_build_spec_digest` 取重放/透传摘要，而 `rounds_used`/`applied_patches_count`/`rule_patches_count`/`model_patches_count` 固定记 `0`）。
3. **确定性重放算子、不可变 `Plan v3` 解耦与单包复用闭环**。
   - 在 [接口 §6](../interface-contract-delta.md) 冻结 5 类操作的无状态纯函数重放算子 `apply_build_patch(build_spec, op) -> BuildSpec` 与 `BuildPatch` 静态允许列表校验器（**T17b 先置落地于纯契约底座，T21 接入执行期诊断循环、双版本 `probed_options` 预探测采集与对称应用**）。`Plan v3` / `plan_digest` 审批后终身不可变；运行期 `BuildPatch` 链独立落盘至 `build/diagnose_patches.json`；`build/{version}/metadata.json.build_recipe_digest` 在 v3 记录当轮实际构建的 `effective_build_spec_digest`（离线验包校验其等于重放结果且两版相等，不与不可变的 `plan.build_recipe_digest` 强比）。复用轮按 [接口 §6/§7.3/§8.1](../interface-contract-delta.md) 透传 `reuse_origin.source_plan_digest`、两版 `staged_materials` 与 `reused_from.source_plan_digest`（Python 复用轮绑定并校验 `dependency_provenance_digest` 与原样拷贝的 `build/{version}/dependency_provenance.json`），源构建含补丁时原样只读拷贝 `build/diagnose_patches.json`（`BuildPatch.model_audit_digest` 按非复用/复用分派校验），实现单轮包离线闭环重算 `build_ref.build_inputs_digest`。
4. **终态映射（区分 `round` 与 `campaign`）与双轨拓扑契约**。
   - 与 `execution._finish_failed` / `_finish_campaign_failed` 对齐：轮次耗尽 → `FAILED/BUILD_FAILED`；构建期预算不足 → `FAILED/BUDGET_EXHAUSTED`（回放期后耗尽仍为 `INCONCLUSIVE/BUDGET_EXHAUSTED`）；单步尝试耗尽 `MAX_ATTEMPTS_PER_STEP=2` → **`round` 为 `INCONCLUSIVE/RUN_INCOMPLETE`，`campaign` 为 `FAILED/RUN_INCOMPLETE`**（无 campaign bundle）。
   - 明确 **`workflow.py:run_worker`（命令式状态机）是唯一执行真相源**，**`orchestration.py:build_v3_graph` 是拓扑契约**（冻结 16 节点/31 边，不破坏冻结的 `build_v2_graph`）；T21 按 [接口 §7.3](../interface-contract-delta.md) 冻结的生命周期事件投影规则，从真实 `run_worker` 产出的 `audit_events`/`attempts` 序列反推边序列并断言属于 `build_v3_graph` 合法路径（不要求为纯内存内部步骤造假事件）。

## Alternatives considered

- **继续使用固定冒号 `step_key`（`build:vulnerable`）加单调递增 `attempt_no`**。会在第 2 轮重试时直接撞击 `_run_step` 的 `MAX_ATTEMPTS_PER_STEP = 2` 抛 `RUN_INCOMPLETE`；改为按轮独立 `build:<ver>:r<k>` 彻底消除冲突。
- **使用“仅禁 shell 元字符 + 局部排除列表”过滤 `BuildPatch`**。排除法容易漏掉 `-fsanitize-ignorelist`、`-mllvm`、`-fno-builtin*` 或未知 Autotools 选项；改为项目预探测选项集交集 + 三类 `add_env_flag` 封闭允许列表才能在 v0.2 不变量 #19 比较面之外提供可靠保证。
- **把 `build_patch_chain` 写进 `Plan v3`**。会破坏审批后 `plan_digest` 不可变性，并与 `plans(job_id)` 唯一键及 `review.plan_digest` 冲突；独立归档 `build_diagnose_patches` 既保计划不可变又留存可重放溯源链。
- **在 T21 强行重构 `run_worker` 与图节点合一**。当前 `run_worker` 与内存图并无共享节点基础，强行重构风险过高；采用“命令式执行真相源 + 图拓扑契约 + `audit_events` 路径校验”最稳健。
- **仅对失败单版应用 `BuildPatch`**。会破坏双版本可比性，必须双版本预探测交集与对称应用。

## Consequences

- `execution.py` 真正落地有界 `infra_retry` 与 `config_diagnose`，且 `Plan v3`/`plan_digest` 保持审批后终身不可变。
- 两版预探测选项集交集 + 三类 `add_env_flag` 封闭允许列表补齐了 v0.2 不变量 #19 的 7 类比较面盲区，Autotools 未知选项不再被静默放行。
- 轮次独立 `step_key`（`build:vulnerable:r<k>`/`build:fixed:r<k>`/`build:diagnose:r<k>`）完全兼容 `MAX_ATTEMPTS_PER_STEP = 2` 与 `budget_charges` 幂等键，三种终态与 `execution._finish_failed` 严格一致。
- `report.build_diagnose` 在非复用源构建区分 `rule_patches_count` 与 `model_patches_count`，模型与规则补丁共享同一允许列表且全部受 `build_diagnose_patches` 审计；在复用轮（`reuse_origin != null`）中计数固定记 `0`、`effective_build_spec_digest` 取重放/透传摘要，且离线验包对随包只读拷贝的 `BuildPatch.model_audit_digest` 仅校验格式与来源一致性（不要求命中复用轮自身 `model/audit.json`）。
- 独立角色 `build_diagnose_patches`（`build/diagnose_patches.json`）完整记录每步 `BuildPatch` 与 `probed_options_digest`；复用轮经 `reuse_origin.source_plan_digest`、`build/{version}/metadata.json` 原样透传的 `staged_materials` / `reused_from.source_plan_digest` 以及（含补丁时）原样只读拷贝的 `build/diagnose_patches.json` 闭环锚定单包 `build_inputs_digest`，离线验包器调用 T17b `apply_build_patch` 确定性重放校验两版核对面且 `add_env_flag` 不与 `declared_compile_flags` 冲突。
- `run_worker` 与 `build_v3_graph` 职责清晰，通过 `audit_events` 反推边序列校验消除图契约与真实执行器的漂移，且冻结 `build_v2_graph` 14 节点/26 边零回归。

## 对应 REQ

- [REQ-21 有界结构化构建诊断修复循环](../srs-delta.md)
- 修改后的 [REQ-15 构建溯源与可比性](../srs-delta.md)
- 修改后的 [REQ-09 模型边界与审计](../srs-delta.md)
- [REQ-14 family 预算账本](../../v0.2/srs-delta.md)

## 测试坐标

- 允许列表与预探测交集：`tests/contract/test_build_diagnose.py::test_build_patch_allowlist_and_preprobed_options_intersection`
- 双版本对称与离线重放：`tests/contract/test_build_diagnose.py::test_build_patch_applies_symmetrically_to_both_versions`
- 拓扑契约与轮次上限：`tests/unit/test_orchestration_graph.py::test_build_v3_graph_topology_and_run_worker_audit_conformance`
- 轮次 `step_key`、三终态与审计路径：`tests/integration/test_runtime_budget.py::test_build_diagnose_step_keys_terminals_and_audit_path`
- 幂等重入：`tests/unit/test_orchestration_graph.py::test_build_diagnose_reentry_with_same_attempt_is_noop`
- 用例映射：[TC-21](../test-plan-delta.md)、[TC-15](../test-plan-delta.md)、[TC-14](../test-plan-delta.md)

以上坐标为 T21 计划测试，T16 不创建代码。实现须先看到对应断言失败，再补最小行为。

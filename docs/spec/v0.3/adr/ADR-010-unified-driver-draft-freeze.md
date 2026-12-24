# ADR-010 统一测试驱动（DriverSpec）与“发现优先 + 草拟冻结”

**Status** Accepted  
**Date** 2026-12-17

## Context

v0.2 的不变量 #5 规定“fuzz harness 与 build recipe 同级冻结；模型合成后不得直接执行”。这条规则有效阻止了未经审核的生成代码进入执行沙箱，但在 CVE-only 场景下，仓库里往往没有预登记的 `harness.c`；同时，Python 等托管语言的 CVE 并不适合套用 C 语言 libFuzzer 入口，而是更自然地通过最小复现脚本或单元测试触发。

另一方面，真实开源项目的修复提交（`fixed_commit`）中，维护者经常同时提交了精准复现该 CVE 的回归测试 diff；或者项目本身已接入 OSS-Fuzz / 仓库单元测试。同时，在人工 `review` 前任何对未批代码的容器执行（哪怕断网 dry-run）都会与 v0.2 不变量 #5 以及“审批前尚未初始化 `budget_ledger`”的计费语义发生冲突。如何在**最大化自动化发现**与**坚守审前零容器执行及人工审批底线**之间取得平衡，是打通“输入 CVE 编号 → 自动复现”的关键。

## Decision

1. **统一 `DriverSpec` 契约、冻结入 Plan v3、单入口边界与多轮复用**。
   - 将 v0.2 的 C harness 泛化为 7 键 `DriverSpec`（`driver_kind`、`execution_mode`、`topology="single_container"`、`origin`、`entrypoint`、`files`、`seed_inputs`），**正文完整冻结纳入 `Plan v3.driver_spec`**（`plan.driver_digest == digest_json(plan.driver_spec)`，不新增证据角色与 DB 列）。v0.3 `replay()` 仅支持单二进制 + stdin、`python_script` 与单个 `python_pytest` 测试节点，不支持 `make check` 或整套 pytest；`ecosystem == "python"` 提交 `exploration.mode == "guided"` 时 fail-closed 阻断为 `BLOCKED/POLICY_DENIED`（`GUIDED_UNSUPPORTED_FOR_ECOSYSTEM`）。
   - `driver_prepare` 仅在 family 首份 child 执行发现/草拟并按 [接口 §3.1](../interface-contract-delta.md) 确定性组装冻结 `DriverSpec` 与完整 `OracleSpec`（无法派生即阻断 `MATERIAL_MISSING` / `ORACLE_PARAMS_UNRESOLVABLE`）；后续派生轮次仅做只读复用核对（绑定链尾信封的 `driver_digest` 与 `oracle_spec_digest`，绝不重新草拟）。
2. **首份信封自动提议时序、跨进程阻断载体、`ExperimentSpec v3` 与 `targeted_repro` 控制面**。
   - 首份 child（`targeted_repro`/`fixed` 为 `round 1`，`guided` 为 `campaign`）完成 `driver_prepare` 后，worker 调用 `state.freeze_plan` 在单事务中遵循 `jobs(family) → jobs(child)` 锁序写入 `plans`、切换 `AWAITING_REVIEW` 并插入首份 `pending` `family_envelopes`（`cve_auto` 以控制面内置冻结常量为基线）；写入 `plans.summary` 时除待审展示字段与 ≤256 KiB `driver_source`（**仅对待审首份计划通过 `_family_status()` 暴露，对 `_job_status_payload()` 与非待审状态隐藏**）外，**同步写入隐藏键 `driver_draft_audit` 与准备期 v3 多调用 `model_audit`**（纳入 `state._HIDDEN_PLAN_SUMMARY_KEYS` 对 `status()` 隐藏），打通跨进程 `REVIEW_REJECTED`/`REVIEW_EXPIRED` `child` 级 `BLOCKED` 包归档（`family` 级 `BLOCKED` 包无 `plan.json`、不携带 child 专属审计文件，详见 [接口 §7.2/§7.3/§8.1](../interface-contract-delta.md)）。
   - `Envelope v3`、`ExperimentSpec v3`、`admission-v2` 离线可重算谓词、`reuse_origin v3`（允许 `targeted_repro` `round >= 2` 复用 `INCONCLUSIVE + archived` 的 `round 1` 构建，Python 复用轮绑定 `dependency_provenance_digest`）、`round 2..N` 确定性输入派生、`audit_events` JSONB `campaign_job_id=null` 转移决策及 `state.py`/`workflow.py`/`execution.py` 关键控制面锚点（含排除人审首轮的 `_is_policy_denied_round`、`workflow.py` 去重 `_POLICY_DENIED_REASONS` 与 `_family_archive_disposition` `targeted_repro` 首轮阻断收敛及 `rounds_used >= 1` 无 campaign 查 `no_next_round`）统一冻结于 [接口 §7.1–§7.3](../interface-contract-delta.md)。
3. **`driver_prepare` 三层发现优先级与审前零容器静态门禁**：
   - **P1（修复提交回归测试提取）**：解析 `fixed_commit` diff，提取独立测试文件变更并在只读源码快照上静态校验其可干净应用至 `vulnerable_commit`（不携带业务修复代码）。
   - **P2（仓库既有测试 / OSS-Fuzz 入口复用）**：扫描仓库 `tests/`、`fuzz/` 等白名单模式，匹配调用了补丁修改函数的既有目标。
   - **P3（受控模型草拟 + 纯静态初筛门禁）**：仅当 P1/P2 均无可用入口时，经 T14 扩展后的受控模型出口（`driver_draft`，落盘至 v3 多调用 `model/audit.json` 并由 `driver_draft_audit.model_audit_digest` 绑定 `calls[].record_digest`）基于脱敏后的补丁 diff 与符号上下文草拟最小驱动与种子。
   - **人工 `review` 前严格零容器执行**（彻底取消审前容器编译与 dry-run）：Python 仅做 `ast.parse` + AST 白名单子集静态检查（明确区分“驱动源码自身禁止调用 `subprocess`/越权文件 API/直接打开 `/canary/`”与“驱动允许将恶意输入载荷传给被测 API”）；C/C++ 仅做 Tree-sitter（`tree-sitter-c` + `tree-sitter-cpp`）语法与入口签名静态检查；均定位为低成本初筛，**人工审批冻结的驱动源码才是最终安全防线**；真实编译与运行校验统一放在人批后的 `build` 阶段（受 `budget_ledger` 原子计费约束）。
4. **“草拟冻结 → 单次人审”不变量**。
   - 无论 P1/P2 提取还是 P3 `llm_drafted`，驱动完整字节与 `driver_digest` 均须冻结进 Envelope v3 与首份 Plan v3；**任何驱动在操作者经 `datacon review` 显式批准前都不得启动任何构建、campaign 或 verify 容器**。
   - 当 `origin == "llm_drafted"` 时，`datacon status` 待审视图强制经 `_family_status()` 输出 `risk_banner="LLM_DRAFTED_DRIVER"` 与完整驱动源码供审核人核验；离线 `verify_bundle` v3 以冻结在 `plan.json` 内的 `plan.driver_spec.origin == "llm_drafted" and plan.parent_approval_digest is None` 为判定 `driver/draft_audit.json` 条件必需的唯一权威来源（仅首份 P3 草拟 child、含 `driver_prepare`/`REVIEW_REJECTED`/`REVIEW_EXPIRED` `child` 级阻断包携带并绑定本包 `model/audit.json.calls[]`，后续派生轮次豁免）。未获人批或摘要漂移一律返回 `DRIVER_UNAPPROVED` / `HARNESS_REJECTED`。

## Alternatives considered

- **在 `driver_prepare` 审前启动 `--network none` 试检容器执行编译或 dry-run**。直接违背 v0.2 不变量 #5（未人批的模型生成代码不得进入容器执行），且审前尚未初始化 `budget_ledger` 导致预算归属不清；改为审前纯静态初筛 + 审后 `build`/`build_diagnose` 校验彻底消除冲突。
- **允许模型草拟驱动后直接由 policy 自动执行，免去人审**。打破 v0.1/v0.2 人工审核安全底线，不可接受。
- **将 v0.3 `targeted_repro` 收窄为 `max_rounds = 1`**。会迫使所有非 fuzz 场景无法在首轮 `INCONCLUSIVE` 后按信封变异上限做参数迭代；补全 `targeted_repro` 多轮控制面契约即可统一复用既有 admission 与预算机制。
- **把静态扫描宣传为完备安全沙箱**。静态规则易被动态语言绕过，必须明确定位为“低成本初筛 + 人工审批完整源码作为最终防线 + 审后强隔离容器”。
- **允许 `targeted_repro` 跳过正常对照（normal）只跑 candidate**。会丢失对构建健康度与基线功能的校验，容易把环境崩溃误判为漏洞触发。

## Consequences

- 严格维护 v0.2 不变量 #5：人工 `review` 前零容器执行，所有容器耗时均在人批后由 `budget_ledger` 统一原子记账。
- P1 修复提交测试提取在公开开源 CVE 中命中率高、噪音低，且不需要依赖外部 LLM 即可离线/低成本运行。
- `targeted_repro` 具备完整的首轮人批、`reuse_origin v3` 复用 `round 1` 构建、`admission-v2` 离线准入与 `audit_events` JSONB `campaign_job_id=null` 转移决策闭环，无需强制运行 libFuzzer。
- 后续派生轮次的 `driver_prepare` 只做只读摘要复核，彻底杜绝轮次间驱动漂移或暗中重新草拟。
- 因 `BuildPatch` 严禁修改驱动源码，若首份 child（`round 1` 或 `campaign`）因草拟驱动自身在人批后的 `build` 阶段出现语义或编译错误而以 `FAILED/BUILD_FAILED` 收敛，**当前 family 同步以 `FAILED/BUILD_FAILED` 可审计终结**；修复或替换驱动须**重新提交新任务/新 family**（或在 `registered_case` 登记修复后的驱动后重新提交），不再对已终结为 `FAILED` 的 family 调用 `propose-envelope` 重审（与 ADR-011 及 [接口 §7.3](../interface-contract-delta.md) 完全一致）。
- 静态策略版本（`static_policy_version`）随 `driver_draft_audit` 冻结入包，便于审计追溯草拟驱动通过了哪一版初筛规则。
- 人工拒绝草拟驱动后，family 与首份 child 按既有一致锁序收敛为 `BLOCKED(REVIEW_REJECTED)`，零容器启动。
- 默认离线配置下若 P1/P2 均无可用入口，系统明确以 `MATERIAL_MISSING`（`detail.sub_reason=NO_DRIVER_AVAILABLE`）阻断。

## 对应 REQ

- [REQ-20 统一测试驱动与发现/草拟冻结](../srs-delta.md)
- 修改后的 [REQ-03 可审核的分析与计划](../srs-delta.md)
- 修改后的 [REQ-12 探索信封与自动准入](../srs-delta.md)
- 修改后的 [REQ-13 假设到实验](../srs-delta.md)
- 修改后的 [REQ-09 模型边界与审计](../srs-delta.md)

## 测试坐标

- 补丁测试提取：`tests/contract/test_driver_prepare.py::test_fix_commit_test_diff_extracted_without_production_patch`
- 优先级与审前零容器：`tests/contract/test_driver_prepare.py::test_driver_prepare_prefers_repo_tests_over_llm_draft`
- 草拟静态初筛拦截：`tests/contract/test_driver_prepare.py::test_llm_draft_static_gate_rejects_disallowed_constructs`
- 人审强门禁与 `admission-v2`：`tests/contract/test_driver_prepare.py::test_unapproved_drafted_driver_blocked_with_driver_unapproved`
- 待审风险标注：`tests/contract/test_cli_status.py::test_pending_plan_highlights_llm_drafted_driver_and_source`
- `targeted_repro` 多轮闭环：`tests/integration/test_targeted_repro.py::test_targeted_repro_runs_six_replays_without_campaign`
- 用例映射：[TC-20](../test-plan-delta.md)、[TC-03](../test-plan-delta.md)、[TC-12](../test-plan-delta.md)、[TC-13](../test-plan-delta.md)、[TC-09](../test-plan-delta.md)

以上坐标为 T20 计划测试，T16 不创建代码。实现须先看到对应断言失败，再补最小行为。

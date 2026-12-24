# ADR-008 可插拔差分判定器（OracleSpec）

**Status** Accepted  
**Date** 2026-12-17

## Context

v0.1 与 v0.2 的确定性判定器将“漏洞触发”硬编码为 ASan 精确五元组签名匹配（`error`/`function`/`source`/`operation`/`access_size` 严格一致）。这套机制在预登记的 C/C++ 内存安全案例上非常稳健，但在迈向“输入各类公开 CVE 自动化复现”时面临两道结构性瓶颈：

第一，对于只输入 CVE 编号的真实 C/C++ 漏洞，分析阶段虽能从修复补丁知道修改的文件与函数，却很难预先准确猜出 ASan 报告的 `access_size` 甚至 `operation`；如果强行要求手填五元组，CVE-only 入口便无法自动收敛。

第二，Python、JavaScript、Go、Java 等生态的大多数公开 CVE（路径穿越、任意文件读取、未捕获异常/Panic、逻辑越权等）根本不会产生 ASan 日志。同时，已核实 `src/datacon/tools/sandbox.py` 中保活协议（`/work/done` + `/work/release`）仅用于 `build()`/`fuzz()`（`_start_and_wait(..., artifact=True)`），而 `replay()` 使用 `artifact=False`（目标为 PID 1、退出码来自 `docker wait`），`_copy_work_path` 仅允许 `/work/*` 且分两次独立读取，`_scratch_sizes` 无 canary 扣减且 tmpfs 计入 2048 MiB 容器内存 cgroup。若强行在 v0.3 引入复杂写/执行哨兵保活协议，将大幅抬高沙箱复杂度与自证风险。

## Decision

1. **统一 `OracleSpec` 契约、冻结入 Plan v3、确定性派生规则与封闭 `REPRODUCED` 原因码**。引入结构化 `OracleSpec`（`kind`、`match_mode`、`target_anchors`、`params`、`oracle_rules_version`），由 `driver_prepare` 按 [接口 §3.1](../interface-contract-delta.md) 确定性派生规则组装并**将完整 `OracleSpec` 正文直接冻结纳入 `Plan v3.oracle_spec`**（不新增证据角色、不新增 DB 列；无法派生时阻断为 `BLOCKED/MATERIAL_MISSING` + `ORACLE_PARAMS_UNRESOLVABLE`），强制 `plan.oracle_spec_digest == digest_json(plan.oracle_spec)` 且同步绑定 Envelope v3 与 Evidence v3。在 `verdict.py` 的 `V3_VERDICT_REASONS` 中封闭新增 3 个 `REPRODUCED` 原因码：`SANITIZER_PATCH_ANCHORED_MATCHED`、`EXCEPTION_DIFFERENTIAL_MATCHED`、`SECURITY_CANARY_TRIGGERED`（保留 `ASAN_SIGNATURE_MATCHED` 供 `exact` 模式使用）。
2. **坚持双版本六回放与确定性边界**。所有 Oracle 均运行在既有六次回放框架上（每版 normal×1、candidate×2），遵循 v0.1/v0.2 判定优先级；模型假设与自由文本永不直接决定 `verdict`。对于 v3 的 `cve_auto` 模式（涵盖 `cve_auto + fixed` 与 `cve_auto + targeted_repro`），`normal` 对照与 `candidate_clean` 均不强制字节级 `expected_stdout` 匹配（仅 `registered_case` 保留）。
3. **v0.3 实装三类 Oracle（`security_canary` 仅实装只读 `file_read_token`）**：
   - **`sanitizer_crash`**：服务 `c_cpp` 生态，支持 ASan 与 UBSan（启用 UBSan 时固定注入 `UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1:exitcode=86`，与 ASan 退出码对齐防误判 `OTHER_CRASH`）。`match_mode="exact"` 兼容 v0.2 五元组；`match_mode="patch_anchored"` 在计划冻结前将静态调用邻域展开写入 `target_anchors`，离线验包器仅按已冻结 `target_anchors` 校验。
   - **`exception_differential`**：服务 `python` 生态。缺陷版抛出允许集合中的未捕获异常且回溯命中补丁锚点，修复版正常返回（`clean_exit`，退出码 `0`）或抛出互斥的受控校验异常（`guarded_exception`，允许修复版非零退出码并匹配 `fixed_allowed_exceptions`，与 `NOT_REPRODUCED` 干净退出码 `0` 解耦，不误判 `OTHER_CRASH`）；禁止宽泛根异常 `Exception`/`BaseException`，支持可选 `message_pattern`。
   - **`security_canary`（仅实装只读 `file_read_token`）**：v0.3 **仅实装 `file_read_token`**，服务路径穿越、任意文件读取等敏感文件泄露类漏洞；`file_write_sentinel` 与 `command_exec_sentinel` 移入**预留、fail-closed 枚举**（收到即返 `UNSUPPORTED_ORACLE` / `RESERVED_CANARY_KIND`），推迟至后续版本。
     - **只读挂载、零保活采集与三段判定优先级**：每次回放独立生成 `secrets.token_hex(32)` 随机令牌防猜测，配合人审冻结驱动 + 静态禁令防驱动按版本作弊（详见 [安全设计 §4](../security-design-delta.md)）；令牌只读挂载于 `/canary/<canary_mount_path>`，宿主沿用既有 `replay()`（`artifact=False`、目标 PID 1、`docker wait` 退出码、`docker start --attach` 实时流）检查 stdout/stderr 输出面，无需容器保活协议或 `/canary-out` tmpfs；`normal` 守 `expected_exit.normal`，`candidate` 严格按 [接口 §3](../interface-contract-delta.md) 写死的三段优先级判定（① 信号终止 `exit_code < 0`/`>= 128` 或 Sanitizer 诊断 → `other`[`INCONCLUSIVE/OTHER_CRASH`]；② 否则命中当次随机令牌 → `triggered`；③ 否则未命中且退出码 `0..127` → `clean`）。
4. **预留未来 Oracle 与哨兵枚举**。契约保留 `http_differential`、`oob_canary`、`resource_exhaustion` 及 `file_write_sentinel`、`command_exec_sentinel` 作为预留值；v0.3 收到均 fail-closed 返回 `UNSUPPORTED_ORACLE`。
5. **判定轨迹（`oracle_trace`）的归档理由与离线校验边界**。
   - 每次回放的 `canary_token` 为一次性随机值，仅存于短命 `--network none` 容器内、销毁后失效且无外部凭证价值；容器销毁后将 `canary_token`、`canary_token_digest` 与 6 次观测摘要归档至 `verify/oracle_trace.json`。
   - **离线 `verify_bundle` v3 基于冻结在 `plan.json` 内的 `plan.oracle_spec`（含冻结展开的 `target_anchors` 与封闭 `params`）、`verify/oracle_trace.json` 与 6 次回放日志独立重算全部三类 Oracle 判定规则与内部一致性**（令牌摘要、输出面匹配、锚点与判定优先级），不能证明容器内真实发生了触发；触发事实依赖宿主实时流采集与人工审批冻结的驱动源码。

## Alternatives considered

- **让 LLM 阅读双版本运行日志后直接输出 `REPRODUCED`**。破坏 DataCon“确定性判定、模型不改结论”底线，极易产生幻觉误报。
- **在 v0.3 同步实装写与执行哨兵（`file_write_sentinel` 与 `command_exec_sentinel`）**。需新建 `replay()` 保活协议（处理 PID 1 语义、孤儿进程与超时）、改写 `_scratch_sizes()` 扣减并承受 tmpfs 占用 2048 MiB 内存 cgroup、且 `command_exec_sentinel` 令牌对同 UID 进程可读存在自证风险；推迟写/执行哨兵、v0.3 仅实装只读 `file_read_token` 最干净稳健。
- **在离线验包时临时解析源码树计算 `patch_anchored` 调用邻域**。引入离线解析环境依赖与漂移风险；在计划冻结前展开并固化至 `target_anchors` 保证离线确定。
- **在 v0.3 同步实现 ReDoS 与 HTTP 服务差分 Oracle**。涉及时间基准抖动与多容器网络拓扑，推迟到后续版本更可控。

## Consequences

- 系统以确定性、低误报方式覆盖内存崩溃、未捕获异常与路径穿越/任意文件读取类非崩溃 CVE，且每种判定都有独立的封闭 `REPRODUCED` 原因码。
- `security_canary`（仅实装只读 `file_read_token`）完全沿用 `sandbox.py` 既有 `replay()`（`artifact=False`、零可写 bind mount、零 tmpfs 改造），不引入额外容器保活复杂度；写/执行哨兵与三类预留 Oracle 均在校验入口 fail-closed。
- `OracleSpec` 全部参数在 `driver_prepare` 按 [接口 §3.1](../interface-contract-delta.md) 确定性派生，不可派生时显式阻断 `ORACLE_PARAMS_UNRESOLVABLE`，避免静默猜测。
- 明确了 `verify/oracle_trace.json` 的离线校验边界（校验归档内部一致性，触发事实依赖宿主采集与人审冻结驱动），并说明一次性 `canary_token` 明文归档的边界与失效条件。
- `patch_anchored` 静态邻域在冻结前展开至 `target_anchors`，离线验包器无需 Tree-sitter 即可复核。
- `oracle_rules_version` 成为 plan 与 evidence 的受控版本字段；规则升级须保留旧版本只读校验逻辑，确保历史证据包离线可复核。
- 六次回放中任意一次出现基础设施捕获异常或日志截断，一律降级为 `INCONCLUSIVE` 或 `FAILED`，绝不误判 `REPRODUCED`。
- `exception_differential` 禁止 `Exception`/`BaseException` 并强制两版异常集合互斥，避免语法或导入错误造成假阳性。

## 对应 REQ

- [REQ-18 可插拔差分判定器](../srs-delta.md)
- 修改后的 [REQ-07 证据驱动的结论](../srs-delta.md)
- 修改后的 [REQ-12 探索信封与自动准入](../srs-delta.md)

## 测试坐标

- 补丁锚点 ASan/UBSan：`tests/contract/test_oracle.py::test_sanitizer_patch_anchored_matches_stack_within_depth`
- 精确模式回归：`tests/contract/test_oracle.py::test_sanitizer_exact_mode_preserves_v2_five_tuple_strictness`
- 异常差分与根异常禁令：`tests/contract/test_oracle.py::test_exception_differential_distinguishes_vuln_crash_from_fixed_guard`
- 只读 Canary 与预留哨兵：`tests/contract/test_oracle.py::test_security_canary_file_read_token_and_reserved_sentinels`
- 确定性派生与不可派生阻断：`tests/contract/test_oracle.py::test_oracle_spec_deterministic_derivation_and_unresolvable_block`
- 预留枚举阻断：`tests/contract/test_oracle.py::test_reserved_oracle_kinds_fail_closed`
- 离线内部一致性校验：`tests/contract/test_evidence_v3.py::test_oracle_trace_verifies_internal_consistency_offline`
- 用例映射：[TC-18](../test-plan-delta.md)、[TC-07](../test-plan-delta.md)、[TC-12](../test-plan-delta.md)

以上坐标为 T18 计划测试，T16 不创建代码。实现须先看到对应断言失败，再补最小行为。

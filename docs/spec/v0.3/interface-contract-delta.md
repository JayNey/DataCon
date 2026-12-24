# 接口与数据契约增量（v0.3）

本文件是 [v0.1 接口契约](../interface-contract.md) 与 [v0.2 接口契约增量](../v0.2/interface-contract-delta.md) 的增量。未覆盖的结构继续按前代契约执行。全部 JSON 结构沿用严禁未知字段、重复键、`NaN`/`Infinity`、非法 UTF-8 的 fail-closed 校验，摘要一律对规范化 JSON（按 key 排序、无多余空白、UTF-8）计算 `sha256`。

## 1. Request v3

新增 `contracts.SCHEMA_VERSION_V3 = 3`（保留 `SCHEMA_VERSION = 1` 与 `SCHEMA_VERSION_V2 = 2` 不变）。`Request v3` 顶层封闭字段为 `schema_version`、`cve_id`、`target`、`limits`、`exploration`（可选）。

### 1.1 `target` 双模式完整字段与互斥表

`repo_override`、`advisory_sources`、`commit_override` 与 `ecosystem_hint` 统一归属 `target` 对象。违背模式互斥约束（例如 `cve_auto` 传入 `case_id`，或 `registered_case` 传入 `repo_override`/`commit_override`）在连库前直接返回退出码 `2`（`INVALID_REQUEST`）：

| 字段 | 类型 | `mode="cve_auto"` | `mode="registered_case"` | 校验规则 |
| --- | --- | --- | --- | --- |
| `target.mode` | string | 必填，固定 `"cve_auto"` | 必填，固定 `"registered_case"` | 封闭枚举，其他值拒绝 |
| `target.kind` | string | 必填（`"source"` \| `"binary"`） | 必填（`"source"` \| `"binary"`） | `"binary"` 提交时归档 `BLOCKED/UNSUPPORTED_TARGET` |
| `target.case_id` | string \| null | 禁止（须省略或 `null`） | 必填（已登记案例 ID） | 互斥字段 |
| `target.ecosystem_hint` | string \| null | 可选（`"c_cpp"` \| `"python"` \| `null`） | 禁止（须省略或 `null`） | 仅作消歧提示，不绕过实际仓库核验 |
| `target.repo_override` | string \| null | 可选（可配置 Git 主机白名单 HTTPS URL 或 `null`） | 禁止（须省略或 `null`） | 须通过可配置主机白名单（默认 `github.com`/`gitlab.com`）与同一地址拒绝集校验 |
| `target.advisory_sources` | list[string] \| null | 可选（默认 `["nvd","osv","ghsa"]`） | 禁止（须省略或 `null`） | 元素仅限 `{"nvd","osv","ghsa"}`，非空去重 |
| `target.commit_override` | object \| null | 可选（`{"vulnerable_commit","fixed_commit"}` 或 `null`） | 禁止（须省略或 `null`） | 两字段均为 40/64 位小写十六进制 Git OID 且互异，须在已拉取仓库内存在 |
| `target.goal` | string | 必填 | 必填 | 非空 UTF-8 文本 |

### 1.2 `limits` 与 `exploration` 增量

- **v3 限额下限/默认/上限三表拆分与零 swap 内存约束**：现行 `contracts._limits` 将 `DEFAULT_LIMITS` 同时用作默认值与硬上限（最小值为 `1`），而 `sandbox.py` 固定 `--memory == --memory-swap`（零 swap），且 `/work` 与 `/tmp` tmpfs 计入容器内存 cgroup。为兼容 v1/v2 且防止 tmpfs 耗尽 cgroup 内存触发必然 OOM，T17b 在 v3 校验路径中拆分**下限/默认/上限**三张表并增加联合内存约束（v1/v2 保持原 `DEFAULT_LIMITS` 零回归）：
  - `limits.prepare_seconds`：下限 `1`、默认 `600`、硬上限 `600`（不放宽单任务准备总时限；准备期心跳仅服务于 `lease_seconds < prepare_seconds` 的短租约快速故障切换场景，详见 §7.4）。
  - `limits.execute_seconds`：下限 `1`、默认 `1200`、硬上限 `1200`；`limits.replay_seconds`：下限 `1`、默认 `10`、硬上限 `10`（且 `replay_seconds <= execute_seconds`）；`limits.cpu`：下限 `1`、默认 `2`、硬上限 `2`；`limits.pids`：下限 `1`、默认 `128`、硬上限 `128`。
  - `limits.memory_mib`：下限 `512`、默认 `2048`、v3 硬上限提升至 **`4096`**。
  - `limits.scratch_mib`：下限 **`32`**、v3 默认 **`1024`**、硬上限 **`2048`**（确保 256 MiB 仓库 + 256 MiB 离线 wheelhouse 不撑爆 `/work` tmpfs）；v1/v2 继续保持默认 `512` 与原上限零回归。
  - **零 swap 联合内存约束**：v3 强制 **`memory_mib - scratch_mib >= 512`**（同步写入 `contracts._limits` 与 `sandbox.ResourceLimits.validate()`，不满足时在请求校验即返回退出码 `2`；例如 `scratch_mib=2048` 时 `memory_mib` 须至少 `2560`），防止 tmpfs 占满 `--memory` 触发 OOM。
  - `limits.max_build_diagnose_rounds`：可选非负整数，下限 **`0`**、默认 `2`、硬上限 `3`（超过 `3` 或小于 `0` 返回退出码 `2`）。
- `exploration.mode`：扩展为 `"fixed"` | `"guided"` | `"targeted_repro"`（缺省按 `"fixed"` 处理）。
  - `targeted_repro` 允许 `max_rounds >= 1`（受策略上限约束）、要求 `max_fuzz_seconds == 0`；当 `max_rounds > 1` 时 `allowed_mutation_families` 必须非空，当 `max_rounds == 1` 时允许 `allowed_mutation_families` 为 `[]` 且 `mutation_limits` 允许为 `{"allowed_ops": [], "max_input_bytes": 0}`。
  - **`targeted_repro` 省略子字段默认值**（服务 `datacon submit --cve ... --mode targeted_repro` 快捷入口）：省略 `max_rounds` 默认 `1`；省略 `max_fuzz_seconds` 默认 `0`；省略 `max_total_seconds` 默认 `min(limits.execute_seconds, 900)`；省略 `allowed_mutation_families` 时，若 `max_rounds == 1` 默认 `[]`，若 `max_rounds > 1` 默认 `["boundary_value"]`。
  - **生态与探索模式兼容守卫**：当识别或声明 `ecosystem == "python"` 且提交 `exploration.mode == "guided"`（libFuzzer C/C++ fuzz campaign 路径）时，v0.3 fail-closed 阻断为 `BLOCKED/POLICY_DENIED`（`detail.sub_reason=GUIDED_UNSUPPORTED_FOR_ECOSYSTEM`），不进入 campaign 构建：
    1. **`cve_auto`**：若 `target.ecosystem_hint == "python"` 且 `exploration.mode == "guided"`，在 `prepare`（[README §5](README.md) 边 4）直接阻断；若 `target.ecosystem_hint == null`，则在 `intake` 归一化出 `ecosystem == "python"` 后、拉取 Git 与依赖**之前**即刻走边 7 阻断（不写入 `intake_records`，也不产出 `intake/manifest.json`）；
    2. **`registered_case`**：在 `prepare`（边 4）或 `route`（边 14）阻断。

```json
{
  "schema_version": 3,
  "cve_id": "CVE-2024-00001",
  "target": {
    "mode": "cve_auto",
    "kind": "source",
    "ecosystem_hint": null,
    "repo_override": null,
    "advisory_sources": ["nvd", "osv", "ghsa"],
    "commit_override": null,
    "goal": "自动物化源码与依赖，提取或草拟复现驱动并执行双版本六次回放"
  },
  "limits": {
    "prepare_seconds": 600,
    "execute_seconds": 1200,
    "replay_seconds": 10,
    "cpu": 2,
    "memory_mib": 2048,
    "pids": 128,
    "scratch_mib": 1024,
    "max_build_diagnose_rounds": 2
  },
  "exploration": {
    "mode": "targeted_repro",
    "allowed_mutation_families": ["boundary_value"],
    "max_rounds": 4,
    "max_total_seconds": 900,
    "max_fuzz_seconds": 0
  }
}
```

## 2. IntakeManifest（`intake/manifest.json`）

`intake` 节点输出的不可变上游物化清单，规范化摘要为 `intake_digest`：

| 字段 | 类型 | 约束 |
| --- | --- | --- |
| `schema_version` | int | 固定 `3` |
| `cve_id` | string | 与请求一致 |
| `ecosystem` | string | 归档合法枚举收敛为 `{"c_cpp", "python"}`（公告归一化阶段识别出的 `javascript` / `go` / `java` / `rust` / `other` 在拉取 Git/依赖及落盘 `IntakeManifest` 之前即刻拦截为 `BLOCKED/UNSUPPORTED_ECOSYSTEM`，不写入 `intake_records` 也不产出 `intake/manifest.json`） |
| `cwe_ids` | list[string] | 允许空列表，每项匹配 `^CWE-[0-9]+$` |
| `artifact_source` | object | `{ "kind": "git_commit_pair", "repo_url": "<https>", "bundle_digest": "sha256:...", "vulnerable_commit": "<40-hex>", "fixed_commit": "<40-hex>", "patch_digest": "sha256:..." }`；预留 `kind ∈ {"package_pair","binary_pair"}`（v0.3 fail-closed） |
| `advisory_sources` | list[object] | 每项含 `provider`、`url`、`fetched_at`、`snapshot_digest`、`redirect_chain_digest` |
| `license_record` | object | `{ "spdx_id": "...", "permitted_uses": ["reproduction"], "source_url": "...", "detection_source": "host_api"|"repo_license_file" }` |
| `materialized_at` | string | UTC RFC 3339 固定 6 位小数 |
| `intake_rules_version` | string | 如 `"intake-v1"` |

**`intake-v1` 确定性消歧、许可、来源范围与拉取规则**：
1. **生态与探索模式前置拦截**：公告归一化确定 `ecosystem` 后，若不在 `{c_cpp, python}`，在拉取 Git 仓库与依赖**之前**立即归档 `BLOCKED/UNSUPPORTED_ECOSYSTEM`，**不写入 `intake_records`，也不产出 `intake/manifest.json`**（在 `report.json` 中置 `manifest.ecosystem = null`、`report.intake = null` 并以封闭可空字段 `report.detected_ecosystem` 与 `audit_events.detail.detected_ecosystem` 记录识别出的生态名称）；同理，若 `ecosystem_hint == null` 且归一化出 `ecosystem == "python"` 同时请求 `exploration.mode == "guided"`，在拉取 Git 仓库与依赖**之前**即刻走边 7 阻断为 `BLOCKED/POLICY_DENIED`（`detail.sub_reason=GUIDED_UNSUPPORTED_FOR_ECOSYSTEM`，不写入 `intake_records` 也不产出 `intake/manifest.json`）。
2. **可配置 Git 主机白名单**：允许的 Git 托管主机改为可配置项（默认 `["github.com", "gitlab.com"]`）；运维新增主机后仍强制经同一 `safe_http` 精确域名匹配与 IPv4/IPv6 地址拒绝集校验（禁通配子域、防 DNS 重绑定）。
3. **提交消歧与明确不支持的来源形态**：若显式提供 `target.commit_override`，直接校验其存在于白名单仓库且满足共同祖先要求；否则从多源公告提取修复提交时，同一仓库多分支（主分支 + 维护分支）出现单提交修复时按主分支（default branch）优先，**不误报 `SOURCE_CONFLICT`**（仅当多源指向不同仓库 URL 或同一分支出现互不兼容修复提交时返回 `SOURCE_CONFLICT`）；Merge Commit 固定取第一父提交（`fixed_commit^1`）作为 `vulnerable_commit`。**以下三类来源形态在 v0.3 明确不支持**，识别后直接阻断为 `BLOCKED/INTAKE_FAILED` 并写对应 `detail.sub_reason`：多提交修复（`MULTI_COMMIT_FIX_UNSUPPORTED`）、backport 链（`BACKPORT_CHAIN_UNSUPPORTED`）、monorepo 子目录项目（`MONOREPO_SUBDIR_UNSUPPORTED`）。
4. **许可采集优先级**：托管商 API 返回的 SPDX 标识 → 仓库根目录 `LICENSE`/`COPYING` 确定性匹配 → SPDX 允许白名单校验；缺失或非允许许可返回 `BLOCKED/POLICY_DENIED`。
5. **有界 Git 打包**：经扩展 `safe_http` 的纯 Python Git Smart HTTP v2 客户端按最小可达深度有界拉取（宿主机对 packfile 解压总字节施以硬上限防 zip/delta bomb），离线校验对象完整性后将 `vulnerable_commit`、`fixed_commit` 及其共同祖先完整打包进只读 `source-repo.bundle`（无网络权限的本地 `git` 子进程如需参与打包或 `fsck`，同样强制清理环境并禁用 hooks/fsmonitor/symlinks/submodules）。

## 3. OracleSpec 与判定轨迹（`verify/oracle_trace.json`）

`OracleSpec` 正文完整冻结纳入 `Plan v3.oracle_spec`，其规范化摘要为 `oracle_spec_digest`（`plan.oracle_spec_digest == digest_json(plan.oracle_spec)`，同步绑定 Envelope v3 与 Evidence v3）：

| 字段 | 类型 | 约束 |
| --- | --- | --- |
| `kind` | string | v0.3 实装：`sanitizer_crash`、`exception_differential`、`security_canary`；预留：`http_differential`、`oob_canary`、`resource_exhaustion`（收到即 `UNSUPPORTED_ORACLE`） |
| `match_mode` | string | `sanitizer_crash` 支持 `exact`（兼容 v2 五元组）或 `patch_anchored`；其余为 `strict` |
| `target_anchors` | list[object] | 每项 `{ "source": "<relpath>", "function": "<symbol>", "line_range": [start, end], "anchor_kind": "patch_modified"|"static_call_neighbor" }`；`exact` 模式允许空列表并沿用 `params.accepted_signature_set` |
| `params` | object | 按 `kind` 封闭校验（见下） |
| `oracle_rules_version` | string | 如 `"oracle-v1"` |

三类实装 Oracle 的 `params` 封闭字段与判定细则：

- **`sanitizer_crash`**：
  - `sanitizers`: `["asan"]` 或 `["asan","ubsan"]`；包含 `"ubsan"` 时沙箱强制注入 `UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1:exitcode=86`（与 ASan 退出码 `86` 对齐，避免默认退出码 `1 != 86` 误判 `OTHER_CRASH`）。
  - `error_classes`: 非空字符串列表（如 `["heap-buffer-overflow","stack-buffer-overflow","signed-integer-overflow"]`）。
  - `max_stack_depth`: 正整数（默认 `8`，上限 `32`）。
  - `accepted_signature_set`: `match_mode="exact"` 时必填（沿用 v2 五元组）；`patch_anchored` 时为 `null`。
  - **静态邻域离线化**：`patch_anchored` 的静态调用邻域（如 Tree-sitter 1-hop）必须在计划冻结前展开并全部写入 `OracleSpec.target_anchors`；离线验包器仅按已冻结 `target_anchors` 重算，不重新解析源码 AST。
  - `REPRODUCED` 原因码：`exact` 模式产出 `ASAN_SIGNATURE_MATCHED`，`patch_anchored` 模式产出 `SANITIZER_PATCH_ANCHORED_MATCHED`。
- **`exception_differential`**：
  - `vulnerable_exceptions`: 非空异常全限定类名列表，**禁止宽泛根异常 `Exception` 与 `BaseException`**。
  - `fixed_expected_outcome`: `"clean_exit"` 或 `"guarded_exception"`（**退出码语义**：`"clean_exit"` 要求修复版退出码为 `0` 且无目标异常；`"guarded_exception"` 允许修复版以受控非零退出码终止并匹配 `fixed_allowed_exceptions`，与 `NOT_REPRODUCED` 干净退出码 `0` 解耦，不因受控非零退出误判 `OTHER_CRASH`）。
  - `fixed_allowed_exceptions`: `fixed_expected_outcome="guarded_exception"` 时必填（否则为 `null`），同样禁止 `Exception`/`BaseException` 且必须与 `vulnerable_exceptions` 互斥。
  - `message_pattern`: 可选字符串或 `null`（有界正则/子串，用于进一步收敛目标异常消息）。
  - `require_anchor_in_traceback`: 布尔值，默认 `true`。
  - `REPRODUCED` 原因码：`EXCEPTION_DIFFERENTIAL_MATCHED`。
- **`security_canary`（v0.3 仅实装 `file_read_token`，写/执行哨兵移入预留 fail-closed）**：
  - `canary_kind`：v0.3 仅实装 `"file_read_token"`；`"file_write_sentinel"` 与 `"command_exec_sentinel"` 移入**预留、fail-closed 枚举**（推迟至后续版本，v0.3 收到即阻断为 `BLOCKED/UNSUPPORTED_ORACLE` 并记 `detail.sub_reason=RESERVED_CANARY_KIND`）。
  - `canary_mount_path`：固定容器前缀 `/canary/` 下的安全相对路径（默认 `"secret.token"`，严禁前导 `/`、`..`、反斜杠与控制字符）。宿主在每次回放创建容器前独立生成 `secrets.token_hex(32)` 随机令牌，以只读挂载映射到 `/canary/<canary_mount_path>`（例如 `/canary/secret.token`）。
  - **宿主采集与退出码语义**：沿用既有 `sandbox.py` `replay()` 的 `artifact=False` 模型——目标为 PID 1，退出码来自 `docker wait`，stdout/stderr 经 `docker start --attach` 实时流采集（16 MiB 联合预算），**不需要容器保活协议**、不需要 `/canary-out` tmpfs 或 `_scratch_sizes()` 扣减。宿主在受控输出面（stdout/stderr）检查是否出现当次随机令牌；若输出截断或捕获异常则降级 `INCONCLUSIVE`/`FAILED`。**退出码与 `candidate` 三段判定优先级（写死）**：`normal` 阶段严格守 `expected_exit.normal` 且零令牌泄露；`candidate` 阶段严格按以下三段顺序判定（不因缺陷版 `0` 退出或修复版受控拒绝非零退出而误判 `OTHER_CRASH`）：
    1. 信号终止（`exit_code < 0` 或 `exit_code >= 128`）或出现 Sanitizer 诊断输出 → 判为 `other`（`INCONCLUSIVE/OTHER_CRASH`）；
    2. 否则，受控输出面命中当次随机令牌 → 判为 `triggered`；
    3. 否则，未命中令牌且退出码落在 `0..127` → 判为 `clean`。
  - `expect_vuln_triggered`：固定 `true`；`expect_fixed_triggered`：固定 `false`。
  - `REPRODUCED` 原因码：`SECURITY_CANARY_TRIGGERED`。

**v3 正常对照与 `candidate_clean` 判据**：`target.mode == "registered_case"` 保留字节级 `expected_stdout` 匹配；v3 的 `cve_auto` 模式（涵盖 `cve_auto + fixed` 与 `cve_auto + targeted_repro`）的正常对照（`normal`）与 `candidate_clean` 均**不强制字节级 `expected_stdout` 匹配**，以预期退出码且无 Sanitizer/目标异常/Canary 触发信号判定干净。

**`verify/oracle_trace.json`（`oracle_trace` 角色）**：记录 `schema_version`（`3`）、`oracle_spec_digest`、`oracle_rules_version`、`replays`（长度 6 的数组，每项含 `version`、`phase`、`attempt_no`、`observed_signal`、`matched_anchors`、`canary_token` [当次短命 `--network none` 容器销毁后归档的一次性随机令牌，销毁后无外部凭证价值；非 canary 为 `null`]、`canary_token_digest`、`canary_triggered`、`pass`）与最终 `verdict`、`reason_code`。**离线校验边界说明**：离线 `verify_bundle` v3 基于冻结在 `plan.json` 内的 `plan.oracle_spec`（含冻结展开的 `target_anchors` 与封闭 `params`，校验 `plan.oracle_spec_digest == digest_json(plan.oracle_spec)`）、`verify/oracle_trace.json` 与 6 次回放日志独立重算全部三类 Oracle 判定规则与归档数据的**内部一致性**（`canary_token_digest`、输出面匹配、锚点匹配与判定优先级规则），不能独立证明容器内真实发生了触发；触发事实依赖宿主实时流采集与人工审批冻结的驱动源码。

### 3.1 OracleSpec 与驱动的确定性派生规则

`hypothesis_aggregator` 仅产出候选 `ExperimentSpec`、补丁 `target_anchors` 与初步 Oracle 类型路由提示；**`driver_prepare` 是最终冻结 `DriverSpec` 与完整 `OracleSpec` 的唯一节点**（在 `freeze_plan` 同一事务中与 Envelope v3、Plan v3 一并冻结）。按三种驱动来源与三类已实装 Oracle 的确定性派生规则如下：

| Oracle 类型 | P1（`fix_commit_test_diff`） | P2（`in_repo_test` / `oss_fuzz_target`） | P3（`llm_drafted`） |
| --- | --- | --- | --- |
| `sanitizer_crash` | `target_anchors` 由补丁修改的文件/函数/行号及冻结前静态 1-hop 调用邻域确定性展开；`sanitizers` 按 `BuildSpec` 编译选项决定；`error_classes` 由补丁模式/CWE 静态映射表派生；`max_stack_depth=8` | 同 P1（`registered_case` 走 `match_mode="exact"` 与 `accepted_signature_set`） | `target_anchors` 仍由补丁确定性展开（模型不可篡改）；`error_classes` 仅允许从受控 CWE→Sanitizer 映射表中选子集 |
| `exception_differential` | `target_anchors` 由补丁修改的 Python 文件/函数/行号确定性展开；`vulnerable_exceptions` 通过 AST 静态提取测试 diff 中的 `pytest.raises(<Exc>)` / `assertRaises(<Exc>)` / `except <Exc>`；若修复版测试断言受控校验异常则派生 `fixed_expected_outcome="guarded_exception"` 与 `fixed_allowed_exceptions`，否则 `"clean_exit"`；均过滤 `Exception`/`BaseException` | 同 P1，从匹配的仓库既有测试节点 AST 静态提取异常类与 `match=`（映射为可选 `message_pattern`） | 由 `driver_draft` 结构化声明 `vulnerable_exceptions` 与可选 `fixed_allowed_exceptions`/`message_pattern`，经禁根异常及互斥校验器过滤；`target_anchors` 仍由补丁确定性展开 |
| `security_canary`（仅 `file_read_token`） | `canary_mount_path` 由系统固定生成（默认 `"secret.token"`，映射 `/canary/secret.token`）；驱动源码禁止直接访问 `/canary/`，宿主将目标路径 `/canary/<canary_mount_path>` 注入测试输入数据/载荷（若 P1 测试含占位文件路径，由确定性适配器仅替换测试数据载荷而非业务逻辑），经被测 API 触发泄露至 stdout/stderr | 同 P1，由测试输入载荷指向 `/canary/<canary_mount_path>` 传入被测 API | `canary_mount_path` 由系统固定生成；`seed_inputs.candidate` 携带指向 `/canary/<canary_mount_path>` 的输入载荷传给被测 API，驱动源码本身受静态初筛禁止直接引用或打开 `/canary/` |

**无法确定性派生时的处理**：若按上述规则仍无法推导出完整、合法的 `OracleSpec.params`（例如仅提取到宽泛根异常 `Exception`、CWE/补丁无法映射到合法 `error_classes` 或无法确定 canary 注入输入面），系统**不静默猜测**，在 `driver_prepare` 直接阻断为 `BLOCKED/MATERIAL_MISSING`（`detail.sub_reason=ORACLE_PARAMS_UNRESOLVABLE`，集中登记于 §10.2）。v0.3 不支持在 `AWAITING_REVIEW` 阶段由审核人原地编辑冻结计划内的 `OracleSpec`；如需人工指定参数，应通过 `registered_case` 或重新提交/换信封流程确认。

## 4. ToolchainProfile、BuildSpec v3 与离线依赖溯源

### 4.1 ToolchainProfile 注册表结构

| 字段 | 类型 | 约束 |
| --- | --- | --- |
| `profile_id` | string | v0.3 官方：`c_cpp-clang19-v1`（v0.2 回归）、`c_cpp-clang19-v2`、`python-3.12-v1` |
| `ecosystem` | string | `c_cpp` 或 `python` |
| `image_ref` | string | 不可变镜像引用 `repo@sha256:<64-hex>` |
| `image_digest` | string | 裸镜像摘要 `sha256:<64-hex>`（与 `image_ref` 尾摘要、`Plan v3.image_digest` 及 Release Manifest v2 的 `toolchain_profiles[].image_digest` 严格一致） |
| `platform` | string | 固定 `linux/amd64` |
| `sandbox_backend` | string | 固定 `docker_ephemeral`（预留 `vm_ephemeral`，v0.3 fail-closed） |
| `tools_inventory` | list[string] | 镜像内冻结工具列表（`python-3.12-v1` 必含封闭预置纯 Python PEP 517 构建后端集合 `{"setuptools", "wheel", "flit_core", "hatchling", "poetry-core"}`） |
| `pytest_wheels_digest` | string \| null | `python` 镜像钉定内置离线 `pytest`（及其纯 Python 运行依赖）wheel 目录（如 `/opt/datacon-pytest-wheels`）的 SHA-256 摘要；`c_cpp` 固定 `null` |
| `provenance_kind` | string | `c_cpp` 为 `compile_flags_face`；`python` 为 `wheelhouse_hash_lock` |

### 4.2 `BuildSpec.kind` 扩展与沙箱适配

`BuildSpec.kind` 在既有 `cmake`/`make`/`shell` 之上新增两种受控类型：
- **`autotools`**：必填 `configure`（固定参数数组如 `["./configure", ...]`）、`build`（`["make", ...]`）、`env`、`outputs`、`declared_compile_flags`，新增受控可选字段 `bootstrap: ["autoreconf", "-fi"] | null`（仅允许精确字面量 `["autoreconf", "-fi"]` 或 `null`，严禁任意命令），核对面固定为 `cc-shim.log`。
  - **`render_build_runner_script` 槽位与 `cc-shim` 清空规则**：`sandbox.py:render_build_runner_script` 为 `autotools` 增加独立前置 `bootstrap` 槽位（仅在非 `null` 时按受控参数数组执行 `autoreconf -fi`）；**在 `configure` 阶段结束后、`build`（`make`）阶段启动前，runner 必须清空 `cc-shim` 分片目录**，仅采集实际 `make` 编译阶段的 `cc-shim.log`，彻底避免 `./configure` 反复以不同探测标志编译 `/work/conftest.c` 在 `build_provenance._record_unit` 触发重复编译单元冲突而 100% 导致 `BUILD_PROVENANCE_MISSING`。
  - **`./configure` 命令行安全校验**：`build_provenance.py` 新增 `autotools` `configure` 参数校验，严禁在命令行中覆盖 `CC`/`CXX`/`LD` 或任一 `FORBIDDEN_BUILD_ENV_KEYS` 绕过 `cc-shim`，且限制 `--prefix`、`--srcdir`、`--cache-file` 指向 `/work` 内合法子路径（禁止 `..` 与绝对逃逸路径）。
- **`python_wheelhouse`**：必填 `build`（受控两步协议参数模板：先用镜像系统 Python 将目标源码包离线编译为 wheel，再创建无 pip 的离线 venv 并用系统 `pip --python` 纯 wheel 离线安装，详见下方两步协议）、`env`、`outputs`（固定单文件构建产物 `python-env.tar`；同步将 `dependency_provenance.json` 纳入 `build_provenance.validate_build_spec_output_path` 保留路径，与 `metadata.json`/`build.log`/`build_provenance` 同级防冲突）、`declared_compile_flags`（固定 `[]`），以两版 `dependency_provenance.json` 为可比核对面（豁免 C 编译核对面 `build_provenance`）。
  - **构建→回放受控两步构建、单文件只读制品与 `python3 -I -B` 加载协议**：为与容器 `--read-only` 根、无 pip 隔离 venv（`include-system-site-packages = false`）、`FORBIDDEN_BUILD_ENV_KEYS`（禁 `PYTHON*`/`PIP_*`）、`sandbox.py:_copy_work_path` 单正则文件提取及 `python3 -I -B`（`-I` 隔离模式忽略 `PYTHONPATH` 与用户 site-packages）100% 兼容，严禁在 `--without-pip` venv 上单步用 `--no-build-isolation` 直接安装目标源码包（否则 `pip` 在目标 venv 子进程中找不到镜像预置 PEP 517 后端必抛 `BackendUnavailable`），强制拆分为**受控两步**：
    1. **构建阶段（受控两步 + 确定性归档）**：
       - **步骤 A（镜像系统 Python 编译目标 wheel）**：在 `--network none` 构建容器内，调用持有镜像预置纯 Python PEP 517 后端的系统 Python 执行 `python3 -m pip wheel --no-index --no-build-isolation --no-deps --wheel-dir /work/target-wheel <src>`，将目标源码包编译为 `.whl`（仅写 `/work` tmpfs，不触碰 `--read-only` 根，也不向 `/work/venv` 注入构建后端）；
       - **步骤 B（创建无 pip 隔离 venv 并经系统 `pip --python` 纯 wheel 离线安装）**：执行 **`python3 -m venv --copies --without-pip /work/venv`**（通过 `--copies` 消除指向 `/work/venv` 外的 `bin/python*` 绝对符号链接，保持 `pyvenv.cfg` 中 `include-system-site-packages = false` 零系统包污染），再全部通过系统 **`python3 -m pip --python /work/venv/bin/python install --no-index ...`** 完成纯 wheel 离线安装：① 第三方依赖 `--find-links /deps --no-build-isolation --require-hashes -r /deps/requirements.lock`；② 目标包自身 `--no-build-isolation --no-deps /work/target-wheel/*.whl`；③ 当 `DriverSpec.driver_kind == "python_pytest"` 时，额外安装镜像内置且由 `ToolchainProfile.pytest_wheels_digest` 钉定 SHA-256 摘要的离线 `pytest`：`--find-links /opt/datacon-pytest-wheels --no-build-isolation --require-hashes -r /opt/datacon-pytest-wheels/requirements.txt`（保持 `include-system-site-packages = false` 且不混入被测目标第三方 `dependency_provenance.packages` 差异比较）。
       - **确定性单文件归档与全链路体积上限分派**：随后将 `/work/venv` 打包为**确定性单文件归档** `/work/python-env.tar`（归档规则：零时间戳 `mtime=0`、固定 `uid=0/gid=0`、字典序排列；**仅允许常规文件与目标解析仍严格落在 `/work/venv` 内部的相对符号链接**，如 Debian 上的 `lib64 -> lib`，严格禁止绝对路径、`..` 穿越、越界符号链接、硬链接与设备文件），由 `_copy_work_path`（已按调用方传入的 `limit` 参数执行）提取并归档为 `build/{version}/python-env.tar`（`build_artifact` 角色），其 SHA-256 直接绑定至 `build_ref.artifacts.<version>.artifact_digest`。**全链路体积上限分派与 `sandbox.py` 改造**：`c_cpp` 维持 `MAX_ARTIFACT_BYTES = 128 MiB` 不变，`python_wheelhouse` 单文件归档上限扩展至 **`MAX_PYTHON_ARTIFACT_BYTES = 256 MiB`**（与 wheelhouse 256 MiB 上限对齐）；`sandbox.py` 改造 **`build_with_spec`**（按 `BuildSpec.kind` 分派 `128/256 MiB` 上限并传入已参数化的 `_copy_work_path`；允许 `python_wheelhouse` 豁免 C 核对面非空断言；对 `python` 不注入 `ASAN_OPTIONS`）与 **`replay`**（按生态/制品分派 `128/256 MiB`），`execution.py` 改造 `_stage_replay_files`、`_verified_run_file`（解除 `suffix == "/parser"` 硬编码避免 `python-env.tar` 误落入 `MAX_LOG_BYTES = 16 MiB`）、`_verified_build_output`、`_write_v3_bundle_dir`、`_reusable_build` 与 `_do_replay` 统一按生态/制品类型分派上限（`c_cpp` 128 MiB、`python_wheelhouse` 256 MiB，归属 T19/T17b），并与 `evidence.py` v3 新增的 `MAX_FILE_BYTES_V3 = 256 MiB` / `MAX_TOTAL_BYTES_V3 = 640 MiB` 严格对齐（见 §8）。
    2. **回放阶段**：回放容器（`--read-only`、`--network none`、`/work` tmpfs）以只读 bind mount 挂载单文件 `/artifact/python-env.tar:ro`；容器启动入口采用**两遍解压校验策略**（或 Python 3.12 `tarfile.data_filter` 等价校验）：第一遍完整扫描全部 tar 条目，仅放行常规文件、目录与目标解析仍严格落在 `/work/venv` 内部的单跳相对符号链接，严禁绝对路径、`..` 穿越、越界符号链接、硬链接、设备文件、链式符号链接及任意父路径含符号链接的常规文件写入；校验全部通过后第二遍安全解包至 `/work/venv`，再直接调用 **`/work/venv/bin/python -I -B <script>`**（`python_script`）或 **`/work/venv/bin/python -I -B -m pytest -q <file>::<node>`**（`python_pytest`）。利用 venv 自身 `/work/venv/pyvenv.cfg`（保持 `include-system-site-packages = false`）在 `-I` 隔离模式下原生加载虚拟环境 `site-packages`（含上述装入的镜像钉定 `pytest`，同时继续隔离宿主环境变量与用户/系统目录），确保零外网与单文件 `artifact_digest` 绑定自洽。

底层适配与执行模型边界：`sandbox.py` 的 `probe()` 按 `ToolchainProfile.ecosystem` 分派探针（不再硬编码 `clang --version`），`replay()` 按 `ToolchainProfile` 与 `DriverSpec` 分派容器入口（不再硬编码 `/artifact/parser`），但**仅支持以下单入口回放模型**：① `c_libfuzzer` / `c_standalone`（单编译二进制 + stdin 输入，目标为 PID 1）；② `python_script`（单 Python 复现脚本 `/work/venv/bin/python -I -B <script>`）；③ `python_pytest`（**单个指定 pytest 测试节点** `/work/venv/bin/python -I -B -m pytest -q <file>::<node>`）。`make check`、运行整套 `pytest` 测试套件或多进程守护服务均不在 v0.3 支持范围内（明确不做）。`pyproject.toml` 与 `uv.lock` 在 T17b 前置同步纳入 **`tree-sitter-python`、`tree-sitter-cpp`、`packaging` 与 `resolvelib`**。

### 4.3 `dependency_provenance`（`build/{version}/dependency_provenance.json`）

`python` 生态两版均必含该文件角色（由 `intake` 经 `--network none` 元数据容器提取两版依赖声明 → 宿主机按 `fixed_commit` 时间窗借助 `packaging` + `resolvelib` 联合求解，解析 PEP 691 索引时**跳过 `yanked` 文件与缺失 `upload-time` 字段的候选文件**，获取传递依赖元数据优先经 `safe_http` 读取 PEP 658 `.metadata` 或只读内存解压 wheel `METADATA` 并对解压字节施以 **1 MiB** 硬上限防 zip bomb → `safe_http` 访问 PyPI Simple JSON API PEP 691 流式下载并校验 SHA-256 冻结），构建阶段经 §4.2 两步协议装入 `/work/venv` 并输出确定性单文件归档 `build/{version}/python-env.tar` 供回放容器通过 `/work/venv/bin/python -I -B` 只读解包加载；`c_cpp` 存在外部冻结依赖时可选归档：

```json
{
  "schema_version": 3,
  "ecosystem": "python",
  "interpreter_version": "3.12.x",
  "python_flags": ["-I", "-B"],
  "cutoff_timestamp": "2024-06-01T00:00:00.000000Z",
  "packages": [
    {
      "name": "example-dep",
      "version": "1.2.3",
      "filename": "example_dep-1.2.3-py3-none-any.whl",
      "sha256": "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      "source_url": "https://files.pythonhosted.org/..."
    }
  ],
  "lock_digest": "sha256:..."
}
```

可比性判据：`vulnerable` 与 `fixed` 两版的 `interpreter_version`、`python_flags` 与 `packages`（排除被测目标包自身及 `python_pytest` 场景下由镜像 `/opt/datacon-pytest-wheels` 钉定装入 `/work/venv` 的内置 runner 依赖——两版该内置 runner 依赖完全一致，不混入被测目标第三方 `dependency_provenance.packages` 差异比较——后按 `(name, version, sha256)` 排序）必须完全相等，否则返回 `DEPENDENCY_MISMATCH`。`python-3.12-v1` 预置的纯 Python PEP 517 构建后端冻结为封闭集合 **`{"setuptools", "wheel", "flit_core", "hatchling", "poetry-core"}`**（登记于 `ToolchainProfile.tools_inventory`）；`intake` 元数据提取阶段必须校验 `pyproject.toml` 的 `[build-system].requires`，凡包含集合外构建后端即刻在 `intake` 拦截，避免泄漏至审后 `build`。对于 **`setup.py`-only 项目**（无 `pyproject.toml`）、**`pyproject.toml` `[build-system].requires` 包含上述封闭集合外 PEP 517 构建后端的项目**、**依赖 `setuptools_scm`/`hatch-vcs`/`versioneer` 等 VCS 动态版本插件而导出源码树无 `.git` 目录的项目**、**无预编译 `linux/amd64` wheel 的第三方传递 sdist**，或**需要 C 编译器/已移除标准库（如 `distutils`）的 sdist**，在物化阶段均显式阻断为 `BLOCKED/INTAKE_FAILED`（`detail.sub_reason=UNSUPPORTED_PYTHON_BUILD_BACKEND`）。

## 5. DriverSpec 与 `driver/draft_audit.json`

`DriverSpec` 泛化 v2 harness，正文（以下 **7 个封闭字段**）完整冻结纳入 `Plan v3.driver_spec`，其规范化摘要为 `driver_digest`（`plan.driver_digest == digest_json(plan.driver_spec)`，同步绑定 Envelope v3 与 Evidence v3）：

| 字段 | 类型 | 约束 |
| --- | --- | --- |
| `driver_kind` | string | `c_libfuzzer` / `c_standalone` / `python_pytest` / `python_script` |
| `execution_mode` | string | `fuzz_campaign` 或 `targeted_repro` |
| `topology` | string | 固定 `single_container`（预留 `loopback_service` / `isolated_multi_container`，v0.3 fail-closed） |
| `origin` | string | `registered` / `fix_commit_test_diff` / `in_repo_test` / `oss_fuzz_target` / `llm_drafted` |
| `entrypoint` | string | 相对仓库/驱动目录路径或函数入口 |
| `files` | list[object] | 每项 `{ "path": "<relpath>", "sha256": "sha256:...", "bytes": int }` |
| `seed_inputs` | list[object] | 非空封闭元素数组，每项 `{ "name": "<id>", "role": "normal"|"candidate"|"corpus", "path": "<relpath>", "sha256": "sha256:...", "bytes": int }`（`fixed`/`targeted_repro` 至少各含 1 条 `normal` 与 `candidate`；`guided` 至少含 `normal` 与 `corpus`） |

**`targeted_repro` 多轮（`max_rounds > 1` 且无 `campaign`）候选输入派生与持久化规则**：
- `round 1` 直接使用冻结 `DriverSpec.seed_inputs` 中的 `normal` 与初始 `candidate` 字节；
- 当 `round k`（`k >= 1`）收敛为 `INCONCLUSIVE` 且未达 `max_rounds` 与预算上限时，`round k+1` 的候选输入由宿主确定性变异器基于初始 `candidate` 字节、信封 `allowed_mutation_families` 与 `mutation_limits`（`allowed_ops`、`max_input_bytes`）按确定性种子 `sha256(family_id || round_no || envelope_digest || prev_candidate_digest)` 派生，并按内容摘要去重（排除所有历史轮次已用 `inputs.candidate` 摘要）；
- 派生字节持久化为内容寻址不可变文件（`<run_root>/families/<family_id>/inputs/round_<round_no>/candidate.bin`，权限 `0o444`），写入 `Plan v3.inputs.candidate`、`admissions.seed_digest` 与 `ExperimentSpec v3`（绑定 `input_family`、`mutation_constraints` 与非覆盖 `evidence_refs`）；若在 `mutation_limits` 内已无未尝试的新候选输入，决策点记录 `no_next_round`（`NO_REMAINING_SEEDS`，沿用 v0.2 转移决策子码 `detail.reason_code`，非 §10.2 `detail.sub_reason`）。

**审前零容器、入口边界与多轮复用约束**：`driver_prepare` 仅在 family 首份 child 执行 P1→P2→P3 发现/草拟并冻结（同步按 §3.1 组装完整 `OracleSpec`），人工 `review` 前**零容器执行**（Python 仅做 `ast.parse` + AST 白名单子集，C/C++ 仅做 Tree-sitter 语法与签名检查；明确区分“驱动代码自身禁止调用 `subprocess`/越权文件 API”与“驱动可将恶意输入载荷传给被测 API 触发漏洞”）；v0.3 `replay()` 仅支持单二进制 + stdin、`python_script` 与单个 `python_pytest` 测试节点，不支持 `make check` 或整套 pytest。后续派生轮次（`targeted_repro` `round >= 2` 或 `guided` `round >= 1`）仅做只读复用核对（绑定链尾信封的 `driver_digest`/`oracle_spec_digest`），绝不重新草拟。

**T14 模型出口 `driver_draft` 封闭输入字段表与响应 Schema（与 `model_outlet.py:_CREDENTIAL_KEY` 兼容，严禁键名以 `token`/`secret`/`password`/`key` 等凭证后缀结尾）**：
- 允许输入字段白名单（封闭 8 键）：`{"cve_id", "ecosystem", "advisory_excerpt", "patch_diff", "target_symbols", "api_signatures", "oracle_kind_hint", "driver_kind"}`（沿用 `hypothesis` 既有的 6 键 `PERMITTED_MODEL_OUTLET_FIELDS`；严禁送出宿主机路径、数据库串、审核人 ID 或任何 canary 路径/值）。
- 封闭响应 JSON Schema：`{"output_kind": "driver_draft", "driver_kind": "c_libfuzzer"|"c_standalone"|"python_pytest"|"python_script", "entrypoint": "<relpath>", "files": [{"path": "<relpath>", "content": "<utf8>"}], "seed_inputs": [{"role": "normal"|"candidate", "path": "<relpath>", "content_base64": "<base64>"}], "oracle_hint": {"vulnerable_exceptions": list[str]|null, "fixed_allowed_exceptions": list[str]|null, "message_pattern": str|null, "error_classes": list[str]|null}, "rationale": "<utf8>"}`（未知键或超限即由确定性校验器拒绝）。

仅在实际执行 P3 草拟（`plan.driver_spec.origin == "llm_drafted"`）的首份 child（`plan.parent_approval_digest is None`，即 `campaign` 或首轮 `round 1`，以及 `driver_prepare` 阶段 `llm_drafted` 阻断包）强制产出 `driver/draft_audit.json`（`driver_draft_audit` 角色）；离线 `verify_bundle` v3 以冻结在 `plan.json` 内的 `plan.driver_spec.origin` 作为判定该角色条件必需的唯一权威来源。封闭字段为：`schema_version`（`3`）、`model_audit_digest`（强制精确命中本包 `model/audit.json.calls[]` 中 `output_kind == "driver_draft"` 的 `record_digest`）、`prompt_version`、`static_policy_version`、`static_analyzer`（`"python_ast_whitelist"` | `"tree_sitter_c_cpp"`）、`static_check_passed`、`static_findings`、`driver_digest`（`sha256 | null`：草拟输出未通过结构校验未能形成合法 `DriverSpec` 时为 `null`）、`approved_by_review_digest`（`sha256 | null`：首份 `execution`/`campaign` 必非空并绑定人批记录摘要，审前静态阻断或 `REVIEW_REJECTED`/`REVIEW_EXPIRED` 等未批准的 `blocked` 包必为 `null`；不再包含任何审前容器 dry-run 字段）。为打通跨进程 `REVIEW_REJECTED`/`REVIEW_EXPIRED` 阻断归档，`freeze_plan` 须将 `driver_draft_audit` 与准备期 v3 多调用 `model_audit` 同步写入 `plans.summary` 隐藏键（见 §7.2）。**后续派生轮次**（`plan.parent_approval_digest is not None`，仅只读复用已批准的 `driver_digest`、绝不重新草拟）**不携带** `driver/draft_audit.json`（豁免该角色，避免跨 `job_id` 伪绑定）。

## 6. BuildPatch 与 `build/diagnose_patches.json`

`BuildPatch` 为加固后的封闭声明式补丁，禁止自由 shell 文本与源码修改，**不写入 `Plan v3` 或 `plan_digest`**，运行期独立归档于 `build/diagnose_patches.json`（角色 `build_diagnose_patches`）：

```json
{
  "schema_version": 3,
  "diagnose_round": 1,
  "ecosystem": "c_cpp",
  "base_build_spec_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000001",
  "effective_build_spec_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000002",
  "operations": [
    {"op": "add_configure_arg", "option": "BUILD_TESTING", "value": "OFF"},
    {"op": "add_env_flag", "name": "CPPFLAGS", "value": "-DHAVE_STDINT_H=1"}
  ],
  "rationale": "构建日志显示缺少可选测试依赖，禁用测试子目标并补齐标准头文件宏",
  "failed_build_log_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000003",
  "failed_build_log_excerpt": "CMake Error: could not find optional test dependency ...",
  "evidence_refs": ["intake/manifest#artifact_source"],
  "source": "rule",
  "model_audit_digest": null
}
```

**真正的封闭允许列表（不再依赖“仅禁 shell 元字符”或事后黑名单校验）**：
- **`c_cpp`**：
  - `add_configure_arg` / `remove_configure_arg`（**结构化字段，统一覆盖 CMake 与 Autotools，消除 `-D` 前缀与值域冲突**）：
    - **CMake 结构**：`{"op": "add_configure_arg"|"remove_configure_arg", "option": "<NAME>", "value": "<VAL>"|null}`（`add_configure_arg` 要求 `value != null` 并由 runner 渲染为 `-D<option>=<value>`；`remove_configure_arg` 要求 `value == null`）。`option` 匹配 `^[A-Za-z][A-Za-z0-9_]{0,63}$`，永久排除 `CMAKE_*`、`FETCHCONTENT_*` 以及不区分大小写包含 `SANITIZ`、`ASAN`、`UBSAN`、`FUZZ`、`DEBUG`、`ASSERT` 的项目选项名。
    - **Autotools 结构**：`{"op": "add_configure_arg"|"remove_configure_arg", "option": "--<flag>", "value": "<VAL>"|null}`（如 `{"op": "add_configure_arg", "option": "--disable-shared", "value": null}` 或 `{"op": "add_configure_arg", "option": "--with-zlib", "value": "no"}`）。`option` 匹配 `^--(?:enable|disable|with|without)-[a-z0-9][a-z0-9_-]{0,62}$`，同样永久排除不区分大小写包含 `SANITIZ`、`ASAN`、`UBSAN`、`FUZZ`、`DEBUG`、`ASSERT` 的选项名。
    - **`make` 边界**：当 `BuildSpec.kind == "make"` 时，无配置阶段，`probed_options = null`、`probed_options_digest = null`，**完全禁用 `add_configure_arg` 与 `remove_configure_arg`**（收到即返 `BUILD_PATCH_REJECTED` / `BUILD_PATCH_FORBIDDEN_OP`）。
    - **项目预探测选项集允许列表与采集时机**：只允许 `option` 同时落在 `vulnerable` 与 `fixed` 两版**项目预探测选项集**交集 `probed_options` 中。预探测在 `--network none` 构建容器内确定性采集：① `cmake` 仅在 `CMakeCache.txt` 已生成后执行 `cmake -LH -N <build_dir>`，若首次配置尚未生成 `CMakeCache.txt` 则回退至静态解析 `CMakeLists.txt` 中的 `option(...)` / `set(... CACHE ...)` 声明；② `autotools` 在受控 `bootstrap` 完成后执行 `./configure --help` 解析选项集，解析时**剥离 `[=...]`/`=ARG` 后缀，并对合法匹配项自动成对展开极性**（`--enable-X ↔ --disable-X`、`--with-X ↔ --without-X`，仍受 `SANITIZ`/`ASAN`/`UBSAN`/`FUZZ`/`DEBUG`/`ASSERT` 排除约束）；③ 两版预探测选项集交集数组 **`probed_options`** 与其规范化摘要 **`probed_options_digest`** 一并归档于 `build/diagnose_patches.json`，确保离线验包器能够真正逐项复核。任一版本不含该选项（含 Autotools 对未知选项仅告警不报错的情形）一律返回 `BUILD_PATCH_REJECTED`（`detail.sub_reason=BUILD_PATCH_OPTION_NOT_PROBED`）。
    - **值域允许列表**：当 `value != null` 时，严格限定为 `ON`、`OFF`、`TRUE`、`FALSE`、`yes`、`no`、十进制整数（`^[0-9]+$`）或 **`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$`（首字符禁止 `-` 与 `.`，且禁止 `..`、空格与引号）**。
  - `add_env_flag`：变量名仅限 `CFLAGS`、`CXXFLAGS`、`CPPFLAGS`，且单条标志**只允许以下三类语法**（不含空格或引号），其余一律拒绝：
    1. `-D<ident>` 或 **`-D<ident>=<int>`**（**禁止 `-D<ident>=<ident>` 任意宏/函数符号替换**；`<ident>` 匹配 `^[A-Za-z][A-Za-z0-9_]{0,63}$`——**排除所有 `_`/`__` 保留前缀标识符**，并显式排除 `NDEBUG` 与 `_FORTIFY_SOURCE`；`<int>` 匹配 `^[0-9]+$`）；
    2. `-U<ident>`（`<ident>` 匹配 `^[A-Za-z][A-Za-z0-9_]{0,63}$`，**禁止取消 `_`/`__` 保留宏及 `Plan.compile_flags` / `declared_compile_flags` 中已声明的宏**）；
    3. **`-Wno-<warning-name>`** 与 **`-Wno-error=<warning-name>`**（`<warning-name>` 匹配 `^[a-z0-9-]{1,48}$` 且显式排除 `warning-name == "error"`，**严禁注入 `-Werror`**；兼容 Clang 19 对历史 C 代码的 `-Wno-error=implicit-function-declaration`/`-Wno-error=incompatible-pointer-types`，仅用于解除编译器升级引起的编译期告警阻断，不得覆盖安全插桩或掩盖运行时 Sanitizer 捕获）。
    - *说明性拒绝示例（负向测试覆盖，非校验依据）*：上述允许列表天然拒绝 `-Werror`、`-Dfree=nop`、`-D_FORTIFY_SOURCE=0`、`-U__ASAN__`、`-fno-sanitize*`、`-fsanitize-recover*`、`-fsanitize-ignorelist`、`-fsanitize-blacklist`、`-mllvm`、`-fno-builtin*`、`-fno-delete-null-pointer-checks`、`-fwrapv`、`-fno-strict-overflow`、`-O*`、`-I*`、`-isystem*`、`@*`（响应文件）、`--config*`、`-Xclang`、`-Wl,*`、`-include`、`-DNDEBUG` 及移除 `-fsanitize=*`/`-g`/`-fno-omit-frame-pointer`。
  - `select_build_target`：封闭结构 `{"op": "select_build_target", "target": "<name>"}`，`target` 严限匹配正则 **`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$` 且禁止 `..`**（首字符禁止 `-` 与 `.`，彻底封堵 `"-i"`/`"-n"`/`"-t"` 绕过 `build_provenance._validate_make_cli_args`）。
  - **配套构建环境变量禁令**：`build_provenance.py:FORBIDDEN_BUILD_ENV_KEYS` 同步纳入 `UBSAN_OPTIONS` 以及 `PYTHON*`、`PIP_*` 前缀。
  - **与 v0.2 不变量 #19 比较面的关系**：v0.2 不变量 #19 的离线比较面仅覆盖 7 类选项 `{-I, -L, -l, -D, -U, -isystem, -include}`，看不到 `-W*`、`-fsanitize-*`、`-fwrapv`、`-mllvm`、`-O*` 或 CMake/Autotools 开关等未覆盖项；因此对未覆盖项的防篡改安全性**由上述确定性允许列表、双版本预探测交集与对称应用保证**，而非依赖离线 7 类比较面。
- **`python`**：
  - 仅保留封闭 `set_env_flag`（**移除与 §4.2 `--no-deps` 矛盾的 `select_optional_extra`**）：封闭结构 `{"op": "set_env_flag", "name": "<VAR>", "value": "<val>"}`，`name` 仅限封闭 5 项白名单 `{"TZ", "LC_ALL", "LANG", "NO_COLOR", "PYTEST_DISABLE_PLUGIN_AUTOLOAD"}`，**严禁 `PYTHON*`、`PIP_*`、`LD_*`、`PATH`、`HOME`、`TMPDIR`**。
- **T14 `build_patch_suggestion` 封闭输入字段表与响应 Schema（避开 `_CREDENTIAL_KEY` 命名）**：
  - 允许输入字段白名单（封闭 6 键）：`{"ecosystem", "build_kind", "build_spec_summary", "probed_options", "build_log_excerpt", "diagnose_round"}`（日志片段脱敏且 ≤ 8 KiB）。
  - 封闭响应 JSON Schema：`{"output_kind": "build_patch_suggestion", "operations": [BuildPatchOp, ...], "rationale": "<utf8>", "evidence_refs": list[str]}`。
- **来源区分与审批策略**：`BuildPatch.source` 为 `"rule" | "model"`；模型来源补丁（`source="model"`，须绑定 `model_audit_digest`；`source="rule"` 须为 `null`）与确定性规则补丁（`source="rule"`）走**同一确定性允许列表与双版本预探测选项集校验**，不额外触发二次人工审核，但在非复用源构建的 `report.build_diagnose` 中区分来源并分别计数（`rule_patches_count`、`model_patches_count`）；在复用轮（`reuse_origin != null`）中，`report.build_diagnose.effective_build_spec_digest` 取重放（或无补丁透传）后的生效构建摘要，而 `rounds_used`、`applied_patches_count`、`rule_patches_count`、`model_patches_count` 固定记 `0`（真实反映本轮未运行构建诊断，源构建补丁链与计数由随包拷贝的 `build/diagnose_patches.json` 与源包 `report.build_diagnose` 记录）。

**`apply_build_patch(build_spec, op) -> BuildSpec` 确定性重放规则（T17b 纯契约底座先置落地，T21 执行期与离线 `verify_bundle` 共享唯一算子）**：
对每条 `BuildPatch.operations` 中的单个操作 `op`，基于输入 `build_spec` 深拷贝生成新 `effective_build_spec`（按序纯函数重放，确保 `effective_build_spec_digest = digest_json(effective_build_spec)` 字节级可重现）：
- **`add_configure_arg`**（`c_cpp` `cmake`/`autotools`）：
  - `cmake`：渲染为单 token `"-D<option>=<value>"`；若 `build_spec["configure"]` 中已存在以 `"-D<option>="` 或 `"-D<option>:"` 开头的参数，则原地替换首个匹配项并去重移除后续同名项，否则追加至 `configure` 末尾；
  - `autotools`：当 `value is None` 时渲染为单 token `"<option>"`，当 `value is not None` 时渲染为单 token `"<option>=<value>"`（严禁拆成两 token）；若 `configure` 中已存在同极性或反极性匹配项（如 `--enable-X`/`--disable-X`、`--with-X`/`--without-X` 及其 `=*` 形式），则原地替换首个匹配项并去重移除后续匹配项，否则追加至 `configure` 末尾。
- **`remove_configure_arg`**（`c_cpp` `cmake`/`autotools`）：
  - `cmake` 按 `"-D<option>="` / `"-D<option>:"` 前缀移除全部匹配项，`autotools` 按 `"<option>"` / `"<option>=*"` 移除全部匹配项；若未命中任何现有参数，视为非法补丁直接返回 `BUILD_PATCH_REJECTED`（不得静默 no-op）。
- **`add_env_flag`**（`c_cpp`）与 **`declared_compile_flags` 边界**：
  - 仅更新 `effective_build_spec["env"][name]`（键不存在或为空串时设为 `value`，存在且非空时以单个 ASCII 空格拼接 `existing + " " + value`）；
  - **明确不改写 `effective_build_spec["declared_compile_flags"]`**（避免 `CFLAGS`/`CXXFLAGS`/`CPPFLAGS` 中的 `-Wno-error=*` 或单语言宏在跨 C/C++ 编译单元时触发 `verify_build_provenance` 的 `declared ⊆ effective` 误报 `BUILD_PROVENANCE_MISSING`）。其可比性与不可篡改性由两重机制闭合：① `effective_build_spec["env"]` 完整进入 `effective_build_spec_digest` 与 `build_ref.build_inputs_digest`；② `build_provenance` 继续强制校验 `declared_compile_flags ⊆ effective`（保护原计划声明标志）及**两版共同编译单元的生效编译参数有序序列严格相等**（保护新增 `-D`/`-U` 在两版对称生效）。
- **`select_build_target`**（`c_cpp`）：
  - `cmake`：若 `build_spec["build"]` 已含 `"--target"` + `<old>`（或 `"--target=<old>"`），替换为 `["--target", target]`，否则在末尾追加 `["--target", target]`；
  - `make` / `autotools`：替换 `build_spec["build"]` 中首个位于选项（以 `-` 开头及其参数）与 `VAR=VAL` 赋值之后的既有目标参数，若无则在末尾追加 `target`。
- **`set_env_flag`**（`python`）：设置 `effective_build_spec["env"][name] = value`。

**`build/diagnose_patches.json` 归档结构、只读复用不变性与失败日志防覆盖规则**：
- 顶层封闭字段为 `schema_version`（`3`）、`plan_digest`、`source_plan_digest`、`initial_build_spec_digest`、`effective_build_spec_digest`、`probed_options`（`c_cpp` `cmake`/`autotools` 为排序后的两版预探测选项交集字符串数组，`make`/`python` 为 `null`）、`probed_options_digest`（`probed_options` 非空时等于 `digest_json(probed_options)`，否则 `null`）、`patches`（有序 `BuildPatch` 数组）。
- **只读复用与字段不变性规则**：
  - **非复用轮（源构建）**：`plan_digest == source_plan_digest == manifest.plan_digest`，`initial_build_spec_digest == digest_json(plan.build_spec)`；
  - **复用轮**：当源构建应用了 ≥ 1 个补丁时，**原样只读拷贝**源构建归档的 `build/diagnose_patches.json`（禁止改写其任何字节，因此其 `plan_digest == source_plan_digest` 恒成立，且不等于本轮 `manifest.plan_digest`）；
  - **离线 `verify_bundle` v3 校验**：① 存在 `build/diagnose_patches.json` 时，按序调用 `apply_build_patch` 将 `patches` 确定性重放至 `plan.build_spec` 得到 `effective_build_spec`，校验每步 `base_build_spec_digest → effective_build_spec_digest` 链条与每项 `add_configure_arg`/`remove_configure_arg` 命中 `probed_options`；② **`build/{version}/metadata.json.build_recipe_digest` 口径**：v3 中该字段记录当轮实际构建的 `effective_build_spec_digest`（0 补丁时等于 `plan.build_recipe_digest`，≥ 1 补丁时等于重放 `build/diagnose_patches.json` 后的 `effective_build_spec_digest`），离线验包校验两版 `metadata.json.build_recipe_digest` 均等于重放结果且两版相等，**不与审批后不可变的 `plan.build_recipe_digest` 强比**；③ **`BuildPatch.model_audit_digest` 离线校验分派**：非复用轮（源构建，`reuse_origin == null`）强制校验每条 `source == "model"` 的 `BuildPatch.model_audit_digest` 精确命中本包 `model/audit.json.calls[]` 中 `output_kind == "build_patch_suggestion"` 的对应 `record_digest`（`source == "rule"` 须为 `null`）；复用轮（`reuse_origin != null`）因 `build/diagnose_patches.json` 系原样只读拷贝自源构建（`plan_digest == source_plan_digest != manifest.plan_digest`）且本轮不运行 `build_diagnose`，对该文件内 `BuildPatch.model_audit_digest` 仅校验格式与来源一致性（`source == "model"` 为合法 `sha256`，`source == "rule"` 为 `null`），**不要求在复用轮自身的 `model/audit.json` 中命中源构建的模型调用**（源调用绑定已由源构建包独立验包及 family 归档导出验包闭环担保）；④ 校验 `diagnose_patches.initial_build_spec_digest == digest_json(plan.build_spec)`（证实复用轮 `plan.build_spec` 等于源构建初始 `build_spec`）；⑤ 复用轮强制校验 `diagnose_patches.plan_digest == diagnose_patches.source_plan_digest == manifest.reuse_origin.source_plan_digest == report.reuse_origin.source_plan_digest == build/{version}/metadata.json.reused_from.source_plan_digest`（非复用轮为 `diagnose_patches.plan_digest == diagnose_patches.source_plan_digest == manifest.plan_digest`），并校验文件原始字节 SHA-256 与 `build_inputs_digest` 重算所用的 `diagnose_patches_digest` 严格一致，同时核验两版 `build/{version}/metadata.json` 均含合法对象 `staged_materials`（缺失或非对象即报 `REUSE_MISMATCH`），再将该 `source_plan_digest` 与两版 `staged_materials` 带入 §7.3 规范化 Schema 重算 `build_ref.build_inputs_digest`；⑥ 当复用轮省略 `build/diagnose_patches.json`（0 补丁）时，统一从 `manifest.reuse_origin.source_plan_digest` 读取 `source_plan_digest`（并核验其等于 `report.reuse_origin.source_plan_digest` 与两版 `build/{version}/metadata.json` 的 `reused_from.source_plan_digest`，且两版 `build/{version}/metadata.json` 均含合法对象 `staged_materials`，缺失或非对象即报 `REUSE_MISMATCH`），以 `diagnose_patches_digest = null`、`effective_build_spec = plan.build_spec` 重算 `build_inputs_digest`（若源构建实际含补丁，重算必与 `plan.build_ref.build_inputs_digest` 不符并报 `REUSE_MISMATCH`）。
- **多轮失败构建日志防覆盖**：执行期每轮构建在工作目录写入独立路径（`build/{version}/diagnose_r{k}.log`），禁止后续重构覆盖前轮失败日志；每条 `BuildPatch` 内嵌导致该补丁的失败日志摘要 `failed_build_log_digest` 与脱敏片段 `failed_build_log_excerpt`（≤ 4 KiB），最终证据包的 `build/{version}/build.log` 对应最终构建轮次，**严禁 `BuildPatch.evidence_refs` 用 `log/build:vulnerable#L...` 指向被后续轮次覆写后的最终 `build.log`**（`evidence_refs` 仅引用未被覆盖的引用如 `intake/manifest#...`/`git:...` 或置空由 `failed_build_log_digest`+`failed_build_log_excerpt` 存证）。

**诊断重试计费、轮次 `step_key`、`execution.py` 全路径改造与终态映射**：
- 现有 `execution._run_step` 在跨 generation 历史尝试数达到 `MAX_ATTEMPTS_PER_STEP (=2)` 时抛 `ExecutionFailed("RUN_INCOMPLETE")`，且在调用结束后无条件将 `attempts.status` 写为 `"completed"`；`budget_charges` 幂等键为 `UNIQUE(job_id, step_key, attempt_no)`（`migrations/010`）；`execution._default_step_timeout_seconds` 以 `step_key.startswith("build:")` 统一套用 300s `BUILD_TIMEOUT`；`_persist_build`/`_archive_only`/`_archive_only_campaign` 硬编码 `f"build:{version}"` 与 `input_digest = plan["analysis_digest"]`。
- **轮次 `step_key` 与 `execution.py` 必改点**：
  1. 诊断轮次 `k`（`k = 0` 表示首轮构建，`k = 1..max_build_diagnose_rounds` 表示应用第 `k` 轮 `BuildPatch` 后的重构）使用独立 `step_key`：**`build:vulnerable:r<k>`** 与 **`build:fixed:r<k>`**；
  2. **`_run_step` 瞬时失败状态分离**：对可重试的瞬时构建失败（`result["status"] in {"infra_error", "timeout", "resource_limited"}`），`_run_step` 记录 `attempts.status = "infra_error"`（**不得记 `"completed"`**），以便 `infra_retry`（每轮每版至多 1 次）合法进入同一 `step_key` 的 `attempt_no = 2` 而不会触发 `RUN_INCOMPLETE`；
  3. **`_persist_build` / `_archive_only` / `_archive_only_campaign` 全路径改造**：全面解除 `f"build:{version}"` 硬编码，按轮次 `build:<ver>:r<k>` 持久化并按最终成功轮次恢复，且将 `input_digest` 绑定为当轮 `effective_build_spec_digest`；
  4. **`_default_step_timeout_seconds` 拆分**：诊断步骤使用独立 `step_key = "build:diagnose:r<k>"`（`k = 1..max_build_diagnose_rounds`，`attempt_no` 从 `1` 起上限 `2`），须从 `step_key.startswith("build:")` 中拆出独立短超时（默认 `60s`，受剩余预算钳制），不复用 300s `BUILD_TIMEOUT`；
  5. **执行期崩溃恢复持久化与跨 generation 续跑**：`build:diagnose:r<k>` 产出的 `BuildPatch` 与对应 `model_audit` 调用记录持久化于该步骤的 `attempts.result` 与 HMAC journal，确保 `_archive_only` / `_archive_only_campaign` 崩溃恢复可完整重建 v3 `model/audit.json`（`calls[]`）与 `build/diagnose_patches.json`；**跨 generation 重启进入构建循环前，执行器必须先扫描已完成的 `build:diagnose:r<k>` 步骤记录，按最大有效轮次 `k_max` 直接还原 `effective_build_spec` 并从轮次 `k_max`（而非 `r0`）续跑**；节点重入按 `(job_id, step_key, attempt_no)` 保持 no-op 不重复记账。
- **终态映射（显式区分 `round` 与 `campaign`，与 `execution._finish_failed` / `_finish_campaign_failed` 对齐）**：
  1. 达到 `max_build_diagnose_rounds` 上限仍编译失败：`FAILED/BUILD_FAILED`；
  2. 构建阶段预算不足（尚无回放）：`FAILED/BUDGET_EXHAUSTED`（若回放阶段已有回放后再预算耗尽，仍沿用既有映射收敛为 `INCONCLUSIVE/BUDGET_EXHAUSTED`）；
  3. 同一 `step_key` 跨 generation 尝试数耗尽 `MAX_ATTEMPTS_PER_STEP = 2` 且无可用结果：在 **`round`** 作业上收敛为 **`INCONCLUSIVE/RUN_INCOMPLETE`**，在 **`campaign`** 作业上沿用 `_finish_campaign_failed` 收敛为 **`FAILED/RUN_INCOMPLETE`**（无 campaign bundle，原因留在 `jobs.reason_code` 并由 family 聚合收敛）。

## 7. Plan v3、Envelope v3、控制面与持久化增量

### 7.1 Envelope v3（完整封闭字段集）

Envelope v3 规范化正文包含以下 **15 个封闭字段**（`envelope_digest` 排除自身计算；v2 的 `harness_digest` 与 `accepted_signature_set` 在 v3 由 `driver_digest` 与 `oracle_spec_digest` 替代，不并存冗余旧键）；在仍处于 `AGGREGATING` 的 family 上修改允许变更的信封参数（如 `max_rounds`/`max_build_diagnose_rounds`，不扩大请求上限）视为换信封，必须经 `propose-envelope` + 人工 `review` 重批并追加 `family_approvals`（禁止在无对应驱动存储实体时单独改写 `driver_digest`；若首份 child 因驱动错误已以 `FAILED/BUILD_FAILED` 终结 family，修复驱动须重新提交新任务/新 family，见 §7.3）：

| 字段 | 类型 | 规则 |
| --- | --- | --- |
| `schema_version` | int | 固定 `3` |
| `mode` | string | `"fixed"` \| `"guided"` \| `"targeted_repro"` |
| `ecosystem` | string | `"c_cpp"` \| `"python"` |
| `toolchain_profile` | string | 已登记 `ToolchainProfile.profile_id` |
| `allowed_mutation_families` | list[string] | `fixed` 必须 `[]`；`guided` 非空；`targeted_repro` 当 `max_rounds > 1` 时非空，当 `max_rounds == 1` 时允许 `[]` |
| `mutation_limits` | object | `{"allowed_ops": [...], "max_input_bytes": int}`；`fixed` 固定 `{"allowed_ops":[],"max_input_bytes":0}`；`targeted_repro` 当 `max_rounds == 1` 时允许 `{"allowed_ops":[],"max_input_bytes":0}` |
| `seed_corpus_digest` | digest \| null | `guided` 必填；`targeted_repro` 绑定初始驱动种子摘要或 `null`；`fixed` 为 `null` |
| `fuzz_image_digest` | digest \| null | `guided` 必填；`targeted_repro` 与 `fixed` 固定 `null` |
| `driver_digest` | digest | 冻结的 `DriverSpec` 规范化摘要 |
| `oracle_spec_digest` | digest | 冻结的 `OracleSpec` 规范化摘要 |
| `max_rounds` | int | `fixed` 固定 `1`；`guided` 与 `targeted_repro` 允许 `>= 1` |
| `max_total_seconds` | int | family 总时长上限 |
| `max_fuzz_seconds` | int | `guided` 允许 `>= 0`；`fixed` 与 `targeted_repro` 固定 `0` |
| `max_build_diagnose_rounds` | int | `0..3` |
| `admission_predicate_version` | string | 如 `"admission-v2"` |

### 7.2 Plan v3（完整封闭字段集，审批后终身不可变）

Plan v3 **移除 `build_patch_chain`**，确保 `plan_digest` 审批后终身不可变，维护 `plans(job_id)` 唯一键与 `review.plan_digest` 绑定；同时将完整 `oracle_spec`（§3）与 `driver_spec`（§5）正文冻结纳入 `Plan v3`（不新增证据角色、不新增 DB 列），彻底打通单包离线验包与 DB 跨进程执行。Plan v3 输入完整封闭字段集共 **38 个封闭字段**（由 Plan v2 的 32 个字段弃用 `harness_digest` 与 `asan_signature`、新增 `ecosystem`/`toolchain_profile`/`intake_digest`/`dependency_lock_digest`/`driver_spec`/`driver_digest`/`oracle_spec`/`oracle_spec_digest` 8 项构成，严禁未知字段）；**计算 `plan_digest` 时沿用 `contracts._normalize_plan` 规则剔除 `analysis`（`analysis` 已由 `analysis_digest` 绑定），仅对规范化后的 37 个字段计算规范化 JSON 的 SHA-256**：

- **版本与身份（7）**：`schema_version`（`3`）、`cve_id`、`case_id`（`cve_auto` 为 `null`，`registered_case` 非空）、`case_config_digest`（`cve_auto` 为 `null`，`registered_case` 非空）、`family_id`、`parent_job_id`、`round_no`（`campaign` 为 `null`，`fixed`/`targeted_repro`/`round` `>= 1`）。
- **审批与信封绑定（3）**：`parent_approval_digest`（首份计划为 `null`，后续轮次引用 `family_approvals` 链尾）、`envelope_digest`、`policy_version`（`cve_auto` 下 `case_id=null`，使用控制面内置冻结常量作为权威 `policy_version` 与 `isolation` 校验基线）。
- **生态、物化与仓库（7）**：`ecosystem`、`toolchain_profile`、`intake_digest`（`cve_auto` 非空，`registered_case` 为 `null`）、`repository`、`revisions`、`dependencies_digest`（`registered_case` 非空；`cve_auto` 无预登记 `dependencies.lock` 时允许为 `null`）、`dependency_lock_digest`（`python` 非空，无外部依赖锁为 `null`）。
- **工具链、构建与驱动（11）**：`image_digest`（裸 `sha256:<64-hex>`，与 `ToolchainProfile.image_digest` 一致）、`platform`、`toolchain`、`asan_options`（`c_cpp` 非空，`python` 为 `null`）、`build_spec`、`build_recipe_digest`（等于 `digest_json(build_spec)`）、`compile_flags`（`python` 为 `[]`）、`build_ref`（`campaign` 或 `targeted_repro` 首轮 `round 1` 复用校验；非复用为 `null`）、`driver_spec`（完整 §5 `DriverSpec` 7 键对象）、`driver_digest`、`build_provenance_rules_version`（`c_cpp` 与 `python` 均取非空规则版本串，如 `"provenance-v3"`）。
- **判定、输入与限制（10）**：`oracle_spec`（完整 §3 `OracleSpec` 对象，含冻结展开的 `target_anchors` 与封闭 `params`）、`oracle_spec_digest`、`inputs`（`campaign` 为 `null`，其余为 `{"normal","candidate"}` 摘要）、`expected_exit`、`limits`、`isolation`（`cve_auto` 下使用控制面内置冻结常量作为权威隔离基线）、`intel`（`cve_auto` 下 `snapshot` 指向物化快照相对路径如 `intel/snapshot.json`、`collected_at` 取 `IntakeManifest.materialized_at`、`content_digest` 取归一化快照摘要、`sources` 为 `advisory_sources[].url` 去重后的非空 HTTPS 列表）、`analysis`（输入必含且与 `analysis_digest` 校验一致，求 `plan_digest` 时剔除）、`analysis_digest`、`experiment_digest`（首份计划为 `null`）。

**`Plan v3` 冻结绑定不变量**：
1. `plan.oracle_spec_digest == digest_json(plan.oracle_spec)`（且等于 `envelope.oracle_spec_digest`、`manifest.oracle_spec_digest`）；
2. `plan.driver_digest == digest_json(plan.driver_spec)`（且等于 `envelope.driver_digest`、`manifest.driver_digest`）；
3. `plan.driver_spec.origin` 为离线 `verify_bundle` v3 判定 `driver/draft_audit.json` 条件必需的唯一权威来源（`plan.driver_spec.origin == "llm_drafted" and plan.parent_approval_digest is None`）；
4. 离线 `verify_bundle` v3 基于 `plan.oracle_spec`（含冻结展开的 `target_anchors` 与封闭 `params`）、`verify/oracle_trace.json` 与 6 次回放日志独立重算全部三类 Oracle 判定规则与内部一致性。

**`contracts.plan_summary(plan)` v3 适配与待审/跨进程阻断归档 DB 载体**：
- T17b 适配 `plan_summary` 的 `schema_version=3` 分支，输出 `ecosystem`、`toolchain_profile`、`intake_digest`、`driver_digest`、`oracle_spec_digest`（替代已移除的 `asan_signature`），并允许 `cve_auto` 下 `case_id: null` 与 `dependencies_digest: null`；v1/v2 `plan_summary` 行为保持不变。
- T20 在首份计划 `freeze_plan` 写入 `plans.summary` 时，除冻结落盘待审展示字段（`oracle_summary`、`driver_summary`、`risk_banner` 及 `origin == "llm_drafted"` 时的完整 `driver_source`，总源码体积上限 **256 KiB**，超限在冻结前阻断为 `BLOCKED/DRIVER_INVALID` 并记 `detail.sub_reason=DRIVER_SOURCE_TOO_LARGE`）外，**同步写入两项隐藏键供跨进程 `REVIEW_REJECTED`/`REVIEW_EXPIRED` 阻断归档读取**：① `driver_draft_audit`（仅 `plan.driver_spec.origin == "llm_drafted"` 且 `plan.parent_approval_digest is None` 的首份 child 非空，其余为 `null`）；② 准备期 v3 多调用 `model_audit`。两项隐藏键均须纳入 `state._HIDDEN_PLAN_SUMMARY_KEYS` 对 `status()` 隐藏；同时明确 **`driver_source` 仅对待审首份计划通过 `_family_status()` 暴露，对 `_job_status_payload()` 与非待审状态一律隐藏**。

### 7.2.1 `ExperimentSpec v3` 与 `admission-v2` 离线可重算谓词

1. **`ExperimentSpec v3`（10 个封闭字段，修订 REQ-13）**：由于 Envelope v3 已移除 `accepted_signature_set`、Plan v3 已移除 `asan_signature`，`ExperimentSpec v3` 将 v2 的 `expected_signature` 替换为 `oracle_spec_digest` 并增补 `schema_version: 3`，完整封闭字段为：`schema_version`（固定 `3`）、`target_symbol`、`target_path`、`target_line`、`input_family`、`mutation_constraints`（`{"allowed_ops", "max_input_bytes"}`）、`oracle_spec_digest`（必须严格等于审批链尾信封的 `oracle_spec_digest`）、`rationale`、`evidence_refs`（支持 v3 新增引用前缀）、`confidence`（`low`/`medium`/`high`）。
2. **`admission-v2` 离线可重算谓词（全部条款均须离线可复算）**：
   - **审批链尾绑定**：`plan.parent_approval_digest == family_approvals.tail.approval_digest`、`plan.envelope_digest == family_approvals.tail.envelope_digest`，且 `admissions.envelope_digest` / `admissions.parent_approval_digest` 与之完全一致。
   - **不可变契约字段与限额不变**：`plan.oracle_spec_digest == envelope.oracle_spec_digest`、`experiment_spec.oracle_spec_digest == envelope.oracle_spec_digest`、`plan.driver_digest == envelope.driver_digest`、`plan.toolchain_profile == envelope.toolchain_profile`、`plan.ecosystem == envelope.ecosystem`、`plan.limits.max_build_diagnose_rounds <= envelope.max_build_diagnose_rounds` 且 `plan.limits.memory_mib - plan.limits.scratch_mib >= 512`。
   - **变异族与上限**：`experiment_spec.input_family ∈ envelope.allowed_mutation_families`、`experiment_spec.mutation_constraints.allowed_ops ⊆ envelope.mutation_limits.allowed_ops`、`experiment_spec.mutation_constraints.max_input_bytes <= envelope.mutation_limits.max_input_bytes`。
   - **种子摘要绑定**：`admissions.seed_digest == plan.inputs.candidate`。
   - **轮次上限与预算底线**：`1 <= round_no <= envelope.max_rounds`、`UNIQUE(parent_job_id, round_no)` 不重复，且派基准入前 `budget_ledger.remaining_total_seconds >= 1`。

### 7.3 `reuse_origin v3`、首份信封自动提议时序与关键改造锚点与必守不变量

1. **`reuse_origin v3`、`round 1` 复用规则与 v3 `build_ref.build_inputs_digest` 规范化输入 Schema**：v3 将 v2 `reuse_origin` 中的 `campaign_bundle_digest` 泛化为 `source_bundle_digest`，新增 `source_kind: "campaign" | "round"` 与必填字段 **`source_plan_digest`**（`sha256:<64-hex>`，绑定源构建的 `plan_digest`），完整封闭字段为：`source_job_id`、`source_kind`（`"campaign"` \| `"round"`）、`generation`、`source_bundle_digest`、`source_plan_digest`、`artifacts`（含 `vulnerable`/`fixed` 两版 `artifact_digest` 与 `build_log_digest`；对 `python_wheelhouse`，`artifact_digest` 绑定单文件 `build/{version}/python-env.tar`；**当 `ecosystem == "python"` 时，`build_ref.artifacts.<version>` 与 `reuse_origin.artifacts.<version>` 均增补必填字段 `dependency_provenance_digest`** [`sha256:<64-hex>`，绑定 `build/{version}/dependency_provenance.json` 原始字节 SHA-256]；`fuzzer_digest` 仅在 `source_kind == "campaign"` 且 `execution_mode == "fuzz_campaign"` 时出现）。`targeted_repro` 的 `round >= 2` 允许复用 `state = 'INCONCLUSIVE' AND evidence_status = 'archived'` 且双版本构建与核对面（`c_cpp` 为 `build_provenance`、`python` 为 `dependency_provenance`）均通过的 `round 1` 构建（`source_kind = "round"`），**不要求存在 `campaign` 产物或 `fuzzer` 产物**。
   - **冻结 v3 `build_ref.build_inputs_digest` 确定性算法与规范化输入 Schema**（与 v2 复用输入摘要同源演进，供执行期构造与离线 `verify_bundle` v3 重算唯一对齐）：
     ```json
     {
       "schema_version": 3,
       "source_plan_digest": "<源构建的 plan_digest（sha256:<64-hex>），与 reuse_origin.source_plan_digest 及 build/{version}/metadata.json.reused_from.source_plan_digest 一致>",
       "diagnose_patches_digest": "<源构建归档的 build/diagnose_patches.json 文件原始字节 sha256；0 补丁时为 null>",
       "effective_build_spec_digest": "<digest_json(effective_build_spec)>",
       "effective_build_spec": "<按 §6 apply_build_patch 重放 build/diagnose_patches.json 后的 BuildSpec；0 补丁时等于 plan.build_spec>",
       "compile_flags": "<plan.build_spec.declared_compile_flags（add_env_flag 不改写 declared_compile_flags，新增 env 标志由 effective_build_spec.env 绑定；python 为 []）>",
       "image_digest": "<plan.image_digest>",
       "dependency_lock_digest": "<plan.dependency_lock_digest（可空）>",
       "staged_materials": {
         "vulnerable": "<build/vulnerable/metadata.json 中原样透传的 staged_materials 对象>",
         "fixed": "<build/fixed/metadata.json 中原样透传的 staged_materials 对象>"
       }
     }
     ```
     `build_ref.build_inputs_digest` 固定等于上述规范化 JSON 对象的 `sha256`。源构建含 ≥ 1 个补丁时，复用轮必须**原样只读拷贝**源构建的 `build/diagnose_patches.json`（不改写字节，故其 `plan_digest == source_plan_digest` 恒成立且不等于本轮 `manifest.plan_digest`，详见 §6 与 §8.1）。复用轮归档的两版 `build/{vulnerable,fixed}/metadata.json` 必须原样透传源构建的 `staged_materials` 对象，并将 `reused_from` 升级为 `{"source_job_id", "source_kind", "generation", "source_bundle_digest", "source_plan_digest"}`；`ecosystem == "python"` 时同步按生态原样拷贝源两版 `build/{version}/dependency_provenance.json`。离线 `verify_bundle` v3 仅凭单轮复用包内文件（`manifest.json`、`report.json`、`plan.json`、可选/必含 `build/diagnose_patches.json`、`build/{vulnerable,fixed}/metadata.json` 及 Python 下的 `build/{vulnerable,fixed}/dependency_provenance.json`）完成闭环锚定：① 含 `build/diagnose_patches.json` 时校验其文件字节 SHA-256 为 `diagnose_patches_digest`、`diagnose_patches.plan_digest == diagnose_patches.source_plan_digest == manifest.reuse_origin.source_plan_digest == report.reuse_origin.source_plan_digest == build/{version}/metadata.json.reused_from.source_plan_digest` 且 `diagnose_patches.initial_build_spec_digest == digest_json(plan.build_spec)`，并按 `apply_build_patch` 重放得到 `effective_build_spec`；② 省略 `build/diagnose_patches.json`（0 补丁）时统一从 `manifest.reuse_origin.source_plan_digest` 读取 `source_plan_digest`（并核验其等于 `report.reuse_origin.source_plan_digest` 与两版 `build/{version}/metadata.json` 的 `reused_from.source_plan_digest`），以 `diagnose_patches_digest = null`、`effective_build_spec = plan.build_spec` 重算 `build_inputs_digest`（若源构建实际含补丁，重算必不符）；③ 无论 0 补丁或 ≥ 1 补丁，均强制校验两版 `build/{version}/metadata.json` 含合法对象 `staged_materials`（缺失或非对象即报 `REUSE_MISMATCH`），将重算结果与 `plan.build_ref.build_inputs_digest` 及 `manifest.build_ref.build_inputs_digest` 严格比对，且对 `ecosystem == "python"` 的复用轮强制校验归档的 `build/{version}/dependency_provenance.json` 原始字节 SHA-256 等于 `build_ref.artifacts.<version>.dependency_provenance_digest`（并与 `reuse_origin.artifacts.<version>.dependency_provenance_digest` 一致），任一不等即报 `REUSE_MISMATCH`。
2. **首份 child 与系统自动提议首份信封的事务时序**：
   - **提交建行**：`targeted_repro`（及 `fixed`）提交时由 `store.submit` 与 family（`AGGREGATING`）同事务创建首份 child（`job_kind='round', round_no=1, state='QUEUED'`）；`guided` 同事务创建 `job_kind='campaign'` 首份 child。family 行永远走 `prepare → AGGREGATING`（最高优先级，不直接执行 `intake`），`intake` 由首份 child 在 `PREPARING` 期执行并以 `UNIQUE(family_id)` 落库 `intake_records`。
   - **首份信封与首份计划同事务落库**：`driver_prepare` 在首份 child 上完成驱动冻结与完整 `OracleSpec` 派生（§3.1）后，worker 构造 Envelope v3（含 `driver_digest`/`oracle_spec_digest`）与首份 Plan v3（含冻结 `driver_spec`/`oracle_spec`），调用 `state.freeze_plan(..., envelope=...)` 在**单个数据库事务**内原子完成：① 插入 `plans(job_id, plan_digest, plan, summary)`（`summary` 含待审 `oracle_summary`/`driver_summary`/`risk_banner`、≤256 KiB `driver_source` 及写入 `_HIDDEN_PLAN_SUMMARY_KEYS` 的 `driver_draft_audit`/`model_audit` 隐藏键）；② 将首份 child 从 `PREPARING` 迁至 `AWAITING_REVIEW` 并写入 `review_deadline_at`；③ 插入 `family_envelopes(family_id, envelope_digest, envelope_json, status='pending', review_deadline_at)`（与首份 child 共享同一截止时间，沿用现行 `state.py` `freeze_plan` 实现机制）。
   - **幂等键与锁序**：`plans` 以 `UNIQUE(job_id)` 保证同 `plan_digest` 重入幂等、异摘要抛 `PlanConflict`；`family_envelopes` 以 `UNIQUE(family_id, envelope_digest)` 与部分唯一索引 `family_envelopes_one_pending`（`WHERE status='pending'`）防重。`freeze_plan` 严格遵循 v0.2 不变量 #16 的全局锁序 **`jobs(family) FOR UPDATE → jobs(child) FOR UPDATE`**（与 `record_review`、`expire_review` 完全一致），杜绝死锁；后续轮次（`round >= 2`）经 `admission-v2` 自动准入，`admissions.seed_digest` 固定绑定本轮候选输入/驱动种子摘要。`state._POLICY_DENIED_ROUND_REASONS` 纳入 `DRIVER_UNAPPROVED`（与 `ENVELOPE_VIOLATION`/`ADMISSION_DENIED`/`HARNESS_REJECTED` 同列），确保单轮策略准入拒绝不会误终结 family；同时 **`state._is_policy_denied_round`** 必须结合 `_family_mode(request)` **显式排除人审首轮**（即 `mode != "guided" and child["round_no"] == 1` 时恒返回 `False`，仅对 policy 准入轮次——`guided` 的 `round >= 1` 与 `targeted_repro` 的 `round >= 2`——判定为 policy 拒轮），**`state._family_archive_disposition`** 对 `targeted_repro` 首轮 `round 1` 落 `BLOCKED`/`FAILED` 时与 `guided` 的 `campaign` 对称处理、直接返回 `("terminal", family_state, reason)` 收敛 family（绝不返回 `("wait",)` 导致 family 永久停在 `AGGREGATING` 并锁死 `_ACTIVE_SLOT_SQL`），且在 `targeted_repro` 且 `rounds_used >= 1` 时按 `campaign_job_id=None` 查询 `no_next_round`；**`state._check_transition_point`** 与 `workflow._transition_point` 均复用修正后的 `state._is_policy_denied_round`，禁止对 `BLOCKED` 的 `targeted_repro` `round 1` 开放转移决策点。
3. **跨进程 `BLOCKED` 归档分流（`child` 级 vs `family` 级）**：
   `execution.record_blocked` / `archive_blocked` 必须按 `job_kind` 区分两种 `BLOCKED` 包，确保跨进程触发的 `REVIEW_REJECTED` / `REVIEW_EXPIRED` 与准备期阻断均可离线自洽验包：
   - **`child` 级 `BLOCKED` 包（`job_kind ∈ {"campaign", "round"}`）**：从 DB 读取 `plans`（含 `plans.summary` 隐藏键 `driver_draft_audit`/`model_audit`）、`reviews`、`intake_records` 与 `attempts(stage='prepare')`；若存在冻结 `plan.json` 且 `plan.driver_spec.origin == "llm_drafted" and plan.parent_approval_digest is None`（或 `driver_prepare` 期 `llm_drafted` 阻断），**必同时归档** `driver/draft_audit.json`（`approved_by_review_digest = null`）与 `model/audit.json`（`report.model_audit` 非空）。
   - **`family` 级 `BLOCKED` 包（`job_kind == "family"`，无 `plan.json`）**：**不携带** child 专属的 `driver/draft_audit.json` 与 `model/audit.json`（`report.model_audit = null`）；若该 family 已落库 `intake_records`（即非 `intake` 前置阻断），可按 `intake_records` 归档 `intake/manifest.json` 并置 `manifest.intake_digest`/`report.intake` 非空，否则均为 `null`。
4. **`record_family_transition_decision` 与关键改造锚点与必守不变量**：
   - `record_family_transition_decision` 持久化在 **`audit_events`**（`job_id = family_id`、`stage = 'transition'`、`event_type = 'family_transition_decided'`）的 JSONB `detail` 列中，**不是独立 SQL 表**。
   - `targeted_repro` 模式下允许 `campaign_job_id = null`（仅适用 `after_round_no >= 1` 的决策点，函数跳过 `UUID(...)` 转换与 `campaign` 行查询）；写入 JSONB 时 `detail.campaign_job_id` 必须存为 JSON `null`（**严禁调用 `str(None)` 变成字符串 `"None"`**）；`_family_transition_decision_at` 幂等查询按 `(campaign_job_id, after_round_no)` 匹配，当 `campaign_job_id` 为 `null` 时使用 JSONB 精确匹配 `detail->'campaign_job_id' = 'null'::jsonb`。第 `k` 轮（`k >= 1`）`INCONCLUSIVE` 且无剩余候选输入/变异时记录 `no_next_round`（`NO_REMAINING_SEEDS`，沿用 v0.2 转移决策子码 `detail.reason_code`，非 §10.2 `detail.sub_reason`）驱动 family 收敛 `COMPLETED`。
   - **关键改造锚点与必守不变量**：下表列出核心模块与必守行为不变量，不作为穷尽私有辅助函数或易漂移代码行号的清单；T17–T21 实现期须以 Red→Green 测试覆盖全部受影响调用点。

| 核心模块与锚点 | 必守行为不变量（v3 / `targeted_repro` / `cve_auto`） | 归属任务 |
| --- | --- | --- |
| `state.claim_next` | 支持 `job_contract_versions=(2, 3)` 按 `submitted_at` FIFO 统一领取，同代守卫 `parent_job.job_contract_version = jobs.job_contract_version`，`RETURNING` 补出 `job_contract_version`/`family_id`；`QUEUED/PREPARING` 放行父为 `targeted_repro` 的 `round 1`（人批免 `admissions`、`round_no > 1` 强制 `admissions`） | T17a + T20 |
| `state.freeze_plan` / `_validate_later_v2_plan_in_tx` | 按 v2/v3 分派；支持 `targeted_repro` `round 1` 作为 `first_plan` 同事务写入首份 `family_envelopes` 与 `plans.summary`（含隐藏键 `driver_draft_audit`/`model_audit`，纳入 `_HIDDEN_PLAN_SUMMARY_KEYS`）；v3 校验冻结 `driver_spec`/`oracle_spec` 摘要绑定与 `admission-v2`，`cve_auto` 不查 `case_root` 注册表 | T17a + T20 |
| `state.propose_envelope` / `_assert_envelope_not_expanded` | 按 v2/v3 分派；v3 仅作用于 `AGGREGATING` family，不扩大请求上限，禁模式切换扩大（`fixed → targeted_repro`、`targeted_repro → guided`）、禁放大 `max_build_diagnose_rounds` 或无驱动实体单独改 `driver_digest`；`cve_auto` 走内置冻结基线 | T17a + T20 |
| `state.begin_execution` / `record_review` / `_record_family_review` | 扩展至 `IN (2, 3)` 并按 v2/v3 分派（v3 核对 `driver_digest`/`oracle_spec_digest`）；`_record_family_review` 显式区分 `guided → campaign`、`fixed`/`targeted_repro` → `round 1` | T17a + T20 |
| `state.policy_admit_round` / `record_admission` / `_ADMISSION_INPUT_KEYS` | 按 v2/v3 分派实现 `admission-v2`（§7.2.1）；`_ADMISSION_INPUT_KEYS` 支持 `source_bundle_digest` 并兼容 v2 键 | T17a + T20 |
| `state.create_round_child` / `check_round_derivation` / `guided_aggregating_families` | 扩展至 `IN (2, 3)`（`INSERT` 写入 `family["job_contract_version"]`）与 `mode ∈ {"guided", "targeted_repro"}`；`targeted_repro` 不要求 campaign，要求 `round 1` 满足 **`state = 'INCONCLUSIVE' AND evidence_status = 'archived'`** 且无活跃子任务 | T17a + T20 |
| `state._family_archive_disposition` / `_check_transition_point` / `record_family_transition_decision` / `family_transition_inputs` / `family_transition_decision` / `_transition_decision_detail` | `targeted_repro` 且 `after_round_no >= 1` 允许 `campaign_job_id = None`（跳过 `UUID` 与 campaign 查询，JSONB 精确匹配 `null`）；`_family_archive_disposition` 在 `targeted_repro` 且 `rounds_used >= 1` 时按 `campaign_job_id=None` 查询 `no_next_round`，且首轮 `round 1` 落 `BLOCKED`/`FAILED` 时与 `guided` `campaign` 对称直接返回 `("terminal", family_state, reason)` 收敛 family；`_check_transition_point` 复用修正后的 `_is_policy_denied_round`，禁对 `BLOCKED` 首轮开放决策点；无 campaign 时返回 `round 1` 计划与构建元数据 | T17a + T20 |
| `state._family_children` / `_family_status` / `_job_status_payload` / `_HIDDEN_PLAN_SUMMARY_KEYS` | 扩展至 `IN (2, 3)`；隐藏 `plans.summary` 中的 `driver_draft_audit`/`model_audit`；`_family_status` 与 `_job_status_payload` 读取 v3 摘要字段（`ecosystem`/`toolchain_profile`/`oracle_summary`/`driver_summary`/`risk_banner`），**`driver_source` 仅对待审首份计划通过 `_family_status()` 暴露，对 `_job_status_payload()` 与非待审状态隐藏** | T17a + T20 |
| `state._family_terminal_state` / `_POLICY_DENIED_ROUND_REASONS` / `_is_policy_denied_round` / `archive_family` | `_family_terminal_state` 按版本分派 `V3_BLOCKED_REASONS` 与 **`V3_FAILED_REASONS \| {"ANALYSIS_ERROR", "RUN_INCOMPLETE"}`**（后两者仅属作业级 `_family_terminal_state`，不进入证据包 `verdict.V3_FAILED_REASONS`）；`_POLICY_DENIED_ROUND_REASONS` 纳入 `DRIVER_UNAPPROVED`；`_is_policy_denied_round` 结合 `_family_mode` 显式排除人审首轮（`mode != "guided" and round_no == 1` 恒返回 `False`）；`archive_family` 向 T17b 的 `evidence.build_family_index` 透传 `schema_version=3`、`ecosystem`、`intake_digest` | T17a + T20 |
| `state.py` 其余版本分支与 `record_family_archive_failure` / `_ACTIVE_SLOT_SQL` | 全部 SQL `= 2` 与 Python `== 2`/`!= 2` 收口为 `is_family_contract(v)` / `IN (2, 3)` 并维持同代守卫（含 `record_family_archive_failure` 与 `v0.2.1` 对称收口）；`unarchived_blocked_campaign_children` 覆盖 `mode IN ('fixed','targeted_repro')`；`_family_mode` 识别三模式；`_ACTIVE_SLOT_SQL` 自 T17a 起覆盖 `IN (2, 3)` 全部非终态 | T17a + T20 |
| `evidence.py`（`family.json` v3 与分派） | `build_family_index`/`validate_family_index`/`load_family_index`/`finalize_family_index`（按版本比对封闭字段集）与 `export_family`（校验 `family.json` 与子包同代一致）显式分派 `schema_version ∈ {2, 3}`，保持 v2 9 键冻结不变、支持 v3 11 键（§8） | T17b |
| `workflow.py`（`run_worker` 与过渡/规划辅助） | `run_worker` 调用 `claim_next(..., job_contract_versions=(2, 3))` FIFO 领取；**消除重复 `_POLICY_DENIED_REASONS` 并让 `_transition_point` 复用修正后的 `state._is_policy_denied_round`**（排除人审首轮）；**准备期业务阻断归档白名单覆盖全部 v3 准备期 `BLOCKED` 原因码**（含 `UNSUPPORTED_ECOSYSTEM`/`INTAKE_FAILED`/`UNSUPPORTED_ORACLE`/`DRIVER_INVALID`/`DRIVER_UNAPPROVED`/`DEPENDENCY_MISMATCH`）；规划/过渡辅助按版本、生态与三模式分派 | T17a + T20 |
| `execution.py`（版本分派、阻断归档、复用、回放、限额与诊断） | 收口支持 `IN (2, 3)`、`targeted_repro`、`cve_auto` 与 `reuse_origin v3`；`archive_blocked`/`record_blocked` 支持 `{1,2,3}` 分派并落实上述 `child` vs `family` 阻断包分流（§7.3.3/§8.1）；复用装载与持久化路径（`_campaign_build_record`/`campaign_build_ref`/`_load_campaign_reuse`/`_do_reuse_build`）按生态/制品名解耦 `PARSER_OUTPUT`/`FUZZER_OUTPUT`/`crash_seeds` 硬编码（支持 `python-env.tar`）、校验源计划与复用轮计划一致性字段（`dependency_lock_digest`/`toolchain_profile`/`ecosystem`/`driver_digest`/`oracle_spec_digest`）、原样透传两版 `staged_materials` 与升级 `reused_from`（含 `source_plan_digest`），并按生态原样拷贝 `build/{version}/dependency_provenance.json` 与源 `build/diagnose_patches.json`；全链路按生态/制品分派 `128/256 MiB` 体积上限（含 `_verified_run_file` 解除 `/parser` 硬编码，配套 `sandbox.py` `build_with_spec`/`replay` 与 `evidence.py` v3 `256/640 MiB`）；`_do_replay` 对 `python` 不注空 `ASAN_OPTIONS`；T21 改造 `_run_step`/`_persist_build`/`_archive_only*`/`_default_step_timeout_seconds`（§6） | T17a + T17b + T19 + T20 + T21 |
| `store.py` / `release.py` | `store.submit` 支持 `schema_version=3`；`ReleaseStore.latest_evidence_bundle` 在 T17a–T21 维持 `= 1`，T22 升级参数化并由 `archived_bundle_preflight` 双分支透传（§9.1） | T17a + T22 |

5. **核心生命周期边 ↔ `audit_events` / `attempts` 投影映射规则（T21 路径一致性校验基准）**：
   `workflow.py:run_worker` 为命令式执行真相源，`orchestration.py:build_v3_graph`（[README §5](README.md)）为 16 节点/31 边拓扑契约。纯内存内部步骤（如单次准备通道内的 `intel → version → route → patch/source → hypothesis_aggregator → driver_prepare`）**不要求额外伪造合成事件**，T21 审计路径一致性测试按以下冻结的节点/生命周期投影规则将真实 `audit_events` 与 `attempts` 序列投影为 `build_v3_graph` 边序列并校验合法性：

| `build_v3_graph` 生命周期阶段 / 边 | 真实数据库观测投影来源（`audit_events` / `attempts`） |
| --- | --- |
| `prepare → AGGREGATING`（边 3） | `family` 作业建行并进入 `AGGREGATING` 状态事件 |
| `prepare → intake → intel`（边 1、6） / `intake → archive`（边 7） | `cve_auto` 首份 child 的 `attempts(stage='prepare', step_key LIKE 'prepare:intake_%')` 与 `intake_records` 落库或阻断归档事件（`UNSUPPORTED_ECOSYSTEM`/`INTAKE_FAILED`/`POLICY_DENIED`/`SOURCE_CONFLICT`/`DEPENDENCY_MISMATCH`） |
| `prepare → intel`（边 2） / `prepare → archive`（边 4） | `registered_case` 无 `prepare:intake_*` 记录进入准备；或前置阻断直接归档事件 |
| `intel → … → driver_prepare → review`（边 8,10,12/13,15/16,17,18） / 准备阻断（边 9,11,14,19） | 由 `attempts(stage='prepare', step_key='prepare:driver_prepare')`（若有）及 `plan_frozen` / `envelope_proposed` 事件折叠投影正常准备路径；若在准备期阻断则按 `reason_code` 投影对应阻断归档边 |
| `review → build`（边 20、21） / `review → archive`（边 22） | 人批 `review_recorded(approved)`（边 20）或策略 `admission_recorded`（边 21）；拒绝/过期/越界/未批阻断事件（边 22） |
| `build → build_diagnose`（边 23） / `build_diagnose → build`（边 24） / `build_diagnose → archive`（边 27） | `attempts(stage='execute', step_key LIKE 'build:%:r%')` 与 `build:diagnose:r<k>` 轮次序列及构建失败/预算耗尽归档事件 |
| `build_diagnose → campaign`（边 25） / `build_diagnose → verify`（边 26） | `attempts(stage='execute')` 中 fuzz campaign 步骤（边 25）或 6 次回放步骤（边 26） |
| `campaign`/`verify → hypothesis_aggregator`（边 28、31） / `→ archive`（边 29、30、5） | `audit_events(stage='transition', event_type='family_transition_decided')` 决策派下一轮（边 28/31）或 `no_next_round` + `archived` 收敛事件（边 29/30/5） |

### 7.4 持久化增量（迁移 `014_*.sql`、回滚加固前置与准备期租约）

延续 `pg_advisory_xact_lock(hashtext('datacon:migrations'))`、`001..014` 连续双跑幂等与 `release.ROLLBACK_COMPATIBLE_MIGRATIONS` 登记规则（`release._verify_rollback_migrations` 强制校验全部跨越迁移均已登记且 `sha256` 匹配）。

1. **回滚前置补丁 `v0.2.1`（`T17-pre`）与 `014_*.sql` 后向兼容证明**：
   - **现状风险（已核实）**：冻结的 `v0.2.0` 对 `job_contract_version = 3` 行，仅在 `claim_next`、`record_review`、`propose_envelope`、`archive_family` 等少数入口显式拒绝；在 `state._locked_job` 覆盖的全部入口（`freeze_plan`、`begin_execution`、`finish_execution`、`ensure_awaiting_review`、`block_job`、`mark_archiving`）、`expire_review`、`record_attempt`、`close_abandoned_attempts`、`assert_archive_fence`、`finalize_workflow`、`prepare_deadline_passed`、`record_family_archive_failure` 与 `execution._load_context`/`_budget_family_id`/`_build_report` 会**静默走 v1 分支**；`status()` 对 family 行走 `_family_status()`（v2 分支）、对 child 行走 `_job_status_payload()`，两者均无版本守卫；**尤为危险的是 `execution.record_blocked` 调用 `archive_blocked` 遇到 `version not in (1, 2)` 捕获异常转为 `EVIDENCE_WRITE_FAILED` 后，直接调用 `state.record_blocked_evidence` 将 v3 `BLOCKED` 行破坏性覆写为 `FAILED/EVIDENCE_WRITE_FAILED`**；直接 Python 调用 `store.submit` 时 `schema_version=3` 会落入 v1 INSERT；`_ACTIVE_SLOT_SQL` 对 v3 行漏计非终态活跃槽。
   - **前置加固**：升级 v0.3 前须先发布 **`v0.2.1` 加固补丁**（任务 `T17-pre`），将回滚目标下限提升至 **`≥ v0.2.1`**。`v0.2.1` 必须在以下全部入口显式拒绝 `job_contract_version NOT IN (1, 2)`：
     - **`state._locked_job`**（统一守卫 `freeze_plan`/`begin_execution`/`finish_execution`/`ensure_awaiting_review`/`block_job`/`mark_archiving`）；
     - **`state.record_blocked_evidence` 与 `execution.record_blocked`**（显式拒绝 v3 行，彻底阻断对 v3 `BLOCKED` 行的破坏性覆写）；
     - `state.record_attempt`、`close_abandoned_attempts`、`assert_archive_fence`、`finalize_workflow`、`prepare_deadline_passed`、`expire_review`、`claim_next`、`record_review`、`propose_envelope`、`archive_family`、`record_family_archive_failure`（仅允许 `job_contract_version = 2`，使 `state.py` 公开 DB 写入口 100% 闭合）；
     - `execution._load_context`、`_budget_family_id`、`_build_report` 与 `store.submit`（拒绝 `schema_version NOT IN (1, 2)`）；
     - `state.status()` 在 `_family_status()` 与 `_job_status_payload()` 两分支均加版本守卫（**同步在 `_STATUS_ROW_QUERY` 与 `probe` 查询补出 `job_contract_version`**），对 `NOT IN (1, 2)` 返回只读 `"unsupported_contract_version"` 视图；
     - `_ACTIVE_SLOT_SQL` 将任何非 `1/2` 版本的非终态行（含未同步 `BLOCKED`）计为 active。
   - **`014_*.sql` 对 `v0.2.1` 的后向兼容说明**：`014_*.sql` 必须登记进 `release.ROLLBACK_COMPATIBLE_MIGRATIONS`（含确切 `sha256`）。其改动对 v1/v2 写入行为完全透明：`jobs_job_contract_version_check` 放宽为 `IN (1, 2, 3)`、`jobs_identity_check` 与触发器扩展至 `IN (2, 3)` 并保留原异常子串、`jobs` 仅增可空列、`intake_records` 为独立新表，故回滚至 `≥ v0.2.1` 镜像后旧控制面在 014 schema 上正常工作。
2. **`014_*.sql` 必须幂等重建的 4 项数据库约束与触发器**（T17a 落地，保留全部既有异常子串确保 v2 历史测试零回归）：
   - **`jobs_job_contract_version_check`**：幂等重建为 `CHECK (job_contract_version IN (1, 2, 3))`。
   - **`jobs_identity_check`（沿用原约束名）**：幂等重建，将 v2 分支扩展为 `job_contract_version IN (2, 3)`（v3 完整复用 family/campaign/round 身份形状约束；`jobs_v2_identity_not_null` 自动保护非 v1 行）。
   - **`datacon_jobs_parent_guard()` 与 `jobs_parent_guard` 触发器重建**：`CREATE OR REPLACE FUNCTION datacon_jobs_parent_guard()`（`parent_version IN (2, 3)` + 同代约束 `NEW.job_contract_version IS NOT DISTINCT FROM parent_version` + `parent_kind = 'family'` + `parent_state = 'AGGREGATING'` + 保留既有异常子串），且**必须重建触发器** `DROP TRIGGER IF EXISTS jobs_parent_guard ON jobs; CREATE TRIGGER jobs_parent_guard BEFORE INSERT OR UPDATE OF parent_job_id, job_contract_version ON jobs FOR EACH ROW EXECUTE FUNCTION datacon_jobs_parent_guard();`。
   - **`datacon_jobs_parent_demotion_guard()` 精确判据**：当 `OLD.job_contract_version IN (2, 3) AND OLD.job_kind = 'family'` 时，函数内部**必须**校验 `NEW.job_contract_version IS DISTINCT FROM OLD.job_contract_version OR NEW.job_kind IS DISTINCT FROM 'family'`（严禁误写为 `NOT IN (2, 3)`），保留异常子串 `jobs_family_parent_demotion_with_live_child`。
3. **`jobs` 增量列、`intake_records` 表与准备期分步 checkpoint 存储位置**：
   - `jobs` 新增可空列 `ecosystem TEXT`、`toolchain_profile TEXT`、`intake_digest TEXT`；
   - 新增 `intake_records` 表：`(intake_id UUID PK, family_id UUID NOT NULL REFERENCES jobs(job_id), cve_id TEXT NOT NULL, ecosystem TEXT NOT NULL, intake_digest TEXT NOT NULL, manifest_json JSONB NOT NULL, bundle_digest TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(), CONSTRAINT intake_records_family_unique UNIQUE (family_id), CONSTRAINT intake_records_digest_format CHECK (intake_digest ~ '^sha256:[0-9a-f]{64}$'), CONSTRAINT intake_records_bundle_digest_format CHECK (bundle_digest ~ '^sha256:[0-9a-f]{64}$'))`；以 `UNIQUE(family_id)` 保证每 family 至多一份不可变物化记录，后续 child 与节点重入按 `family_id` 幂等复用（仅在完成受支持生态 `{c_cpp, python}` 的 Git 打包与依赖锁物化后落库；`UNSUPPORTED_ECOSYSTEM` 在拉取 Git 前即阻断，**不写入 `intake_records`**）；
   - `family_envelopes` 与 `plans` **不增设冗余独立列**，以 `envelope_json` 与 `plan` JSONB 为唯一真相源；
   - **准备期分步 checkpoint 存储位置**：直接复用既有 `attempts` 表（`migrations/002_workflow.sql`，`stage = 'prepare'`，固定 `step_key` 如 `prepare:intake_advisory`、`prepare:intake_git`、`prepare:intake_deps`、`prepare:driver_prepare`，沿用 `UNIQUE(job_id, stage, step_key, attempt_no, generation)`），不新增冗余 checkpoint 表；物化完成后由 `intake_records` 持久化最终不可变清单。
4. **准备期租约续期心跳（T17c 落地，与现有列名 `generation` 对齐）**：
   - **已核实现状**：`jobs` 表租约代次列名为 **`generation`**，`prepare_deadline_at` 允许为 `NULL`（`migrations/002_workflow.sql`）；现有代码无心跳实现，仅有 `begin_execution`、`mark_archiving`、`assert_archive_fence` 三处显式延期点；`LEASE_SECONDS = 600`，`prepare_seconds` 默认值与上限均为 `600`。
   - **真实触发条件与 fencing（杜绝自我吊销与 `LEAST(ts, NULL)` 无限续期）**：当 worker 配置较短租约以加快崩溃切换（`lease_seconds < prepare_seconds`，例如 `lease_seconds = 120`）或单步网络物化耗时接近当前 `lease_expires_at` 时，准备期心跳执行：
     ```sql
     UPDATE jobs
     SET lease_expires_at = LEAST(clock_timestamp() + make_interval(secs => %s), prepare_deadline_at),
         updated_at = clock_timestamp()
     WHERE job_id = %s
       AND generation = %s
       AND state = 'PREPARING'
       AND lease_expires_at IS NOT NULL
       AND lease_expires_at > clock_timestamp()
       AND prepare_deadline_at IS NOT NULL
       AND prepare_deadline_at > clock_timestamp()
     RETURNING lease_expires_at
     ```
     当 `RETURNING` 返回 0 行时，心跳线程必须立即中止并交由主流程判定 `StaleGeneration` 或 `DEADLINE_EXCEEDED`，彻底杜绝 `prepare_deadline_at <= now < lease_expires_at` 自我吊销租约及 PostgreSQL `LEAST(ts, NULL) = ts` 导致无限续期的缺陷。
5. **T17b → T17a → T17c 代码收口分工（消除虚假并行）**：
   - **T17b（先置契约底座）**：Request/Plan（38 键输入/37 键哈希，含 `oracle_spec`/`driver_spec`）/Envelope/ExperimentSpec v3、v3 限额三表与零 swap 内存约束、`plan_summary` v3、无状态纯数据契约算子 `apply_build_patch(build_spec, op) -> BuildSpec` 与 `BuildPatch`/`build/diagnose_patches.json` 静态结构及允许列表校验器（不依赖容器/数据库/执行期诊断循环）、Evidence v3 显式分派 `{1, 2, 3}`（未知版本 fail-closed）、45 角色骨架与 `family.json` v3（11 键）及 `evidence.py` `build_family_index`/`validate_family_index`/`load_family_index`/`finalize_family_index`/`export_family` `{2, 3}` 分派、`verdict.py` `V3_*` 原因码表、收紧三处 `_ref` 并改造 `evidence.resolve_evidence_ref`（§11）、前置引入 `tree-sitter-python`/`tree-sitter-cpp`/`packaging`/`resolvelib`；
   - **T17a（依赖 T17b）**：迁移 `014_*.sql`（含 `ROLLBACK_COMPATIBLE_MIGRATIONS` 登记）、`state.py`/`store.py`/`workflow.py`/`execution.py` 全仓版本分支收口与 `_ACTIVE_SLOT_SQL` 覆盖 `IN (2, 3)` 排空门禁；
   - **T17c（依赖 T17a）**：`safe_http` 缺口补齐、`intake` 归一化/Git 物化、准备期 `attempts` 分步 checkpoint 与 `generation` fencing 租约续期心跳。

## 8. Evidence v3（45 角色与条件必需矩阵）

- 新增 `SCHEMA_VERSION_V3 = 3`；`verify_bundle` 显式分派 `manifest.schema_version ∈ {1, 2, 3}`，未知版本一律 fail-closed。
- **v3 证据包体积上限分派（T17b）**：`evidence.py` 保持 v1/v2 冻结常量（`MAX_FILE_BYTES = 128 MiB`、`MAX_TOTAL_BYTES = 256 MiB`）不变，为 v3 显式新增 **`MAX_FILE_BYTES_V3 = 256 MiB`** 与 **`MAX_TOTAL_BYTES_V3 = 640 MiB`**（容纳双版本各 256 MiB `python-env.tar` + 128 MiB 日志/报告/清单余量），并在 `_read_artifact`、`write_bundle`、`_validate_entry` 与 `_read_listed_files` 中按 `schema_version` 分派。
- `manifest` 在 v2 基础上新增 5 个封闭字段：`ecosystem`、`toolchain_profile`、`oracle_spec_digest`、`driver_digest`、`intake_digest`，按 `bundle_kind` 执行严格可空契约（防止早期 `BLOCKED` 包触发 `INVALID_MANIFEST` 并被 `state.record_blocked_evidence` 覆写为 `FAILED/EVIDENCE_WRITE_FAILED`）：
  - **`bundle_kind ∈ {"execution", "campaign"}`**：`manifest` 前 4 新字段（`ecosystem`、`toolchain_profile`、`oracle_spec_digest`、`driver_digest`）与 `report.oracle`、`report.build_diagnose`、`report.model_audit` **必填非空**；`manifest.intake_digest` 与 `report.intake` 在 `target.mode == "cve_auto"` 下**必填非空**、在 `target.mode == "registered_case"` 下**固定为 `null`**；`report.detected_ecosystem` **固定为 `null`**。离线 `verify_bundle` v3 强制核验 `plan.oracle_spec_digest == digest_json(plan.oracle_spec) == envelope.oracle_spec_digest == manifest.oracle_spec_digest`、`plan.driver_digest == digest_json(plan.driver_spec) == envelope.driver_digest == manifest.driver_digest`，以 `plan.driver_spec.origin == "llm_drafted" and plan.parent_approval_digest is None` 为判定 `driver/draft_audit.json` 条件必需的唯一权威来源，并在完整 `execution` 中基于 `plan.oracle_spec`、`verify/oracle_trace.json` 与 6 次回放日志独立重算全部三类 Oracle 判定规则与内部一致性。**v3 显式继承 v2 `partial_execution` 豁免规则**（`bundle_kind == "execution"` 且 `verdict == "FAILED"`，或 `verdict == "INCONCLUSIVE"` 且尚无规则回放轨迹，覆盖构建期失败 `FAILED/BUILD_FAILED`、`FAILED/BUILD_PATCH_REJECTED`、`FAILED/BUDGET_EXHAUSTED`、`FAILED/DEPENDENCY_MISMATCH`、`FAILED/REUSE_MISMATCH` 与 `INCONCLUSIVE/RUN_INCOMPLETE`）：`partial_execution` 包仍要求上述 `manifest`/`report` 核心字段非空，但在 `python` 生态未完成双版构建时允许 `report.dependency_provenance` 为 `null`（构建/探针/判定轨迹/回放角色按 §8.1 条件存在规则校验）；完整 `execution`（`verdict ∈ {"REPRODUCED", "NOT_REPRODUCED"}` 或已形成六回放轨迹的 `INCONCLUSIVE`）及 `campaign` 维持 §8.1 全量必需角色与非空字段校验不变。
  - **`bundle_kind == "blocked"`（按 `job_kind` 区分 `child` 级与 `family` 级 `BLOCKED` 包）**：`manifest` 5 个新字段以及 `report.intake`、`report.oracle`、`report.build_diagnose`、`report.dependency_provenance`、`report.detected_ecosystem` 均**允许为 `null`**（其中 `report.dependency_provenance` 与 `report.build_provenance` 一致，在 `blocked` 包未执行构建时恒为 `null`）；若阻断前已产出对应值并归档了相应文件（如 `intake/manifest.json`、`plan.json`、`driver/draft_audit.json`），则对应 manifest/report 字段必须非空且与归档文件摘要及字段保持双向一致校验。具体分流：① **`child` 级 `BLOCKED` 包（`campaign`/`round`）**：若存在冻结 `plan.json` 且 `plan.driver_spec.origin == "llm_drafted" and plan.parent_approval_digest is None`（含跨进程 `REVIEW_REJECTED`/`REVIEW_EXPIRED`），或 `driver_prepare` 期 `llm_drafted` 阻断，必同时归档 `driver/draft_audit.json`（`approved_by_review_digest = null`）与 `model/audit.json`（`report.model_audit` 非空）；② **`family` 级 `BLOCKED` 包（无 `plan.json`）**：不携带 child 专属的 `driver/draft_audit.json` 与 `model/audit.json`（`report.model_audit = null`）；若该 family 已落库 `intake_records`（非 `intake` 前置阻断），可归档 `intake/manifest.json` 并置 `manifest.intake_digest`/`report.intake` 非空，否则均为 `null`。对于 `UNSUPPORTED_ECOSYSTEM` 的 `blocked` 包，固定 `manifest.ecosystem = null`、`report.intake = null`，由封闭可空字段 **`report.detected_ecosystem: string | null`** 记录识别出的生态名称（与 `audit_events.detail.detected_ecosystem` 一致），其余全部情形 `report.detected_ecosystem` 恒为 `null`；未归档 `model/audit.json` 时 `report.model_audit` 固定为 `null`。
- **完整角色表（45 个角色）** = v0.2 完整 40 个角色 + v0.3 新增 5 个固定路径角色：
  1. `intake_manifest`（`intake/manifest.json`）
  2. `dependency_provenance`（`build/{version}/dependency_provenance.json`）
  3. `oracle_trace`（`verify/oracle_trace.json`）
  4. `driver_draft_audit`（`driver/draft_audit.json`）
  5. `build_diagnose_patches`（`build/diagnose_patches.json`）

- **Evidence v3 多调用 `model/audit.json` 结构**：由于单任务内可能依次发生 `hypothesis`、`driver_draft` 与 `build_patch_suggestion` 多次模型调用，v3 的 `model/audit.json` 升级为封闭多调用文档：
  ```json
  {
    "schema_version": 3,
    "job_id": "<uuid>",
    "calls": [
      {
        "call_id": "call-001",
        "output_kind": "hypothesis",
        "job_id": "<uuid>",
        "stage": "hypothesis_aggregator",
        "provider": "offline",
        "model_version": null,
        "prompt_version": null,
        "allowed_fields_digest": "sha256:...",
        "redaction_version": "redaction-v1",
        "request_digest": null,
        "response_digest": null,
        "duration_seconds": 0,
        "outcome": "offline",
        "record_digest": "sha256:..."
      }
    ]
  }
  ```
  `calls` 为非空数组（离线模式至少含 1 条 `provider="offline", outcome="offline"` 记录）；每条记录完整包含 v2 的 11 个审计字段加上 `call_id`、`output_kind`（封闭枚举 `"hypothesis" | "driver_draft" | "build_patch_suggestion"`）与 `record_digest`（对该条记录去除 `record_digest` 后的规范化 JSON 计算 `sha256`），且每条记录的 `job_id` 必须等于顶层 `job_id` 与 manifest 的 `job_id`（保留本包内 `calls[].job_id == manifest.job_id` 不变量）。跨文件模型审计摘要绑定按场景严格分派：
  1. **`driver/draft_audit.json.model_audit_digest`**：仅在实际执行 P3 草拟的首份 child（`parent_approval_digest == null`，即 `campaign` 或首轮 `round 1`，以及 `driver_prepare` 阶段 `llm_drafted` 阻断包）强制携带 `driver/draft_audit.json`，并强制校验其 `model_audit_digest` 精确命中本包 `model/audit.json.calls[]` 中 `output_kind == "driver_draft"` 的 `record_digest`；后续派生轮次（`parent_approval_digest != null`，仅只读复用已批准 `driver_digest`、绝不重新草拟）**不携带** `driver/draft_audit.json`（豁免该角色，避免跨 `job_id` 伪绑定）。
  2. **`BuildPatch.model_audit_digest`**：非复用轮（源构建，`reuse_origin == null`）强制校验每条 `source == "model"` 的 `BuildPatch.model_audit_digest` 精确命中本包 `model/audit.json.calls[]` 中 `output_kind == "build_patch_suggestion"` 的对应 `record_digest`（`source == "rule"` 须为 `null`）；复用轮（`reuse_origin != null`）因 `build/diagnose_patches.json` 系原样只读拷贝自源构建（`plan_digest == source_plan_digest != manifest.plan_digest`）且本轮不运行 `build_diagnose`，离线 `verify_bundle` v3 对该文件内 `BuildPatch.model_audit_digest` 仅校验格式与来源一致性（`source == "model"` 为合法 `sha256`，`source == "rule"` 为 `null`），**不要求在复用轮自身的 `model/audit.json` 中命中源构建的模型调用**（源调用绑定已由源构建包独立验包及 family 归档导出验包闭环担保）。
- **v3 `report.model_audit` 封闭多调用摘要与离线绑定**：在归档了 `model/audit.json` 的包（全部 `execution`/`campaign` 包，以及携带 `llm_drafted` `driver/draft_audit.json` 的 `blocked` 包）中，`report.model_audit` 固定为 `{"schema_version": 3, "calls_count": int, "calls": [{"call_id", "output_kind", "provider", "model_version", "prompt_version", "allowed_fields_digest", "redaction_version", "outcome", "record_digest"}, ...]}`，离线验包器校验 `calls_count == len(model/audit.json.calls)` 且 `report.model_audit.calls` 与 `model/audit.json.calls` 逐项按序严格一致（不复用 v2 的单调用 6 字段对象）；**当 `blocked` 包未归档 `model/audit.json` 时，`report.model_audit` 固定为 `null`**。
- **`cve_auto` 下 `intel/snapshot.json` 与 `report.intel` 多源归一化结构**：
  - `registered_case` 保持 v2 单源 `intel/snapshot.json` + `intel/license.json` + `report.intel`（3 字段）结构不变；
  - `cve_auto` 下 `intel/snapshot.json` 采用 v3 多源归一化结构：`{"schema_version": 3, "case_id": null, "cve_id": "...", "collected_at": "<IntakeManifest.materialized_at>", "sources": [{"provider", "source_url", "fetched_at", "http_status", "snapshot_digest", "redirect_chain_digest", "body_base64"}, ...], "content_digest": "sha256:..."}`（`content_digest == digest_json(sources)`）；`report.intel` 为封闭对象 `{"mode": "cve_auto", "content_digest": "sha256:...", "sources_count": int, "spdx_id": "<代码仓 SPDX>", "redirect_chain_digests": ["sha256:...", ...]}`，离线验包器将其与 `intel/snapshot.json`、`plan.intel` 及 `intake/manifest.json`（`license_record.spdx_id` 及 `advisory_sources[]` 摘要/重定向链摘要）双向强绑定。

### 8.1 按 `(ecosystem, oracle.kind, target.mode, bundle_kind)` 的必需角色与路径矩阵

`evidence.py` v3 布局校验必须显式放行新增固定路径：`intake/manifest.json`、`build/{version}/dependency_provenance.json`、`build/{version}/python-env.tar`（`build_artifact`）、`verify/oracle_trace.json`、`driver/draft_audit.json` 与 `build/diagnose_patches.json`。

| 维度条件 | 必需角色与固定路径 | 豁免 / 可选规则 |
| --- | --- | --- |
| 基础（完整 `execution` / `campaign`） | `report.json`（`report_json`）、`report.md`（`report_markdown`）、`plan.json`（`plan`）、`envelope.json`（`envelope`）、`budget/snapshot.json`（`budget_snapshot`）、`metadata/execution.json`（`execution_metadata`）、`probe`、`model/audit.json`（`model_audit`，v3 多调用结构）、`intel/snapshot.json`（`intel_snapshot`）、两版 `build_metadata`/`build_log`/`build_artifact` | `execution` 恰好包含 `review.json`（`review`，人批首轮）**XOR** `admission.json`（`admission`，policy 准入后续轮），不得双缺或并存；`campaign` 另必含 `review.json`、`fuzz_log`、`fuzz_provenance`；完整 `execution` 指 `verdict ∈ {"REPRODUCED", "NOT_REPRODUCED"}` 或已形成六回放轨迹的 `INCONCLUSIVE`（部分执行见下方 `partial_execution` 行） |
| `partial_execution`（沿用 v2 规则：`bundle_kind == "execution"` 且 `verdict == "FAILED"`，或 `verdict == "INCONCLUSIVE"` 且尚无规则回放轨迹） | **仍强制必填**：`report.json`、`report.md`、`plan.json`、`envelope.json`、`budget/snapshot.json`、`metadata/execution.json`、`model/audit.json`、`intel/snapshot.json`、`review.json` **XOR** `admission.json`，以及 `cve_auto` 下的 `intake/manifest.json`（`registered_case` 下为 `metadata/case.json` + `intel/license.json`）；`manifest` 前 4 新字段与 `report.oracle`/`report.build_diagnose`/`report.model_audit`（及 `cve_auto` 下 `manifest.intake_digest`/`report.intake`）仍必填非空 | **条件存在校验（存在则强制完整校验，未产出允许省略）**：`probe`、两版 `build_metadata`/`build_log`/`build_artifact`/`build_provenance`/`dependency_provenance`、`verify/oracle_trace.json`、`replay_*` 与 `report.dependency_provenance`（未完成双版 Python 构建时允许为 `null`）；覆盖 `FAILED/BUILD_FAILED`、`FAILED/BUILD_PATCH_REJECTED`、`FAILED/BUDGET_EXHAUSTED`、`FAILED/DEPENDENCY_MISMATCH`、`FAILED/REUSE_MISMATCH` 与无回放 `INCONCLUSIVE/RUN_INCOMPLETE` |
| `target.mode == "cve_auto"`（非 `blocked`） | `intake/manifest.json`（`intake_manifest`）；`intel/snapshot.json` 采用 v3 多源归一化结构（`case_id: null`）并与 `intake/manifest.json`、`report.intel` 强绑定 | 豁免 `metadata/case.json`（`case_config`）；以 `intake/manifest.json` 中的 `license_record`（代码仓 SPDX 许可）替代旧单源 `intel/license.json`（`license_record` 角色），豁免重复归档，避免两套不兼容 license schema 并存 |
| `target.mode == "registered_case"`（非 `blocked`） | `metadata/case.json`（`case_config`）、`intel/license.json`（`license_record`）；`intel/snapshot.json` 与 `intel/license.json` 沿用 v2 单源结构且 `case_id` 非空与 plan 一致 | 不含 `intake_manifest` |
| `ecosystem == "c_cpp"`（完整 `execution` / `campaign`） | 两版 `build_provenance`（`compile_commands.json`、`cc-shim.log` 或 `shell-face.log`） | `dependency_provenance` 可选；`partial_execution` 按条件存在校验 |
| `ecosystem == "python"`（完整 `execution` / `campaign`） | 两版 `build/vulnerable/dependency_provenance.json` 与 `build/fixed/dependency_provenance.json`（`dependency_provenance`），两版 `build/{version}/python-env.tar`（`build_artifact`） | 豁免 C 编译核对面 `build_provenance`；`report.build_provenance` 取 `null` 并增补 `report.dependency_provenance` 摘要（含 `interpreter_version`/`python_flags`/`lock_digest`/`packages_count`/`comparable`）；**Python 复用轮（`reuse_origin != null`）强制校验归档的两版 `build/{version}/dependency_provenance.json` 原始字节 SHA-256 等于 `build_ref.artifacts.<version>.dependency_provenance_digest`（并与 `reuse_origin.artifacts.<version>.dependency_provenance_digest` 一致，不等报 `REUSE_MISMATCH`）**；`partial_execution` 未完成双版构建时允许省略上述文件并置 `report.dependency_provenance = null` |
| 完整 `execution` 且 `oracle.kind == "sanitizer_crash"` | `verify/oracle_trace.json`（`oracle_trace`）、`normal_output`、`normal_error`、`asan_log`、`replay_stdout`、`replay_metadata` | `replay_stderr` 可选；离线验包基于 `plan.oracle_spec`、`oracle_trace` 与 6 次回放日志独立重算；`partial_execution` 按条件存在校验 |
| 完整 `execution` 且 `oracle.kind ∈ {"exception_differential","security_canary"}` | `verify/oracle_trace.json`（`oracle_trace`）、`normal_output`、`normal_error`、`replay_stdout`、`replay_stderr`、`replay_metadata` | 豁免 `asan_log`；离线验包基于 `plan.oracle_spec`、`oracle_trace` 与 6 次回放日志独立重算；`partial_execution` 按条件存在校验 |
| `plan.driver_spec.origin == "llm_drafted"` 且 `plan.parent_approval_digest is None`（含 `driver_prepare` 期 `llm_drafted` 阻断包与 `REVIEW_REJECTED`/`REVIEW_EXPIRED` child 阻断包） | `driver/draft_audit.json`（`driver_draft_audit`） | 离线验包以冻结在 `plan.json` 内的 `plan.driver_spec.origin` 为唯一权威来源；强制校验 `model_audit_digest` 精确命中本包 `model/audit.json.calls[]` 中 `output_kind == "driver_draft"` 的 `record_digest`；**后续派生轮次（`plan.parent_approval_digest is not None`，仅只读复用已批准 `driver_digest`、绝不重新草拟）不携带 `driver/draft_audit.json`（豁免该角色，避免跨 `job_id` 伪绑定）**；其他 `origin` 可选省略 |
| `build_diagnose` 应用了 ≥ 1 个 `BuildPatch`（或 `reuse_origin != null` 且源构建含补丁） | `build/diagnose_patches.json`（`build_diagnose_patches`） | 0 补丁时可选省略；**`build/{version}/metadata.json.build_recipe_digest` 在 v3 记录当轮实际构建的 `effective_build_spec_digest`**（0 补丁等于 `plan.build_recipe_digest`，≥ 1 补丁等于重放 `build/diagnose_patches.json` 后的 `effective_build_spec_digest`），离线验包校验两版该字段等于重放结果且两版相等，不与不可变的 `plan.build_recipe_digest` 强比；复用轮在源构建含补丁时**必须原样只读拷贝**源构建归档的 `build/diagnose_patches.json`（禁止改写字节，故其 `plan_digest == source_plan_digest` 恒成立且不等于本轮 `manifest.plan_digest`）；`BuildPatch.model_audit_digest` 离线校验分派：非复用轮（`reuse_origin == null`）强制校验每条 `source == "model"` 命中本包 `model/audit.json.calls[]` 中 `output_kind == "build_patch_suggestion"` 的 `record_digest`（`source == "rule"` 须为 `null`），复用轮（`reuse_origin != null`）仅校验格式与来源一致性（`source == "model"` 为合法 `sha256`、`source == "rule"` 为 `null`）、不要求命中复用轮自身的 `model/audit.json`；离线 `verify_bundle` v3 同时校验文件字节 SHA-256 为 `diagnose_patches_digest`、`diagnose_patches.plan_digest == diagnose_patches.source_plan_digest == manifest.reuse_origin.source_plan_digest == report.reuse_origin.source_plan_digest == build/{version}/metadata.json.reused_from.source_plan_digest`、`diagnose_patches.initial_build_spec_digest == digest_json(plan.build_spec)` 与两版 `build/{version}/metadata.json` 含合法对象 `staged_materials`（缺失或非对象即报 `REUSE_MISMATCH`），并按 §6 `apply_build_patch` 与 §7.3 冻结公式重算 `effective_build_spec` 与 `build_ref.build_inputs_digest`（0 补丁省略该文件时统一从 `manifest.reuse_origin.source_plan_digest` 读取并核验其等于 `report.reuse_origin.source_plan_digest` 与两版 `build/{version}/metadata.json` 的 `reused_from.source_plan_digest`，同时校验两版 `staged_materials` 合法对象，以 `diagnose_patches_digest = null`、`effective_build_spec = plan.build_spec` 重算；不等报 `REUSE_MISMATCH`） |
| `bundle_kind == "blocked"`（区分 `child` 级与 `family` 级） | `report.json`、`report.md` | `manifest` 新增 5 字段与 `report.intake`/`report.oracle`/`report.build_diagnose`/`report.dependency_provenance`/`report.detected_ecosystem` 均允许为 `null`（`report.dependency_provenance` 未执行构建时恒为 `null`）；`UNSUPPORTED_ECOSYSTEM` 不产出 `intake/manifest.json`，固定 `manifest.ecosystem = null`、`report.intake = null`，由 `report.detected_ecosystem` 记录识别生态名；**`child` 级 `BLOCKED` 包**若存在冻结 `plan.json` 且 `plan.driver_spec.origin == "llm_drafted" and plan.parent_approval_digest is None`（含跨进程 `REVIEW_REJECTED`/`REVIEW_EXPIRED`）或 `driver_prepare` 期 `llm_drafted` 阻断，必同时归档 `driver/draft_audit.json`（`approved_by_review_digest = null`）与 `model/audit.json`（`report.model_audit` 非空）；**`family` 级 `BLOCKED` 包（无 `plan.json`）**不携带 `driver/draft_audit.json` 与 `model/audit.json`（`report.model_audit = null`），已落库 `intake_records` 时可归档 `intake/manifest.json` 并置 `manifest.intake_digest`/`report.intake` 非空，否则均为 `null` |

- `report` 在 v2 基础上新增摘要对象与封闭可空字段：`intake`（`cve_id`、`ecosystem`、`intake_digest`、`artifact_source_kind`）、`oracle`（`kind`、`match_mode`、`oracle_rules_version`、`oracle_spec_digest`）、`build_diagnose`（`rounds_used`、`applied_patches_count`、`rule_patches_count`、`model_patches_count`、`effective_build_spec_digest`；**复用轮口径**：当 `reuse_origin != null` 时，`effective_build_spec_digest` 取重放或无补丁透传后的生效构建摘要，而 `rounds_used`、`applied_patches_count`、`rule_patches_count`、`model_patches_count` 固定记 `0`，真实反映本轮未运行构建诊断，源构建补丁链与计数由随包拷贝的 `build/diagnose_patches.json` 与源包 `report.build_diagnose` 记录）、`dependency_provenance`（`python` 生态完整 `execution`/`campaign` 非空，`partial_execution` 未完成双版构建时允许为 `null`，`blocked` 未执行构建时恒为 `null`，`c_cpp` 无外部锁时为 `null`；`python` 下 `report.build_provenance = null`）、`detected_ecosystem`（`string | null`，仅 `UNSUPPORTED_ECOSYSTEM` 阻断包非空并记录识别出的生态名，与 `audit_events.detail.detected_ecosystem` 一致，**其余全部情形恒为 `null`**）。可空规则与上文严格一致：① `execution`/`campaign` 下 `report.oracle`、`report.build_diagnose`、`report.model_audit` **必填非空**，`report.intake` 在 `target.mode == "cve_auto"` 下**必填非空**、在 `target.mode == "registered_case"` 下**固定为 `null`**，`report.detected_ecosystem` **固定为 `null`**，`report.dependency_provenance` 在 `python` 完整 `execution`/`campaign` 必填非空、在 `partial_execution` 未完成双版构建时允许为 `null`；② `bundle_kind == "blocked"` 时 `report.intake`、`report.oracle`、`report.build_diagnose`、`report.dependency_provenance`、`report.detected_ecosystem` 均允许为 `null`（其中 `report.dependency_provenance` 与 `report.build_provenance` 一致，未执行构建时恒为 `null`；若已归档对应证据文件则对应字段须非空并双向一致）；`blocked` 包携带 `llm_drafted` `driver/draft_audit.json` 时须同步归档 `model/audit.json` 且 `report.model_audit` 非空，未归档 `model/audit.json` 时 `report.model_audit` 固定为 `null`。
- **`family.json`（`schema_version = 3`）封闭 11 键契约与 `evidence.py` 分派（归属 `T17b`）**：
  - 保留 v2 全部 **9 键**（`schema_version` [固定 `3`]、`kind` [固定 `"family_index"`]、`family_id`、`state`、`created_at`、`family_approval_digest`、`rounds`、`campaign`、`budget`）+ 新增 **2 键**：`ecosystem`（封闭枚举 `"c_cpp" | "python"`）与 `intake_digest`（`cve_auto` 必填 `sha256:<64-hex>`，`registered_case` 固定 `null`），共 **11 个封闭字段**；仍不作为 `bundle_kind` 参与 `verify_bundle`。
  - `evidence.py` 的 `build_family_index`、`validate_family_index`、`load_family_index`、`finalize_family_index`（按版本比对封闭字段集）与 `export_family`（校验 `family.json` 与全部子包同代一致）显式分派 `schema_version ∈ {2, 3}`，保持 v2 9 键冻结行为不变；上述 `evidence.py` 改造明确归属 **`T17b`**（先于 `T17a`/`T20` 的 `state.archive_family` 调用）。

## 9. Release Manifest v2 与 CLI 变化

### 9.1 Release Manifest `contract_version = 2`（T22 切换）

T17a–T21 期间发布 manifest 维持 `contract_version = 1`；T22 切换至 `contract_version = 2`，在既有封闭字段基础上新增 `toolchain_profiles` 数组，统一绑定全部官方工具链镜像的摘要、SBOM 与 Trivy 扫描报告（`toolchain_image_digest` 保留指向 `c_cpp-clang19-v1` 摘要以兼容历史校验）：

```json
{
  "schema_version": 1,
  "contract_version": 2,
  "source_commit": "<40-char-sha>",
  "control_plane_image_id": "sha256:...",
  "wheel_digest": "sha256:...",
  "toolchain_image_digest": "sha256:...",
  "toolchain_profiles": [
    {
      "profile_id": "c_cpp-clang19-v1",
      "ecosystem": "c_cpp",
      "image_digest": "sha256:...",
      "sbom_digest": "sha256:...",
      "scan_report_digest": "sha256:..."
    },
    {
      "profile_id": "c_cpp-clang19-v2",
      "ecosystem": "c_cpp",
      "image_digest": "sha256:...",
      "sbom_digest": "sha256:...",
      "scan_report_digest": "sha256:..."
    },
    {
      "profile_id": "python-3.12-v1",
      "ecosystem": "python",
      "image_digest": "sha256:...",
      "sbom_digest": "sha256:...",
      "scan_report_digest": "sha256:..."
    }
  ],
  "migration_version": "014_v3_contract_and_intake.sql",
  "migrations": [{"file": "001_create_jobs.sql", "sha256": "sha256:..."}],
  "sbom_digest": "sha256:...",
  "test_report_digest": "sha256:...",
  "scan_report_digest": "sha256:...",
  "created_at": "2026-12-17T00:00:00Z"
}
```

**Release v2 SBOM 校验口径、多工具链产物命名与 `ReleaseStore` 升级约束**：
- **多工具链报告命名约定与逐项校验**：Release Manifest `contract_version = 2` 的 `artifacts_dir` 对 `toolchain_profiles[]` 各项冻结固定命名约定：**`sbom-<profile_id>.cdx.json`** 与 **`trivy-<profile_id>.json`**（例如 `sbom-c_cpp-clang19-v2.cdx.json`、`trivy-python-3.12-v1.json`）；`release.verify_sbom_report` 按镜像生态参数化：`c_cpp` 工具链镜像（`c_cpp-clang19-v1`、`c_cpp-clang19-v2`）仅要求包含 `pkg:deb/` 组件（不强制 `pkg:pypi/`），控制面镜像与 `python` 工具链镜像（`python-3.12-v1`）要求同时包含 `pkg:deb/` 与 `pkg:pypi/` 组件。`verify_manifest_evidence` 必须按 `toolchain_profiles[]` 逐项比对文件摘要并分别调用生态参数化的 `verify_sbom_report` 与 `ci_gates.evaluate_scan_report`。
- **`ReleaseStore.latest_evidence_bundle` 参数化与 `archived_bundle_preflight` 双口径透传（杜绝 `v0.2.1` 回滚死锁）**：T22 将 `ReleaseStore.latest_evidence_bundle` 改造为参数化签名 **`latest_evidence_bundle(..., contract_versions: Sequence[int] = (1, 2, 3), require_review_bundle: bool = False)`**（恒附加 `AND job_kind IS DISTINCT FROM 'family'`，避免返回 `family.json` 文件路径触发 `archived_bundle_preflight` 的 `latest_path.is_dir()` 失败），并在 `release.archived_bundle_preflight` 的**有卷与无卷两条分支均向 `latest_evidence_bundle` 透传 `contract_versions` 与 `require_review_bundle`**（由 `release.yml` 按 `action` / 目标镜像支持的契约版本上界显式传入）：
  1. **promote 预检（候选 v3 镜像）**：传入 `contract_versions=(1, 2, 3)`、`require_review_bundle=False`（配合 `AND job_kind IS DISTINCT FROM 'family'`），避开 `family.json` 文件路径，候选 v3 镜像可验全部 v1/v2/v3 child 证据包；
  2. **rollback 预检（目标回滚镜像，如 `v0.2.1`）**：必须按目标回滚镜像支持的契约版本集合显式过滤——回滚至 `v0.2.1` 时传入 **`contract_versions=(1, 2)`**（排除所有 v3 证据包，避免把 v3 包喂给仅认 `schema_version ∈ {1, 2}` 的 `v0.2.1` 导致回滚 100% 死锁），并在回滚目标校验 `review.json`（`verify_review_bundle_readability` 与 `test -r /bundle/review.json`）时传入 **`require_review_bundle=True`**，在 SQL 层排除无 `review.json` 的 `BLOCKED` 包与 policy 准入轮次（仅选中 `v1` 非 `BLOCKED` 归档包，或 `v2` 人批首轮非 `BLOCKED` 归档包，即 `job_kind = 'campaign'` 或 `job_kind = 'round' AND round_no = 1 AND NOT EXISTS (SELECT 1 FROM admissions WHERE admissions.job_id = jobs.job_id)`）。

**回滚目标下限与回滚后 v3 证据只读验包方式**：升级 v0.3 的回滚目标下限为 **`≥ v0.2.1`**（经 `T17-pre` 加固，v2 控制面对数据库中已归档的终态 `job_contract_version = 3` 行显式拒绝写入并在 `status()` 返回只读 `"unsupported_contract_version"` 视图，绝不静默落入 v1 分支）；操作者使用已归档的不可变 v3 控制面镜像以只读挂载证据卷执行离线 `datacon verify-bundle` 与 `datacon export`。

### 9.2 CLI 变化

- `datacon submit --request request-v3.json`：支持 Request v3（含 `cve_auto`）；额外提供快捷语法 `datacon submit --cve CVE-YYYY-NNNN [--mode targeted_repro|guided] [--max-rounds N]`，内部先按 §1.2 默认值规范化为标准 Request v3 再走同一校验器落库。
- `datacon status JOB_ID`：v3 待审输出从冻结落盘于 `plans.summary` 的视图读取 `ecosystem`、`toolchain_profile`、`oracle_summary`、`driver_summary`（`driver_draft_audit` 与 `model_audit` 经 `_HIDDEN_PLAN_SUMMARY_KEYS` 隐藏）；当 `driver.origin == "llm_drafted"` 时强制包含 `risk_banner: "LLM_DRAFTED_DRIVER"` 与完整 `driver_source`（总源码 ≤ 256 KiB，**仅对待审首份计划通过 `_family_status()` 暴露，对 `_job_status_payload()` 与非待审状态隐藏**）供审核人逐行审阅。
- `datacon release smoke`（**T22 新增 CLI 子命令**，由 `release.yml` smoke 步骤直接调用）：
  - 参数：`--environment <env>`（默认 `internal-lab`）、`--manifest <path>`、`--artifacts-dir <dir>`、`--b05-snapshot-dir <dir>`；
  - 行为：校验 Release Manifest `contract_version = 2` 与全量 `toolchain_profiles` 摘要/SBOM/Trivy 报告、验证 `job_contract_version IN (2, 3)` 排空门禁、**用目标回滚镜像（`≥ v0.2.1`）对一条 v3 终态测试行执行 `status`/`claim` 并断言显式只读不支持/拒绝**、执行 B03 历史回归与 v2/v3 family 端到端 smoke（提交 → 准备 → 人批 → 执行 → 收敛 → 聚合导出 → 离线验包），stdout 输出结构化 JSON 报告；
  - 退出码：`0` 通过、`1` 基础设施/数据库故障、`2` 参数非法、`3` 发布门禁或 smoke 断言失败。

## 10. 新增原因码与 `detail.sub_reason` 集中登记表

### 10.1 顶层原因码增量（登记至 `verdict.V3_VERDICT_REASONS`）

| 原因码 | 适用终态 | 触发条件 |
| --- | --- | --- |
| `SANITIZER_PATCH_ANCHORED_MATCHED` | `REPRODUCED` | `sanitizer_crash`（`patch_anchored`）缺陷版两次命中冻结 `target_anchors` 且修复版与 normal 均干净 |
| `EXCEPTION_DIFFERENTIAL_MATCHED` | `REPRODUCED` | `exception_differential` 缺陷版两次命中目标异常与回溯锚点且修复版按预期干净/受控拦截 |
| `SECURITY_CANARY_TRIGGERED` | `REPRODUCED` | `security_canary` 缺陷版两次触发宿主核验随机哨兵且修复版与 normal 零触发 |
| `UNSUPPORTED_ECOSYSTEM` | `BLOCKED` | 识别出的源码生态不在 `{c_cpp, python}` 内（`intake` 在拉取 Git/依赖前即刻阻断，`route` 作纵深兜底） |
| `INTAKE_FAILED` | `BLOCKED` | 白名单源无法定位唯一仓库/修复提交、Git 物化失败/超时/超体积或不支持的 Python 构建后端 |
| `UNSUPPORTED_ORACLE` | `BLOCKED` | 请求或计划使用未实装的预留 Oracle 枚举（`http_differential`/`oob_canary`/`resource_exhaustion` 及预留哨兵 `file_write_sentinel`/`command_exec_sentinel`） |
| `DRIVER_UNAPPROVED` | `BLOCKED` | 驱动未冻结进信封或未获人工批准即尝试进入构建/执行 |
| `DRIVER_INVALID` | `BLOCKED` | 驱动未通过审前纯静态初筛（Python AST 白名单 / C/C++ Tree-sitter 语法与签名） |
| `BUILD_PATCH_REJECTED` | `FAILED` | `build_diagnose` 生成的修订越出封闭允许列表、未命中两版预探测选项集交集或触犯安全边界 |
| `DEPENDENCY_MISMATCH` | `BLOCKED` / `FAILED` | 两版锁定依赖哈希不一致、缺离线哈希锁或断网安装校验失败（冻结阶段 `BLOCKED`，构建阶段 `FAILED`） |

（注：`build_diagnose` 预算不足统一沿用 `FAILED/BUDGET_EXHAUSTED`（构建期尚无回放，与 `execution._finish_failed` 一致；若回放期已有回放后再预算耗尽则收敛为 `INCONCLUSIVE/BUDGET_EXHAUSTED`）；达到 `max_build_diagnose_rounds` 上限仍编译失败沿用 `FAILED/BUILD_FAILED`；单步尝试耗尽 `MAX_ATTEMPTS_PER_STEP = 2` 在 `round` 上收敛为 `INCONCLUSIVE/RUN_INCOMPLETE`，在 `campaign` 上沿用 `_finish_campaign_failed` 收敛为 `FAILED/RUN_INCOMPLETE`（无 campaign bundle，作业级原因码 `ANALYSIS_ERROR` 与 `RUN_INCOMPLETE` 仅属 `_family_terminal_state` 的 `V3_FAILED_REASONS | {"ANALYSIS_ERROR", "RUN_INCOMPLETE"}`，不进入证据包 `verdict.V3_FAILED_REASONS`）；`DRIVER_UNAPPROVED` 同步纳入 `state._POLICY_DENIED_ROUND_REASONS` 避免单轮策略准入拒绝误终结 family，同时 `state._is_policy_denied_round` 结合 `_family_mode` 显式排除人审首轮（`mode != "guided" and round_no == 1` 恒返 `False`），确保 `targeted_repro` 首轮 `round 1` 落 `BLOCKED`/`FAILED` 时由 `_family_archive_disposition` 直接收敛 family 且 `_check_transition_point` 不开放转移决策点，杜绝死锁。）

### 10.2 集中登记的 `detail.sub_reason`

| `detail.sub_reason` | 关联顶层原因码 | 含义 |
| --- | --- | --- |
| `FIX_COMMIT_NOT_FOUND` | `INTAKE_FAILED` | 白名单公告未定位到唯一修复提交且无 `commit_override` |
| `MULTI_COMMIT_FIX_UNSUPPORTED` | `INTAKE_FAILED` | 漏洞修复跨越多个独立提交（v0.3 明确不支持） |
| `BACKPORT_CHAIN_UNSUPPORTED` | `INTAKE_FAILED` | 漏洞修复需跨 backport 链还原（v0.3 明确不支持） |
| `MONOREPO_SUBDIR_UNSUPPORTED` | `INTAKE_FAILED` | 目标位于 monorepo 子目录且无顶层构建边界（v0.3 明确不支持） |
| `GIT_FETCH_FAILED` | `INTAKE_FAILED` | 经 `safe_http` 的 Git Smart HTTP 拉取或 fsck/打包失败 |
| `GIT_FETCH_TIMEOUT` | `INTAKE_FAILED` | 单仓库 Git 拉取超过 120s 上限 |
| `REPO_SIZE_EXCEEDED` | `INTAKE_FAILED` | 打包后 `source-repo.bundle` 超过 256 MiB 或导出文件数超过 65536 |
| `UNSUPPORTED_PYTHON_BUILD_BACKEND` | `INTAKE_FAILED` | `setup.py`-only 项目、`pyproject.toml` `[build-system].requires` 包含封闭集合 `{"setuptools", "wheel", "flit_core", "hatchling", "poetry-core"}` 之外 PEP 517 后端的项目、依赖 `setuptools_scm`/`hatch-vcs`/`versioneer` 等 VCS 动态版本插件而导出树无 `.git` 的项目、无预编译 `linux/amd64` wheel 的第三方传递 sdist，或需 C 编译器/已移除标准库（如 `distutils`）的 sdist |
| `DEPS_LIMIT_EXCEEDED` | `POLICY_DENIED` | Python 依赖超过单包 64 MiB、总计 256 MiB 或 256 个包上限 |
| `GUIDED_UNSUPPORTED_FOR_ECOSYSTEM` | `POLICY_DENIED` | `ecosystem == "python"` 提交 `exploration.mode == "guided"`（v0.3 仅支持 C/C++ fuzz campaign） |
| `NO_DRIVER_AVAILABLE` | `MATERIAL_MISSING` | 默认离线配置下 P1/P2 均无仓库可用测试且未配置受控模型出口 |
| `ORACLE_PARAMS_UNRESOLVABLE` | `MATERIAL_MISSING` | P1/P2/P3 均无法按 §3.1 确定性派生规则推导出完整合法的 `OracleSpec.params` |
| `RESERVED_CANARY_KIND` | `UNSUPPORTED_ORACLE` | 收到 v0.3 预留未实装的 `security_canary` 类型（`file_write_sentinel` / `command_exec_sentinel`） |
| `STATIC_POLICY_VIOLATION` | `DRIVER_INVALID` | 驱动命中 Python AST 白名单拒绝项、C/C++ 语法/签名失败、引用 canary 路径或版本分叉禁令 |
| `DRIVER_SOURCE_TOO_LARGE` | `DRIVER_INVALID` | `origin == "llm_drafted"` 驱动总源码体积超过 `plans.summary` 256 KiB 冻结上限 |
| `BUILD_PATCH_OPTION_NOT_PROBED` | `BUILD_PATCH_REJECTED` | `add_configure_arg`/`remove_configure_arg` 选项未同时存在于两版预探测选项集交集，或参数值超出允许值域 |
| `BUILD_PATCH_FORBIDDEN_OP` | `BUILD_PATCH_REJECTED` | 非允许列表 `op`（含 `make` 下使用 configure op 或已移除的 `select_optional_extra`）、非允许列表 `add_env_flag` 标志、非法构建目标名或命中 `CMAKE_*`/`FETCHCONTENT_*`/Sanitizer/Debug/Assert 选项名 |
| `BUILD_PATCH_SANITIZER_DROP` | `BUILD_PATCH_REJECTED` | 试图移除或削弱 `-fsanitize=*`/`-g`/`-fno-omit-frame-pointer` 或取消 `Plan.compile_flags` 已声明宏 |
| `BUILD_PATCH_FORBIDDEN_ENV` | `BUILD_PATCH_REJECTED` | Python `set_env_flag` 命中非白名单变量（含 `PYTHON*`/`PIP_*`/`LD_*`/`PATH`/`HOME`/`TMPDIR`） |
| `BUILD_PATCH_SOURCE_EDIT` | `BUILD_PATCH_REJECTED` | 试图修改被测源码或驱动文件，或注入自由 shell |

## 11. 证据引用语法增量

v3 在 v1/v2 引用语法之上新增两条结构化引用（仅 v3 校验器与解析器解释）：

- **Oracle 判定轨迹引用**：`^verify/oracle_trace#(vulnerable|fixed):(normal|candidate_1|candidate_2)$`（直接指向 `verify/oracle_trace.json` 对应回放条目，替换不存在的 `log/oracle:*` 前缀）
- **物化清单字段引用**：`^intake/manifest#[a-z0-9_.-]+$`

**三处校验器同步收紧与 `evidence.resolve_evidence_ref` 升级要求（T17b，基于代码核实）**：
1. 现行代码中 **`src/datacon/contracts.py:_evidence_ref`**、**`src/datacon/experiment_spec.py:_ref`** 与 **`src/datacon/agent_contracts.py:_ref`** 三处均对未知前缀直接放行返回。T17b 必须同步收紧这三处校验器（统一复用封闭前缀校验函数）：v1/v2 路径仅允许代码实测的既有受控前缀全集——**`git:`、`patch:`、`source/`、`source:`、`material/`、`intel/`、`log/build:`、`log/fuzz:`**（来自 `agents/analysis.py`、`orchestration.py` 与 `B04-offline.json`），真正拒绝 `verify/oracle_trace#`、`intake/manifest#` 及任何未知前缀；仅 v3 路径额外放行上述两条 v3 结构化前缀，确保跨代引用隔离真实有效。
2. 同步改造 **`src/datacon/evidence.py:resolve_evidence_ref`**（解除现有 `schema_version != 2` 与 `_V2_ROLE_NAMES` 硬编码），使其支持 `manifest.schema_version ∈ {2, 3}`（v3 使用完整 45 角色集合 `_V3_ROLE_NAMES`）并支持解析 v3 新增的两条前缀 `verify/oracle_trace#` 与 `intake/manifest#`（v2 包继续拒绝该两条 v3 前缀）。

## 12. 兼容与校验

1. v1（`schema_version=1`）与 v2（`schema_version=2`）证据包与任务继续由各自冻结分支只读校验，不得改写既有包或在线回填旧任务；回滚后 v3 证据通过已归档不可变 v3 镜像执行离线只读 `verify-bundle`/`export`。
2. 四个版本维度严格分离、不得混用：`contracts.SCHEMA_VERSION*`（请求 `1/2/3`）、`jobs.job_contract_version`（控制面队列 `1/2/3`）、证据 `manifest.schema_version`（`1/2/3`）与发布 `release.CONTRACT_VERSION`（T17a–T21 保持 `1`，T22 显式切换至 `2`）。
3. 任何未实装的预留枚举值（`artifact_source.kind`、`topology`、`sandbox_backend`、`OracleSpec.kind` 及 `security_canary` 的 `file_write_sentinel`/`command_exec_sentinel`）一律在校验入口 fail-closed，禁止静默降级。

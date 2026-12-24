# 安全与执行环境增量（v0.3）

本文件是 [v0.1 安全设计](../security-design.md) 与 [v0.2 安全设计增量](../v0.2/security-design-delta.md) 的增量。未覆盖的容器基线、路径防符号链接/硬链接、模型出口脱敏与审批锁序规则继续按前代执行。

## 1. 新增信任边界

v0.3 引入 CVE-only 自动化发现与多生态执行后，新增四处必须严密防守的信任边界：

1. **准备期受控外网物化（`intake`）**：除公告快照外，准备阶段还需只读拉取上游 Git 提交与 Python 离线依赖包。**绝不假设外部 `git`/`pip` 子进程自动继承 T15 Python socket 校验**，必须全部收口经扩展后的 `safe_http` 传输，并在宿主机零执行任何来自上游的脚本或钩子。
2. **草拟与自动提取的测试驱动（`driver_prepare`）**：修复提交测试 diff 与模型草拟驱动均属于不可信代码。**人工 `review` 前严格零容器执行**（彻底取消审前试检容器与 dry-run），静态检查仅作低成本前置初筛，**人工审批冻结的驱动源码才是最终安全防线**，编译校验统一置于人批后的 `build` 隔离容器（`BuildPatch` 禁止修改驱动；若首份 child 因驱动源码自身语义/编译错误以 `FAILED/BUILD_FAILED` 收敛，当前 family 同步以 `FAILED/BUILD_FAILED` 可审计终结，修复或替换驱动须重新提交新任务/新 family 或经 `registered_case` 登记后重提）。
3. **非崩溃漏洞的金丝雀探针（`security_canary`）**：v0.3 仅实装只读令牌 `file_read_token`（写/执行哨兵移入预留 fail-closed），明确同容器威胁边界（随机令牌防猜测、人审冻结驱动 + 静态禁令防按版本作弊），沿用既有 `replay()` 只读挂载与流采集语义（零可写 bind mount、无需容器保活），并界定 `oracle_trace` 的离线一致性校验边界。
4. **结构化构建诊断修订（`BuildPatch`）**：必须以确定性允许列表与双版本预探测选项集防堵诊断循环借修复构建之名注入任意配置、篡改 CMake 编译器/工具链变量、利用响应文件/宏抹除断言、劫持 Python 环境变量、修改源码或悄悄关掉 Sanitizer，并确保已审批 `plan_digest` 终身不可变。

原有的四项核心底线（**人工审批信封与首份计划、确定性六回放判定、工具枚举路由、外部文本仅作数据**）一条也不放宽。

## 2. 准备期受控外网物化边界（`intake`）

### 2.1 `safe_http` 统一网络防护底座（T17c 扩展）
- 情报源（NVD、OSV、GHSA）、Git 托管源（可配置主机白名单，默认 `["github.com", "gitlab.com"]`，运维新增主机仍走同一精确域名与地址拒绝集校验）与包源（`pypi.org`、`files.pythonhosted.org`）**全部**强制经扩展后的 `src/datacon/tools/safe_http.py` 传输，禁止任何外部 CLI 直接直连外网：
  - 保留 T15 全部既有基线（含既有的受控 `POST` 请求体与自定义请求头能力）：精确域名匹配（禁通配子域）、统一 IPv4/IPv6 拒绝集（私网、回环、链路本地、组播、保留、CGNAT `100.64.0.0/10`、未指定、云元数据、IPv4-mapped IPv6）、防 DNS 重绑定（解析 → 校验全部答案 → 直连已校验 IP 固定 TLS SNI 与 `Host`、禁跨跳复用 → 发字节前复检 `getpeername()`）、逐跳重定向复检（≤ 5 跳）与系统信任链校验；
  - **v0.3 实际补齐缺口**：流式字节计数的 `Transfer-Encoding: chunked`（严防 chunked 响应绕过流式体积上限）、多 IP 顺序回退（仅在已通过拒绝集校验的 IP 列表内回退）、将 `connect_timeout`/`read_timeout` 真实透传至 `socket_factory`（修复当前仅保存在连接对象而未下发至真实 socket 的缺口）、对 `POST /git-upload-pack` 仅允许 `307`/`308` 重定向且不跨跳透传凭证头（`Authorization`/`Cookie` 等），以及调用方可参数化的体积与超时上限。
- 生态前置拦截：归一化出 `ecosystem` 后，若不在 `{c_cpp, python}` 内，**在拉取 Git 仓库与依赖之前即刻阻断**为 `BLOCKED/UNSUPPORTED_ECOSYSTEM`（不写入 `intake_records`，也不产出 `intake/manifest.json`），避免未实装生态消耗外网配额。

### 2.2 Git 只读物化约束
- **传输强制收口（弃用本地正向代理）**：由于 HTTPS `CONNECT` 隧道与纯 HTTP 代理校验语义存在冲突，统一采用**纯 Python Git Smart HTTP v2 客户端**直接经 `safe_http` 完成引用发现与 `git-upload-pack` 拉取，严禁调用 `git` 子进程直连外网；宿主机对下载后的 packfile 解压总字节施以硬上限，防止 zip/delta bomb。
- **离线本地校验与只读打包锁定**：若宿主机调用本地无网络 `git` 子进程对已落盘 packfile 执行对象校验（`index-pack --strict`/`fsck`）或打包 `source-repo.bundle`，启动前必须**清理宿主机环境中的全部 `GIT_*` 与 `*PROXY*` 变量**，并显式注入以下只读锁定配置：
  - `GIT_CONFIG_NOSYSTEM=1`、`GIT_CONFIG_GLOBAL=/dev/null`；
  - `-c protocol.allow=never`（完全禁用一切远程/本地协议访问）；
  - `-c core.hooksPath=/dev/null -c core.fsmonitor=false -c core.symlinks=false -c submodule.recurse=false`；
  - `-c transfer.fsckObjects=true -c fetch.fsckObjects=true`；禁止 filter/smudge/clean 驱动与 `git lfs` 外部命令。
- **有界深度与共同祖先保证**：按最小可达深度有界拉取，确保 `vulnerable_commit`、`fixed_commit` 及其共同祖先完整打包进内容寻址只读 `source-repo.bundle`；打包完成后立刻销毁临时工作目录。
- **资源上限**：单仓库拉取总超时 **120 秒**、打包后 `source-repo.bundle` 与解压总字节上限 **256 MiB**、导出文件数上限 **65536**；超限立即终止并归档 `INTAKE_FAILED`（`detail.sub_reason=REPO_SIZE_EXCEEDED` / `GIT_FETCH_TIMEOUT`）。
- 导出源码树前先经 `fileio.py` 规则过滤越界符号链接、设备文件与特殊文件。

### 2.3 Python 离线依赖三步物化约束
- **弃用宿主机 `pip download`**：`pip download` 既不继承 `safe_http` 的防 DNS 重绑定校验，又存在处理 sdist 时触发宿主机代码执行的风险。Python 依赖物化严格采用三步协议：
  1. **断网元数据提取**：启动一次性 `--network none` 元数据容器（复用 `python-3.12-v1` 与完整容器隔离基线），对 `vulnerable_commit` 与 `fixed_commit` 两版只读源码提取 `pyproject.toml` / `setup.cfg` / `requirements*.txt` / 静态元数据声明；**宿主机严禁执行 `setup.py` 或任何构建钩子**。
  2. **联合约束求解与时间窗截断**：宿主机借助 `packaging` + `resolvelib` 求解两版共同满足的第三方依赖集合，解析 PEP 691 索引时**跳过 `yanked` 文件与缺失 `upload-time` 字段的候选文件**并按 `fixed_commit` 提交时间窗截断上游包发布时间；解析传递依赖元数据时**优先经 `safe_http` 读取 PEP 658 `.metadata` 或只读内存解压 wheel `METADATA`（解压字节硬上限 1 MiB 防 zip bomb）**，严禁在宿主机执行 sdist 构建脚本。
  3. **经 `safe_http` PEP 691 流式下载与哈希锁定**：直接经 `safe_http` 访问 PyPI Simple JSON API（PEP 691，`pypi.org` / `files.pythonhosted.org`）流式下载预编译 `linux/amd64` wheel 并逐字节校验 SHA-256，固化进两版 `dependency_provenance.json`。
- **明确支持边界**：`python-3.12-v1` 仅支持纯 Python 或提供 `linux/amd64` 预编译 wheel 且兼容 Python 3.12 的 CVE；镜像预置的纯 Python PEP 517 构建后端冻结为封闭集合 **`{"setuptools", "wheel", "flit_core", "hatchling", "poetry-core"}`**（登记于 `ToolchainProfile.tools_inventory`，仅用于离线构建被测目标自身），并内置由 `ToolchainProfile.pytest_wheels_digest` 钉定 SHA-256 摘要的离线 `pytest` wheel 目录（如 `/opt/datacon-pytest-wheels`）。`intake` 元数据提取阶段必须校验 `pyproject.toml` 的 `[build-system].requires`，凡包含封闭集合外后端即刻阻断，避免泄漏至审后 `build`。对 **`setup.py`-only 项目**（无 `pyproject.toml`）、**`pyproject.toml` `[build-system].requires` 包含封闭集合外 PEP 517 后端的项目**、**依赖 `setuptools_scm`/`hatch-vcs`/`versioneer` 等 VCS 动态版本插件而导出树无 `.git` 的项目**、**无预编译 wheel 的第三方传递 sdist**，或需要 C 编译器/已移除标准库（如 `distutils`）的 sdist，立即阻断并记录 `detail.sub_reason=UNSUPPORTED_PYTHON_BUILD_BACKEND`。
- **依赖体积上限**：单包 **64 MiB**、总 wheelhouse **256 MiB**、包数量 **256**；超限以 `POLICY_DENIED`（`detail.sub_reason=DEPS_LIMIT_EXCEEDED`）阻断。
- **构建容器断网受控两步安装与单文件只读回放制品**：正式构建容器一律 `--network none`，严禁在 `--without-pip` 隔离 venv 上单步 `--no-build-isolation` 直接安装目标源码包（否则必抛 `BackendUnavailable`），强制采用 [接口契约增量](interface-contract-delta.md) §4.2 冻结的受控两步协议（系统 Python `pip wheel` 离线编译目标包 + `python3 -m venv --copies --without-pip /work/venv` + 系统 `pip --python` 纯 wheel 离线安装第三方依赖、目标包及 `python_pytest` 场景的镜像钉定 `/opt/datacon-pytest-wheels`，保持 `include-system-site-packages = false`）。随后将 `/work/venv` 打包为确定性单文件归档 `build/{version}/python-env.tar`（仅允许常规文件与目标解析仍落在 `/work/venv` 内部的单跳相对符号链接如 `lib64 -> lib`，严格禁止绝对路径、`..` 穿越、越界/链式符号链接、硬链接与设备文件；按 [接口 §4.2 / §8](interface-contract-delta.md) 在 `sandbox.py`、`execution.py` 与 `evidence.py` 全链路按生态/制品分派 `c_cpp` 128 MiB / `python_wheelhouse` 256 MiB 上限及 v3 包总限 640 MiB）；回放容器（`--read-only` 根、`--network none`）以只读 bind mount 挂载该单文件，采用**两遍解压校验策略**（或 `tarfile.data_filter` 等价校验，拒绝父路径含符号链接的常规文件写入与链式符号链接）安全解包至 `/work/venv`，再执行 `/work/venv/bin/python -I -B <script>` 或 `/work/venv/bin/python -I -B -m pytest -q <file>::<node>`，确保隔离模式安全加载且保持零外网。

## 3. 驱动发现、审前零容器初筛与人审防线（`driver_prepare`）

### 3.1 模型出口三类受控输出与数据最小化（REQ-09）
- T14 受控模型出口在 v0.3 封闭支持三类结构化输出：`hypothesis`、`driver_draft` 与 `build_patch_suggestion`，按 `output_kind` 分别冻结封闭输入字段白名单与 JSON 响应 Schema（全部键名均避开 `model_outlet.py:_CREDENTIAL_KEY` 凭证后缀，详见 [接口 §5–§6](interface-contract-delta.md)），沿用白名单、脱敏规则与 v3 多调用 `model_audit` 审计；执行期 `build:diagnose:r<k>` 产生的补丁与模型审计调用同步持久化于步骤 `attempts.result` 与 HMAC journal 以支持崩溃恢复重建。
- `driver_draft` 送出字段仅限脱敏后的补丁 diff、目标符号上下文、公开 CVE 摘要与只读接口签名（封闭 8 键），严禁送出宿主机路径、数据库串、审核人标识或任何 canary 路径/值。
- 当未配置外部模型（默认离线）且 P1/P2 无仓库现成测试时，不静默放行，明确以 `MATERIAL_MISSING`（`detail.sub_reason=NO_DRIVER_AVAILABLE`）阻断。

### 3.2 审前零容器执行与纯静态低成本初筛
- **严守 v0.2 不变量 #5**：在人工 `datacon review` 批准之前，**`driver_prepare` 严格零容器执行**（彻底取消任何审前编译或 dry-run 容器），既杜绝未批代码接触执行沙箱，也避免审批前未初始化 `budget_ledger` 时的计费归属冲突；真实编译与运行校验统一在人批后的 `build` 阶段执行并由 `budget_ledger` 原子计费（若首份 child 因驱动源码自身的语义/编译错误以 `FAILED/BUILD_FAILED` 收敛，当前 family 同步以 `FAILED/BUILD_FAILED` 可审计终结，修复或替换驱动须重新提交新任务/新 family 或在 `registered_case` 登记后重提，不再对已终结 family 调用 `propose-envelope` 重审）。
- **纯静态初筛门禁**（明确其定位为**低成本前置初筛**，不替代人工源码审核与审后强隔离容器）：
  - **Python 驱动**：仅执行 `ast.parse` + **AST 白名单子集静态检查**（拒绝驱动代码自身调用网络模块/`socket`/`subprocess`/`ctypes`/动态 `importlib`/`__import__`/`eval`/`exec`/`compile`/越权文件系统调用、禁止驱动源码直接打开或引用 `/canary/` 或 `canary_mount_path` 字面量、禁止读取被测源码目录或按版本号/提交哈希分叉逻辑）。**明确区分边界**：静态禁令约束的是**驱动代码自身**不得执行越权调用，但**允许驱动将测试输入载荷（如含路径穿越序列的字符串或畸形序列化字节流）传给被测 API**，由被测目标自身在隔离容器内触发漏洞。
  - **C/C++ 驱动**：仅执行 **Tree-sitter 语法与入口签名静态检查**（校验 `LLVMFuzzerTestOneInput` 或受控 standalone `main` 签名、拒绝内联汇编/危险系统调用模板/硬编码 `/proc`/`/sys`/`/var/run/docker.sock`/`/canary/` 路径引用与按版本分叉逻辑）。
  - 命中静态初筛规则即以 `DRIVER_INVALID`（`detail.sub_reason=STATIC_POLICY_VIOLATION`）阻断并留存 `driver/draft_audit.json`。

### 3.3 人工审批完整源码作为最终安全防线
- 无论 P1/P2 提取还是 P3 `llm_drafted`，`DriverSpec` 正文与 `driver_digest` 均须冻结写入 `Plan v3`（`driver_digest` 同步进入 Envelope v3）；未获人工 `datacon review` 批准前，任何构建、campaign 或 verify 容器均不得启动，违者阻断为 `DRIVER_UNAPPROVED`。
- 当 `origin == "llm_drafted"` 时，`datacon status` 的待审视图必须仅通过 `_family_status()` 对待审首份计划强制输出 `risk_banner="LLM_DRAFTED_DRIVER"` 与**完整驱动源码**供审核人逐行核验，作为最终安全防线（对 `_job_status_payload()` 与非待审状态隐藏）；人工批准记录同时绑定 `driver_digest`，后续任一字节篡改均导致 `HARNESS_REJECTED`。
- 后续派生轮次（`plan.parent_approval_digest is not None`）的 `driver_prepare` 只做只读复用核对（校验与链尾信封 `driver_digest` 一致），绝不重新草拟，因此**不携带** `driver/draft_audit.json`；离线验包以冻结在 `plan.json` 内的 `plan.driver_spec.origin == "llm_drafted" and plan.parent_approval_digest is None` 为判定该角色条件必需的唯一权威来源（`child` 级跨进程 `REVIEW_REJECTED`/`REVIEW_EXPIRED` 阻断包从 `plans.summary` 隐藏键恢复归档，`family` 级阻断包不携带，详见 [接口 §7.2/§7.3/§8.1](interface-contract-delta.md)）。

## 4. `security_canary` 威胁边界、只读挂载协议与离线校验边界

- **v0.3 实装范围（写/执行哨兵推迟）**：v0.3 仅实装 `file_read_token`。`file_write_sentinel` 与 `command_exec_sentinel` 移入预留 fail-closed 枚举（收到即返 `UNSUPPORTED_ORACLE` / `RESERVED_CANARY_KIND`），推迟至后续版本；v0.3 不引入 `/canary-out` tmpfs、不扣减 `_scratch_sizes()`、不引入 `replay()` 保活协议。
- **同容器威胁边界（显式声明）**：目标代码与测试驱动运行在同一短命 `--network none` 回放容器内。安全防线分两层：
  1. **防硬编码猜测**：宿主执行器在每次回放（6 次回放各自独立）创建容器前以 `secrets.token_hex(32)` 生成不可预测的一次性随机令牌，绝不写入模型上下文、驱动源码或未声明环境变量。
  2. **防驱动按版本作弊**：依靠 **3.3 节人工审批冻结 `DriverSpec` 源码**作为最终防线，辅以 **3.2 节静态初筛禁令**（禁止驱动代码自身直接引用/打开 `/canary/`、禁止读取被测源码树或按版本分支执行不同逻辑；仅允许将目标路径作为输入载荷传给被测 API）。
- **`file_read_token` 只读挂载与宿主采集协议**：
  - `canary_mount_path` 为固定容器前缀 `/canary/` 下的安全相对路径（默认 `secret.token`，严禁绝对路径、`..`、反斜杠与控制字符），宿主以只读 bind mount 映射到 `/canary/<canary_mount_path>`（零可写 bind mount）。
  - 沿用既有 `sandbox.py` `replay()` 的 `artifact=False` 模型：目标为 PID 1，退出码来自 `docker wait`，stdout/stderr 由宿主通过 `docker start --attach` 实时流采集（16 MiB 联合预算）；宿主在采集到的输出面中检查是否泄露当次随机令牌，任意流截断或捕获异常即降级为 `INCONCLUSIVE`/`FAILED`。
- **令牌归档理由与离线校验边界**：
  - **明文归档理由与边界**：每次回放的 `canary_token` 为一次性随机值，仅存在于该短命 `--network none` 容器生命周期内，容器销毁后即失效、无任何外部凭证价值；回放结束且容器销毁后，将其与 `canary_token_digest` 及判定明细归档至 `verify/oracle_trace.json`（不暴露任何宿主机绝对路径）。
  - **离线校验边界**：`verify/oracle_trace.json` 离线校验的是**归档数据的内部一致性**（令牌摘要 `canary_token_digest`、归档回放输出面匹配与判定规则），不能证明容器内真实发生了触发；触发事实依赖宿主实时流采集与人工审批冻结的驱动源码。

## 5. `BuildPatch` 封闭允许列表安全边界

- `BuildPatch` 仅允许确定性允许列表范围内的声明式操作（完整规则见 [接口契约增量](interface-contract-delta.md) §6），构建命令仍由执行器按参数数组模板构造，**严禁 `sh -c` 拼接**，且运行期补丁链独立记录于 `build/diagnose_patches.json`，**永不改写已审批冻结的 `Plan v3` / `plan_digest`**。
- **真正允许列表与双版本预探测交集校验**（任一越出允许列表直接 `BUILD_PATCH_REJECTED` 并写审计）：
  - **禁止修改源码或驱动**：不得增删改任何目标源码文件或测试驱动文件；
  - **`c_cpp` 配置参数（`add_configure_arg`/`remove_configure_arg`，结构化字段）**：采用结构化 `{"op", "option", "value"}`（CMake 渲染 `-D<option>=<value>`，Autotools 覆盖 `--enable-*`/`--disable-*`/`--with-*`/`--without-*`，`make` 完全禁用配置操作）；选项名必须**同时存在于 `vulnerable` 与 `fixed` 两版项目预探测选项集交集 `probed_options`**（CMake 缓存 `-LH` 或静态回退、Autotools `bootstrap` 后 `./configure --help` 解析时剥离 `[=...]`/`=ARG` 后缀并对合法匹配项自动成对展开极性 `--enable-X ↔ --disable-X` / `--with-X ↔ --without-X`，永久排除 `CMAKE_*`/`FETCHCONTENT_*` 及不区分大小写含 `SANITIZ`/`ASAN`/`UBSAN`/`FUZZ`/`DEBUG`/`ASSERT` 的选项名；`probed_options` 数组与 `probed_options_digest` 一并归档存证）；针对 Autotools 未知选项仅告警不报错的特性，强制以两版预探测交集为准拒绝未知选项；非空参数值仅允许 `ON|OFF|TRUE|FALSE|yes|no|十进制整数|^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$`（首字符禁止 `-` 与 `.`，且禁止 `..`、空格与引号）；
  - **`c_cpp` 环境变量标志（`add_env_flag`）与 `declared_compile_flags` 边界**：变量名仅限 `CFLAGS`/`CXXFLAGS`/`CPPFLAGS`，单条标志只允许三类格式：① `-D<ident>` / **`-D<ident>=<int>`**（**禁止 `-D<ident>=<ident>` 任意宏/函数符号劫持**，禁止 `_`/`__` 保留前缀、显式排除 `NDEBUG` 与 `_FORTIFY_SOURCE`）；② `-U<ident>`（禁止取消 `_`/`__` 保留宏及 `Plan.compile_flags` 中已声明的宏）；③ **`-Wno-<warning-name>`** / **`-Wno-error=<warning-name>`**（显式排除 `warning-name == "error"`，**严禁注入 `-Werror`**；仅用于解除 Clang 19 等编译器升级告警阻断，不得覆盖安全插桩或掩盖 Sanitizer）。其余一切标志一律拒绝（如 `-Werror`、`-Dfree=nop`、`-D_FORTIFY_SOURCE=0`、`-U__ASAN__`、`-fno-sanitize*`、`-fsanitize-recover*`、`-fsanitize-ignorelist`、`-fsanitize-blacklist`、`-mllvm`、`-fno-builtin*`、`-fno-delete-null-pointer-checks`、`-fwrapv`、`-fno-strict-overflow`、`-O*`、`-I*`、`-isystem*`、`@*`、`--config*`、`-Xclang`、`-Wl,*`、`-include`、`-DNDEBUG` 仅作说明与负向用例，不再作为校验依据）。`add_env_flag` 仅更新 `effective_build_spec["env"][name]` 而**不改写 `effective_build_spec["declared_compile_flags"]`**，避免跨 C/C++ 编译单元触发 `verify_build_provenance` 的 `declared ⊆ effective` 误报，其完整性由 `effective_build_spec["env"]` 进入 `effective_build_spec_digest`/`build_inputs_digest` 以及 `build_provenance` 的双版共同编译单元有序参数相等双重闭合；
  - **与 v0.2 不变量 #19 比较面的分工**：v0.2 不变量 #19 的 7 类比较面 `{-I,-L,-l,-D,-U,-isystem,-include}` 看不到上述未覆盖选项，因此安全性靠上述确定性允许列表与双版本预探测交集保证，而非靠离线 7 类比较面；
  - **构建目标名与构建环境变量底线**：`select_build_target` 严限正则 **`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$` 且禁止 `..`**（封堵 `"-i"`/`"-n"`/`"-t"` 绕过 `_validate_make_cli_args`）；`build_provenance.py:FORBIDDEN_BUILD_ENV_KEYS` 同步纳入 `UBSAN_OPTIONS` 与 `PYTHON*`/`PIP_*`；
  - **封闭 Python 环境变量白名单**：移除与 `--no-deps` 矛盾的 `select_optional_extra`，仅保留 `set_env_flag` 封闭白名单 `{"TZ", "LC_ALL", "LANG", "NO_COLOR", "PYTEST_DISABLE_PLUGIN_AUTOLOAD"}`，严禁 `PYTHON*`、`PIP_*`、`LD_*`、`PATH`、`HOME`、`TMPDIR`。
- **来源区分**：模型来源（`source="model"`）与确定性规则来源（`source="rule"`）走同一允许列表与双版本预探测集校验，不额外二次人审，在非复用源构建的 `report.build_diagnose` 与 `build/diagnose_patches.json` 中区分来源并计数（复用轮中 `report.build_diagnose` 计数固定记 `0`、`effective_build_spec_digest` 取重放/透传摘要）。
- `BuildPatch` 必须对称作用于 `vulnerable` 与 `fixed` 两版，且 `build/{version}/metadata.json.build_recipe_digest` 记录当轮实际构建的 `effective_build_spec_digest`；复用轮按 [接口契约增量](interface-contract-delta.md) §6、§7.3 与 §8.1 冻结规则原样只读拷贝源 `build/diagnose_patches.json`（含补丁时）及 Python `build/{version}/dependency_provenance.json`（绑定 `dependency_provenance_digest`），并透传 `staged_materials` 与 `reuse_origin.source_plan_digest`/`reused_from.source_plan_digest`，确保离线 `verify_bundle` v3 仅凭单轮包内文件完成 `apply_build_patch` 重放、`BuildPatch.model_audit_digest` 分派、核对面/依赖摘要与 `build_ref.build_inputs_digest` 闭环校验。

## 6. 多生态容器与工具链镜像安全基线

- `c_cpp-clang19-v1`、`c_cpp-clang19-v2` 与 `python-3.12-v1` 镜像均须以不可变 `sha256` 摘要钉定，统一纳入 CI 与 Release Manifest `contract_version = 2` 的 CycloneDX SBOM 与 Trivy HIGH/CRITICAL 漏洞扫描门禁。
- 所有容器（`intake` Python 元数据提取容器、`build`、`campaign`、`verify`）全部复用同一一次性隔离基线：`--network none`、非 root 数字 UID、只读根、`--cap-drop ALL`、`no-new-privileges`、显式固定 seccomp profile、CPU/内存/PID/tmpfs 配额、零宿主机可写 bind mount 与按 Profile 分派的探针预检。**`driver_prepare` 不启动任何容器**。
- 预留的 `vm_ephemeral`、`loopback_service`、`isolated_multi_container` 及 `file_write_sentinel`/`command_exec_sentinel` 在 v0.3 全部 fail-closed，防止未审计的拓扑、后端或哨兵被意外启用。

## 7. 安全验收

1. 公告、纯 Python Git Smart HTTP v2（含解压总字节硬上限防 zip/delta bomb）与 PEP 691/658 包元数据及下载全部经 `safe_http` 校验；Git 主机白名单可配置（默认 `github.com`/`gitlab.com`）且新增主机走同一拒绝集；离线本地 `git` 清理 `GIT_*`/`*PROXY*` 环境变量并禁用协议与钩子；非白名单源、私网/元数据地址、超 5 跳重定向、超 256 MiB 仓库、不支持的 Python 构建后端（`setup.py`-only/`pyproject.toml` 含封闭集合外 PEP 517 后端/无 `.git` VCS 插件/`distutils`/无 wheel 传递 sdist）或超 120s 拉取均失败关闭；宿主机零执行 git hooks、submodules、fsmonitor 与 `setup.py`。
2. `intake` Python 元数据提取容器与 `build`/`campaign`/`verify` 容器全部可证 `--network none`、零宿主机可写 bind mount 且通过探针预检；`driver_prepare` 在人工 `review` 前严格零容器启动。
3. 命中禁止 AST/语法/canary 路径直接访问/版本分叉的驱动被静态初筛拦截为 `DRIVER_INVALID`；未获人批的驱动阻断为 `DRIVER_UNAPPROVED`；`llm_drafted` 待审视图强制显示风险标注与完整源码。
4. `security_canary` 仅实装 `file_read_token`（只读挂载 `/canary/<rel>`、零可写 bind mount、沿用 `replay()` `artifact=False` 实时流采集）；`file_write_sentinel` 与 `command_exec_sentinel` 返回 `UNSUPPORTED_ORACLE`（`RESERVED_CANARY_KIND`）；容器销毁后归档一次性随机令牌并可经 `verify/oracle_trace.json` 离线校验内部一致性。
5. 任何越出 `BuildPatch` 允许列表或未同时存在于两版预探测选项集交集 `probed_options` 的修订（含 `CMAKE_*`/`FETCHCONTENT_*`/Sanitizer/Debug/Assert 选项名、`make` 下使用 configure op、非法值域、`select_build_target="-i"`、`-Werror`、`-D<ident>=<ident>` 如 `-Dfree=nop`、`-D_FORTIFY_SOURCE=0`、`-U__ASAN__` 或 `-U` 声明宏、`-fsanitize-ignorelist`/`-mllvm`/`-fno-builtin*`/`-fno-delete-null-pointer-checks`/`-I*`/`-isystem*`/`-fwrapv`/`-O*`/`@*`/`-DNDEBUG`、删 Sanitizer、改源码或设置 `UBSAN_OPTIONS`/`PYTHON*`/`PIP_*`/`LD_*`/`PATH`/`HOME`/`TMPDIR`）均返回 `BUILD_PATCH_REJECTED`，且已冻结 `plan_digest` 保持不变。
6. 传入未实装的预留拓扑、后端、Oracle 或哨兵枚举均 fail-closed，不产生任何容器启动。

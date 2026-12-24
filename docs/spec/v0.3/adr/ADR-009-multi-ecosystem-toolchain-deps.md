# ADR-009 多生态工具链 Profile 与离线依赖物化

**Status** Accepted  
**Date** 2026-12-17

## Context

v0.2 仅支持单一固定基础镜像 `silkeh/clang:19-bookworm`，该镜像虽已含 `cmake`、`make`、`autoconf`、`automake` 与 `libFuzzer`，但缺少 `pkg-config`、`libtool`、`ninja` 与 `git`；同时 `sandbox.py` 在 `probe()` 中硬编码 `clang --version`、在 `replay()` 中硬编码 `/artifact/parser`，且 `scratch_mib` 默认 512 MiB（`/work` tmpfs 约 448 MiB），不足以同时容纳 256 MiB 源码与 256 MiB 离线 wheelhouse。

双版本对照的核心前提是**可比性（REQ-06）**：两版必须使用同一工具链镜像、同一生效编译参数（C/C++）或同一锁定依赖集合（Python）。如果在构建容器内放开外网执行 `pip install`，或在宿主机调用外部 `pip download` 绕过 `safe_http` 并执行不可信 `setup.py`，都会破坏 `--network none` 与零宿主执行红线，还会因上游包更新引入版本漂移。

因此需要一套统一的 `ToolchainProfile` 注册表、纯 `safe_http` 的三步 Python 离线依赖物化协议与底层沙箱多生态适配，使不同生态既能各自自然工作，又共享同一套溯源与可比性门禁。

## Decision

1. **钉定摘要的 `ToolchainProfile` 注册表与沙箱适配**。
   - 每个 Profile 固定 `profile_id`、`ecosystem`、`image_ref`（不可变 `repo@sha256:<64-hex>`）、`image_digest`（裸 `sha256:<64-hex>`，与 `Plan v3` 及 Release Manifest v2 严格对齐）、`platform`（`linux/amd64`）、`tools_inventory`、`pytest_wheels_digest`（`python` 镜像钉定内置离线 `pytest` wheel 目录 `/opt/datacon-pytest-wheels` 的 SHA-256 摘要，`c_cpp` 为 `null`）、`sandbox_backend`（v0.3 固定 `docker_ephemeral`，预留 `vm_ephemeral`）与 `provenance_kind`。运行时按 `profile_id` 解析，禁止动态覆盖未登记镜像摘要。
   - 同步适配底层实现：解除 `sandbox.py` `probe()` 对 `clang --version` 与 `replay()` 对 `/artifact/parser` 的硬编码，按 Profile 与 `DriverSpec` 分派单入口回放（仅支持单二进制 + stdin、`python_script`、单个 `python_pytest` 测试节点，不支持 `make check` 或整套 pytest）；扩展 `BuildSpec.kind` 支持 `autotools` 与 `python_wheelhouse`：
     - **`autotools`**：`render_build_runner_script` 增加受控 `bootstrap` 槽位（仅 `["autoreconf", "-fi"]` 或 `null`），**`configure` 结束后、`build` 启动前清空 `cc-shim` 分片目录**（避免 `./configure` 反复编译 `/work/conftest.c` 在 `_record_unit` 触发重复单元冲突导致 100% `BUILD_PROVENANCE_MISSING`）；`build_provenance.py` 增补 `./configure` 参数安全校验（禁覆盖 `CC`/`CXX`/`LD`，限 `--prefix`/`--srcdir`/`--cache-file` 落在 `/work` 内）。
     - **`python_wheelhouse` 受控两步构建、单文件只读制品与全链路体积分派**：为避免 `--without-pip` 隔离 venv（`include-system-site-packages = false`）在 `--no-build-isolation` 直接安装目标源码包时抛 `BackendUnavailable`，容器内强制按 [接口 §4.2](../interface-contract-delta.md) 拆分受控两步（镜像系统 Python `pip wheel` 离线编译目标包 + `python3 -m venv --copies --without-pip /work/venv` + 系统 `pip --python` 纯 wheel 离线安装第三方依赖、目标 wheel 与 `python_pytest` 场景的镜像钉定 `/opt/datacon-pytest-wheels`），随后打包为确定性单文件归档 `build/{version}/python-env.tar`（仅放行常规文件与目标落在 `/work/venv` 内的单跳相对符号链接如 `lib64 -> lib`，并将 `dependency_provenance.json` 纳入 `validate_build_spec_output_path` 保留路径）供 `_copy_work_path` 提取并绑定 `artifact_digest`。体积上限：`c_cpp` 维持 `128 MiB`，`python_wheelhouse` 扩展至 `MAX_PYTHON_ARTIFACT_BYTES = 256 MiB`，同步在 `sandbox.py`（`build_with_spec`/`replay`）、`execution.py`（回放/构建/归档/复用路径）与 `evidence.py` v3（`256 MiB / 640 MiB`）全链路按生态/制品分派，回放容器两遍校验安全解包至 `/work/venv` 后直接调用 `/work/venv/bin/python -I -B`。
   - v3 拆分限额下限/默认/上限三表并防护零 swap cgroup OOM：`scratch_mib` 下限 `32`、默认 `1024`、上限 `2048`（v1/v2 维持 `512`），`memory_mib` v3 上限提升至 `4096` 并强制 **`memory_mib - scratch_mib >= 512`**（同步写入 `ResourceLimits.validate()`）；在 T17b 前置向 `pyproject.toml` 与 `uv.lock` 同步新增 **`tree-sitter-python`、`tree-sitter-cpp`、`packaging` 与 `resolvelib`**。
2. **`c_cpp-clang19-v2` Profile 与自动构建探测**。
   - 保留 `c_cpp-clang19-v1` 用于既有 B01/B02/B03 零回归，新增钉定摘要的 `c_cpp-clang19-v2` 镜像（含 `clang-19`、`llvm-symbolizer`、`libFuzzer`、`cmake`、`make`、`autoconf`、`automake`、`pkg-config`、`libtool`、`ninja`）。
   - 新增确定性构建系统探测器：按固定优先级扫描物化源码树（`CMakeLists.txt` → `configure.ac`/`configure` → `Makefile`），生成候选结构化 `BuildSpec`（`cmake`/`autotools`[含受控 `bootstrap`]/`make`，继续走 `compile_commands.json` 或 `cc-shim.log` 核对面与封闭 7 项编译参数归一化，不降级为自由 shell）。
3. **`python-3.12-v1` 支持边界与三步离线物化协议**。
   - 新增钉定摘要的精简 `python-3.12-v1` 镜像（内置 `python3`、`pip`、固定 SHA-256 摘要的离线 `pytest` 及其纯 Python 运行依赖 wheel 目录 `/opt/datacon-pytest-wheels`，以及冻结为封闭集合 `{"setuptools", "wheel", "flit_core", "hatchling", "poetry-core"}` 并登记于 `tools_inventory` 的纯 Python PEP 517 构建后端离线缓存）。
   - 明确聚焦**纯 Python 或提供 `linux/amd64` 预编译 wheel 且兼容 Python 3.12 的 CVE**；`intake` 元数据提取阶段必须校验 `pyproject.toml` 的 `[build-system].requires`，凡包含封闭集合外 PEP 517 后端即刻在 `intake` 拦截，避免泄漏至审后 `build`。对 **`setup.py`-only 项目**、**包含封闭集合外 PEP 517 后端的项目**、**依赖 `setuptools_scm`/`hatch-vcs`/`versioneer` 等 VCS 动态版本插件而导出树无 `.git` 的项目**、**无 wheel 的第三方传递 sdist** 或需要 C 编译器/`distutils` 的 sdist，一律显式阻断为 `BLOCKED/INTAKE_FAILED` 并记录 `detail.sub_reason=UNSUPPORTED_PYTHON_BUILD_BACKEND`。
   - **三步物化协议**（弃用外部 `pip download`）：① 在 `--network none` 一次性元数据容器内提取 `vulnerable_commit` 与 `fixed_commit` 两版依赖声明（宿主机零 `setup.py` 执行）；② 宿主机借助 `packaging` + `resolvelib` 执行两版联合约束求解，并以 `fixed_commit` 提交时间窗口截断候选版本，解析传递依赖时优先经 `safe_http` 读取 PEP 658 `.metadata` 或只读内存解压 wheel `METADATA`；③ 直接经 `safe_http` 访问 PyPI Simple JSON API（PEP 691，`pypi.org` / `files.pythonhosted.org`）流式下载预编译 wheel 并逐字节校验 SHA-256，冻结至 `dependency_provenance`。
   - 构建容器在 `--network none` 下强制按上述受控两步协议完成系统 Python `pip wheel` 编译目标包与系统 `pip --python /work/venv/bin/python install --no-index` 纯 wheel 离线安装，依赖列表或摘要不一致直接返回 `DEPENDENCY_MISMATCH`。
4. **双版本可比性泛化**。`c_cpp` 沿用“声明 ⊆ 生效且两版共同编译单元有序序列严格相等”；`python` 要求两版解释器版本、`python_flags`、非目标第三方依赖集合及 SHA-256 完全一致（`python_pytest` 从 `/opt/datacon-pytest-wheels` 装入的镜像内置 runner 依赖两版完全一致，不混入被测目标第三方 `dependency_provenance.packages` 差异比较），且仅被测目标包本身取自 `vulnerable_commit` 与 `fixed_commit`。

## Alternatives considered

- **在宿主机调用 `pip download` 拉取 Python 依赖**。`pip` 子进程不继承 `safe_http` 的防 DNS 重绑定与 IP 拒绝集校验，且处理 sdist 时可能触发宿主机代码执行；改用 `safe_http` 直连 PEP 691 Simple JSON API 更安全可控。
- **强行在 `python-3.12-v1` 内塞入完整 GCC/C 头文件栈以编译任意历史 C 扩展 sdist**。会显著膨胀镜像体积与漏洞面且仍无法解决 Python 2/3.7 `distutils` 历史兼容问题；显式划界并阻断为 `UNSUPPORTED_PYTHON_BUILD_BACKEND` 更稳健。
- **不截断依赖发布时间窗口，按最新 PyPI 版本求解历史 CVE 依赖**。会导致多年前的 CVE 因新依赖破坏性升级而无法安装或掩盖漏洞；按 `fixed_commit` 时间窗联合求解可显著提高历史复现稳定性。
- **维持 `scratch_mib=512` 或不约束 `memory_mib - scratch_mib`**。当仓库 256 MiB 与 wheelhouse 256 MiB 并存时会撑爆 448 MiB `/work` tmpfs，而零 swap cgroup 下 `scratch_mib=2048` 配 `memory_mib=2048` 又会触发必然 OOM；在 v3 将 `memory_mib` 上限提至 `4096` 并强制 `memory_mib - scratch_mib >= 512` 彻底消除空间与内存双撞击。
- **把 v0.2 默认 `c_cpp-clang19-v1` 原地替换为 v2 镜像**。会改变既有 B01/B02/B03 回归环境摘要；通过独立 `profile_id` 显式并存更可控。

## Consequences

- `c_cpp` 生态的真实开源项目构建覆盖率显著提升，同时既有 B01/B02/B03 可继续使用原镜像实现零回归。
- `python` 生态全程通过 `safe_http`（PEP 691）物化、零宿主机 `setup.py` 执行、时间窗锁定并 `--network none` 哈希安装，彻底闭合网络与漂移风险。
- 需维护并定期扫描两个钉定镜像的 CycloneDX SBOM 与 Trivy 门禁；镜像升级通过新增 `profile_id` 版本号实现，不原地改写旧摘要。
- 准备阶段离线依赖物化受 `prepare_seconds` 与包总体积上限（单包 64 MiB、总计 256 MiB、256 个包）约束。
- 当 C/C++ 自动探测器遇到未知构建系统（如未接入的 Meson/Bazel）时显式阻断为 `MATERIAL_MISSING`，不尝试用自由 shell 猜测编译命令。
- 对 `setup.py`-only、`pyproject.toml` 含封闭集合外 PEP 517 后端、依赖 VCS 动态版本插件且无 `.git`、无 wheel 第三方传递 sdist 或需 C 编译器/`distutils` 的 Python 项目在 `intake` 阶段显式阻断 `UNSUPPORTED_PYTHON_BUILD_BACKEND`，避免泄漏至审后 `build` 或陷入无效构建诊断循环。
- 两版依赖锁与解释器标志的哈希摘要进入 `plan_digest` 与 `dependency_provenance`，离线验包器可独立核对双版本第三方环境一致性。
- `ToolchainProfile.sandbox_backend` 与去硬编码后的 `sandbox.py` 适配层为后续扩展其他生态与 VM 后端扫清耦合。

## 对应 REQ

- [REQ-19 多生态工具链 Profile 与离线依赖物化](../srs-delta.md)
- 修改后的 [REQ-06 可比测试输入](../srs-delta.md)
- 修改后的 [REQ-15 构建溯源与可比性](../srs-delta.md)

## 测试坐标

- Profile 钉定校验：`tests/contract/test_toolchain_profile.py::test_unregistered_or_unpinned_profile_is_rejected`
- C/C++ 自动探测：`tests/contract/test_build_discovery.py::test_cpp_detector_generates_build_spec_for_cmake_autotools_make`
- Python PEP 691 离线物化与边界：`tests/contract/test_python_deps.py::test_python_wheelhouse_requires_hashes_and_forbids_host_setup_exec`
- 依赖漂移阻断：`tests/contract/test_python_deps.py::test_mismatched_dependency_lock_between_versions_returns_dependency_mismatch`
- 双镜像工具与沙箱适配：`tests/integration/test_toolchain_image.py::test_cpp_v2_and_python_v1_profiles_enforce_isolation_and_tools`
- 用例映射：[TC-19](../test-plan-delta.md)、[TC-06](../test-plan-delta.md)、[TC-15](../test-plan-delta.md)

以上坐标为 T19 计划测试，T16 不创建代码。实现须先看到对应断言失败，再补最小行为。

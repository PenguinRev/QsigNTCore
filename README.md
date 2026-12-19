# QsigntCore

<div align="center">
  <img width="250" height="250" alt="image" src="https://github.com/user-attachments/assets/5abfba0b-a3cc-42e0-b716-b6124cb682c3" />

  <h3>The mechanism behind every seal.</h3>

_A small core, a precise mark._

[![Build Status](https://github.com/PenguinRev/QsigNTCore/actions/workflows/build.yml/badge.svg)](https://github.com/PenguinRev/QsigNTCore/actions/workflows/build.yml)
[![Release](https://img.shields.io/github/v/release/PenguinRev/QsigNTCore?color=blue)](https://github.com/PenguinRev/QsigNTCore/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Platform](https://img.shields.io/badge/platform-linux%20%7C%20windows%20%7C%20x86__64%20%7C%20aarch64-lightgrey)](https://github.com/PenguinRev/QsigNTCore)

</div>

在印章台的深处，有一套负责真正落印的精密机芯。

它读取对应版本的档案，装载原生组件，定位签名例程，并将输入数据转换为最终的签章结果。

**QsigntCore** 是这套机芯的独立原生实现，以稳定的 C ABI 为核心，为不同语言和运行环境提供统一的签名能力。

它将版本解析、原生组件装载、签名调用与十六进制编解码整合为一个可复用的底层库。

## Features

- **Stable C ABI** — 通过 `QSIGNTCORE_ABI_VERSION` 管理 ABI 版本，可直接用于 C/C++、Rust（bindgen）、Go（cgo）、Python（ctypes）及 C#（P/Invoke）。
- **C++ Interface** — 提供头文件式包装 `qsignt::Signer`，方便 C++ 项目使用。
- **Flexible Linking** — 支持静态库与共享库两种构建形式。
- **Explicit Memory Management** — 输出缓冲区由调用方提供，错误通过返回码和错误缓冲区报告。
- **Host-Controlled Diagnostics** — 宿主负责日志策略与运行时诊断。
- **CMake Integration** — 支持独立构建、测试、安装及 CMake Package 导出。

## Inside the Mechanism

```text
include/qsigntcore/
  qsigntcore.h        C ABI
  qsigntcore.hpp      C++ wrapper (header-only)

src/
  qsigntcore.cpp      Core implementation
  json.hpp            Manifest parser (private dependency)

tests/
  abi_smoke.c         C ABI smoke test

cmake/
  qsigntcoreConfig.cmake.in
  toolchain-mingw64.cmake
```

## Building

### Standard Build

```bash
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
ctest --test-dir build --output-on-failure
```

### Shared Library

```bash
cmake -B build-shared -DCMAKE_BUILD_TYPE=Release \
      -DQSIGNTCORE_BUILD_SHARED=ON

cmake --build build-shared -j
```

### Windows Cross Compilation

在 Linux 环境下使用 MinGW-w64 进行 Windows 交叉构建：

```bash
cmake -B build-win -DCMAKE_BUILD_TYPE=Release \
      -DCMAKE_TOOLCHAIN_FILE=cmake/toolchain-mingw64.cmake

cmake --build build-win -j
```

### Build Requirements

| Component           | Requirement           |
| ------------------- | --------------------- |
| CMake               | 3.16+                 |
| GCC                 | 9+                    |
| Clang               | 10+                   |
| Windows Toolchain   | MinGW-w64             |
| Target Architecture | 64-bit (LP64 / LLP64) |

## Installation

```bash
cmake --install build --prefix /usr/local
```

安装内容包括：

- 静态库或共享库
- 公共 C/C++ 头文件
- CMake Package 配置及导出文件

安装完成后，可以通过 `find_package` 接入：

```cmake
find_package(qsigntcore CONFIG REQUIRED)

add_executable(host main.cpp)
target_link_libraries(host PRIVATE qsignt::core)
```

Windows 共享库构建会将 DLL 安装至 `bin/`，对应的导入库安装至 `lib/`。

## Integration

QsigntCore 可以作为宿主工程的子模块，也可以作为独立安装的 CMake 依赖。

### Git Submodule

```bash
git submodule add <repo-url> third_party/qsigntcore
git submodule update --init --recursive
```

### CMake

```cmake
add_subdirectory(third_party/qsigntcore)

add_executable(host main.cpp)
target_link_libraries(host PRIVATE qsignt::core)
```

`qsignt::core` 是 `qsigntcore` 的 CMake 别名，也可以直接链接 `qsigntcore`。

宿主负责组织日志、资源管理及调用生命周期。

## The C Interface

所有核心能力均通过公共头文件 `qsigntcore.h` 暴露。

### Creating a Signer

```c
#include <qsigntcore/qsigntcore.h>

qsignt_options opt;
qsignt_options_init(&opt);

opt.version_dir = "versions/54395";
opt.send_extra = 1;

char err[512];
qsignt_signer *sg = NULL;

if (qsignt_create(&opt, &sg, err, sizeof err) != QSIGNT_OK) {
    return 1;
}
```

### Self Test

```c
size_t sign_bytes, extra_bytes, token_bytes;

if (qsignt_self_test(
        sg,
        &sign_bytes,
        &extra_bytes,
        &token_bytes,
        err,
        sizeof err
    ) != QSIGNT_OK) {
    qsignt_destroy(sg);
    return 1;
}
```

### Signing

```c
char sign[QSIGNTCORE_MAX_HEX_LEN + 1];
char token[QSIGNTCORE_MAX_HEX_LEN + 1];
char extra[QSIGNTCORE_MAX_HEX_LEN + 1];

qsignt_buf s = {sign, sizeof sign, 0};
qsignt_buf t = {token, sizeof token, 0};
qsignt_buf e = {extra, sizeof extra, 0};

int rc = qsignt_sign(
    sg,
    "wtlogin.trans_emp",
    1,
    NULL,
    0,
    NULL,   /* qua：NULL = 用 manifest 的 qua */
    NULL,   /* uin：NULL = "0" */
    &s,
    &t,
    &e
);

qsignt_destroy(sg);
```

### ABI Contract

| Rule            | Description                                                                 |
| --------------- | --------------------------------------------------------------------------- |
| Output Buffers  | 由调用方分配和管理                                                          |
| Buffer Overflow | 返回 `QSIGNT_ERR_BUFFER_TOO_SMALL`，对应 `len` 设置为所需容量（含 NUL）     |
| Optional Output | `qsignt_buf` 使用 `ptr = NULL` 且 `cap = 0` 时跳过该输出段                  |
| Error Text      | 写入调用方提供的缓冲区，始终保证 NUL 结尾，包括发生截断时                   |
| Thread Model    | 单个 signer 内部串行化；跨 signer 的并发组织由宿主管理                      |
| Signer Lifetime | `qsignt_destroy` 释放 signer 的宿主状态；已加载的原生组件保持至宿主进程结束 |
| Pointer Layout  | 上下文布局采用 8 字节指针                                                   |
| Context Override | `qua` / `uin` 可覆盖上下文；`qua == NULL` 用 manifest，`""` 为显式空串        |

### Context Override

`qsignt_sign` 的 `qua` / `uin` 只在 `send_extra` 打开时进入上下文：

| 取值 | 含义 |
| --- | --- |
| `qua == NULL` | 使用 manifest 的 `qua` |
| `qua == ""` | 显式空串，不注入 QUA，`extra` 恒为空 |
| `qua != NULL` | 用该串注入，`extra` 由 `sign` 自己产出 |
| `uin == NULL` 或 `""` | 使用 `"0"` |

`extra` 的兜底拼装（`0x12 | len | QUA`）用的是**当次生效的** QUA，
不是 manifest 的 —— 否则哈希与 extra 会不同源。

ABI 2 起 `qsignt_sign` 多了这两个参数，旧调用方需要同步。

`qsignt_hex_decode` 与既有实现保持一致：

- 末尾单字符忽略。
- 出现非十六进制字符时返回 `QSIGNT_ERR_INVALID_ARG`。

## Runtime Linking

原生组件装载过程中需要解析宿主进程导出的运行时桥接符号：

```text
qq_magic_napi_register
```

该符号参与原生组件的初始化注册流程。

### Static Library

宿主可执行文件负责导出该符号。

Linux 链接时需要添加：

```bash
-rdynamic
```

也可以使用：

```bash
-Wl,--export-dynamic
```

Windows 下通过 `__declspec(dllexport)` 将符号加入可执行文件的导出表。

### Shared Library

该符号由以下共享库导出：

```text
libqsigntcore.so
qsigntcore.dll
```

以可执行文件的 `DT_NEEDED` 依赖方式加载时，符号处于全局作用域。

对于 Python ctypes 等脚本宿主，如果通过 `dlopen` 进行运行时加载，应使用：

```c
RTLD_GLOBAL
```

以保证原生组件能够解析对应符号。

## Version Archive

每个版本都拥有独立的档案记录，由宿主准备并交由 Core 读取。

### Manifest

| Field        | Required | Description                                     |
| ------------ | -------- | ----------------------------------------------- |
| `name`       | No       | 档案标识，用于错误信息及 `qsignt_manifest_name` |
| `platform`   | No       | `Linux` 或 `Windows`，默认 `Linux`              |
| `version`    | No       | 版本标识，例如 `3.2.35-54395`                   |
| `wrapper`    | No       | 原生组件文件名，默认 `wrapper.node`             |
| `offset`     | **Yes**  | 签名函数 VA                                     |
| `init`       | No       | 上下文初始化函数 VA                             |
| `sign_bytes` | No       | 预期签名长度，仅作参考                          |
| `qua`        | No       | 版本标识，启用 `send_extra` 时注入 init         |
| `extra`      | No       | 兜底用的 extra 十六进制串                       |
| `verified`   | No       | 实际验证状态标记                                |

### Address Reference

`offset` 和 `init` 使用虚拟地址（VA）。

地址记录与对应的原生组件版本相绑定。切换 build 后，需要重新定位对应函数地址。

目录与文件名由宿主工程组织，Core 根据传入的 `version_dir` 读取档案。

## License

MIT License。

第三方原生组件的授权与使用条件以其各自来源为准。

---

_Every mark tells a story. Every seal has a mechanism._

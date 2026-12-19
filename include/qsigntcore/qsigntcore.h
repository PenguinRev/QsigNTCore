#ifndef QSIGNTCORE_H
#define QSIGNTCORE_H

#include <stddef.h>
#include <stdint.h>

/*
 * QsigntCore — 稳定 C ABI
 */

#ifdef __cplusplus
extern "C" {
#endif

#define QSIGNTCORE_ABI_VERSION 2

/* 单段输出的最大十六进制长度：0x100 字节 -> 512 字符。 */
#define QSIGNTCORE_MAX_HEX_LEN 512

#if defined(_WIN32)
#  if defined(QSIGNTCORE_BUILD_DLL)
#    define QSIGNTCORE_API __declspec(dllexport)
#  elif defined(QSIGNTCORE_USE_DLL)
#    define QSIGNTCORE_API __declspec(dllimport)
#  else
#    define QSIGNTCORE_API
#  endif
#else
#  define QSIGNTCORE_API __attribute__((visibility("default")))
#endif

typedef struct qsignt_signer qsignt_signer;

typedef struct qsignt_options {
    size_t struct_size;      /* 调用方填 sizeof(qsignt_options) */
    const char *version_dir; /* 版本目录，内含 manifest.json 与原生组件 */
    int send_extra;          /* 1 = 进行 init */
    int preload_deps;        /* 1 = Windows 下预加载原生组件的导入 DLL（默认 1） */
    int restore_cwd;         /* 1 = Windows 下载入后恢复当前工作目录（默认 0，保持原行为） */
} qsignt_options;

typedef struct qsignt_buf {
    char *ptr;  /* 调用方提供的缓冲区 */
    size_t cap; /* 缓冲区容量，含结尾 NUL */
    size_t len; /* 输出：字符串长度（不含 NUL）；缓冲区不足时为所需容量 */
} qsignt_buf;

enum {
    QSIGNT_OK = 0,
    QSIGNT_ERR_INVALID_ARG = -1,
    QSIGNT_ERR_MANIFEST = -2,
    QSIGNT_ERR_LOAD = -3,
    QSIGNT_ERR_BUFFER_TOO_SMALL = -4,
    QSIGNT_ERR_INTERNAL = -5
};

/* 按当前版本填充默认值。 */
QSIGNTCORE_API void qsignt_options_init(qsignt_options *opt);

/* 库版本字符串，例如 "1.1.0"。 */
QSIGNTCORE_API const char *qsignt_core_version(void);

/*
 * 解析 manifest 并加载原生组件。
 * 成功时 *out 非空，返回 QSIGNT_OK；失败时 *out 为 NULL，错误文本写入 err。
 * err 可为 NULL；非 NULL 时保证以 NUL 结尾（cap 为 0 时不写）。
 */
QSIGNTCORE_API int qsignt_create(const qsignt_options *opt, qsignt_signer **out,
                                 char *err, size_t errcap);

/*
 * 自检：用 wtlogin.login 签一次，检查结果长度。
 * 输出的三个 size_t 为对应段的字节数（十六进制长度的一半），均可为 NULL。
 */
QSIGNTCORE_API int qsignt_self_test(qsignt_signer *s, size_t *sign_bytes,
                                    size_t *extra_bytes, size_t *token_bytes,
                                    char *err, size_t errcap);

/*
 * 签名调用。data/len 为原始字节（非十六进制）。
 * 输出缓冲区均可为 NULL（表示不需要该段）；ptr 为 NULL 且 cap 为 0 时跳过该段。
 * 某段容量不足时返回 QSIGNT_ERR_BUFFER_TOO_SMALL，并把该段的 len 设为所需容量。
 *
 * qua / uin 覆盖上下文（ABI 2 起）：
 *   qua == NULL  使用 manifest 的 qua（默认行为）
 *   qua == ""    显式空串，不注入 QUA，extra 恒为空
 *   qua != NULL  用该串注入，extra 由 sign 自己产出
 *   uin == NULL 或 ""  使用 "0"
 * 两者都只在 send_extra 打开时进入上下文；send_extra 关闭时一律按空 QUA 计算。
 */
QSIGNTCORE_API int qsignt_sign(qsignt_signer *s, const char *command, int seq,
                               const unsigned char *data, size_t len,
                               const char *qua, const char *uin,
                               qsignt_buf *sign_out, qsignt_buf *token_out,
                               qsignt_buf *extra_out);

/*
 * 十六进制解码：把 hex 解码为原始字节。
 * 末尾的单字符忽略；出现非十六进制字符时返回
 * QSIGNT_ERR_INVALID_ARG 并把 *out_len 置 0。
 * out 为 NULL 或容量不足时返回 QSIGNT_ERR_BUFFER_TOO_SMALL，并把 *out_len 设为所需字节数。
 */
QSIGNTCORE_API int qsignt_hex_decode(const char *hex, unsigned char *out, size_t cap,
                                     size_t *out_len);

/* 累计调用次数；s 为 NULL 时返回 0。 */
QSIGNTCORE_API uint64_t qsignt_call_count(const qsignt_signer *s);

/* manifest 只读视图，指针在 signer 生命周期内有效；s 为 NULL 时返回空串。 */
QSIGNTCORE_API const char *qsignt_manifest_name(const qsignt_signer *s);
QSIGNTCORE_API const char *qsignt_manifest_version(const qsignt_signer *s);
QSIGNTCORE_API const char *qsignt_manifest_platform(const qsignt_signer *s);
QSIGNTCORE_API const char *qsignt_manifest_qua(const qsignt_signer *s);
QSIGNTCORE_API const char *qsignt_manifest_extra(const qsignt_signer *s);
QSIGNTCORE_API uint64_t qsignt_manifest_offset(const qsignt_signer *s);
QSIGNTCORE_API uint64_t qsignt_manifest_init_offset(const qsignt_signer *s);
QSIGNTCORE_API int qsignt_manifest_sign_bytes(const qsignt_signer *s);
QSIGNTCORE_API int qsignt_manifest_verified(const qsignt_signer *s);

/* 释放 signer；不卸载已加载的原生组件。s 可为 NULL。 */
QSIGNTCORE_API void qsignt_destroy(qsignt_signer *s);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* QSIGNTCORE_H */

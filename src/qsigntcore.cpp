#include "qsigntcore/qsigntcore.h"
#include "json.hpp"

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <fstream>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <dlfcn.h>
#include <link.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

using json = nlohmann::json;

/*
 * 原生组件在 dlopen 时需要这个符号。
 * 静态库场景下由宿主可执行文件导出；Linux 需要 -rdynamic / --export-dynamic，
 * 共享库场景下由本库导出（动态宿主需以 RTLD_GLOBAL 方式加载）。
 */
#ifdef _WIN32
extern "C" __declspec(dllexport) void qq_magic_napi_register(void *p) { (void)p; }
#else
extern "C" __attribute__((visibility("default"))) void qq_magic_napi_register(void *p) { (void)p; }
#endif

namespace qsigntcore {

namespace {

const size_t BUF_SIZE = 0x300;
const size_t TOKEN_DATA = 0x000, TOKEN_LEN = 0x0FF;
const size_t EXTRA_DATA = 0x100, EXTRA_LEN = 0x1FF;
const size_t SIGN_DATA = 0x200, SIGN_LEN = 0x2FF;

std::string read_file(const std::string &p) {
    std::ifstream f(p, std::ios::binary);
    if (!f)
        return "";
    std::stringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

bool file_exists(const std::string &p) {
#ifdef _WIN32
    DWORD a = GetFileAttributesA(p.c_str());
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
#else
    struct stat st;
    return stat(p.c_str(), &st) == 0 && S_ISREG(st.st_mode);
#endif
}

std::string dir_join(const std::string &a, const std::string &b) {
    if (a.empty())
        return b;
    if (a.back() == '/' || a.back() == '\\')
        return a + b;
    return a + "/" + b;
}

} // namespace

struct Manifest {
    std::string name;
    std::string platform = "Linux";
    std::string version;
    std::string wrapper_file = "wrapper.node";
    std::string qua;
    std::string extra;
    uint64_t offset = 0;   // 签名函数 VA，必填
    uint64_t init_off = 0; // 上下文初始化函数 VA，可选
    int sign_bytes = 0;
    bool verified = false;
    std::string dir;

    std::string wrapper_path() const { return dir_join(dir, wrapper_file); }
};

static bool load_manifest(const std::string &dir, Manifest *m, std::string *err) {
    std::string p = dir_join(dir, "manifest.json");
    std::string txt = read_file(p);
    if (txt.empty()) {
        if (err)
            *err = "读不到 " + p;
        return false;
    }

    json j;
    try {
        j = json::parse(txt);
    } catch (const std::exception &e) {
        if (err)
            *err = std::string("manifest 解析失败: ") + e.what();
        return false;
    }

    m->dir = dir;
    m->name = j.value("name", std::string());
    m->platform = j.value("platform", std::string("Linux"));
    m->version = j.value("version", std::string());
    m->wrapper_file = j.value("wrapper", std::string("wrapper.node"));
    m->qua = j.value("qua", std::string());
    m->extra = j.value("extra", std::string());
    m->sign_bytes = j.value("sign_bytes", 0);
    m->verified = j.value("verified", false);

    auto num = [&](const char *key, uint64_t *out) {
        if (!j.contains(key))
            return;
        const auto &v = j[key];
        if (v.is_string())
            *out = strtoull(v.get<std::string>().c_str(), nullptr, 0);
        else if (v.is_number_unsigned())
            *out = v.get<uint64_t>();
        else if (v.is_number_integer())
            *out = (uint64_t)v.get<int64_t>();
    };
    num("offset", &m->offset);
    num("init", &m->init_off);

    if (m->name.empty())
        m->name = std::string("qsignt");
    return true;
}

#ifndef _WIN32

struct BaseSearch {
    const char *needle;
    uint64_t base;
};

static int phdr_cb(struct dl_phdr_info *info, size_t, void *data) {
    BaseSearch *bs = (BaseSearch *)data;
    if (info->dlpi_name && strstr(info->dlpi_name, bs->needle)) {
        bs->base = info->dlpi_addr;
        return 1;
    }
    return 0;
}

#else

static std::string full_path(const std::string &p) {
    char buf[MAX_PATH];
    DWORD n = GetFullPathNameA(p.c_str(), MAX_PATH, buf, nullptr);
    return (n && n < MAX_PATH) ? std::string(buf, n) : p;
}

static std::string parent_of(const std::string &p) {
    size_t k = p.find_last_of("/\\");
    if (k == std::string::npos || k == 0)
        return p;
    return p.substr(0, k);
}

static std::vector<std::string> pe_imports(const std::string &path) {
    std::vector<std::string> out;
    std::string blob = read_file(path);
    if (blob.size() < 0x40)
        return out;
    const uint8_t *d = (const uint8_t *)blob.data();
    uint32_t pe = *(const uint32_t *)(d + 0x3c);
    if (pe + 0x60 > blob.size())
        return out;
    const uint8_t *coff = d + pe + 4;
    uint16_t nsec = *(const uint16_t *)(coff + 2);
    uint16_t optsz = *(const uint16_t *)(coff + 16);
    const uint8_t *opt = coff + 20;
    size_t dd = (*(const uint16_t *)opt == 0x20b) ? 112 : 96;
    uint32_t imp = *(const uint32_t *)(opt + dd + 8);
    if (!imp)
        return out;
    const uint8_t *sh = opt + optsz;
    auto map = [&](uint32_t rva) -> const char * {
        for (uint16_t i = 0; i < nsec; i++) {
            const uint8_t *e = sh + (size_t)i * 40;
            uint32_t vs = *(const uint32_t *)(e + 8);
            uint32_t va = *(const uint32_t *)(e + 12);
            uint32_t rs = *(const uint32_t *)(e + 16);
            uint32_t ra = *(const uint32_t *)(e + 20);
            if (rva >= va && rva < va + (rs ? rs : vs)) {
                size_t off = ra + (rva - va);
                return off < blob.size() ? (const char *)(d + off) : nullptr;
            }
        }
        return nullptr;
    };
    const uint8_t *desc = (const uint8_t *)map(imp);
    if (!desc)
        return out;
    for (int i = 0; i < 512; i++, desc += 20) {
        uint32_t name = *(const uint32_t *)(desc + 12);
        if (!name)
            break;
        const char *nm = map(name);
        if (!nm)
            break;
        out.push_back(nm);
    }
    return out;
}

#endif

typedef long long (*SignFn)(const char *, unsigned char *, unsigned, int, unsigned char *);
typedef void (*InitFn)(void *);

class Signer {
public:
    Manifest m;
    bool send_extra = false;
    bool preload_deps = true;
    bool restore_cwd = false;
    uint64_t call_count = 0;

    bool load(std::string *err) {
        if (m.offset == 0) {
            if (err)
                *err = "manifest 的 offset 为空。请填签名函数 VA";
            return false;
        }
        if (!file_exists(m.wrapper_path())) {
            if (err)
                *err = "找不到 " + m.wrapper_path();
            return false;
        }

#ifdef _WIN32
        std::string wp = full_path(m.wrapper_path());
        std::string app_dir = parent_of(wp);
        std::string ver_dir = parent_of(app_dir);
        std::string path_env;
        DWORD plen = GetEnvironmentVariableA("PATH", nullptr, 0);
        if (plen) {
            std::vector<char> buf(plen);
            if (GetEnvironmentVariableA("PATH", buf.data(), plen))
                path_env = buf.data();
        }
        SetEnvironmentVariableA("PATH", (app_dir + ";" + ver_dir + ";" + path_env).c_str());

        std::string saved_cwd;
        if (restore_cwd) {
            char cwd[MAX_PATH];
            DWORD n = GetCurrentDirectoryA(MAX_PATH, cwd);
            if (n && n < MAX_PATH)
                saved_cwd.assign(cwd, n);
        }
        SetCurrentDirectoryA(ver_dir.c_str());

        if (preload_deps) {
            for (auto &dep : pe_imports(wp)) {
                std::string a = dir_join(app_dir, dep);
                std::string b = dir_join(ver_dir, dep);
                LoadLibraryExA(file_exists(a) ? a.c_str() : b.c_str(), nullptr,
                               LOAD_WITH_ALTERED_SEARCH_PATH);
            }
        }

        handle_ = (void *)LoadLibraryA(wp.c_str());
        DWORD last_error = handle_ ? 0 : GetLastError();

        if (restore_cwd && !saved_cwd.empty())
            SetCurrentDirectoryA(saved_cwd.c_str());

        if (!handle_) {
            if (err)
                *err = "LoadLibrary 失败，错误码 " + std::to_string(last_error);
            return false;
        }

        base_ = (uint64_t)(uintptr_t)handle_;
#else
        // 部分版本的 wrapper.node 会连带加载这两个库。
        dlopen("libgnutls.so.30", RTLD_LAZY | RTLD_GLOBAL);
        dlopen("libvips-cpp.so.42", RTLD_LAZY | RTLD_GLOBAL);

        handle_ = dlopen(m.wrapper_path().c_str(), RTLD_LAZY);
        if (!handle_) {
            if (err)
                *err = std::string("dlopen 失败: ") + dlerror();
            return false;
        }

        BaseSearch bs{"wrapper.node", 0};
        dl_iterate_phdr(phdr_cb, &bs);
        if (bs.base == 0) {
            if (err)
                *err = "模块已加载，但基址初始化失败。";
            return false;
        }

        base_ = bs.base;
#endif
        fn_ = (SignFn)(base_ + m.offset);
        if (m.init_off)
            init_fn_ = (InitFn)(base_ + m.init_off);
        return true;
    }

    void sign(const std::string &cmd, int seq, const std::vector<uint8_t> &src,
              const char *qua_override, const char *uin_override,
              std::string *signOut, std::string *extraOut, std::string *tokenOut) {
        unsigned char out[BUF_SIZE];
        memset(out, 0, BUF_SIZE);

        std::vector<uint8_t> sbuf(src.empty() ? 1 : src.size(), 0);
        if (!src.empty())
            memcpy(sbuf.data(), src.data(), src.size());

        static const char *kEmpty = "";
        const char *p_cmd = cmd.c_str();

        // qua_override 三态：NULL = 不覆盖，用 manifest；"" = 显式空串；其余 = 用该串。
        // 只有 send_extra 打开时 QUA 才进上下文，关闭时一律按空 QUA 计算。
        const char *eff_qua = kEmpty;
        if (send_extra) {
            if (qua_override)
                eff_qua = qua_override;
            else if (!m.qua.empty())
                eff_qua = m.qua.c_str();
        }
        const char *p_qua = eff_qua;
        const char *p_uin = (uin_override && uin_override[0]) ? uin_override : "0";
        unsigned char ctx[BUF_SIZE];
        memset(ctx, 0, BUF_SIZE);
        memcpy(ctx + 0x00, &p_cmd, sizeof p_cmd);
        memcpy(ctx + 0x08, &kEmpty, sizeof kEmpty);
        memcpy(ctx + 0x10, &p_qua, sizeof p_qua);
        memcpy(ctx + 0x18, &kEmpty, sizeof kEmpty);
        memcpy(ctx + 0x20, &p_uin, sizeof p_uin);

        std::lock_guard<std::mutex> lk(mu_);
        // 上下文包含当次调用的栈指针，必须每次调用 init。
        if (init_fn_)
            init_fn_(ctx);
        fn_(cmd.c_str(), sbuf.data(), (unsigned)src.size(), seq, out);
        call_count++;

        size_t tl = std::min<size_t>(out[TOKEN_LEN], 0x100);
        size_t el = std::min<size_t>(out[EXTRA_LEN], 0x100);
        size_t sl = std::min<size_t>(out[SIGN_LEN], 0x100);

        *signOut = hex(out + SIGN_DATA, sl);
        *extraOut = hex(out + EXTRA_DATA, el);
        *tokenOut = hex(out + TOKEN_DATA, tl);

        // 没有 init 的旧版本上，sign 不会自己产出 extra，只能按 protobuf field 2 手工拼。
        // 拼的是当次生效的 QUA，不是 manifest 的 —— 否则哈希与 extra 会不同源。
        if (send_extra && extraOut->empty()) {
            if (eff_qua[0] != '\0') {
                std::string raw;
                raw.push_back((char)0x12);
                raw.push_back((char)(unsigned char)strlen(eff_qua));
                raw += eff_qua;
                *extraOut = hex((const uint8_t *)raw.data(), raw.size());
            } else if (!m.extra.empty()) {
                *extraOut = upper(m.extra);
            }
        }
    }

private:
    void *handle_ = nullptr;
    SignFn fn_ = nullptr;
    InitFn init_fn_ = nullptr;
    uint64_t base_ = 0;
    std::mutex mu_;

    static std::string hex(const unsigned char *p, size_t n) {
        static const char *d = "0123456789ABCDEF";
        std::string s;
        s.reserve(n * 2);
        for (size_t i = 0; i < n; i++) {
            s.push_back(d[p[i] >> 4]);
            s.push_back(d[p[i] & 0xf]);
        }
        return s;
    }

    static std::string upper(std::string s) {
        for (auto &c : s)
            if (c >= 'a' && c <= 'f')
                c = c - 'a' + 'A';
        return s;
    }
};

} // namespace qsigntcore

struct qsignt_signer {
    qsigntcore::Signer signer;
};

namespace {

void set_error(char *err, size_t cap, const std::string &msg) {
    if (!err || cap == 0)
        return;
    size_t n = std::min(cap - 1, msg.size());
    memcpy(err, msg.data(), n);
    err[n] = '\0';
}

int copy_buf(const std::string &s, qsignt_buf *b) {
    if (!b)
        return QSIGNT_OK;
    if (b->ptr == nullptr && b->cap == 0)
        return QSIGNT_OK; // 调用方不需要该段
    if (b->ptr == nullptr)
        return QSIGNT_ERR_INVALID_ARG;
    if (b->cap < s.size() + 1) {
        b->len = s.size() + 1;
        return QSIGNT_ERR_BUFFER_TOO_SMALL;
    }
    memcpy(b->ptr, s.c_str(), s.size() + 1);
    b->len = s.size();
    return QSIGNT_OK;
}

} // namespace

extern "C" {

QSIGNTCORE_API void qsignt_options_init(qsignt_options *opt) {
    if (!opt)
        return;
    memset(opt, 0, sizeof *opt);
    opt->struct_size = sizeof(qsignt_options);
    opt->version_dir = nullptr;
    opt->send_extra = 0;
    opt->preload_deps = 1;
    opt->restore_cwd = 0;
}

QSIGNTCORE_API const char *qsignt_core_version(void) {
#ifdef QSIGNTCORE_VERSION_STRING
    return QSIGNTCORE_VERSION_STRING;
#else
    return "unknown";
#endif
}

QSIGNTCORE_API int qsignt_create(const qsignt_options *opt, qsignt_signer **out,
                                 char *err, size_t errcap) {
    if (!out)
        return QSIGNT_ERR_INVALID_ARG;
    *out = nullptr;

    if (!opt) {
        set_error(err, errcap, "options 为空");
        return QSIGNT_ERR_INVALID_ARG;
    }
    if (opt->struct_size != 0 && opt->struct_size < sizeof(qsignt_options)) {
        set_error(err, errcap, "options 结构体尺寸不匹配");
        return QSIGNT_ERR_INVALID_ARG;
    }
    if (!opt->version_dir || opt->version_dir[0] == '\0') {
        set_error(err, errcap, "version_dir 为空");
        return QSIGNT_ERR_INVALID_ARG;
    }

    try {
        qsigntcore::Manifest m;
        std::string e;
        if (!qsigntcore::load_manifest(opt->version_dir, &m, &e)) {
            set_error(err, errcap, e);
            return QSIGNT_ERR_MANIFEST;
        }

        std::unique_ptr<qsignt_signer> h(new qsignt_signer);
        h->signer.m = m;
        h->signer.send_extra = opt->send_extra != 0;
        h->signer.preload_deps = opt->preload_deps != 0;
        h->signer.restore_cwd = opt->restore_cwd != 0;

        if (!h->signer.load(&e)) {
            set_error(err, errcap, h->signer.m.name + " 加载失败: " + e);
            return QSIGNT_ERR_LOAD;
        }

        *out = h.release();
        return QSIGNT_OK;
    } catch (const std::exception &e) {
        set_error(err, errcap, std::string("内部错误: ") + e.what());
        return QSIGNT_ERR_INTERNAL;
    } catch (...) {
        set_error(err, errcap, "内部错误");
        return QSIGNT_ERR_INTERNAL;
    }
}

QSIGNTCORE_API int qsignt_self_test(qsignt_signer *s, size_t *sign_bytes,
                                    size_t *extra_bytes, size_t *token_bytes,
                                    char *err, size_t errcap) {
    if (!s) {
        set_error(err, errcap, "signer 为空");
        return QSIGNT_ERR_INVALID_ARG;
    }

    std::string so, eo, to;
    try {
        const std::vector<uint8_t> probe = {0x00};
        s->signer.sign("wtlogin.login", 1, probe, nullptr, nullptr, &so, &eo, &to);
    } catch (const std::exception &e) {
        set_error(err, errcap, std::string("自检异常: ") + e.what());
        return QSIGNT_ERR_INTERNAL;
    } catch (...) {
        set_error(err, errcap, "自检异常");
        return QSIGNT_ERR_INTERNAL;
    }

    if (so.size() < 32) {
        set_error(err, errcap, "自检失败，签名长度为 0");
        return QSIGNT_ERR_INTERNAL;
    }

    if (sign_bytes)
        *sign_bytes = so.size() / 2;
    if (extra_bytes)
        *extra_bytes = eo.size() / 2;
    if (token_bytes)
        *token_bytes = to.size() / 2;
    return QSIGNT_OK;
}

QSIGNTCORE_API int qsignt_sign(qsignt_signer *s, const char *command, int seq,
                               const unsigned char *data, size_t len,
                               const char *qua, const char *uin,
                               qsignt_buf *sign_out, qsignt_buf *token_out,
                               qsignt_buf *extra_out) {
    if (!s || !command) {
        return QSIGNT_ERR_INVALID_ARG;
    }
    if (!data && len != 0) {
        return QSIGNT_ERR_INVALID_ARG;
    }

    std::string so, eo, to;
    try {
        std::vector<uint8_t> src;
        if (len)
            src.assign(data, data + len);
        s->signer.sign(command, seq, src, qua, uin, &so, &eo, &to);
    } catch (...) {
        return QSIGNT_ERR_INTERNAL;
    }

    int rc = QSIGNT_OK;
    int r;
    r = copy_buf(so, sign_out);
    if (r != QSIGNT_OK)
        rc = r;
    r = copy_buf(to, token_out);
    if (r != QSIGNT_OK)
        rc = r;
    r = copy_buf(eo, extra_out);
    if (r != QSIGNT_OK)
        rc = r;
    return rc;
}

QSIGNTCORE_API int qsignt_hex_decode(const char *hex, unsigned char *out, size_t cap,
                                     size_t *out_len) {
    if (!hex) {
        if (out_len)
            *out_len = 0;
        return QSIGNT_ERR_INVALID_ARG;
    }
    if (out_len)
        *out_len = 0;

    const size_t n = strlen(hex) / 2;
    auto val = [](char c) -> int {
        if (c >= '0' && c <= '9')
            return c - '0';
        if (c >= 'a' && c <= 'f')
            return c - 'a' + 10;
        if (c >= 'A' && c <= 'F')
            return c - 'A' + 10;
        return -1;
    };

    for (size_t i = 0; i < n * 2; i++) {
        if (val(hex[i]) < 0)
            return QSIGNT_ERR_INVALID_ARG;
    }

    if (n == 0)
        return QSIGNT_OK;
    if (!out || cap < n) {
        if (out_len)
            *out_len = n;
        return QSIGNT_ERR_BUFFER_TOO_SMALL;
    }

    for (size_t i = 0; i < n; i++)
        out[i] = (unsigned char)((val(hex[i * 2]) << 4) | val(hex[i * 2 + 1]));
    if (out_len)
        *out_len = n;
    return QSIGNT_OK;
}

QSIGNTCORE_API uint64_t qsignt_call_count(const qsignt_signer *s) {
    return s ? s->signer.call_count : 0;
}

QSIGNTCORE_API const char *qsignt_manifest_name(const qsignt_signer *s) {
    return s ? s->signer.m.name.c_str() : "";
}

QSIGNTCORE_API const char *qsignt_manifest_version(const qsignt_signer *s) {
    return s ? s->signer.m.version.c_str() : "";
}

QSIGNTCORE_API const char *qsignt_manifest_platform(const qsignt_signer *s) {
    return s ? s->signer.m.platform.c_str() : "";
}

QSIGNTCORE_API const char *qsignt_manifest_qua(const qsignt_signer *s) {
    return s ? s->signer.m.qua.c_str() : "";
}

QSIGNTCORE_API const char *qsignt_manifest_extra(const qsignt_signer *s) {
    return s ? s->signer.m.extra.c_str() : "";
}

QSIGNTCORE_API uint64_t qsignt_manifest_offset(const qsignt_signer *s) {
    return s ? s->signer.m.offset : 0;
}

QSIGNTCORE_API uint64_t qsignt_manifest_init_offset(const qsignt_signer *s) {
    return s ? s->signer.m.init_off : 0;
}

QSIGNTCORE_API int qsignt_manifest_sign_bytes(const qsignt_signer *s) {
    return s ? s->signer.m.sign_bytes : 0;
}

QSIGNTCORE_API int qsignt_manifest_verified(const qsignt_signer *s) {
    return s ? (s->signer.m.verified ? 1 : 0) : 0;
}

QSIGNTCORE_API void qsignt_destroy(qsignt_signer *s) {
    delete s;
}

} // extern "C"

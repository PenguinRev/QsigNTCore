#ifndef QSIGNTCORE_HPP
#define QSIGNTCORE_HPP

#include "qsigntcore.h"

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace qsignt {

/* C ABI 的轻量 C++ 包装 */
class Signer {
public:
    Signer() = default;

    ~Signer() { reset(); }

    Signer(Signer &&other) noexcept : h_(other.h_) { other.h_ = nullptr; }

    Signer &operator=(Signer &&other) noexcept {
        if (this != &other) {
            reset();
            h_ = other.h_;
            other.h_ = nullptr;
        }
        return *this;
    }

    Signer(const Signer &) = delete;
    Signer &operator=(const Signer &) = delete;

    bool load(const std::string &version_dir, bool send_extra, std::string *err,
              bool preload_deps = true, bool restore_cwd = false) {
        reset();

        qsignt_options opt;
        qsignt_options_init(&opt);
        opt.version_dir = version_dir.c_str();
        opt.send_extra = send_extra ? 1 : 0;
        opt.preload_deps = preload_deps ? 1 : 0;
        opt.restore_cwd = restore_cwd ? 1 : 0;

        char ebuf[512] = {0};
        qsignt_signer *h = nullptr;
        int rc = qsignt_create(&opt, &h, ebuf, sizeof ebuf);
        if (rc != QSIGNT_OK) {
            if (err)
                err->assign(ebuf);
            return false;
        }
        h_ = h;
        return true;
    }

    // qua / uin 为上下文覆盖值：nullptr = 用 manifest 的 qua / "0"。
    // 传 "" 表示显式空串（不注入 QUA，extra 恒为空）。
    bool sign(const std::string &command, int seq, const std::vector<uint8_t> &data,
              std::string *sign_out, std::string *extra_out, std::string *token_out,
              const char *qua = nullptr, const char *uin = nullptr,
              std::string *err = nullptr) {
        if (!h_) {
            if (err)
                err->assign("signer 未初始化");
            return false;
        }

        size_t extra_cap = QSIGNTCORE_MAX_HEX_LEN + 1;
        const char *mx = qsignt_manifest_extra(h_);
        if (mx && std::strlen(mx) + 1 > extra_cap)
            extra_cap = std::strlen(mx) + 1;

        std::vector<char> sbuf(QSIGNTCORE_MAX_HEX_LEN + 1);
        std::vector<char> tbuf(QSIGNTCORE_MAX_HEX_LEN + 1);
        std::vector<char> ebuf(extra_cap);
        qsignt_buf s{sbuf.data(), sbuf.size(), 0};
        qsignt_buf t{tbuf.data(), tbuf.size(), 0};
        qsignt_buf e{ebuf.data(), ebuf.size(), 0};

        const unsigned char *p = data.empty() ? nullptr : data.data();
        int rc = qsignt_sign(h_, command.c_str(), seq, p, data.size(), qua, uin, &s, &t, &e);
        if (rc != QSIGNT_OK) {
            if (err)
                err->assign(rc == QSIGNT_ERR_BUFFER_TOO_SMALL ? "输出缓冲区不足" : "签名调用失败");
            return false;
        }

        if (sign_out)
            sign_out->assign(sbuf.data(), s.len);
        if (extra_out)
            extra_out->assign(ebuf.data(), e.len);
        if (token_out)
            token_out->assign(tbuf.data(), t.len);
        return true;
    }

    bool self_test(size_t *sign_bytes, size_t *extra_bytes, size_t *token_bytes,
                   std::string *err = nullptr) {
        if (!h_) {
            if (err)
                err->assign("signer 未初始化");
            return false;
        }
        char ebuf[512] = {0};
        size_t sb = 0, eb = 0, tb = 0;
        int rc = qsignt_self_test(h_, &sb, &eb, &tb, ebuf, sizeof ebuf);
        if (rc != QSIGNT_OK) {
            if (err)
                err->assign(ebuf);
            return false;
        }
        if (sign_bytes)
            *sign_bytes = sb;
        if (extra_bytes)
            *extra_bytes = eb;
        if (token_bytes)
            *token_bytes = tb;
        return true;
    }

    uint64_t call_count() const { return h_ ? qsignt_call_count(h_) : 0; }

    bool valid() const { return h_ != nullptr; }

    std::string name() const { return cstr(qsignt_manifest_name(h_)); }
    std::string version() const { return cstr(qsignt_manifest_version(h_)); }
    std::string platform() const { return cstr(qsignt_manifest_platform(h_)); }
    std::string qua() const { return cstr(qsignt_manifest_qua(h_)); }
    uint64_t offset() const { return h_ ? qsignt_manifest_offset(h_) : 0; }
    uint64_t init_offset() const { return h_ ? qsignt_manifest_init_offset(h_) : 0; }
    int sign_bytes() const { return h_ ? qsignt_manifest_sign_bytes(h_) : 0; }
    bool verified() const { return h_ && qsignt_manifest_verified(h_) != 0; }

    qsignt_signer *raw() const { return h_; }

    void reset() {
        if (h_) {
            qsignt_destroy(h_);
            h_ = nullptr;
        }
    }

private:
    static std::string cstr(const char *p) { return p ? std::string(p) : std::string(); }

    qsignt_signer *h_ = nullptr;
};

} // namespace qsignt

#endif /* QSIGNTCORE_HPP */

#include "tls_wrapper.h"
#include <iostream>
#include <cstring>
#include <unistd.h>
#include <sys/socket.h>

// ==================== TLSManager ====================

TLSManager::TLSManager()
    : m_ctx(nullptr), m_enabled(false) {}

TLSManager::~TLSManager() {
    if (m_ctx) {
        SSL_CTX_free(m_ctx);
        m_ctx = nullptr;
    }
}
// ==================== 猜域名 ====================
static std::string guess_hostname(const std::string& path) {
    // 情况A: 路径含目录 → 取最后一级目录名当域名
    //   "example.com/fullchain.pem"  →  "example.com"
    size_t slash = path.find_last_of("/\\");
    if (slash != std::string::npos) {
        std::string before = path.substr(0, slash);
        size_t slash2 = before.find_last_of("/\\");
        return (slash2 == std::string::npos) ? before : before.substr(slash2 + 1);
    }

    // 情况B: 纯文件名，没目录 → 剥掉证书扩展名，剩下的当域名
    //   "www.example.com.crt"  → 剥 ".crt"  →  "www.example.com"
    //   "test.local.crt"       → 剥 ".crt"  →  "test.local"
    std::string name = path;   // 没目录，path 本身就是文件名
    static const std::string exts[] = {".pem", ".crt", ".key", ".cert", ".der"};
    for (const auto& ext : exts) {
        if (name.size() > ext.size() &&
            name.compare(name.size() - ext.size(), ext.size(), ext) == 0) {
            name.erase(name.size() - ext.size());
            break;
        }
    }
    return name;
}
// ==================== SNI 回调 ====================
//
// 什么时候触发:
//   客户端 TLS 握手时说 "SNI=test.local" (即 crflc -s test.local)
//   OpenSSL 自动调用此函数
//
// 参数说明:
//   ssl   = OpenSSL 传进来, 当前这条连接的 SSL 对象
//   ad    = OpenSSL 要求的参数, 但我们用不上, 所以写 int* /*ad*/ 消除编译警告
//   arg   = init_server 时我们传进去的 this 指针, OpenSSL 原样传回
//
// 返回值:
//   SSL_TLSEXT_ERR_OK = 正常继续 (无论找没找到匹配证书都不中断连接)

int TLSManager::on_sni(SSL* ssl, int* /*ad*/, void* arg) {
    // 拿到客户端请求的域名
    const char* sni_name = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
    if (!sni_name) {
        // 客户端没发 SNI → 用默认证书
        return SSL_TLSEXT_ERR_OK;
    }

    // arg 就是 init_server 时传的 this, 转回来才能访问 m_certs
    TLSManager* mgr = reinterpret_cast<TLSManager*>(arg);

    // 遍历所有证书对, 找域名匹配的
    for (const auto& cert : mgr->m_certs) {
        if (cert.hostname == sni_name) {
            // 找到了! 给这个 SSL 连接换上对应的证书和私钥
            if (SSL_use_certificate_file(ssl, cert.cert_file.c_str(), SSL_FILETYPE_PEM) <= 0 ||
            SSL_use_PrivateKey_file(ssl, cert.key_file.c_str(), SSL_FILETYPE_PEM) <= 0) {
                std::cerr << "【TLS】SNI 证书加载失败: " << cert.cert_file << std::endl;// 继续用默认证书
            }
            std::cout << "【TLS】SNI 匹配: " << sni_name
                      << " → " << cert.cert_file << std::endl;
            return SSL_TLSEXT_ERR_OK;
        }
    }

    // 没找到精确匹配 → 用默认证书继续 (不拒绝连接)
    std::cout << "【TLS】SNI " << sni_name
              << " 无精确匹配, 使用默认证书" << std::endl;
    return SSL_TLSEXT_ERR_OK;
}

// ==================== 服务端初始化 ====================
// cert_spec 格式: "cert.pem:key.pem"
// 只取第一个冒号分隔: cert = 冒号前的部分, key = 冒号后的部分

bool TLSManager::init_server(const std::string& cert_spec) {
    if (cert_spec.empty()) {
        std::cout << "【TLS】未指定证书, TLS 未启用 (明文模式)" << std::endl;
        return false;
    }

    // ---- 步骤1: 解析 "cert:key,cert:key" ----
    // 先按逗号拆成多对
    {
        std::string s = cert_spec;
        size_t comma;
        while ((comma = s.find(',')) != std::string::npos) {
            std::string pair = s.substr(0, comma);
            s.erase(0, comma + 1);

            size_t colon = pair.find(':');
            if (colon == std::string::npos) {
                std::cerr << "【TLS】格式错误, 跳过: " << pair << std::endl;
                continue;
            }
            CertInfo ci;
            ci.cert_file = pair.substr(0, colon);
            ci.key_file  = pair.substr(colon + 1);
            ci.hostname  = guess_hostname(ci.cert_file);
            m_certs.push_back(ci);
        }
        // 最后一段 (或唯一一段)
        {
            size_t colon = s.find(':');
            if (colon != std::string::npos) {
                CertInfo ci;
                ci.cert_file = s.substr(0, colon);
                ci.key_file  = s.substr(colon + 1);
                ci.hostname  = guess_hostname(ci.cert_file);
                m_certs.push_back(ci);
            }
        }
    }

    if (m_certs.empty()) {
        std::cerr << "【TLS】没有成功解析任何证书对!" << std::endl;
        return false;
    }

    for (size_t i = 0; i < m_certs.size(); i++) {
        std::cout << "【TLS】证书 #" << i
                  << " 文件=" << m_certs[i].cert_file
                  << " 域名=" << m_certs[i].hostname << std::endl;
    }

    // ---- 步骤2: 创建 SSL_CTX 工厂 ----
    // TLS_server_method() 自动协商 TLS 1.2 / 1.3
    m_ctx = SSL_CTX_new(TLS_server_method());
    if (!m_ctx) {
        std::cerr << "【TLS】SSL_CTX_new 失败! (OpenSSL 是否正确安装?)" << std::endl;
        return false;
    }

    // ---- 步骤3: 加载第一对作为默认证书 ----
    const auto& d = m_certs[0];
    if (SSL_CTX_use_certificate_chain_file(m_ctx, d.cert_file.c_str()) <= 0) {
        std::cerr << "【TLS】加载证书失败: " << d.cert_file << std::endl;
        std::cerr << "【TLS】请检查文件是否存在且为 PEM 格式" << std::endl;
        std::cerr << "【TLS】生成测试证书: openssl req -x509 -newkey rsa:2048"
                  << " -keyout key.pem -out cert.pem -days 365 -nodes"
                  << " -subj \"/CN=test.local\"" << std::endl;
        SSL_CTX_free(m_ctx); m_ctx = nullptr;
        return false;
    }
    if (SSL_CTX_use_PrivateKey_file(m_ctx, d.key_file.c_str(), SSL_FILETYPE_PEM) <= 0) {
        std::cerr << "【TLS】加载私钥失败: " << d.key_file << std::endl;
        SSL_CTX_free(m_ctx); m_ctx = nullptr;
        return false;
    }
    if (!SSL_CTX_check_private_key(m_ctx)) {
        std::cerr << "【TLS】证书和私钥不匹配! 请确认它们是同一对" << std::endl;
        SSL_CTX_free(m_ctx); m_ctx = nullptr;
        return false;
    }

    // ---- 步骤4: 多证书时注册 SNI 回调 ----
    if (m_certs.size() > 1) {
        SSL_CTX_set_tlsext_servername_callback(m_ctx, on_sni);
        SSL_CTX_set_tlsext_servername_arg(m_ctx, this);
        std::cout << "【TLS】SNI 多域名已启用 (共 "
                  << m_certs.size() << " 个域名)" << std::endl;
    }

    m_enabled = true;
    std::cout << "【TLS】服务端 TLS 初始化完成" << std::endl;
    return true;
}

// ==================== 客户端初始化 ====================
// 创建最小 SSL_CTX: 不验证对方证书 (自签名测试场景)

bool TLSManager::init_client(bool verify_peer) {
    if (m_enabled) return true;

    m_ctx = SSL_CTX_new(TLS_client_method());
    if (!m_ctx) {
        std::cerr << "【TLS】SSL_CTX_new 客户端失败！" << std::endl;
        return false;
    }

    if (verify_peer) {
        // 验证服务器证书: 检查 CA 签名链 + 域名匹配 + 有效期
        SSL_CTX_set_verify(m_ctx, SSL_VERIFY_PEER, nullptr);

        // 加载系统信任的 CA 证书库 (Let's Encrypt 的根证书在这里)
        // /etc/ssl/certs/ca-certificates.crt → Debian/Ubuntu
        // 如果加载失败, 证书验证会全部失败
        if (!SSL_CTX_set_default_verify_paths(m_ctx)) {
            std::cerr << "【TLS】警告: 加载系统 CA 证书库失败" << std::endl;
            // 不致命, 可能用户设了 SSL_CERT_FILE 环境变量
        }
        std::cout << "【TLS】客户端将验证服务器证书 (SSL_VERIFY_PEER)" << std::endl;
    } else {
        // 自签名证书测试用: 跳过身份验证, 但仍加密
        SSL_CTX_set_verify(m_ctx, SSL_VERIFY_NONE, nullptr);
        std::cout << "【TLS】客户端不验证服务器证书 (SSL_VERIFY_NONE)" << std::endl;
    }

    m_enabled = true;
    return true;
}

SSL_CTX* TLSManager::ctx() const {
    return m_ctx;
}

bool TLSManager::enabled() const {
    return m_enabled;
}

// ==================== 工具函数 ====================

// tcp_read: 统一读
// - 有 SSL → SSL_read  (自动解密)
// - 无 SSL → recv      (原始系统调用)

int tcp_read(int fd, SSL* ssl, void* buf, int len) {
    if (ssl) {
        return SSL_read(ssl, buf, len);
    } else {
        return recv(fd, buf, len, 0);
    }
}

// tcp_write: 统一写
// - 有 SSL → SSL_write (自动加密)
// - 无 SSL → send      (原始系统调用)

int tcp_write(int fd, SSL* ssl, const void* buf, int len) {
    if (ssl) {
        return SSL_write(ssl, buf, len);
    } else {
        return send(fd, buf, len, 0);
    }
}

// tcp_close: 统一关闭
// - 有 SSL → SSL_shutdown (TLS关闭握手) + SSL_free + close(fd)
// - 无 SSL → close(fd)
// - ssl 传引用: 关闭后自动置 nullptr, 防止调用方持有野指针

void tcp_close(int fd, SSL*& ssl) {
    if (ssl) {
        SSL_shutdown(ssl);
        SSL_free(ssl);
        ssl = nullptr;
    }
    if (fd >= 0) {
        close(fd);
    }
}

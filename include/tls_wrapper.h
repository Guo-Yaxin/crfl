#pragma once
#include <string>
#include <vector>
#include <openssl/ssl.h>
#include <openssl/err.h>

// ==================== TLSManager ====================
// 全局 SSL_CTX 工厂 (整个进程一个实例)
// - 服务端: 加载证书+私钥, 对每个新连接生产 SSL*
// - 客户端: 创建最小 SSL_CTX (不验证证书), 对连接生产一个 SSL*
class TLSManager {
public:
    TLSManager();
    ~TLSManager();

    // 服务端: 加载证书和私钥
    // cert_spec 格式: "cert.pem:key.pem"  (冒号分隔)
    bool init_server(const std::string& cert_spec);

    // 客户端: 创建验证证书的 SSL_CTX
    bool init_client(bool verify_peer = true);

    SSL_CTX* ctx() const;
    bool enabled() const;

private:
    SSL_CTX* m_ctx;
    bool     m_enabled;
    // 一组证书 = 证书路径 + 私钥路径 + 对应的域名
    struct CertInfo {
        std::string cert_file;
        std::string key_file;
        std::string hostname;  // 给哪个域名用的 (从文件名猜)
    };
    std::vector<CertInfo> m_certs;

    // SNI 回调: 客户端说"我要访问某域名", 服务器选出匹配的证书
    static int on_sni(SSL* ssl, int* ad, void* arg);
};

// ==================== 工具函数 ====================
// 内部自动分发: 有 ssl → SSL_read/SSL_write, 无 ssl → recv/send
// UDP 不经过这些函数 (UDP 用 DTLS)

int  tcp_read (int fd, SSL* ssl, void* buf, int len);
int  tcp_write(int fd, SSL* ssl, const void* buf, int len);
void tcp_close(int fd, SSL*& ssl);

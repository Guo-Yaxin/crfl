#pragma once
#include <string>
#include <openssl/hmac.h>
#include <openssl/rand.h>

// ============================================================
// 认证模块 —— HMAC-SHA256 Challenge-Response
//
// 握手流程（取代原来的明文 password:<pwd>\n）：
//   Server → Client:  CHALLENGE:<hex_32bytes>\n
//   Client → Server:  RESPONSE:<hex_32bytes>\n
//
// 其中 response = HMAC-SHA256(key=password, msg=challenge)
// ============================================================

class Password {
    std::string m_password;
    bool m_on = false;
public:
    void set(std::string password = "");
    bool exist();

    // ---- 服务端用 ----
    // 生成 32 字节随机 challenge，返回 hex 编码字符串
    std::string generate_challenge();

    // 验证客户端的 response（challenge 和 response 都是 hex 字符串）
    bool verify(const std::string& challenge_hex, const std::string& response_hex);

    // ---- 客户端用 ----
    // 根据 challenge（hex 字符串）计算 HMAC-SHA256 response（hex 字符串）
    std::string respond(const std::string& challenge_hex);

private:
    // hex → bin 和 bin → hex 转换
    static std::string hex2bin(const std::string& hex);
    static std::string bin2hex(const unsigned char* bin, size_t len);
};

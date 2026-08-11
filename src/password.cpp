#include <iostream>
#include <cstring>
#include <iomanip>
#include <sstream>
#include "password.h"

void Password::set(std::string password) {
    if (password.empty()) {
        m_on = false;
    } else {
        m_password = password;
        m_on = true;
    }
}

bool Password::exist() {
    return m_on;
}

// ============================================================
// 生成 32 字节随机 challenge
// ============================================================
std::string Password::generate_challenge() {
    unsigned char buf[32];
    if (RAND_bytes(buf, sizeof(buf)) != 1) {
        std::cerr << "【Auth】生成随机 challenge 失败！" << std::endl;
        return "";
    }
    return bin2hex(buf, sizeof(buf));
}

// ============================================================
// 客户端：根据 challenge 计算 HMAC-SHA256
// ============================================================
std::string Password::respond(const std::string& challenge_hex) {
    std::string challenge = hex2bin(challenge_hex);
    if (challenge.empty()) return "";

    unsigned char result[EVP_MAX_MD_SIZE];
    unsigned int result_len = 0;

    HMAC(EVP_sha256(),
         m_password.c_str(), m_password.size(),
         (const unsigned char*)challenge.c_str(), challenge.size(),
         result, &result_len);

    return bin2hex(result, result_len);
}

// ============================================================
// 服务端：验证 HMAC response
// ============================================================
bool Password::verify(const std::string& challenge_hex,
                      const std::string& response_hex) {
    std::string expected = respond(challenge_hex);
    if (expected.empty() || response_hex.empty()) return false;

    // 常量时间比较，防止 timing attack
    if (expected.size() != response_hex.size()) return false;
    int diff = 0;
    for (size_t i = 0; i < expected.size(); i++) {
        diff |= (expected[i] ^ response_hex[i]);
    }
    return diff == 0;
}

// ============================================================
// hex → bin
// ============================================================
std::string Password::hex2bin(const std::string& hex) {
    if (hex.size() % 2 != 0) return "";
    std::string bin;
    bin.reserve(hex.size() / 2);
    for (size_t i = 0; i < hex.size(); i += 2) {
        unsigned int byte;
        if (sscanf(hex.c_str() + i, "%2x", &byte) != 1) return "";
        bin.push_back((char)byte);
    }
    return bin;
}

// ============================================================
// bin → hex（小写）
// ============================================================
std::string Password::bin2hex(const unsigned char* bin, size_t len) {
    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    for (size_t i = 0; i < len; i++) {
        oss << std::setw(2) << (unsigned int)bin[i];
    }
    return oss.str();
}

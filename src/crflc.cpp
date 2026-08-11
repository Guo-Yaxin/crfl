#include <iostream>
#include <unistd.h>
#include <cstring>
#include <thread>          // std::thread: 每会话一个线程
#include <chrono>          // sleep
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <netdb.h>         // getaddrinfo 域名解析
#include "crflc.h"
#include "password.h"       // Password::respond() for HMAC auth

// ================================================================
// 构造函数
// ================================================================
CRFLClient::CRFLClient(std::string server_ip, int server_port, int forward,
                       std::vector<int> listen, int protocol,
                       int target_index, std::string password,
                       bool enabled, std::string hostname,
                       bool tun_mode, std::string tun_cidr)
    : m_server_ip(server_ip), m_server_port(server_port),
      m_forward_port(forward), m_listen_ports(listen),
      m_protocol(protocol), m_target_index(target_index),
      m_assigned_slot(-1),
      m_remote_fd(-1), m_remote_ssl(nullptr), m_local_fd(-1),
      m_password(password),
      m_tls_enabled(enabled), m_tls_hostname(hostname),
      m_tun_mode(tun_mode), m_tun_cidr(tun_cidr),
      m_next_sid(1)   // session_id 从 1 开始（0 留给控制消息）
{
    if (m_tls_enabled) {
        m_tls.init_client();
    }
}

CRFLClient::~CRFLClient() {
    // 1. 通知所有 worker 退出
    m_shutdown = true;

    // 2. 关闭所有 worker 持有的 fd → select/recv 返回 → worker 退出循环
    {
        std::lock_guard<std::mutex> lock(m_sid_mutex);
        for (auto& kv : m_user_fds) {
            shutdown(kv.second, SHUT_RDWR);
        }
        for (auto& kv : m_svc_fds) {
            shutdown(kv.second, SHUT_RDWR);
        }
    }

    // 3. 等待所有 worker 线程退出
    {
        std::lock_guard<std::mutex> lock(m_workers_mutex);
        for (auto& w : m_workers) {
            if (w.thread.joinable()) w.thread.join();
        }
        m_workers.clear();
    }

    // 4. 关闭远端连接
    if (m_remote_fd >= 0) {
        tcp_close(m_remote_fd, m_remote_ssl);
    }
}

// ================================================================
// worker_connect — 工作线程专用的服务器连接
//
// 每个 session worker 需要自己独立的 TCP 连接到服务器。
// 这个函数和 connect_to_server() 几乎一样，但返回局部变量
// {fd, ssl}，不修改 m_remote_fd / m_remote_ssl。
//
// connect_to_server() → 主线程用的控制连接
// worker_connect()    → worker 线程用的数据连接
// ================================================================
struct WorkerConn { int fd; SSL* ssl; };

static WorkerConn worker_connect_impl(
    const std::string& server_ip, int server_port,
    bool tls_enabled, TLSManager& tls,
    const std::string& tls_hostname)
{
    WorkerConn wc = { -1, nullptr };

    // 1. 创建 socket
    wc.fd = socket(AF_INET, SOCK_STREAM, 0);
    if (wc.fd < 0) {
        std::cerr << "【Worker】创建 socket 失败！" << std::endl;
        return wc;
    }

    // 2. 解析地址
    sockaddr_in server_address;
    std::memset(&server_address, 0, sizeof(server_address));
    server_address.sin_family = AF_INET;
    server_address.sin_port   = htons(server_port);

    if (tls_enabled) {
        // 域名 → DNS 解析
        struct addrinfo hints, *res;
        std::memset(&hints, 0, sizeof(hints));
        hints.ai_family   = AF_INET;
        hints.ai_socktype = SOCK_STREAM;
        std::string port_str = std::to_string(server_port);
        int ret = getaddrinfo(server_ip.c_str(), port_str.c_str(),
                              &hints, &res);
        if (ret != 0) {
            std::cerr << "【Worker】域名解析失败: " << server_ip
                      << " (" << gai_strerror(ret) << ")" << std::endl;
            close(wc.fd); wc.fd = -1; return wc;
        }
        std::memcpy(&server_address, res->ai_addr, res->ai_addrlen);
        freeaddrinfo(res);
    } else {
        // IP → inet_pton
        if (inet_pton(AF_INET, server_ip.c_str(),
                      &server_address.sin_addr) <= 0) {
            std::cerr << "【Worker】IP 地址转换失败！" << std::endl;
            close(wc.fd); wc.fd = -1; return wc;
        }
    }

    // 3. connect
    if (connect(wc.fd, (sockaddr*)&server_address,
                sizeof(server_address)) < 0) {
        std::cerr << "【Worker】连接服务器失败！" << std::endl;
        close(wc.fd); wc.fd = -1; return wc;
    }

    // 4. TLS 握手（如果启用）
    if (tls_enabled) {
        wc.ssl = SSL_new(tls.ctx());
        SSL_set_fd(wc.ssl, wc.fd);
        // SNI: 告诉服务器访问哪个域名
        SSL_set_tlsext_host_name(wc.ssl, tls_hostname.c_str());
        // 证书域名验证
        SSL_set1_host(wc.ssl, tls_hostname.c_str());
        if (SSL_connect(wc.ssl) <= 0) {
            std::cerr << "【Worker】TLS 握手失败！" << std::endl;
            SSL_free(wc.ssl);
            close(wc.fd);
            wc.fd = -1; wc.ssl = nullptr;
            return wc;
        }
        std::cout << "【Worker】TLS 握手成功" << std::endl;
    }

    return wc;
}

// ================================================================
// build_frame / parse_frame — 帧头工具（与服务器端一致）
//
// 格式：[sid: 2B 大端][len: 2B 大端][payload]
//
// 示例：worker 要把 "GET / HTTP/1.0\r\n\r\n"（18 字节）发给服务器，
//       带上 sid=3 的帧头：
//         frame = [0x00][0x03][0x00][0x12]["GET / HTTP/1.0\r\n\r\n"]
//         总共 4 + 18 = 22 字节
// ================================================================
static void build_frame(char* out, uint16_t sid,
                         const char* data, uint16_t len) {
    out[0] = (sid >> 8) & 0xFF;
    out[1] =  sid       & 0xFF;
    out[2] = (len >> 8) & 0xFF;
    out[3] =  len       & 0xFF;
    if (len > 0 && data != nullptr) {
        std::memcpy(out + 4, data, len);
    }
}

static int parse_frame(const char* buf, int total_bytes,
                        uint16_t& sid,
                        const char*& payload,
                        uint16_t& payload_len) {
    if (total_bytes < 4) return -1;  // 帧头不完整

    sid         = ((uint16_t)(unsigned char)buf[0] << 8)
                |  (uint16_t)(unsigned char)buf[1];
    payload_len = ((uint16_t)(unsigned char)buf[2] << 8)
                |  (uint16_t)(unsigned char)buf[3];

    if (payload_len > 65500) return -2;  // 帧损坏

    if (total_bytes < 4 + payload_len) return -1;  // payload 不完整

    payload = buf + 4;
    return payload_len;
}

// ================================================================
// send_frame — 把一条消息打成帧并通过 TCP 发出
//   自动处理 SSL（如果有）
// ================================================================
static bool send_frame(int fd, SSL* ssl, uint16_t sid,
                        const char* data, int len) {
    if (len > FrameMaxPayload) {
        std::cerr << "send_frame: payload " << len
                  << " exceeds FrameMaxPayload " << FrameMaxPayload
                  << ", dropped" << std::endl;
        return false;
    }
    char frame[FrameBufSize];
    build_frame(frame, sid, data, (uint16_t)len);
    int total = FrameHeaderLen + len;
    int ret = tcp_write(fd, ssl, frame, total);
    return (ret == total);
}

// ================================================================
// 握手协议（原有的 do_handshake，没变）
// ================================================================
bool CRFLClient::do_handshake() {
    std::string role;
    if (!m_listen_ports.empty() || m_tun_mode) {
        role = "ROLE:LISTEN";
    } else {
        role = "ROLE:FORWARD:" + std::to_string(m_target_index);
    }

    std::string line;

    if (m_protocol == 0) {
        // ---- TCP：新协议（CRFL/1 + HMAC challenge-response）----
        line = client_auth_handshake(m_remote_fd, m_remote_ssl, role);
        if (line.empty()) return false;
    } else {
        // ---- UDP：两轮 HMAC challenge-response ----
        std::string hs_msg = "CRFL/1 " + role + "\n";
        if (sendto(m_remote_fd, hs_msg.c_str(), hs_msg.size(), 0,
                   (sockaddr*)&m_server_addr, sizeof(m_server_addr)) < 0) {
            std::cerr << "【Client】握手发送失败！" << std::endl;
            return false;
        }
        std::cout << "【Client】已发送握手: " << hs_msg;

        char resp_buf[256] = {0};
        int len = recvfrom(m_remote_fd, resp_buf, sizeof(resp_buf) - 1,
                           0, NULL, NULL);
        if (len <= 0) {
            std::cerr << "【Client】握手响应读取失败！" << std::endl;
            return false;
        }
        resp_buf[len] = '\0';
        line = resp_buf;
        if (!line.empty() && line.back() == '\n') line.pop_back();

        // 如果服务端要求认证，发送 HMAC response + 重发角色
        if (line.find("CHALLENGE:") == 0) {
            std::string challenge = line.substr(10);
            if (m_password.empty()) {
                std::cerr << "【Client】服务端要求密码但本地未设置！" << std::endl;
                return false;
            }
            Password pw;
            pw.set(m_password);
            std::string response = pw.respond(challenge);
            if (response.empty()) {
                std::cerr << "【Client】HMAC 计算失败！" << std::endl;
                return false;
            }
            std::string resp_msg = "RESPONSE:" + response + "\n"
                                 + "CRFL/1 " + role + "\n";
            if (sendto(m_remote_fd, resp_msg.c_str(), resp_msg.size(), 0,
                       (sockaddr*)&m_server_addr, sizeof(m_server_addr)) < 0) {
                std::cerr << "【Client】HMAC response 发送失败！" << std::endl;
                return false;
            }

            // 读最终响应
            len = recvfrom(m_remote_fd, resp_buf, sizeof(resp_buf) - 1,
                           0, NULL, NULL);
            if (len <= 0) {
                std::cerr << "【Client】认证结果读取失败！" << std::endl;
                return false;
            }
            resp_buf[len] = '\0';
            line = resp_buf;
            if (!line.empty() && line.back() == '\n') line.pop_back();
        }
    }

    std::cout << "【Client】收到握手响应: " << line << std::endl;

    // 解析响应
    if (!m_listen_ports.empty() || m_tun_mode) {
        if (line.find("SLOT:") == 0) {
            m_assigned_slot = std::atoi(line.c_str() + 5);
            std::cout << "【Client】分配到槽位: " << m_assigned_slot
                      << std::endl;
            return true;
        }
        if (line == "OK") return true;  // 新格式 listener 直接返回 OK
    } else {
        if (line == "OK") return true;
    }

    std::cerr << "【Client】握手失败，服务器返回: " << line << std::endl;
    return false;
}

// ================================================================
// select_port — 根据 slot 选择本地端口
// ================================================================
int CRFLClient::select_port(int slot) {
    if (m_listen_ports.empty()) return 0;
    int total = m_listen_ports.size();
    if (slot < total) return m_listen_ports[slot];
    // 末尾端口 + slot偏移，clamp 到 65535 防止溢出
    int port = m_listen_ports[total - 1] + slot - total + 1;
    return (port > 65535) ? m_listen_ports[total - 1] : port;
}

// ================================================================
// compact_workers — 清理已退出的 worker 线程对象，防止 m_workers 无限增长
// ================================================================
void CRFLClient::compact_workers() {
    std::lock_guard<std::mutex> lock(m_workers_mutex);
    auto it = m_workers.begin();
    while (it != m_workers.end()) {
        if (it->done && *it->done) {
            // 线程已退出 → join 并移除
            if (it->thread.joinable()) it->thread.join();
            it = m_workers.erase(it);
        } else {
            ++it;
        }
    }
}

// ================================================================
// client_auth_handshake — 发送带版本号的握手，处理 HMAC challenge-response
//
//   协议（新）：
//     Client → Server:  CRFL/1 <role_msg>\n
//     Server → Client:  CHALLENGE:<hex>\n          （仅当需要密码时）
//     Client → Server:  RESPONSE:<hex>\n
//     Server → Client:  OK\n / SLOT:n\n / ERROR:...\n
//
//   如果服务端不需要密码，跳过 challenge-response 直接返回响应行。
// ================================================================
std::string CRFLClient::client_auth_handshake(int fd, SSL* ssl,
                                               const std::string& role_msg) {
    // ---- 1. 发送版本号 + 角色 ----
    std::string full = "CRFL/1 " + role_msg + "\n";
    if (tcp_write(fd, ssl, full.c_str(), full.size()) <= 0) {
        std::cerr << "【Client】发送握手失败！" << std::endl;
        return "";
    }

    // ---- 2. 读取服务端响应 ----
    std::string resp;
    char ch;
    for (int i = 0; i < 255; i++) {
        if (tcp_read(fd, ssl, &ch, 1) <= 0) {
            std::cerr << "【Client】读取握手响应失败！" << std::endl;
            return "";
        }
        if (ch == '\n') break;
        resp += ch;
    }
    std::cout << "【Client】收到: " << resp << std::endl;

    // ---- 3. 如果服务端要求认证，做 challenge-response ----
    if (resp.find("CHALLENGE:") == 0) {
        std::string challenge = resp.substr(10);
        if (m_password.empty()) {
            std::cerr << "【Client】服务端要求密码但本地未设置！" << std::endl;
            return "";
        }

        Password pw;
        pw.set(m_password);
        std::string response = pw.respond(challenge);
        if (response.empty()) {
            std::cerr << "【Client】HMAC 计算失败！" << std::endl;
            return "";
        }

        std::string resp_msg = "RESPONSE:" + response + "\n";
        if (tcp_write(fd, ssl, resp_msg.c_str(), resp_msg.size()) <= 0) {
            std::cerr << "【Client】发送 HMAC response 失败！" << std::endl;
            return "";
        }

        // 读取最终响应（OK / SLOT / ERROR）
        resp.clear();
        for (int i = 0; i < 255; i++) {
            if (tcp_read(fd, ssl, &ch, 1) <= 0) {
                std::cerr << "【Client】读取认证结果失败！" << std::endl;
                return "";
            }
            if (ch == '\n') break;
            resp += ch;
        }
        std::cout << "【Client】认证结果: " << resp << std::endl;
    }

    return resp;
}

// ================================================================
// connect_to_server — 主线程用的服务器连接（设置 m_remote_fd）
// ================================================================
bool CRFLClient::connect_to_server() {
    int type_of_protocol = (m_protocol == 0) ? SOCK_STREAM : SOCK_DGRAM;
    m_remote_fd = socket(AF_INET, type_of_protocol, 0);
    if (m_remote_fd < 0) {
        std::cerr << "创建客户端失败！" << std::endl;
        return false;
    }

    sockaddr_in server_address;
    std::memset(&server_address, 0, sizeof(server_address));
    server_address.sin_family = AF_INET;
    server_address.sin_port   = htons(m_server_port);

    if (m_tls_enabled) {
        struct addrinfo hints, *res;
        std::memset(&hints, 0, sizeof(hints));
        hints.ai_family   = AF_INET;
        hints.ai_socktype = SOCK_STREAM;
        std::string port_str = std::to_string(m_server_port);
        int ret = getaddrinfo(m_server_ip.c_str(), port_str.c_str(),
                              &hints, &res);
        if (ret != 0) {
            std::cerr << "【Client】域名解析失败: " << m_server_ip
                      << " (" << gai_strerror(ret) << ")" << std::endl;
            close(m_remote_fd);
            return false;
        }
        std::memcpy(&server_address, res->ai_addr, res->ai_addrlen);
        freeaddrinfo(res);
    } else {
        if (inet_pton(AF_INET, m_server_ip.c_str(),
                      &server_address.sin_addr) <= 0) {
            std::cerr << "【Client】IP 地址转换失败，请检查格式！" << std::endl;
            close(m_remote_fd);
            return false;
        }
    }

    if (m_protocol == 0) {
        if (connect(m_remote_fd, (sockaddr*)&server_address,
                    sizeof(server_address)) < 0) {
            std::cerr << "【Client】连接中继服务器 "
                      << m_server_ip << ":" << m_server_port
                      << " 失败！" << std::endl;
            close(m_remote_fd);
            return false;
        }
        if (m_tls_enabled) {
            m_remote_ssl = SSL_new(m_tls.ctx());
            SSL_set_fd(m_remote_ssl, m_remote_fd);
            SSL_set_tlsext_host_name(m_remote_ssl,
                                     m_tls_hostname.c_str());
            SSL_set1_host(m_remote_ssl, m_tls_hostname.c_str());
            if (SSL_connect(m_remote_ssl) <= 0) {
                std::cerr << "【Client】TLS 握手失败！" << std::endl;
                SSL_free(m_remote_ssl);
                m_remote_ssl = nullptr;
                close(m_remote_fd);
                return false;
            }
            std::cout << "【Client】TLS 握手成功, SNI="
                      << m_tls_hostname << std::endl;
        }
    } else {
        m_server_addr = server_address;
        sockaddr_in local_addr;
        std::memset(&local_addr, 0, sizeof(local_addr));
        local_addr.sin_family      = AF_INET;
        local_addr.sin_addr.s_addr = INADDR_ANY;
        local_addr.sin_port        = 0;
        if (bind(m_remote_fd, (sockaddr*)&local_addr,
                 sizeof(local_addr)) < 0) {
            std::cerr << "【Client】UDP bind 失败！" << std::endl;
            close(m_remote_fd);
            return false;
        }
    }
    std::cout << "【Client】成功连接到中继服务器！fd="
              << m_remote_fd << std::endl;
    return true;
}

// ================================================================
// run — 入口：根据参数决定走哪种模式
// ================================================================
bool CRFLClient::run() {
    if (m_tun_mode) {
        return run_tun();
    }
    if (m_forward_port != -1) {
        return run_forward();
    }
    if (!m_listen_ports.empty()) {
        return run_listen();
    }
    std::cerr << "没有指定 -f/-l 模式！" << std::endl;
    return false;
}

// ================================================================
// ================================================================
//                       多会话并发实现
// ================================================================
// ================================================================

// ================================================================
// listener_worker — [-l 端] 每个用户一个线程
//
// 数据流：
//   用户浏览器 ─→ user_fd ─→ [读] ─→ build_frame(sid) ─→ 服务器
//                ← user_fd ← [写] ─ parse_frame(sid) ←── 服务器
//
// 每个 worker：
//   1. 创建自己到服务器的 TCP 连接
//   2. 发送 SESSION 握手（含 slot，让服务器知道分配哪个频道）
//   3. 进入双向转发循环
//   4. 任一端断开 → 清理退出
//
// 为什么每会话一个独立连接？
//   帧头有 sid 可以区分，但共享连接下大量并发写入会乱序。
//   独立连接 = 每个用户的流量完全隔离，内核 TCP 层保证顺序。
//
// 参数：
//   user_fd — 本地用户连接的 fd（accept 拿到的）
//   sid     — 本会话的 session_id（主线程分配的）
//   slot    — 服务端分配的频道号（m_assigned_slot）
// ================================================================
void CRFLClient::listener_worker(int user_fd, uint16_t sid) {
    std::cout << "【-l Worker】启动 sid=" << sid
              << " user_fd=" << user_fd << std::endl;

    // 禁用 Nagle 算法，减少交互式协议延迟
    {
        int opt = 1;
        setsockopt(user_fd, IPPROTO_TCP, TCP_NODELAY, &opt, sizeof(opt));
    }

    // ---- 1. 创建到服务器的独立连接 ----
    WorkerConn wc = worker_connect_impl(
        m_server_ip, m_server_port, m_tls_enabled, m_tls,
        m_tls_hostname);
    if (wc.fd < 0) {
        std::cerr << "【-l Worker】sid=" << sid
                  << " 连接服务器失败！" << std::endl;
        close(user_fd);
        return;
    }

    // ---- 2. 发送 SESSION 握手（CRFL/1 + HMAC challenge-response）----
    std::string role = "ROLE:LISTEN:SESSION:" + std::to_string(sid)
                     + ":" + std::to_string(m_assigned_slot);
    std::string resp = client_auth_handshake(wc.fd, wc.ssl, role);
    if (resp.empty()) {
        std::cerr << "【-l Worker】sid=" << sid
                  << " 握手失败！" << std::endl;
        tcp_close(wc.fd, wc.ssl);
        close(user_fd);
        return;
    }
    if (resp.find("ERROR") == 0) {
        std::cerr << "【-l Worker】sid=" << sid
                  << " 握手被拒: " << resp << std::endl;
        tcp_close(wc.fd, wc.ssl);
        close(user_fd);
        return;
    }
    if (resp != "OK") {
        std::cerr << "【-l Worker】sid=" << sid
                  << " 握手响应异常（期望 OK，收到: " << resp << "）"
                  << std::endl;
        tcp_close(wc.fd, wc.ssl);
        close(user_fd);
        return;
    }

    // ---- 3. 双向转发 ----
    //
    //   方向 A: user_fd → read → build_frame(sid) → server
    //   方向 B: server  → read (tcp_read) →         → user_fd
    //
    //   注意：服务器发来的数据已经带帧头，
    //   -l 端不需要解析帧头，直接原样发给用户 fd 即可。
    //   但如果服务器做了帧路由，sid 已经匹配过了。
    //   不过这里我们透明转发，用户收到的是原始 payload。
    //
    //   等等：如果服务器发来的是带帧头的数据，我们需要去掉帧头
    //   再把 pure payload 发给用户。否则用户浏览器会收到 4 字节垃圾。
    //
    //   实际上服务端 forward_frame 写的是完整帧。
    //   所以这里需要 parse → 去帧头 → 发 pure payload。
    //
    char buf[65536];
    char frame_buf[FrameBufSize * 2];   // 2x 防止 1.5 帧溢出
    int  frame_buf_len = 0;

    while (true) {
        fd_set fds;
        FD_ZERO(&fds);
        FD_SET(user_fd, &fds);
        FD_SET(wc.fd,  &fds);
        int maxfd = (user_fd > wc.fd) ? user_fd : wc.fd;

        int ret = select(maxfd + 1, &fds, nullptr, nullptr, nullptr);
        if (ret < 0) {
            if (errno == EINTR) continue;
            break;
        }

        // ---- 方向 A: 用户 → 服务器 ----
        if (FD_ISSET(user_fd, &fds)) {
            int n = recv(user_fd, buf, FrameMaxPayload, 0);
            if (n <= 0) {
                std::cout << "【-l Worker】sid=" << sid
                          << " 用户断开" << std::endl;
                break;
            }
            // 打帧头 → 发给服务器
            if (!send_frame(wc.fd, wc.ssl, sid, buf, n)) {
                std::cerr << "【-l Worker】sid=" << sid
                          << " 发送到服务器失败！" << std::endl;
                break;
            }
        }

        // ---- 方向 B: 服务器 → 用户 ----
        if (FD_ISSET(wc.fd, &fds)) {
            // 服务器发来的是带帧头的数据
            // 需要解帧 → 拿到纯 payload → 发给用户
            char temp[FrameBufSize];
            int n = tcp_read(wc.fd, wc.ssl, temp, FrameMaxPayload);
            if (n <= 0) {
                std::cout << "【-l Worker】sid=" << sid
                          << " 服务器断开" << std::endl;
                break;
            }

            // 拼到帧缓冲
            if (frame_buf_len + n > (int)sizeof(frame_buf)) {
                // 先尝试消费已有帧腾空间
                int consumed = 0, off2 = 0;
                while (off2 + FrameHeaderLen <= frame_buf_len) {
                    uint16_t _s, _pl;
                    const char* _p;
                    int pr2 = parse_frame(frame_buf + off2,
                                          frame_buf_len - off2,
                                          _s, _p, _pl);
                    if (pr2 == -1) break;
                    if (pr2 == -2) { off2++; continue; }
                    off2 += FrameHeaderLen + _pl;
                    consumed = off2;
                }
                if (consumed > 0) {
                    int rem = frame_buf_len - consumed;
                    if (rem > 0)
                        std::memmove(frame_buf, frame_buf + consumed, rem);
                    frame_buf_len = rem;
                } else {
                    // 塞满了解不出帧 → 断连
                    std::cerr << "【-l Worker】sid=" << sid
                              << " 帧缓冲溢出且无法消费，断开" << std::endl;
                    break;
                }
            }
            std::memcpy(frame_buf + frame_buf_len, temp, n);
            frame_buf_len += n;

            // 尝试从缓冲中提取完整帧
            int offset = 0;
            while (offset + FrameHeaderLen <= frame_buf_len) {
                uint16_t _sid, plen;
                const char* payload;
                int pr = parse_frame(frame_buf + offset,
                                      frame_buf_len - offset,
                                      _sid, payload, plen);
                if (pr == -1) break;   // 帧不完整，等下次
                if (pr == -2) {
                    // 帧损坏：跳 1 字节重试对齐
                    offset++;
                    continue;
                }

                // 只转发匹配本 session 的帧（过滤掉 TUN/sid=0 等噪声）
                if (_sid == sid) {
                    int total = 0;
                    while (total < plen) {
                        int w = send(user_fd, payload + total,
                                     plen - total, MSG_NOSIGNAL);
                        if (w <= 0) break;
                        total += w;
                    }
                    if (total < plen) break;  // 对端断开
                } else {
                    // 收到不属于本 session 的帧 → 服务端路由异常
                    std::cerr << "【-l Worker】sid=" << sid
                              << " 收到异常帧 _sid=" << _sid
                              << " plen=" << plen << "，丢弃" << std::endl;
                }

                offset += FrameHeaderLen + plen;
            }

            // 移除已处理的数据
            if (offset > 0) {
                int remain = frame_buf_len - offset;
                if (remain > 0) {
                    std::memmove(frame_buf, frame_buf + offset, remain);
                }
                frame_buf_len = remain;
            }
        }
    }

    // ---- 清理 ----
    close(user_fd);
    tcp_close(wc.fd, wc.ssl);

    // 从 m_user_fds 移除
    {
        std::lock_guard<std::mutex> lock(m_sid_mutex);
        m_user_fds.erase(sid);
    }

    std::cout << "【-l Worker】sid=" << sid << " 已退出" << std::endl;
}

// ================================================================
// run_listen — [-l 端] 主线程：accept 循环 + 每用户 spawn 线程
//
// 架构（主线程 → worker 线程）：
//
//   主线程（run_listen）：
//     1. 连服务器 → 握手获取 slot
//     2. bind + listen 本地端口
//     3. while(true):
//          accept 新用户连接
//          分配 sid = m_next_sid++
//          spawn listener_worker(user_fd, sid) 线程
//          detach 线程（不 join，让 worker 自己管理生命周期）
//
//   对比旧版：
//     旧版：单 accept → 单 select 循环 → 只能一个用户
//     新版：多 accept → 每用户一个线程 → 多用户并发
// ================================================================
bool CRFLClient::run_listen() {
    std::cout << "【Client】-l 监听模式（多会话并发）" << std::endl;

    // ---- 1. 连服务器 + 握手（获取 slot）----
    if (!connect_to_server()) {
        std::cerr << "-l 端连接中继服务器失败！" << std::endl;
        return false;
    }
    if (!do_handshake()) {
        std::cerr << "-l 端握手失败！" << std::endl;
        tcp_close(m_remote_fd, m_remote_ssl);
        return false;
    }
    // UDP: 握手后锁定 NAT 映射
    if (m_protocol == 1) {
        if (connect(m_remote_fd, (sockaddr*)&m_server_addr,
                    sizeof(m_server_addr)) < 0) {
            std::cerr << "【Client】UDP connect 绑定失败！" << std::endl;
            tcp_close(m_remote_fd, m_remote_ssl);
            return false;
        }
        std::cout << "【Client】[UDP] 已锁定中继连接" << std::endl;
    }

    // 根据 slot 选本地端口
    int selected_port = select_port(m_assigned_slot);
    std::cout << "【Client】槽位 " << m_assigned_slot
              << " → 绑定本地端口 " << selected_port << std::endl;

    // ---- 2. 创建本地监听 socket ----
    int welcome_fd = socket(AF_INET,
                            (m_protocol == 0) ? SOCK_STREAM : SOCK_DGRAM,
                            0);
    if (welcome_fd < 0) {
        std::cerr << "创建本地监听套接字失败！" << std::endl;
        tcp_close(m_remote_fd, m_remote_ssl);
        return false;
    }
    int opt = 1;
    setsockopt(welcome_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    sockaddr_in local_address;
    std::memset(&local_address, 0, sizeof(local_address));
    local_address.sin_family      = AF_INET;
    local_address.sin_port        = htons(selected_port);
    local_address.sin_addr.s_addr = INADDR_ANY;

    if (bind(welcome_fd, (sockaddr*)&local_address,
             sizeof(local_address)) < 0) {
        std::cerr << "绑定本地端口失败！" << std::endl;
        close(welcome_fd);
        tcp_close(m_remote_fd, m_remote_ssl);
        return false;
    }

    if (m_protocol == 0) {
        if (listen(welcome_fd, SOMAXCONN) < 0) {
            std::cerr << "【Client】本地监听失败！" << std::endl;
            close(welcome_fd);
            tcp_close(m_remote_fd, m_remote_ssl);
            return false;
        }
    }

    std::cout << "【Client】本地端口 127.0.0.1:" << selected_port
              << " 已就绪，等待用户连接..." << std::endl;

    // ---- 3. UDP 模式：单连接直接转发（UDP 没有连接概念）----
    if (m_protocol == 1) {
        m_local_fd = welcome_fd;
        // UDP 模式保持原有逻辑：单 select 循环，不创建 session
        // （UDP 无连接，无法 accept，只能 recvfrom）
        char buffer[65536];
        sockaddr_in udp_user_addr;
        std::memset(&udp_user_addr, 0, sizeof(udp_user_addr));
        socklen_t udp_user_len = sizeof(udp_user_addr);
        bool udp_user_exist = false;
        time_t udp_user_last = 0;
        std::vector<std::vector<char>> pending_buffers;

        while (true) {
            fd_set read_fds;
            FD_ZERO(&read_fds);
            FD_SET(m_remote_fd, &read_fds);
            FD_SET(m_local_fd,  &read_fds);
            int maxfd = std::max(m_local_fd, m_remote_fd);

            struct timeval tv;
            tv.tv_sec = 20; tv.tv_usec = 0;
            int act = select(maxfd + 1, &read_fds, nullptr, nullptr, &tv);
            if (act < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (act == 0) {
                send(m_remote_fd, "KEEPALIVE\n", 10, MSG_NOSIGNAL);
                continue;
            }

            // 超时检查
            if (udp_user_exist && time(NULL) - udp_user_last > 60) {
                udp_user_exist = false;
                std::memset(&udp_user_addr, 0, sizeof(udp_user_addr));
            }

            // 中继 → 本地
            if (FD_ISSET(m_remote_fd, &read_fds)) {
                int n = recv(m_remote_fd, buffer, sizeof(buffer) - 1, 0);
                if (n <= 0) continue;
                if (udp_user_exist) {
                    bool send_ok = true;
                    for (auto& b : pending_buffers) {
                        int w = sendto(m_local_fd, b.data(), b.size(), 0,
                                       (sockaddr*)&udp_user_addr, udp_user_len);
                        if (w <= 0) { send_ok = false; break; }
                    }
                    if (send_ok) {
                        pending_buffers.clear();
                        int w = sendto(m_local_fd, buffer, n, 0,
                                       (sockaddr*)&udp_user_addr, udp_user_len);
                        if (w <= 0) send_ok = false;
                    }
                    if (!send_ok) {
                        // NAT 可能已变化，清地址等下次 recvfrom 自动更新
                        udp_user_exist = false;
                        std::memset(&udp_user_addr, 0, sizeof(udp_user_addr));
                        pending_buffers.clear();
                        // 把当前数据也缓存起来，下次收到用户包再发
                        pending_buffers.push_back(
                            std::vector<char>(buffer, buffer + n));
                    }
                } else if (pending_buffers.size() < 64) {
                    pending_buffers.push_back(
                        std::vector<char>(buffer, buffer + n));
                }
            }

            // 本地 → 中继
            if (FD_ISSET(m_local_fd, &read_fds)) {
                int n = recvfrom(m_local_fd, buffer, sizeof(buffer), 0,
                                 (sockaddr*)&udp_user_addr,
                                 &udp_user_len);
                if (n > 0) {
                    udp_user_exist = true;
                    udp_user_last  = time(NULL);
                    bool flush_ok = true;
                    for (auto& b : pending_buffers) {
                        int w = sendto(m_local_fd, b.data(), b.size(), 0,
                                       (sockaddr*)&udp_user_addr, udp_user_len);
                        if (w <= 0) { flush_ok = false; break; }
                    }
                    pending_buffers.clear();
                    if (!flush_ok) {
                        // NAT 变化导致缓存数据发送失败，丢弃缓存
                        std::cerr << "【Client】[UDP] 缓存数据发送失败"
                                  << "（NAT 可能已变化），已丢弃" << std::endl;
                    }
                    send(m_remote_fd, buffer, n, MSG_NOSIGNAL);
                }
            }
        }

        close(m_local_fd);
        tcp_close(m_remote_fd, m_remote_ssl);
        return true;
    }

    // ---- 4. TCP 模式：accept 循环 ----
    while (true) {
        // select 监听 welcome_fd（新用户）和 m_remote_fd（控制消息）
        fd_set fds;
        FD_ZERO(&fds);
        FD_SET(welcome_fd,    &fds);
        FD_SET(m_remote_fd,   &fds);
        int maxfd = std::max(welcome_fd, m_remote_fd);

        int ret = select(maxfd + 1, &fds, nullptr, nullptr, nullptr);
        if (ret < 0) {
            if (errno == EINTR) continue;
            std::cerr << "select 报错了！" << std::endl;
            break;
        }

        // 服务器控制连接有动静（可能是服务器发了通知等）
        // 对于 -l 端，服务器发来的数据先缓存（pending），等用户连上再转发
        // 目前只检查断开
        if (FD_ISSET(m_remote_fd, &fds)) {
            char drain[256];
            int n = tcp_read(m_remote_fd, m_remote_ssl, drain,
                             sizeof(drain) - 1);
            if (n <= 0) {
                std::cerr << "【Client】服务器断开！" << std::endl;
                break;
            }
            // 控制连接上的数据目前忽略（多会话下 server 不通过这个发数据）
        }

        // 新用户连接
        if (FD_ISSET(welcome_fd, &fds)) {
            int user_fd = accept(welcome_fd, nullptr, nullptr);
            if (user_fd < 0) {
                std::cerr << "【Client】accept 失败！" << std::endl;
                continue;
            }

            // 分配 session_id（加锁，因为 worker 线程也可能读）
            // 跳过 0：sid=0 留给 TUN 通道和控制消息
            uint16_t sid;
            {
                std::lock_guard<std::mutex> lock(m_sid_mutex);
                sid = m_next_sid++;
                if (sid == 0) sid = m_next_sid++;
                m_user_fds[sid] = user_fd;
            }

            std::cout << "【Client】新用户连入！fd=" << user_fd
                      << " sid=" << sid << std::endl;

            // spawn 工作线程（保存到 vector，加锁保护）
            compact_workers();  // 先清理已完成的 worker
            auto done = std::make_shared<std::atomic<bool>>(false);
            std::thread worker([this, user_fd, sid, done]() {
                listener_worker(user_fd, sid);
                *done = true;
            });
            {
                std::lock_guard<std::mutex> lock(m_workers_mutex);
                m_workers.push_back({std::move(worker), done});
            }

            std::cout << "【Client】已启动 worker 线程 sid=" << sid
                      << "，当前活跃 session: " << m_user_fds.size()
                      << std::endl;
        }
    }

    // 优雅关闭所有 worker
    m_shutdown = true;
    {
        std::lock_guard<std::mutex> lock(m_sid_mutex);
        for (auto& kv : m_user_fds) {
            shutdown(kv.second, SHUT_RDWR);
        }
    }
    {
        std::lock_guard<std::mutex> lock(m_workers_mutex);
        for (auto& w : m_workers) {
            if (w.thread.joinable()) w.thread.join();
        }
        m_workers.clear();
    }

    // 清理
    close(welcome_fd);
    tcp_close(m_remote_fd, m_remote_ssl);
    return true;
}

// ================================================================
// forwarder_worker — [-f 端] 每个 session 一个线程
//
// 数据流：
//   服务器 ─→ server_fd ─→ [读+解帧] ─→ svc_fd ─→ 本机服务
//   服务器 ←─ server_fd ←─ [打帧头]  ←─ svc_fd ←─ 本机服务
//
// 启动时机：主线程收到 NEW_SESSION:<sid> 后 spawn。
//
// 参数：
//   sid  — 会话 ID（来自服务器通知）
//   slot — 频道号（m_target_index，命令行参数 -i）
// ================================================================
void CRFLClient::forwarder_worker(uint16_t sid) {
    int slot = m_target_index;
    std::cout << "【-f Worker】启动 sid=" << sid
              << " slot=" << slot << std::endl;

    // ---- 1. 创建到服务器的独立连接 ----
    WorkerConn wc = worker_connect_impl(
        m_server_ip, m_server_port, m_tls_enabled, m_tls,
        m_tls_hostname);
    if (wc.fd < 0) {
        std::cerr << "【-f Worker】sid=" << sid
                  << " 连接服务器失败！" << std::endl;
        return;
    }

    // ---- 2. 发送 SESSION 握手（CRFL/1 + HMAC challenge-response）----
    std::string role = "ROLE:FORWARD:SESSION:" + std::to_string(sid)
                     + ":" + std::to_string(slot);
    std::string resp = client_auth_handshake(wc.fd, wc.ssl, role);
    if (resp.empty()) {
        std::cerr << "【-f Worker】sid=" << sid
                  << " 握手失败！" << std::endl;
        tcp_close(wc.fd, wc.ssl);
        return;
    }
    if (resp.find("ERROR") == 0) {
        std::cerr << "【-f Worker】sid=" << sid
                  << " 握手被拒: " << resp << std::endl;
        tcp_close(wc.fd, wc.ssl);
        return;
    }
    if (resp != "OK") {
        std::cerr << "【-f Worker】sid=" << sid
                  << " 握手响应异常（期望 OK，收到: " << resp << "）"
                  << std::endl;
        tcp_close(wc.fd, wc.ssl);
        return;
    }

    // ---- 3. 连接本机服务 ----
    int svc_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (svc_fd < 0) {
        std::cerr << "【-f Worker】sid=" << sid
                  << " 创建本地 socket 失败！" << std::endl;
        tcp_close(wc.fd, wc.ssl);
        return;
    }

    sockaddr_in svc_addr;
    std::memset(&svc_addr, 0, sizeof(svc_addr));
    svc_addr.sin_family = AF_INET;
    svc_addr.sin_port   = htons(m_forward_port);
    inet_pton(AF_INET, "127.0.0.1", &svc_addr.sin_addr);

    if (connect(svc_fd, (sockaddr*)&svc_addr, sizeof(svc_addr)) < 0) {
        std::cerr << "【-f Worker】sid=" << sid
                  << " 连接本机服务 " << m_forward_port << " 失败！"
                  << std::endl;
        close(svc_fd);
        tcp_close(wc.fd, wc.ssl);
        return;
    }
    std::cout << "【-f Worker】sid=" << sid
              << " 已连接本机服务 fd=" << svc_fd << std::endl;

    // 禁用 Nagle 算法
    {
        int opt = 1;
        setsockopt(svc_fd, IPPROTO_TCP, TCP_NODELAY, &opt, sizeof(opt));
    }

    // 注册到 m_svc_fds
    {
        std::lock_guard<std::mutex> lock(m_sid_mutex);
        m_svc_fds[sid] = svc_fd;
    }

    // ---- 4. 双向转发 ----
    char   buf[65536];
    char   frame_buf[FrameBufSize * 2];   // 2x 防止 1.5 帧溢出
    int    frame_buf_len = 0;

    while (true) {
        fd_set fds;
        FD_ZERO(&fds);
        FD_SET(wc.fd,  &fds);
        FD_SET(svc_fd, &fds);
        int maxfd = std::max(wc.fd, svc_fd);

        int ret = select(maxfd + 1, &fds, nullptr, nullptr, nullptr);
        if (ret < 0) {
            if (errno == EINTR) continue;
            break;
        }

        // ---- 方向 A: 服务器 → 本机服务 ----
        if (FD_ISSET(wc.fd, &fds)) {
            // 服务器发来带帧头的数据 → 解帧 → 纯 payload → 本机服务
            char temp[FrameBufSize];
            int n = tcp_read(wc.fd, wc.ssl, temp, FrameMaxPayload);
            if (n <= 0) {
                std::cout << "【-f Worker】sid=" << sid
                          << " 服务器断开" << std::endl;
                break;
            }

            // 拼帧 + 解析
            if (frame_buf_len + n > (int)sizeof(frame_buf)) {
                // 先尝试消费已有帧腾空间
                int consumed = 0, off2 = 0;
                while (off2 + FrameHeaderLen <= frame_buf_len) {
                    uint16_t _s, _pl;
                    const char* _p;
                    int pr2 = parse_frame(frame_buf + off2,
                                          frame_buf_len - off2,
                                          _s, _p, _pl);
                    if (pr2 == -1) break;
                    if (pr2 == -2) { off2++; continue; }
                    off2 += FrameHeaderLen + _pl;
                    consumed = off2;
                }
                if (consumed > 0) {
                    int rem = frame_buf_len - consumed;
                    if (rem > 0)
                        std::memmove(frame_buf, frame_buf + consumed, rem);
                    frame_buf_len = rem;
                } else {
                    std::cerr << "【-f Worker】sid=" << sid
                              << " 帧缓冲溢出且无法消费，断开" << std::endl;
                    break;
                }
            }
            std::memcpy(frame_buf + frame_buf_len, temp, n);
            frame_buf_len += n;

            int offset = 0;
            while (offset + FrameHeaderLen <= frame_buf_len) {
                uint16_t _sid, plen;
                const char* payload;
                int pr = parse_frame(frame_buf + offset,
                                      frame_buf_len - offset,
                                      _sid, payload, plen);
                if (pr == -1) break;   // 帧不完整，等下次
                if (pr == -2) {
                    // 帧损坏：跳 1 字节重试对齐
                    offset++;
                    continue;
                }

                // 只转发匹配本 session 的帧
                if (_sid == sid) {
                    int total = 0;
                    while (total < plen) {
                        int w = send(svc_fd, payload + total,
                                     plen - total, MSG_NOSIGNAL);
                        if (w <= 0) break;
                        total += w;
                    }
                    if (total < plen) break;  // 对端断开
                } else {
                    // 收到不属于本 session 的帧 → 服务端路由异常
                    std::cerr << "【-f Worker】sid=" << sid
                              << " 收到异常帧 _sid=" << _sid
                              << " plen=" << plen << "，丢弃" << std::endl;
                }

                offset += FrameHeaderLen + plen;
            }
            if (offset > 0) {
                int remain = frame_buf_len - offset;
                if (remain > 0)
                    std::memmove(frame_buf, frame_buf + offset, remain);
                frame_buf_len = remain;
            }
        }

        // ---- 方向 B: 本机服务 → 服务器 ----
        if (FD_ISSET(svc_fd, &fds)) {
            int n = recv(svc_fd, buf, FrameMaxPayload, 0);
            if (n <= 0) {
                std::cout << "【-f Worker】sid=" << sid
                          << " 本机服务断开" << std::endl;
                break;
            }
            // 打帧头 → 发到服务器
            if (!send_frame(wc.fd, wc.ssl, sid, buf, n)) {
                std::cerr << "【-f Worker】sid=" << sid
                          << " 发送到服务器失败！" << std::endl;
                break;
            }
        }
    }

    // ---- 清理 ----
    close(svc_fd);
    tcp_close(wc.fd, wc.ssl);

    {
        std::lock_guard<std::mutex> lock(m_sid_mutex);
        m_svc_fds.erase(sid);
    }

    std::cout << "【-f Worker】sid=" << sid << " 已退出" << std::endl;
}

// ================================================================
// run_forward — [-f 端] 主线程：控制连接 + spawn worker 线程
//
// 架构（主线程 → worker 线程）：
//
//   主线程（run_forward）：
//     1. 连服务器 → 发 "ROLE:FORWARD:<slot>:CONTROL\n" → 注册为控制连接
//     2. while(true):
//          select 等控制连接上有数据
//          读一行:
//            "NEW_SESSION:<sid>\n"    → spawn forwarder_worker(sid)
//            "SESSION_CLOSE:<sid>\n"  → 标记 sid 为关闭（暂不强制 kill）
//
//   对比旧版：
//     旧版：单 select 循环，一个连接上串行转发所有数据 → 只能一对一
//     新版：控制连接只收通知，数据连接每 session 一根 → 多人并发
// ================================================================
bool CRFLClient::run_forward() {
    std::cout << "【Client】-f 转发模式（多会话并发）" << std::endl;

    // ---- 1. 连接服务器 ----
    if (!connect_to_server()) {
        std::cerr << "-f 端连接中继服务器失败！" << std::endl;
        return false;
    }

    // ---- 2. 发送控制连接握手（CRFL/1 + HMAC challenge-response）----
    std::string role = "ROLE:FORWARD:" + std::to_string(m_target_index)
                     + ":CONTROL";
    std::string resp = client_auth_handshake(m_remote_fd, m_remote_ssl, role);
    if (resp.empty()) {
        std::cerr << "【Client】控制握手失败！" << std::endl;
        tcp_close(m_remote_fd, m_remote_ssl);
        return false;
    }
    std::cout << "【Client】控制握手响应: " << resp << std::endl;

    if (resp != "OK") {
        std::cerr << "【Client】控制握手被拒: " << resp << std::endl;
        tcp_close(m_remote_fd, m_remote_ssl);
        return false;
    }

    std::cout << "【Client】控制连接已建立 slot=" << m_target_index
              << "，等待 -l 端会话..." << std::endl;

    // ---- 3. 主循环：监听服务器通知 ----
    std::string line_buf;  // 行缓冲（TCP 流中可能一次读多行）

    while (true) {
        fd_set fds;
        FD_ZERO(&fds);
        FD_SET(m_remote_fd, &fds);

        struct timeval tv;
        tv.tv_sec = 30; tv.tv_usec = 0;

        int ret = select(m_remote_fd + 1, &fds, nullptr, nullptr, &tv);
        if (ret < 0) {
            if (errno == EINTR) continue;
            std::cerr << "select 报错了！" << std::endl;
            break;
        }
        if (ret == 0) {
            // 超时无事发生，继续等
            continue;
        }

        // 读数据追加到行缓冲
        char temp[256];
        int n = tcp_read(m_remote_fd, m_remote_ssl, temp,
                         sizeof(temp) - 1);
        if (n <= 0) {
            std::cerr << "【Client】服务器断开！" << std::endl;
            break;
        }
        line_buf.append(temp, n);

        // 逐行解析
        while (true) {
            size_t nl = line_buf.find('\n');
            if (nl == std::string::npos) break;

            std::string line = line_buf.substr(0, nl);
            line_buf.erase(0, nl + 1);

            std::cout << "【Client】控制连接收到: " << line << std::endl;

            // ---- 处理 NEW_SESSION ----
            if (line.find("NEW_SESSION:") == 0) {
                uint16_t sid = std::atoi(line.c_str() + 12);
                std::cout << "【Client】新会话 sid=" << sid
                          << "，启动 worker 线程..." << std::endl;

                compact_workers();  // 先清理已完成的 worker
                auto done = std::make_shared<std::atomic<bool>>(false);
                std::thread worker([this, sid, done]() {
                    forwarder_worker(sid);
                    *done = true;
                });
                {
                    std::lock_guard<std::mutex> lock(m_workers_mutex);
                    m_workers.push_back({std::move(worker), done});
                }
            }

            // ---- 处理 SESSION_CLOSE ----
            else if (line.find("SESSION_CLOSE:") == 0) {
                uint16_t sid = std::atoi(line.c_str() + 14);
                std::cout << "【Client】会话关闭 sid=" << sid << std::endl;

                // 通知 worker 退出（shutdown 而不是 close，避免竞态）
                std::lock_guard<std::mutex> lock(m_sid_mutex);
                auto it = m_svc_fds.find(sid);
                if (it != m_svc_fds.end()) {
                    shutdown(it->second, SHUT_RDWR);  // 通知 worker，不关闭 fd
                    // worker 自己检测到 recv==0 后 close(fd)
                }
            }
        }
    }

    // 优雅关闭所有 worker
    m_shutdown = true;
    {
        std::lock_guard<std::mutex> lock(m_sid_mutex);
        for (auto& kv : m_svc_fds) {
            shutdown(kv.second, SHUT_RDWR);
        }
    }
    {
        std::lock_guard<std::mutex> lock(m_workers_mutex);
        for (auto& w : m_workers) {
            if (w.thread.joinable()) w.thread.join();
        }
        m_workers.clear();
    }

    // 清理：关闭所有本机服务连接（worker 已退出，close 安全）
    {
        std::lock_guard<std::mutex> lock(m_sid_mutex);
        for (auto& kv : m_svc_fds) {
            close(kv.second);
        }
        m_svc_fds.clear();
    }

    tcp_close(m_remote_fd, m_remote_ssl);
    return true;
}

// ================================================================
// run_tun — TUN 模式（帧路由版）
//
// 高并发方案：
//   TUN 数据走帧协议（sid=0 表示 TUN 通道），服务器通过 epoll + 帧路由
//   在同一个 slot 的所有 TUN 客户端之间转发 IP 包。
//
//   多个 -l TUN 客户端连同一个 slot → 服务器广播 IP 包 → 形成 VPN 子网。
//
// 数据流：
//   本机 TUN → read IP包 → build_frame(sid=0) → tcp_write → 服务器
//   服务器  → tcp_read  → parse_frame → 去帧头 → tun.write → 本机协议栈
//
// 帧缓冲：服务器发来的数据是 TCP 字节流，可能包含半帧，
// frame_buf 负责拼接不完整帧。
// ================================================================
bool CRFLClient::run_tun() {
    std::cout << "【Client】TUN 模式启动（帧路由，协议: "
              << (m_protocol == 0 ? "TCP" : "UDP") << ")" << std::endl;

    // ---- 1. 连服务器 + 握手 ----
    if (!connect_to_server()) return false;
    if (!do_handshake()) {
        tcp_close(m_remote_fd, m_remote_ssl);
        return false;
    }

    if (m_protocol == 1) {
        if (connect(m_remote_fd, (sockaddr*)&m_server_addr,
                    sizeof(m_server_addr)) < 0) {
            std::cerr << "【Client】UDP connect 绑定失败！" << std::endl;
            tcp_close(m_remote_fd, m_remote_ssl);
            return false;
        }
        std::cout << "【Client】[UDP] 已锁定中继连接" << std::endl;
    }

    // ---- 2. 算本机 TUN IP + 创建 TUN 设备 ----
    uint32_t base_ip;
    int prefix_len;
    if (!TUNManager::parse_cidr(m_tun_cidr, base_ip, prefix_len)) {
        std::cerr << "【Client】CIDR 解析失败: " << m_tun_cidr << std::endl;
        tcp_close(m_remote_fd, m_remote_ssl);
        return false;
    }
    std::string my_ip   = TUNManager::slot_ip_str(base_ip,
                                                   m_assigned_slot);
    std::string netmask = TUNManager::mask_from_prefix(prefix_len);

    if (!m_tun_dev.create("crfl" + std::to_string(m_assigned_slot))) {
        tcp_close(m_remote_fd, m_remote_ssl);
        return false;
    }
    if (!m_tun_dev.configure(my_ip, netmask)) {
        std::cerr << "【Client】TUN 配置失败（需要 root）" << std::endl;
        m_tun_dev.close();
        tcp_close(m_remote_fd, m_remote_ssl);
        return false;
    }

    // ---- 3. 主循环：TUN ↔ 中继（带帧头）----
    char buffer[FrameMaxPayload];    // 与帧容量一致
    char frame_buf[FrameBufSize * 2]; // 2x 防止 1.5 帧溢出
    int  frame_buf_len = 0;

    while (true) {
        fd_set read_fds;
        FD_ZERO(&read_fds);
        FD_SET(m_remote_fd, &read_fds);
        if (m_tun_dev.valid()) FD_SET(m_tun_dev.fd(), &read_fds);

        int max_fd = m_remote_fd;
        if (m_tun_dev.fd() > max_fd) max_fd = m_tun_dev.fd();

        struct timeval tun_tv;
        tun_tv.tv_sec = 20; tun_tv.tv_usec = 0;
        int nfds = select(max_fd + 1, &read_fds, nullptr, nullptr,
                          (m_protocol == 1) ? &tun_tv : nullptr);
        if (nfds < 0) {
            if (errno == EINTR) continue;
            std::cerr << "【Client】select 出错" << std::endl;
            break;
        }
        if (nfds == 0 && m_protocol == 1) {
            // UDP 心跳：保活 NAT 映射
            send(m_remote_fd, "KEEPALIVE\n", 10, MSG_NOSIGNAL);
            continue;
        }

        // ---- 方向 A: 中继 → TUN ----
        if (FD_ISSET(m_remote_fd, &read_fds)) {
            char temp[FrameBufSize];
            int n;
            if (m_protocol == 0) {
                n = tcp_read(m_remote_fd, m_remote_ssl, temp,
                             FrameMaxPayload);
            } else {
                n = recv(m_remote_fd, temp, FrameMaxPayload, 0);
            }
            if (n <= 0) {
                if (m_protocol == 1) {
                    std::cerr << "【Client】[UDP] recv 异常(errno="
                              << errno << ")，继续..." << std::endl;
                    usleep(100000);
                    continue;
                }
                std::cerr << "【Client】中继断开" << std::endl;
                break;
            }

            // ---- 拼帧 + 解析帧 ----
            // 服务器发来的是帧格式：[sid:2B][len:2B][IP包]
            // 需要先拼完整帧，然后去帧头，纯 IP 包写入 TUN
            if (frame_buf_len + n > (int)sizeof(frame_buf)) {
                // 先尝试消费已有帧腾空间
                int consumed = 0, off2 = 0;
                while (off2 + FrameHeaderLen <= frame_buf_len) {
                    uint16_t _s, _pl;
                    const char* _p;
                    int pr2 = parse_frame(frame_buf + off2,
                                          frame_buf_len - off2,
                                          _s, _p, _pl);
                    if (pr2 == -1) break;
                    if (pr2 == -2) { off2++; continue; }
                    off2 += FrameHeaderLen + _pl;
                    consumed = off2;
                }
                if (consumed > 0) {
                    int rem = frame_buf_len - consumed;
                    if (rem > 0)
                        std::memmove(frame_buf, frame_buf + consumed, rem);
                    frame_buf_len = rem;
                } else {
                    std::cerr << "【Client】TUN 帧缓冲溢出且无法消费，断开"
                              << std::endl;
                    break;
                }
            }
            std::memcpy(frame_buf + frame_buf_len, temp, n);
            frame_buf_len += n;

            int offset = 0;
            while (offset + FrameHeaderLen <= frame_buf_len) {
                uint16_t _sid, plen;
                const char* payload;
                int pr = parse_frame(frame_buf + offset,
                                      frame_buf_len - offset,
                                      _sid, payload, plen);
                if (pr == -1) break;   // 帧不完整，等下次
                if (pr == -2) {
                    // 帧损坏：跳 1 字节重试对齐
                    offset++;
                    continue;
                }

                // 只处理 sid=0（TUN 数据），sid>0 是 session 数据不应该在这
                if (_sid == 0) {
                    m_tun_dev.write(payload, plen);
                }

                offset += FrameHeaderLen + plen;
            }
            if (offset > 0) {
                int remain = frame_buf_len - offset;
                if (remain > 0)
                    std::memmove(frame_buf, frame_buf + offset, remain);
                frame_buf_len = remain;
            }
        }

        // ---- 方向 B: TUN → 中继 ----
        if (m_tun_dev.valid() && FD_ISSET(m_tun_dev.fd(), &read_fds)) {
            int n = m_tun_dev.read(buffer, sizeof(buffer));
            if (n <= 0) continue;
            if (n > FrameMaxPayload) {
                std::cerr << "【Client】TUN 包过大 " << n
                          << " 字节，已丢弃" << std::endl;
                continue;
            }

            // 打帧头（sid=0 = TUN 通道）→ 发到服务器
            char framed[FrameBufSize];
            build_frame(framed, 0, buffer, (uint16_t)n);

            int ret;
            if (m_protocol == 0) {
                ret = tcp_write(m_remote_fd, m_remote_ssl, framed,
                                FrameHeaderLen + n);
            } else {
                ret = send(m_remote_fd, framed, FrameHeaderLen + n,
                           MSG_NOSIGNAL);
            }
            if (ret < 0) {
                if (m_protocol == 1) {
                    std::cerr << "【Client】[UDP] send 失败(errno="
                              << errno << ")，继续..." << std::endl;
                    continue;
                }
                std::cerr << "【Client】TUN→中继失败" << std::endl;
                break;
            }
        }
    }

    m_tun_dev.close();
    tcp_close(m_remote_fd, m_remote_ssl);
    return true;
}

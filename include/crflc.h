#pragma once
#include <string>
#include <vector>
#include <map>
#include <mutex>
#include <atomic>
#include <memory>
#include <netinet/in.h>
#include "tls_wrapper.h"
#include "tun_device.h"
#include <thread>

// ============================================================
// 帧头协议常量（与 crfls.h 保持一致）
// ============================================================
constexpr int FrameHeaderLen  = 4;
constexpr int FrameMaxPayload = 65500;
constexpr int FrameBufSize    = FrameHeaderLen + FrameMaxPayload;


class CRFLClient {
    std::string m_server_ip;
    int         m_server_port;
    int         m_forward_port;              // -f 模式下要连的本机服务端口
    sockaddr_in m_server_addr;              // UDP 模式用，存服务器地址
    std::vector<int> m_listen_ports;        // -l 端口列表（解析后）
    int         m_protocol;                 // 0=TCP, 1=UDP
    int         m_target_index;             // -i: 请求的 slot 号（默认 0）
    int         m_assigned_slot;            // 服务端分配的 slot 号（-1=未分配）

    int         m_remote_fd;                // 控制连接 / TUN 连接的 fd
    SSL*        m_remote_ssl;               // 远端 TLS 会话
    int         m_local_fd;

    std::string m_password;
    bool        m_tls_enabled;
    std::string m_tls_hostname;
    TLSManager  m_tls;
    bool        m_tun_mode;
    std::string m_tun_cidr;
    TUNDevice   m_tun_dev;

    // ============================================================
    // session 管理（多用户并发）
    //
    // -l 端：m_user_fds[sid] = 用户连接的 fd
    // -f 端：m_svc_fds[sid]  = 连到本机服务的 fd
    //
    // sid 由 -l 端 accept 时分配（自增），通过帧头带到 -f 端。
    // 同一个 sid 的 -f 端和 -l 端在服务端通过路由表配对。
    // ============================================================
    std::map<uint16_t, int> m_user_fds;     // -l 端：sid → 用户 fd
    std::map<uint16_t, int> m_svc_fds;      // -f 端：sid → 本地服务 fd
    uint16_t    m_next_sid;                 // 下一个可分配的 session_id
    std::mutex  m_sid_mutex;                // 保护 m_next_sid 和 m_user_fds/m_svc_fds
    struct WorkerInfo {
        std::thread thread;
        std::shared_ptr<std::atomic<bool>> done;  // worker 退出时设为 true
    };
    std::vector<WorkerInfo> m_workers;      // 持有所有 worker 线程
    std::mutex  m_workers_mutex;            // 保护 m_workers
    std::atomic<bool> m_shutdown{false};    // 通知 worker 优雅退出

    // ============================================================
    // [-l 端] 每个用户一个线程
    // ============================================================
    void listener_worker(int user_fd, uint16_t sid);

    // ============================================================
    // [-f 端] 控制连接主循环 + 每个 session 一个线程
    // ============================================================
    void forwarder_worker(uint16_t sid);

    // ---- 旧的私有函数 ----
    bool connect_to_server();
    bool do_handshake();
    bool run_tun();

public:
    CRFLClient(std::string server_ip, int server_port, int forward,
               std::vector<int> listen, int protocol = 0,
               int target_index = 0, std::string password = "",
               bool enabled = false, std::string hostname = "",
               bool tun_mode = false, std::string tun_cidr = "");
    ~CRFLClient();

    bool run();
private:
    bool run_listen();
    bool run_forward();
    int  select_port(int slot);
    void compact_workers();         // 清理已完成的 worker 线程对象

    // HMAC 握手：发 CRFL/1 + role_msg，处理 challenge-response，返回服务端响应行
    // 返回空串表示失败
    std::string client_auth_handshake(int fd, SSL* ssl,
                                      const std::string& role_msg);
};

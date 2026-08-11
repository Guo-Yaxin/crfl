#pragma once
#include <vector>
#include <set>
#include <map>
#include <mutex>
#include <netinet/in.h>
#include <sys/epoll.h>         // epoll_create / epoll_ctl / epoll_wait
#include "password.h"
#include "tls_wrapper.h"
#include "tun_device.h"
#include "web_console.h"

// ============================================================
// 帧头协议常量
//
// 握手之后，所有业务数据都带 4 字节帧头：
//   [session_id: 2 字节, 大端序]       // 0=控制消息, >0=用户会话
//   [data_length: 2 字节, 大端序]      // payload 的字节数
//   [payload:    data_length 字节]     // 原始数据
//
// 示例：要发 "GET /"（5 字节），session_id=3
//   → [0x00][0x03][0x00][0x05]['G']['E']['T'][' ']['/']
//
// Linux 单次 TCP 包上限约 1460 字节（MTU），
// 单帧 65535 字节的上限足够容纳任意应用层消息。
// ============================================================
constexpr int FrameHeaderLen  = 4;       // 帧头长度
constexpr int FrameMaxPayload = 65500;   // 单帧最大 payload
constexpr int FrameBufSize    = FrameHeaderLen + FrameMaxPayload;


// ============================================================
// TCPClient : 服务端维护的每个 TCP 客户端连接
// ============================================================
struct TCPClient {
    int       fd;
    bool      is_listener;     // true=-l 端, false=-f 端
    int       slot;            // 服务频道号（0-9 等）
    uint16_t  session_id;      // 会话号（0=控制连接, >0=用户会话）
    SSL*      ssl;
    time_t    connected_time;
    uint64_t  rx_bytes;
    uint64_t  tx_bytes;
    char      frame_buf[FrameBufSize * 2];  // 2x 防止 1.5 帧溢出
    int       frame_buf_len;            // 帧缓冲中已缓存的字节数
};


// ============================================================
// UDPClient : 服务端维护的每个 UDP 客户端
// ============================================================
struct UDPClient {
    sockaddr_in addr;
    bool        is_listener;
    int         slot;
    uint16_t    session_id;
    time_t      last_active;    // 最后一次收到数据的时间（心跳超时）
};


// ============================================================
// CRFLServer : 中继服务器
//
// 架构概述：
//   主线程跑 epoll 事件循环，处理所有 TCP/UDP 的 I/O。
//   路由表 m_route 把 (slot, session_id) 映射到目标 fd，
//   实现精准转发，不再广播。
// ============================================================
class CRFLServer {
    int m_server_port;
    int m_max_listeners;
    int m_server_tcp_fd;
    int m_server_udp_fd;
    int m_epoll_fd;                       // epoll 实例 fd

    std::vector<TCPClient> m_tcp_clients;
    std::vector<UDPClient> m_udp_clients;
    Password      m_password;
    TLSManager    m_tls;
    TUNManager    m_tun;
    WebConsole    m_web;
    std::string   m_tun_cidr_str;
    time_t        m_start_time;

    // ============================================================
    // 会话路由表（替代原来的广播）
    //
    // key   = (slot, session_id)
    // value = set<fd>，这个 session 的数据要转发给的 fd 集合。
    //         一个 session 通常有 2 个 fd：
    //         - 来自 -l 端某个用户连接的 fd
    //         - 来自 -f 端对应 session 连接的 fd
    //
    // 例如：三个同事同时访问 slot 0 的 web 服务：
    //   (0,1) → {fd_3, fd_7}
    //   (0,2) → {fd_5, fd_9}
    //   (0,3) → {fd_8, fd_12}
    //
    // 收到 (slot=0,sid=2) 的数据 → 只写给 {fd_5, fd_9}，不会串到其他 session。
    // ============================================================
    std::map<std::pair<int, uint16_t>, std::set<int>> m_route;
    std::mutex m_route_mutex;

    // ============================================================
    // 控制连接表
    //
    // key   = slot
    // value = 该 slot 上 -f 端的控制连接 fd（用来发 NEW_SESSION 通知）
    // ============================================================
    std::map<int, int> m_fwd_control_fds;  // slot → -f 控制连接 fd
    std::mutex m_control_mutex;

    // ============================================================
    // 延迟清理表（-f 断开后等 60 秒再清理，给重连机会）
    //
    // m_slot_drop_time[slot]         — -f 控制连接断开的时间戳
    // m_session_drop_time[(slot,sid)] — -f session 连接断开的时间戳
    //
    // 定时检查时，超过 60 秒的才真正执行清理。
    // 如果 -f 在 60 秒内重连 → 从表中移除 → 取消清理。
    // ============================================================
    std::map<int, time_t> m_slot_drop_time;
    std::map<std::pair<int, uint16_t>, time_t> m_session_drop_time;

    // UDP HMAC 挑战映射（UDP 无连接，需要暂存挑战等客户端回应）
    // key = "ip:port", value = (challenge_hex, timestamp)
    std::map<std::string, std::pair<std::string, time_t>> m_udp_challenges;

    // ==============================
    // 内部函数
    // ==============================

    // ---- 帧头工具（静态）----
    static void build_frame(char* out, uint16_t sid,
                            const char* data, uint16_t len);
    // parse_frame: 返回 payload_len（>=0 成功），-1 帧不完整，-2 帧损坏
    static int  parse_frame(const char* buf, int total_bytes,
                            uint16_t& sid,
                            const char*& payload,
                            uint16_t& payload_len);

    // ---- epoll 辅助 ----
    bool epoll_add(int fd);           // 把 fd 注册到 epoll（读事件），成功返回 true
    void epoll_del(int fd);           // 从 epoll 移除此 fd
    void set_nonblocking(int fd);     // 设 fd 为非阻塞

    // ---- 路由表操作（都加锁）----
    void route_register(int slot, uint16_t sid, int fd);
    void route_remove(int slot, uint16_t sid, int fd);
    // route_get_targets: 返回需要转发的 fd 列表（调用者不用加锁）
    std::set<int> route_get_targets(int slot, uint16_t sid, int exclude_fd);

    // ---- 控制连接 ----
    void control_register_fwd(int slot, int fd);  // 注册 -f 控制连接
    int  control_get_fwd(int slot);               // 获取 -f 控制连接 fd

    // ---- 会话生命周期 ----
    void cleanup_session(int slot, uint16_t sid, int fd);
    void cleanup_slot(int slot);           // -f 控制连接断开 → 清整个 slot
    void check_pending_cleanups(time_t now);  // 定期检查延迟清理（60 秒超时）

    // ---- TCP 数据转发 ----
    void forward_frame(int slot, uint16_t sid, int from_fd,
                       const char* frame, int frame_len);

    // ---- TCP 连接处理 ----
    void handle_tcp_data(int idx);    // fd 可读 → 读 → 解析帧 → 路由
    void close_tcp_client(int idx);   // 关闭连接并清理

    // ---- UDP 相关 ----
    void handle_udp_data();           // UDP fd 可读 → 收包 → 解析 → 转发
    void udp_timeout_check(time_t now);  // 超时淘汰死客户端

public:
    CRFLServer(int port, int max_listeners, std::string password,
               std::string spec, std::string tun_cidr = "",
               int web_port = 0);
    bool start();
    ServerSnapshot build_snapshot() const;
};

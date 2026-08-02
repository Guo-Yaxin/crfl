#pragma once
// ============================================================
// web_console.h — Web 控制台模块
//
// 这个模块做什么？
//   在 crfls 里内嵌一个极简的 HTTP 服务器。
//   浏览器打开 http://服务器IP:8080 就能看到所有客户端的状态。
//
// 怎么做到的？
//   1. 监听一个 TCP 端口（如 8080）
//   2. 浏览器连上来时，拼一段 HTML 文本发回去
//   3. HTML 里有个 <meta> 标签让浏览器每 2 秒自动刷新
//
// 设计原则：WebConsole 完全不知道 crfls 内部怎么工作的。
//   crfls 把当前状态打包成一个 ServerSnapshot 结构体丢过来，
//   WebConsole 只负责把它变成好看的 HTML 页面。
// ============================================================

#include <string>
#include <vector>
#include <cstdint>     // uint64_t（64 位无符号整数，用来统计流量）
#include <ctime>       // time_t（时间戳类型）

// ---- 单个 slot 的快照信息 ----
// WebConsole 不直接访问 crfls 的内部数据，
// 而是通过这个结构体获取它需要展示的信息。
struct SlotInfo {
    int         slot;             // slot 号（从 0 开始）
    std::string tun_ip;           // TUN IP 地址（如 "10.0.0.3"）

    // ---- 监听端（每个 slot 最多一个） ----
    bool        listener_online;  // 监听端是否在线
    uint64_t    listener_rx;      // 监听端收了多少字节（客户端→服务器）
    uint64_t    listener_tx;      // 监听端发了多少字节（服务器→客户端）
    time_t      listener_since;   // 监听端何时连上来的（Unix 时间戳）

    // ---- 转发端（一个 slot 可以有多个） ----
    int         forwarder_count;  // 当前在线的转发端数量
    uint64_t    forwarder_rx;     // 所有转发端的总接收字节数
    uint64_t    forwarder_tx;     // 所有转发端的总发送字节数
};

// ---- 整个服务器的快照 ----
// 每次浏览器请求页面时，crfls 收集一次当前状态，
// 打包成这个结构体丢给 WebConsole。
struct ServerSnapshot {
    int                 total_slots;    // -n 参数设置的最大槽位数（如 -n 10 → 10）
    int                 active_slots;   // 当前有多少个 slot 有监听端在线
    time_t              start_time;     // crfls 是什么时候启动的
    time_t              current_time;   // 当前时间（生成这个快照的时刻）
    std::string         tun_cidr;       // TUN CIDR 字符串（如 "10.0.0.1/24"），为空表示没开 TUN
    std::vector<SlotInfo> slots;        // 每个 slot 的详细状态
};

// ============================================================
// WebConsole 类
//
// 一个进程只需要一个 WebConsole 实例。
//
// 使用步骤：
//   1. WebConsole wc;
//   2. wc.start(8080);                 // 监听 8080 端口
//   3. 在 select 循环里：
//        FD_SET(wc.fd(), &read_fds);    // 把 web fd 放进篮子
//        if (FD_ISSET(wc.fd(), &read_fds)) {
//            int fd = wc.accept_client();         // 接受浏览器连接
//            ServerSnapshot snap = ...;             // 收集当前状态
//            std::string html = wc.build_page(snap); // 生成 HTML
//            wc.send_response(fd, html);            // 发送给浏览器
//        }
// ============================================================
class WebConsole {
public:
    WebConsole();
    ~WebConsole();

    // ---- 启动 HTTP 服务器 ----
    // 做的事：socket() → bind() → listen()
    // 参数 port: 监听哪个端口（如 8080）
    // 返回值：true = 成功，false = 失败（比如端口被占用）
    bool start(int port);

    // ---- 状态查询 ----
    bool enabled() const;   // Web 控制台是否成功启动了？
    int  fd() const;        // 返回监听 socket 的 fd，给 select() 用

    // ---- 接受浏览器连接 ----
    // 做的事：accept() 一个浏览器的 TCP 连接
    // 返回值：浏览器连接的 fd（≥0 表示成功，-1 表示失败）
    int accept_client();

    // ---- 生成 HTML 页面 ----
    // 这是整个模块的核心函数。
    // 输入：ServerSnapshot（crfls 收集的当前状态）
    // 输出：一段完整的 HTML 文本字符串
    std::string build_page(const ServerSnapshot& snap) const;

    // ---- 发送 HTTP 响应 ----
    // 做的事：
    //   1. 拼 HTTP 响应头（HTTP/1.1 200 OK ...）
    //   2. 把 HTML 内容发过去
    //   3. 关闭连接（HTTP 是无状态协议，一次请求一次响应就断开）
    void send_response(int client_fd, const std::string& body) const;

private:
    int  m_listen_fd;   // 监听 socket 的 fd，-1 表示没启动
    int  m_port;        // 监听端口号
    bool m_enabled;     // 是否启动成功

    // ---- 工具函数（全部是静态的，跟实例无关） ----

    // 字节数 → 人类可读的文字
    // 例：15300000 → "15.3 MB"
    static std::string fmt_bytes(uint64_t bytes);

    // 秒数 → 人类可读的文字
    // 例：9234 → "2h 34m"
    static std::string fmt_duration(time_t seconds);

    // 时间戳 → 人类可读的日期时间字符串
    // 例：1751464200 → "2026-07-28 14:30:00"
    static std::string fmt_time(time_t t);
};

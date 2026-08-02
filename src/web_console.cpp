// ============================================================
// web_console.cpp — Web 控制台模块实现
//
// 这个文件实现了 WebConsole 类的所有方法。
// 核心逻辑是 build_page()——它把 ServerSnapshot 里的数据
// 拼成一段完整的 HTML 页面。
//
// HTML 是什么？
//   HTML = HyperText Markup Language（超文本标记语言）
//   简单说：就是一段文本，里面用 <标签> 告诉浏览器怎么显示。
//
// HTTP 是什么？
//   HTTP = HyperText Transfer Protocol（超文本传输协议）
//   就是浏览器和服务器之间"对话"的格式，完全是纯文本：
//     浏览器发：GET / HTTP/1.1
//     服务器回：HTTP/1.1 200 OK + HTML 内容
// ============================================================

#include "web_console.h"
#include <iostream>
#include <sstream>      // ostringstream：把各种东西拼成字符串
#include <iomanip>      // setprecision：控制小数位数
#include <cstring>      // memset
#include <unistd.h>     // close
#include <sys/socket.h> // socket, bind, listen, accept, send
#include <netinet/in.h> // sockaddr_in, htons, INADDR_ANY

// ============================================================
// 构造函数 & 析构函数
// ============================================================

WebConsole::WebConsole()
    : m_listen_fd(-1), m_port(0), m_enabled(false) {
}

WebConsole::~WebConsole() {
    if (m_listen_fd >= 0) {
        close(m_listen_fd);
        m_listen_fd = -1;
    }
}

// ============================================================
// start() — 启动 HTTP 服务器
// socket() → setsockopt() → bind() → listen()
// ============================================================

bool WebConsole::start(int port) {
    m_port = port;

    // 1. 创建 TCP socket
    m_listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (m_listen_fd < 0) {
        std::cerr << "【Web】创建 socket 失败！" << std::endl;
        return false;
    }

    // 2. 允许端口重用（防止重启时报 "Address already in use"）
    int opt = 1;
    setsockopt(m_listen_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    // 3. bind 绑定端口
    sockaddr_in addr;
    std::memset(&addr, 0, sizeof(addr));
    addr.sin_family      = AF_INET;
    addr.sin_port        = htons(port);
    addr.sin_addr.s_addr = INADDR_ANY;

    if (bind(m_listen_fd, (sockaddr*)&addr, sizeof(addr)) < 0) {
        std::cerr << "【Web】绑定端口 " << port << " 失败！（可能已被占用）" << std::endl;
        close(m_listen_fd);
        m_listen_fd = -1;
        return false;
    }

    // 4. listen 开始监听
    if (listen(m_listen_fd, 10) < 0) {
        std::cerr << "【Web】listen 失败！" << std::endl;
        close(m_listen_fd);
        m_listen_fd = -1;
        return false;
    }

    m_enabled = true;
    std::cout << "【Web】控制台已启动 → http://0.0.0.0:" << port << std::endl;
    return true;
}

// ============================================================
// 简单查询函数
// ============================================================

bool WebConsole::enabled() const { return m_enabled; }
int  WebConsole::fd()    const { return m_listen_fd; }

// ============================================================
// accept_client() — 接受浏览器连接
// ============================================================

int WebConsole::accept_client() {
    int client_fd = accept(m_listen_fd, nullptr, nullptr);
    if (client_fd < 0) {
        return -1;
    }
    return client_fd;
}

// ============================================================
// send_response() — 发送 HTTP 响应
//
// HTTP 响应格式：
//   HTTP/1.1 200 OK\r\n          ← 状态行（200 = 成功）
//   Content-Type: text/html\r\n  ← 头部：浏览器，这是 HTML
//   Content-Length: 1234\r\n     ← 头部：一共多少字节
//   Connection: close\r\n        ← 头部：发完就关
//   \r\n                         ← 空行（头部结束标记）
//   <html>...</html>             ← 内容
// ============================================================

void WebConsole::send_response(int client_fd, const std::string& body) const {
    std::ostringstream resp;
    resp << "HTTP/1.1 200 OK\r\n"
         << "Content-Type: text/html; charset=utf-8\r\n"
         << "Content-Length: " << body.size() << "\r\n"
         << "Connection: close\r\n"
         << "\r\n"
         << body;

    std::string data = resp.str();
    send(client_fd, data.c_str(), data.size(), 0);
    close(client_fd);
}

// ============================================================
// build_page() — 生成 HTML 页面
//
// 页面结构：
//   <!DOCTYPE html>           ← 声明这是 HTML5
//   <html>
//     <head>
//       <meta charset="UTF-8"> ← 支持中文
//       <meta http-equiv="refresh" content="2">  ← ★ 每 2 秒自动刷新！
//       <title>标题</title>
//       <style>CSS 样式</style>
//     </head>
//     <body>
//       头部（标题 + 运行时间）
//       统计栏（在线/空闲/总槽位/总流量）
//       slot 卡片网格（每张卡片一个 slot）
//       页脚
//     </body>
//   </html>
// ============================================================

std::string WebConsole::build_page(const ServerSnapshot& snap) const {
    std::ostringstream html;

    // ============ HTML 头部 + CSS 样式 ============

    html << "<!DOCTYPE html>\n"
         << "<html lang=\"zh\">\n"
         << "<head>\n"

         // 基本设置
         << "<meta charset=\"UTF-8\">\n"

         // ★ 自动刷新：浏览器每 2 秒重新请求一次
         // http-equiv="refresh" 相当于服务器发了 Refresh: 2 这个 HTTP 头
         << "<meta http-equiv=\"refresh\" content=\"2\">\n"

         // 手机也能看（响应式）
         << "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n"

         // 浏览器标签页标题
         << "<title>crfl 控制台</title>\n"

         // ============ CSS 样式 ============
         << "<style>\n"

         // 全局重置：清除浏览器默认边距
         << "*{margin:0;padding:0;box-sizing:border-box;}\n"

         // 页面背景和字体（深色主题，模仿 GitHub Dark）
         << "body{font-family:system-ui,monospace;"
         << "background:#0d1117;color:#c9d1d9;"
         << "min-height:100vh;padding:20px;}\n"

         // 头部：居中
         << ".header{text-align:center;padding:20px 0 30px;}\n"
         << ".header h1{font-size:24px;color:#58a6ff;margin-bottom:8px;}\n"
         << ".header .sub{font-size:13px;color:#8b949e;}\n"

         // 统计栏：横向排列，居中，圆角
         << ".stats-bar{display:flex;justify-content:center;gap:40px;"
         << "padding:16px;background:#161b22;border-radius:8px;margin-bottom:24px;}\n"

         // 统计栏里的每个数字
         << ".stat{text-align:center;}\n"
         << ".stat .num{font-size:28px;font-weight:bold;color:#58a6ff;}\n"
         << ".stat .label{font-size:12px;color:#8b949e;margin-top:4px;}\n"

         // slot 卡片：自适应网格布局
         << ".grid{display:grid;"
         << "grid-template-columns:repeat(auto-fill,minmax(300px,1fr));"
         << "gap:16px;}\n"

         // 单张卡片
         << ".card{background:#161b22;border-radius:8px;padding:16px;"
         << "border:1px solid #30363d;}\n"
         // 活跃卡片：边框变绿
         << ".card.active{border-color:#238636;}\n"
         // 完全空闲卡片：半透明
         << ".card.idle{opacity:0.45;}\n"

         // 卡片内部
         << ".card .slot-id{font-size:14px;color:#8b949e;margin-bottom:8px;}\n"
         << ".card .ip{font-size:20px;font-weight:bold;margin-bottom:6px;}\n"
         << ".card .ip.on{color:#3fb950;}\n"
         << ".card .ip.off{color:#484f58;}\n"

         // 角色行（监听端/转发端状态）
         << ".card .peer-row{font-size:13px;line-height:1.6;}\n"
         << ".card .peer-row .label{color:#8b949e;}\n"
         << ".card .peer-row .online{color:#3fb950;}\n"
         << ".card .peer-row .offline{color:#484f58;}\n"
         << ".card .peer-row span{color:#c9d1d9;}\n"

         // 连接时间
         << ".card .time{font-size:11px;color:#484f58;margin-top:8px;}\n"

         // 页脚
         << ".footer{text-align:center;padding:30px 0 10px;"
         << "font-size:11px;color:#30363d;}\n"

         << "</style>\n"
         << "</head>\n\n";

    // ============ 页面主体 ============

    html << "<body>\n";

    // ---- 头部 ----
    html << "<div class=\"header\">\n"
         << "<h1>&#x1f5a5; crfl 中继服务器</h1>\n"
         << "<div class=\"sub\">"
         << "TUN 网段: " << (snap.tun_cidr.empty() ? "未启用" : snap.tun_cidr)
         << " &nbsp;|&nbsp; "
         << "运行时间: " << fmt_duration(snap.current_time - snap.start_time)
         << "</div>\n"
         << "</div>\n";

    // ---- 统计栏 ----
    // 先算总流量（监听端 + 所有转发端）
    uint64_t total_rx = 0;
    uint64_t total_tx = 0;
    int total_forwarders = 0;
    for (const auto& s : snap.slots) {
        total_rx += s.listener_rx + s.forwarder_rx;
        total_tx += s.listener_tx + s.forwarder_tx;
        total_forwarders += s.forwarder_count;
    }

    html << "<div class=\"stats-bar\">\n"
         // 监听端在线数
         << "<div class=\"stat\"><div class=\"num\">" << snap.active_slots
         << "</div><div class=\"label\">监听端在线</div></div>\n"
         // 转发端在线数
         << "<div class=\"stat\"><div class=\"num\">" << total_forwarders
         << "</div><div class=\"label\">转发端在线</div></div>\n"
         // 总槽位
         << "<div class=\"stat\"><div class=\"num\">" << snap.total_slots
         << "</div><div class=\"label\">总槽位</div></div>\n"
         // 总接收
         << "<div class=\"stat\"><div class=\"num\">" << fmt_bytes(total_rx)
         << "</div><div class=\"label\">总接收</div></div>\n"
         // 总发送
         << "<div class=\"stat\"><div class=\"num\">" << fmt_bytes(total_tx)
         << "</div><div class=\"label\">总发送</div></div>\n"
         << "</div>\n";

    // ---- slot 卡片网格 ----
    html << "<div class=\"grid\">\n";

    for (const auto& s : snap.slots) {
        // 判断状态：有监听端或转发端在线 → active，否则 idle
        bool active = s.listener_online || s.forwarder_count > 0;
        html << "<div class=\"card " << (active ? "active" : "idle") << "\">\n";

        // slot 号
        html << "<div class=\"slot-id\">Slot #" << s.slot << "</div>\n";

        // IP 地址
        html << "<div class=\"ip " << (active ? "on" : "off") << "\">"
             << (s.tun_ip.empty() ? "—" : s.tun_ip) << "</div>\n";

        // ---- 监听端 ----
        html << "<div class=\"peer-row\">"
             << "<span class=\"label\">&#x1f399; 监听端</span> &nbsp;";
        if (s.listener_online) {
            html << "<span class=\"online\">&#x2705; 在线</span><br>"
                 << "&#x2b07; <span>" << fmt_bytes(s.listener_rx) << "</span>"
                 << " &nbsp; "
                 << "&#x2b06; <span>" << fmt_bytes(s.listener_tx) << "</span>";
        } else {
            html << "<span class=\"offline\">&#x274c; 离线</span>";
        }
        html << "</div>\n";

        // 监听端连接时间
        if (s.listener_online) {
            html << "<div class=\"time\">连接于 "
                 << fmt_time(s.listener_since) << "</div>\n";
        }

        // ---- 转发端 ----
        html << "<div class=\"peer-row\" style=\"margin-top:6px;\">"
             << "<span class=\"label\">&#x1f4e4; 转发端</span> &nbsp;";
        if (s.forwarder_count > 0) {
            html << "<span class=\"online\">&#x2705; "
                 << s.forwarder_count << " 个在线</span><br>"
                 << "&#x2b07; <span>" << fmt_bytes(s.forwarder_rx) << "</span>"
                 << " &nbsp; "
                 << "&#x2b06; <span>" << fmt_bytes(s.forwarder_tx) << "</span>";
        } else {
            html << "<span class=\"offline\">&#x274c; 离线</span>";
        }
        html << "</div>\n";

        html << "</div>\n";  // card 结束
    }

    html << "</div>\n";  // grid 结束

    // ---- 页脚 ----
    html << "<div class=\"footer\">crfl Web Console &mdash; "
         << fmt_time(snap.current_time) << "</div>\n";

    html << "</body>\n</html>";

    return html.str();
}

// ============================================================
// 工具函数
// ============================================================

// fmt_bytes — 字节数 → 人类可读（如 15300000 → "15.3 MB"）
// 原理：反复除以 1024，直到数字在 1~1023 之间
std::string WebConsole::fmt_bytes(uint64_t bytes) {
    const char* units[] = {"B", "KB", "MB", "GB", "TB"};
    int idx = 0;
    double size = static_cast<double>(bytes);

    while (size >= 1024.0 && idx < 4) {
        size /= 1024.0;
        idx++;
    }

    std::ostringstream oss;
    if (idx == 0) {
        oss << bytes << " " << units[idx];
    } else {
        oss << std::fixed << std::setprecision(1) << size << " " << units[idx];
    }
    return oss.str();
}

// fmt_duration — 秒数 → 人类可读（如 9234 → "2h 34m"）
std::string WebConsole::fmt_duration(time_t seconds) {
    if (seconds < 60) return std::to_string(seconds) + "s";

    long d = seconds / 86400;
    long h = (seconds % 86400) / 3600;
    long m = (seconds % 3600) / 60;

    std::ostringstream oss;
    if (d > 0) oss << d << "d ";
    if (h > 0) oss << h << "h ";
    oss << m << "m";
    return oss.str();
}

// fmt_time — Unix 时间戳 → "YYYY-MM-DD HH:MM:SS" 格式
std::string WebConsole::fmt_time(time_t t) {
    char buf[64];
    struct tm tm_info;
    localtime_r(&t, &tm_info);
    std::strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", &tm_info);
    return std::string(buf);
}

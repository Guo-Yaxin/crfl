#include <iostream>
#include <unistd.h>
#include <cstring>
#include <fcntl.h>       // fcntl: 设置非阻塞
#include <errno.h>       // errno: EAGAIN
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include "crfls.h"

// ================================================================
// 构造函数
// ================================================================
CRFLServer::CRFLServer(int port, int max_listeners, std::string password,
                       std::string cert_spec, std::string tun_cidr,
                       int web_port)
    : m_server_port(port), m_max_listeners(max_listeners),
      m_server_tcp_fd(-1), m_server_udp_fd(-1),
      m_epoll_fd(-1),
      m_tun_cidr_str(tun_cidr),
      m_start_time(time(NULL))
{
    m_password.set(password);
    if (!cert_spec.empty()) m_tls.init_server(cert_spec);
    if (!tun_cidr.empty())  m_tun.init(max_listeners, tun_cidr);
    if (web_port > 0) m_web.start(web_port);
}

// ================================================================
// 帧头工具（静态函数）
// ================================================================

// build_frame — 把原始数据打包成帧
//   格式：[session_id: 2 字节大端][data_length: 2 字节大端][payload]
//   例如 sid=1, 发 "hello"（5 字节）：
//     out = [0x00][0x01][0x00][0x05]['h']['e']['l']['l']['o']
void CRFLServer::build_frame(char* out, uint16_t sid,
                              const char* data, uint16_t len) {
    out[0] = (sid >> 8) & 0xFF;      // sid 高字节
    out[1] =  sid       & 0xFF;      // sid 低字节
    out[2] = (len >> 8) & 0xFF;      // len 高字节
    out[3] =  len       & 0xFF;      // len 低字节
    if (len > 0 && data != nullptr) {
        std::memcpy(out + FrameHeaderLen, data, len);
    }
}

// parse_frame — 解析收到的字节流中的帧
//   参数：
//     buf     — 输入缓冲区
//     total   — 缓冲区中有效字节数
//     sid     — [输出] 解析出的会话 ID
//     payload — [输出] 指向 payload 数据的指针（不拷贝）
//     payload_len — [输出] payload 长度
//   返回值：
//     >= 0  — payload 长度（成功）
//     -1    — 帧不完整（数据不够，等下次 recv 拼上）
//     -2    — 帧头损坏
//
//   帧头只需要 4 字节就能判断完整性：
//     [0][1] = sid
//     [2][3] = len
//     如果 total < 4        → 连帧头都不完整 → 返回 -1
//     如果 total < 4 + len  → payload 不完整 → 返回 -1
//     否则                   → 完整帧 → 返回 len
int CRFLServer::parse_frame(const char* buf, int total_bytes,
                             uint16_t& sid,
                             const char*& payload,
                             uint16_t& payload_len) {
    if (total_bytes < FrameHeaderLen) {
        return -1;                   // 连帧头都没收全，等下次
    }

    // 解析帧头
    sid         = ((uint16_t)(unsigned char)buf[0] << 8)
                |  (uint16_t)(unsigned char)buf[1];
    payload_len = ((uint16_t)(unsigned char)buf[2] << 8)
                |  (uint16_t)(unsigned char)buf[3];

    if (payload_len > FrameMaxPayload) {
        return -2;                   // 长度字段异常，帧损坏
    }

    if (total_bytes < FrameHeaderLen + payload_len) {
        return -1;                   // payload 没收全，等下次 recv
    }

    payload = buf + FrameHeaderLen;
    return payload_len;
}

// ================================================================
// epoll 辅助
// ================================================================

// epoll_add — 把 fd 加入 epoll 监听（只监听读事件 EPOLLIN），成功返回 true
bool CRFLServer::epoll_add(int fd) {
    struct epoll_event ev;
    ev.events   = EPOLLIN | EPOLLERR | EPOLLHUP;  // 可读 + 错误 + 挂断
    ev.data.fd  = fd;                // 事件触发时通过 fd 识别
    if (epoll_ctl(m_epoll_fd, EPOLL_CTL_ADD, fd, &ev) < 0) {
        std::cerr << "【Server】epoll_ctl ADD fd=" << fd
                  << " 失败: " << strerror(errno) << std::endl;
        return false;
    }
    return true;
}

// epoll_del — 从 epoll 移除 fd
void CRFLServer::epoll_del(int fd) {
    epoll_ctl(m_epoll_fd, EPOLL_CTL_DEL, fd, nullptr);
}

// set_nonblocking — 把 fd 设成非阻塞模式
//   非阻塞 = recv/send 不会卡住，没数据时立刻返回 -1 (errno=EAGAIN)
//   epoll 必须配合非阻塞 fd，否则 recv 会阻塞整个事件循环
void CRFLServer::set_nonblocking(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

// ================================================================
// 路由表操作（都加锁）
// ================================================================

// route_register — 把 fd 注册到 (slot, sid) 的路由条目
//   例如：-l 端的用户连接来了，sid=3, slot=0
//     route_register(0, 3, user_fd)  → (0,3) → {..., user_fd}
void CRFLServer::route_register(int slot, uint16_t sid, int fd) {
    std::lock_guard<std::mutex> lock(m_route_mutex);
    m_route[{slot, sid}].insert(fd);
    std::cout << "【Server】路由注册 slot=" << slot
              << " sid=" << sid << " fd=" << fd
              << " (当前 " << m_route[{slot, sid}].size() << " 个 fd)"
              << std::endl;
}

// route_remove — 从路由条目中移除 fd，如果条目空了就删掉整个 key
void CRFLServer::route_remove(int slot, uint16_t sid, int fd) {
    std::lock_guard<std::mutex> lock(m_route_mutex);
    auto key = std::make_pair(slot, sid);
    auto it = m_route.find(key);
    if (it != m_route.end()) {
        it->second.erase(fd);
        std::cout << "【Server】路由移除 slot=" << slot
                  << " sid=" << sid << " fd=" << fd
                  << " (剩余 " << it->second.size() << " 个 fd)"
                  << std::endl;
        if (it->second.empty()) {
            m_route.erase(it);
            std::cout << "【Server】路由条目 (" << slot
                      << "," << sid << ") 已清空" << std::endl;
        }
    }
}

// route_get_targets — 获取 (slot, sid) 的所有目标 fd（排除 sender 自身）
//   加锁 → 拷贝 set → 解锁 → 返回拷贝（避免返回引用后又被其他线程改）
std::set<int> CRFLServer::route_get_targets(int slot, uint16_t sid,
                                             int exclude_fd) {
    std::lock_guard<std::mutex> lock(m_route_mutex);
    auto it = m_route.find({slot, sid});
    if (it == m_route.end()) return {};
    std::set<int> result = it->second;   // 拷贝
    result.erase(exclude_fd);            // 不发给自己
    return result;
}

// ================================================================
// 控制连接
// ================================================================

void CRFLServer::control_register_fwd(int slot, int fd) {
    std::lock_guard<std::mutex> lock(m_control_mutex);
    m_fwd_control_fds[slot] = fd;
    std::cout << "【Server】注册 -f 控制连接 slot=" << slot
              << " fd=" << fd << std::endl;
}

int CRFLServer::control_get_fwd(int slot) {
    std::lock_guard<std::mutex> lock(m_control_mutex);
    auto it = m_fwd_control_fds.find(slot);
    return (it != m_fwd_control_fds.end()) ? it->second : -1;
}

// ================================================================
// 会话生命周期
// ================================================================

// cleanup_session — 清理一个连接的完整会话
//
// 联级关闭规则（双向）：
//   -l 端断开 → 通知 -f 端 SESSION_CLOSE → 立即关闭 -f 端 session fd
//   -f 端断开 → handle_tcp_data 中记录时间戳，等 60 秒再关 -l peer
//             （60 秒内 -f worker 重连则取消清理）
//   -f 控制连接断开 → 等 60 秒后 cleanup_slot 整个 slot
//
// 为什么不是只靠路由表"查不到目标"来自然失败？
//   -l worker 的 select 循环会一直卡在等数据，用户浏览器也会一直等
//   必须主动关闭 fd 让 select 返回，worker 才能退出
void CRFLServer::cleanup_session(int slot, uint16_t sid, int fd) {
    std::cout << "【Server】清理 session slot=" << slot
              << " sid=" << sid << " fd=" << fd << std::endl;

    // 取消该 session 的延迟清理（如果存在），防止 60 秒后重复清理
    m_session_drop_time.erase({slot, sid});

    // ---- 1. 判断 fd 身份（在自己被移出路由表之前）----
    bool is_listener = false;
    bool is_control  = false;
    for (auto& cli : m_tcp_clients) {
        if (cli.fd == fd) {
            is_listener = cli.is_listener;
            // 控制连接: 非 listener 且 session_id == 0
            is_control  = (!cli.is_listener && cli.session_id == 0);
            break;
        }
    }

    // ---- 2. 获取对端 fd（在自己被移出路由表之前）----
    auto peers = route_get_targets(slot, sid, fd);

    // ---- 3. 从路由表移除自己 ----
    route_remove(slot, sid, fd);

    // ---- 4. 通知 -f 控制连接（-l 断开时，且 sid>0 才是真实 session）----
    if (is_listener && !is_control && sid > 0) {
        int ctrl_fd = control_get_fwd(slot);
        if (ctrl_fd >= 0) {
            SSL* ctrl_ssl = nullptr;
            for (auto& cli : m_tcp_clients) {
                if (cli.fd == ctrl_fd) { ctrl_ssl = cli.ssl; break; }
            }
            std::string msg = "SESSION_CLOSE:" + std::to_string(sid) + "\n";
            int w = tcp_write(ctrl_fd, ctrl_ssl, msg.c_str(), msg.size());
            if (w <= 0) {
                std::cerr << "【Server】通知 -f 端 SESSION_CLOSE 发送失败"
                          << " fd=" << ctrl_fd << std::endl;
            }
            std::cout << "【Server】通知 -f 端: " << msg;
        }
    }

    // ---- 5. 关闭所有对端 fd（-f 断开 或 -l 断开，都要关对面）----
    //     这是核心：不能让对端还活着等一个永远不来的响应
    for (int peer_fd : peers) {
        for (auto& cli : m_tcp_clients) {
            if (cli.fd == peer_fd && cli.fd >= 0) {
                std::cout << "【Server】联级关闭对端 fd=" << peer_fd
                          << " (因为 fd=" << fd << " 断开了)" << std::endl;
                route_remove(slot, sid, peer_fd);  // 路由表也清掉
                epoll_del(peer_fd);
                tcp_close(peer_fd, cli.ssl);
                cli.fd  = -1;
                cli.ssl = nullptr;
                break;
            }
        }
    }
}

// cleanup_slot — -f 控制连接断开时，清理该 slot 下所有 session
//
// 场景：运行 -f 的电脑关机/网络断开
//   → 服务器检测到控制连接 fd 断开
//   → 这个 slot 上所有 session 都必须关闭（-f 已经不在了）
//   → 关闭所有 -l session fd（-l worker 检测到退出 → 用户连接断开）
void CRFLServer::cleanup_slot(int slot) {
    std::cout << "【Server】清理整个 slot=" << slot
              << " 的所有会话" << std::endl;

    // 找到所有属于这个 slot 的 session（用 set 去重，一个 (slot,sid) 只清一次）
    std::set<uint16_t> seen_sids;
    for (auto& cli : m_tcp_clients) {
        if (cli.fd >= 0 && cli.slot == slot && cli.session_id > 0) {
            if (seen_sids.insert(cli.session_id).second) {
                cleanup_session(slot, cli.session_id, cli.fd);
            }
        }
    }

    // 清除控制连接注册
    {
        std::lock_guard<std::mutex> lock(m_control_mutex);
        m_fwd_control_fds.erase(slot);
    }
}

// ================================================================
// TCP 数据转发
// ================================================================

// forward_frame — 把一帧数据转发给 (slot, sid) 的所有目标 fd
//   查路由表获取目标 fd 集合，排除 from_fd（不发回来源）
//   每个目标 fd 都写入完整帧（含帧头），目标客户端自己解帧
void CRFLServer::forward_frame(int slot, uint16_t sid, int from_fd,
                                const char* frame, int frame_len) {
    auto targets = route_get_targets(slot, sid, from_fd);

    if (targets.empty()) {
        // 路由表无目标（peer 未连或已断开），限流日志防止刷屏
        static int drop_count = 0;
        if (++drop_count <= 10 || drop_count % 100 == 0) {
            std::cerr << "【Server】forward_frame slot=" << slot
                      << " sid=" << sid << " 无目标 fd，丢弃 "
                      << frame_len << " 字节 (第" << drop_count << "次)"
                      << std::endl;
        }
        return;
    }

    for (int target_fd : targets) {
        // 找到目标 fd 对应的 SSL（如果有）
        SSL* target_ssl = nullptr;
        for (auto& cli : m_tcp_clients) {
            if (cli.fd == target_fd) {
                target_ssl = cli.ssl;
                cli.tx_bytes += frame_len;
                break;
            }
        }
        int sent = tcp_write(target_fd, target_ssl, frame, frame_len);
        if (sent < 0) {
            std::cerr << "【Server】转发写入失败 fd=" << target_fd
                      << " errno=" << errno << std::endl;
        }
    }
}

// ================================================================
// TCP 客户端数据处理
// ================================================================

// handle_tcp_data — 从 cli 的 fd 读取数据，拼帧，转发
//
// 数据流：
//   recv(fd)  →  追加到 frame_buf
//              →  尝试从 frame_buf 提取完整帧
//              →  每拿到一个完整帧 → 解析 (slot, sid)
//              →  forward_frame() 转发给目标
//
// 关键：TCP 是字节流，一次 recv 可能收到半帧或一帧半，
// frame_buf 负责缓存不完整的数据，等下次 recv 拼上。
void CRFLServer::handle_tcp_data(int idx) {
    TCPClient& cli = m_tcp_clients[idx];

    // ---- 步骤 1：recv 新数据 ----
    char temp[FrameBufSize];
    int n = tcp_read(cli.fd, cli.ssl, temp, sizeof(temp) - 1);

    if (n < 0 && errno == EAGAIN) {
        // 非阻塞 socket 暂无可读数据，下次 epoll 再试
        return;
    }

    if (n <= 0) {
        // n == 0: 对方正常关闭; n < 0: 致命错误
        std::cout << "【Server】客户端 fd=" << cli.fd
                  << " 断开 (slot=" << cli.slot
                  << " sid=" << cli.session_id
                  << " is_listener=" << cli.is_listener << ")" << std::endl;

        // ---- -f 控制连接断开：记录时间，等 60 秒 ----
        //     60 秒内 -f 重连 → 取消清理。超时 → cleanup_slot。
        //     注意：必须先确认这个 fd 真的是控制连接（旧式普通转发也用 sid=0）
        bool is_control_fwd = false;
        {
            std::lock_guard<std::mutex> lock(m_control_mutex);
            auto it = m_fwd_control_fds.find(cli.slot);
            is_control_fwd = (it != m_fwd_control_fds.end()
                              && it->second == cli.fd);
        }
        if (!cli.is_listener && cli.session_id == 0 && is_control_fwd) {
            m_slot_drop_time[cli.slot] = time(NULL);
            std::cout << "【Server】-f 控制连接断开 slot=" << cli.slot
                      << "，等待 60 秒再清理" << std::endl;
            // 清除旧的控制连接注册
            {
                std::lock_guard<std::mutex> lock(m_control_mutex);
                m_fwd_control_fds.erase(cli.slot);
            }
        }

        // ---- -f session 断开：记录时间，等 60 秒 ----
        //     60 秒内 -f worker 重连 → 取消清理。超时 → 关 -l peer。
        else if (!cli.is_listener && cli.session_id > 0) {
            auto key = std::make_pair(cli.slot, cli.session_id);
            m_session_drop_time[key] = time(NULL);
            std::cout << "【Server】-f session 断开 slot=" << cli.slot
                      << " sid=" << cli.session_id
                      << "，等待 60 秒再清理" << std::endl;
            // 先从路由表移除自己（数据不再往这个 fd 发）
            route_remove(cli.slot, cli.session_id, cli.fd);
        }

        // ---- -l 端断开：立即联级关对端（用户都走了，不等）----
        else {
            cleanup_session(cli.slot, cli.session_id, cli.fd);
        }

        close_tcp_client(idx);
        return;
    }

    cli.rx_bytes += n;

    // ---- 步骤 2：追加到帧缓冲（先消费已有帧腾空间）----
    if (cli.frame_buf_len + n > (int)sizeof(cli.frame_buf)) {
        // 尝试消费已有帧腾空间（匹配客户端的处理逻辑）
        int consumed = 0, off = 0;
        while (off + FrameHeaderLen <= cli.frame_buf_len) {
            uint16_t tsid; const char* tp; uint16_t tpl;
            int pr = parse_frame(cli.frame_buf + off,
                                 cli.frame_buf_len - off, tsid, tp, tpl);
            if (pr == -1) break;
            if (pr == -2) { off++; continue; }
            off += FrameHeaderLen + tpl;
            consumed = off;
        }
        if (consumed > 0) {
            int rem = cli.frame_buf_len - consumed;
            if (rem > 0)
                std::memmove(cli.frame_buf, cli.frame_buf + consumed, rem);
            cli.frame_buf_len = rem;
        }
        // 腾空间后仍溢出 → 真溢出，断开
        if (cli.frame_buf_len + n > (int)sizeof(cli.frame_buf)) {
            std::cerr << "【Server】fd=" << cli.fd
                      << " 帧缓冲溢出，断开连接" << std::endl;
            close_tcp_client(idx);
            return;
        }
    }
    std::memcpy(cli.frame_buf + cli.frame_buf_len, temp, n);
    cli.frame_buf_len += n;

    // ---- 步骤 3：从帧缓冲中提取完整帧 ----
    int offset = 0;
    while (offset + FrameHeaderLen <= cli.frame_buf_len) {
        uint16_t sid;
        const char* payload;
        uint16_t payload_len;

        int ret = parse_frame(cli.frame_buf + offset,
                               cli.frame_buf_len - offset,
                               sid, payload, payload_len);

        if (ret == -1) {
            // 帧不完整 → 保留剩余数据，等下次 recv
            break;
        }
        if (ret == -2) {
            // 帧损坏 → 跳 1 字节重试对齐，不丢弃整个缓冲
            std::cerr << "【Server】fd=" << cli.fd
                      << " 帧头损坏，跳过 1 字节重试对齐" << std::endl;
            offset++;
            continue;
        }

        // 完整帧！
        int frame_len = FrameHeaderLen + payload_len;

        if (sid == 0) {
            // ---- TUN 数据（sid=0）：广播给同 slot 所有连接 ----
            // TUN 是网络层隧道，不和特定 session 绑定，
            // 同 slot 的所有客户端共享一个 TUN 子网。
            for (auto& tgt : m_tcp_clients) {
                if (tgt.fd >= 0 && tgt.fd != cli.fd
                    && tgt.slot == cli.slot
                    && tgt.session_id == 0
                    && tgt.is_listener) {   // 只发给 TUN listener，旧格式 -f 不接收 TUN 数据
                    tcp_write(tgt.fd, tgt.ssl,
                              cli.frame_buf + offset, frame_len);
                    tgt.tx_bytes += frame_len;
                }
            }
            // 写入本 slot 的 TUN 设备（来自 listener 的包进 TUN）
            if (cli.is_listener && m_tun.enabled()) {
                TUNDevice* tun = m_tun.device(cli.slot);
                if (tun && tun->valid()) {
                    tun->write(payload, payload_len);
                }
            }
        } else {
            // ---- Session 数据（sid>0）：精确路由转发 ----
            forward_frame(cli.slot, sid, cli.fd,
                          cli.frame_buf + offset, frame_len);
        }

        offset += frame_len;
    }

    // ---- 步骤 4：移除已处理的数据 ----
    if (offset > 0) {
        int remain = cli.frame_buf_len - offset;
        if (remain > 0) {
            std::memmove(cli.frame_buf, cli.frame_buf + offset, remain);
        }
        cli.frame_buf_len = remain;
    }
}

// close_tcp_client — 关闭 TCP 连接并清理
//   注意：不是在 m_tcp_clients 中删除（会影响索引），而是标记 fd=-1
//   然后 close fd 和 SSL
void CRFLServer::close_tcp_client(int idx) {
    TCPClient& cli = m_tcp_clients[idx];
    if (cli.fd >= 0) {
        epoll_del(cli.fd);
        tcp_close(cli.fd, cli.ssl);
        cli.fd  = -1;
        cli.ssl = nullptr;
    }
}

// ================================================================
// UDP 数据处理
// ================================================================

// handle_udp_data — 处理服务端 UDP socket 上的数据包
//
// 新客户端 → 握手 → 加入 m_udp_clients
// 已有客户端 → 更新 last_active → 解析帧头 → 查路由表转发
// 心跳包 "KEEPALIVE\n" → 不转发，只刷新 last_active
void CRFLServer::handle_udp_data() {
    char buffer[FrameBufSize];
    sockaddr_in from_addr;
    socklen_t from_len = sizeof(from_addr);
    std::memset(&from_addr, 0, sizeof(from_addr));
    std::memset(buffer, 0, sizeof(buffer));

    int bytes = recvfrom(m_server_udp_fd, buffer, sizeof(buffer), 0,
                         (sockaddr*)&from_addr, &from_len);
    if (bytes <= 0) return;

    // ---- 查找是否已有这个客户端（IP + 端口 四元组匹配）----
    UDPClient* sender = nullptr;
    bool new_client = true;
    for (UDPClient& cli : m_udp_clients) {
        if (cli.addr.sin_addr.s_addr == from_addr.sin_addr.s_addr &&
            cli.addr.sin_port       == from_addr.sin_port) {
            new_client = false;
            sender = &cli;
            break;
        }
    }

    // ============ 新客户端：握手 ============
    if (new_client) {
        char ip_str[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &from_addr.sin_addr, ip_str, sizeof(ip_str));
        std::cout << "【Server】新增 UDP 客户端 "
                  << ip_str << ":" << ntohs(from_addr.sin_port) << std::endl;

        // 找 '\n'（握手消息以换行结束）
        char* nl = strchr(buffer, '\n');
        if (!nl) {
            const char* err = "ERROR:Bad handshake\n";
            sendto(m_server_udp_fd, err, strlen(err), 0,
                   (sockaddr*)&from_addr, sizeof(from_addr));
            return;
        }
        *nl = '\0';
        std::string msg(buffer);

        // ---- 版本前缀 ----
        if (msg.find("CRFL/1 ") == 0) msg = msg.substr(7);

        // 构造地址标识（用于 UDP 挑战映射表）
        std::string addr_key = std::string(ip_str) + ":"
                             + std::to_string(ntohs(from_addr.sin_port));

        // ---- 如果是 RESPONSE，说明是上一轮的 HMAC 回应 ----
        if (msg.find("RESPONSE:") == 0) {
            auto it = m_udp_challenges.find(addr_key);
            if (it == m_udp_challenges.end()) {
                const char* err = "ERROR:No pending challenge\n";
                sendto(m_server_udp_fd, err, strlen(err), 0,
                       (sockaddr*)&from_addr, sizeof(from_addr));
                return;
            }
            std::string resp_hex = msg.substr(9);
            if (!m_password.verify(it->second.first, resp_hex)) {
                const char* err = "ERROR:Bad password\n";
                sendto(m_server_udp_fd, err, strlen(err), 0,
                       (sockaddr*)&from_addr, sizeof(from_addr));
                m_udp_challenges.erase(it);
                return;
            }
            // HMAC 验证通过 → 解析下一行（角色消息）
            m_udp_challenges.erase(it);
            char* role_line = nl + 1;
            char* role_end  = strchr(role_line, '\n');
            if (!role_end) {
                const char* err = "ERROR:Bad handshake\n";
                sendto(m_server_udp_fd, err, strlen(err), 0,
                       (sockaddr*)&from_addr, sizeof(from_addr));
                return;
            }
            *role_end = '\0';
            msg = role_line;
            if (msg.find("CRFL/1 ") == 0) msg = msg.substr(7);
            // 继续执行下面的角色解析（不回 return）
        }
        // ---- 否则是新握手，如果需要密码先发 challenge ----
        else if (m_password.exist()) {
            std::string challenge = m_password.generate_challenge();
            if (challenge.empty()) {
                const char* err = "ERROR:Internal error\n";
                sendto(m_server_udp_fd, err, strlen(err), 0,
                       (sockaddr*)&from_addr, sizeof(from_addr));
                return;
            }
            m_udp_challenges[addr_key] = {challenge, time(NULL)};
            std::string chal_msg = "CHALLENGE:" + challenge + "\n";
            sendto(m_server_udp_fd, chal_msg.c_str(), chal_msg.size(), 0,
                   (sockaddr*)&from_addr, sizeof(from_addr));
            return;  // 等客户端发 RESPONSE 再来
        }

        // ---- 监听端握手 ----
        // 注意：加冒号精确匹配，避免误匹配 ROLE:LISTEN:SESSION:...
        if (msg.find("ROLE:LISTEN:SESSION:") == 0) {
            // UDP 暂不支持多会话 SESSION 模式
            const char* err = "ERROR:Session mode not supported over UDP\n";
            sendto(m_server_udp_fd, err, strlen(err), 0,
                   (sockaddr*)&from_addr, sizeof(from_addr));
            return;
        } else if (msg.find("ROLE:LISTEN") == 0) {
            std::vector<bool> used(m_max_listeners, false);
            for (auto& c : m_udp_clients) {
                if (c.is_listener && c.slot < m_max_listeners)
                    used[c.slot] = true;
            }
            int slot = -1;
            for (int i = 0; i < m_max_listeners; i++) {
                if (!used[i]) { slot = i; break; }
            }
            if (slot >= 0) {
                std::string resp = "SLOT:" + std::to_string(slot) + "\n";
                sendto(m_server_udp_fd, resp.c_str(), resp.size(), 0,
                       (sockaddr*)&from_addr, sizeof(from_addr));
                m_udp_clients.push_back({from_addr, true, slot, 0, time(NULL)});
                std::cout << "【Server】UDP 新监听端 slot=" << slot << std::endl;
            } else {
                const char* err = "ERROR:No free slots\n";
                sendto(m_server_udp_fd, err, strlen(err), 0,
                       (sockaddr*)&from_addr, sizeof(from_addr));
            }
        }

        // ---- 转发端握手 ----
        else if (msg.find("ROLE:FORWARD:") == 0) {
            int slot = std::atoi(msg.c_str() + 13);
            if (0 <= slot && slot < m_max_listeners) {
                const char* ok = "OK\n";
                sendto(m_server_udp_fd, ok, strlen(ok), 0,
                       (sockaddr*)&from_addr, sizeof(from_addr));
                m_udp_clients.push_back({from_addr, false, slot, 0, time(NULL)});
                std::cout << "【Server】UDP 新转发端 slot=" << slot << std::endl;
            } else {
                const char* err = "ERROR:Invalid slot\n";
                sendto(m_server_udp_fd, err, strlen(err), 0,
                       (sockaddr*)&from_addr, sizeof(from_addr));
            }
        } else {
            const char* err = "ERROR:Bad handshake\n";
            sendto(m_server_udp_fd, err, strlen(err), 0,
                   (sockaddr*)&from_addr, sizeof(from_addr));
        }
        return;  // 握手包不转发
    }

    // ============ 已知客户端：数据转发 ============
    sender->last_active = time(NULL);

    // 心跳包不转发
    if (bytes == 10 && strncmp(buffer, "KEEPALIVE\n", 10) == 0)
        return;

    std::cout << "【Server】UDP 数据 slot=" << sender->slot
              << " is_listener=" << sender->is_listener
              << " bytes=" << bytes << std::endl;

    // 尝试帧头解析
    uint16_t sid = 0;
    const char* payload = nullptr;
    uint16_t payload_len = 0;
    int is_framed = parse_frame(buffer, bytes, sid, payload, payload_len);

    // UDP 帧路由说明：
    //   路由表 m_route 存的是 TCP fd，UDP 客户端没有 fd。
    //   当前实现：帧格式和旧格式统一走广播（同 slot 转发），
    //   帧头保留以便接收端识别 session。
    //   未来可扩展：建 UDP 路由表 {(slot,sid) → set<UDP addr>}
    //   实现精准转发。
    if (sender->is_listener) {
        // 监听端 → 所有同 slot 的转发端
        for (auto& c : m_udp_clients) {
            if (!c.is_listener && c.slot == sender->slot) {
                sendto(m_server_udp_fd, buffer, bytes, 0,
                       (sockaddr*)&c.addr, sizeof(c.addr));
            }
        }
        // TUN 通道
        if (m_tun.enabled()) {
            TUNDevice* tun = m_tun.device(sender->slot);
            if (tun && tun->valid()) {
                if (is_framed >= 0) {
                    // 帧格式数据：只写 payload，跳过头部的 4 字节帧头
                    tun->write(payload, payload_len);
                } else {
                    // 旧格式（无帧头）：直接写入
                    tun->write(buffer, bytes);
                }
            }
        }
    } else {
        // 转发端 → 所有同 slot 的监听端
        for (auto& c : m_udp_clients) {
            if (c.is_listener && c.slot == sender->slot) {
                sendto(m_server_udp_fd, buffer, bytes, 0,
                       (sockaddr*)&c.addr, sizeof(c.addr));
            }
        }
    }
}

// udp_timeout_check — 超时淘汰：超过 120 秒没数据的 UDP 客户端视为断开
void CRFLServer::udp_timeout_check(time_t now) {
    for (size_t i = 0; i < m_udp_clients.size(); ) {
        if (now - m_udp_clients[i].last_active > 120) {
            std::cout << "【Server】UDP 客户端超时 slot="
                      << m_udp_clients[i].slot << std::endl;
            m_udp_clients.erase(m_udp_clients.begin() + i);
        } else {
            ++i;
        }
    }
    // 清理超过 30 秒未完成的 HMAC 挑战
    auto it = m_udp_challenges.begin();
    while (it != m_udp_challenges.end()) {
        if (now - it->second.second > 30) {
            it = m_udp_challenges.erase(it);
        } else {
            ++it;
        }
    }
}

// ================================================================
// start — 服务端主函数（epoll 事件循环）
//
// 架构对比旧版：
//   旧版               新版
//   select()           epoll_wait()
//   阻塞 I/O            非阻塞 I/O
//   广播转发            按 (slot, sid) 帧路由
//   无会话管理           NEW_SESSION / SESSION_CLOSE 通知
//
// check_pending_cleanups — 定期检查延迟清理表，超时 60 秒的才真正清理
//
// 场景：
//   -f 进程崩溃/网络断开 → 服务器检测到 fd 断开
//   → 不立即清理（给 60 秒重连机会）
//   → 60 秒后还没回来 → 清理 -l session / 整个 slot
//
// 两个表：
//   m_slot_drop_time[slot]            → -f 控制连接断了
//   m_session_drop_time[(slot,sid)]   → -f session 连接断了
void CRFLServer::check_pending_cleanups(time_t now) {
    // ---- 检查 slot 级延迟清理 ----
    std::vector<int> expired_slots;
    for (auto& kv : m_slot_drop_time) {
        if (now - kv.second > 60) {
            expired_slots.push_back(kv.first);
        }
    }
    for (int slot : expired_slots) {
        std::cout << "【Server】slot=" << slot
                  << " 延迟清理超时，执行 cleanup_slot" << std::endl;
        m_slot_drop_time.erase(slot);
        cleanup_slot(slot);
    }

    // ---- 检查 session 级延迟清理 ----
    std::vector<std::pair<int, uint16_t>> expired_sessions;
    for (auto& kv : m_session_drop_time) {
        if (now - kv.second > 60) {
            expired_sessions.push_back(kv.first);
        }
    }
    for (auto& key : expired_sessions) {
        int slot = key.first;
        uint16_t sid = key.second;
        std::cout << "【Server】session slot=" << slot
                  << " sid=" << sid
                  << " 延迟清理超时" << std::endl;
        m_session_drop_time.erase(key);

        // 找到该 session 的 -l peer 并关闭
        // 注意：route_remove 已经在断开时调过了，这里 peer 可能不在表中
        auto peers = route_get_targets(slot, sid, -1);
        for (int peer_fd : peers) {
            for (auto& cli : m_tcp_clients) {
                if (cli.fd == peer_fd && cli.fd >= 0 && cli.is_listener) {
                    std::cout << "【Server】延迟清理：关闭 -l fd="
                              << peer_fd << std::endl;
                    route_remove(slot, sid, peer_fd);
                    epoll_del(peer_fd);
                    tcp_close(peer_fd, cli.ssl);
                    cli.fd  = -1;
                    cli.ssl = nullptr;
                    break;
                }
            }
        }
    }
}

// ================================================================
// start — 服务端主函数（epoll 事件循环）
//
// 架构对比旧版：
//   旧版               新版
//   select()           epoll_wait()
//   阻塞 I/O            非阻塞 I/O
//   广播转发            按 (slot, sid) 帧路由
//   无会话管理           NEW_SESSION / SESSION_CLOSE 通知
//
// 主循环做的事：
//   1. epoll_wait 等 fd 就绪
//   2. 新 TCP 连接 → accept → TLS → 握手 → 加入 m_tcp_clients → epoll 监视
//   3. 已有 TCP fd 可读 → handle_tcp_data() → 解析帧 → 路由转发
//   4. UDP fd 可读 → handle_udp_data()
//   5. TUN fd 可读 → 转发给对应 slot 的监听端
//   6. Web fd 可读 → 处理浏览器请求
//   7. 定期：延迟清理检查 + UDP 超时淘汰 + 清理已关闭的 TCP 客户端
// ================================================================
bool CRFLServer::start() {
    std::cout << "【Server】正在初始化中继服务器..." << std::endl;

    // ---- 1. 创建 TCP + UDP socket ----
    m_server_tcp_fd = socket(AF_INET, SOCK_STREAM, 0);
    m_server_udp_fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (m_server_tcp_fd < 0 || m_server_udp_fd < 0) {
        std::cerr << "创建 socket 失败！" << std::endl;
        return false;
    }

    int opt = 1;
    setsockopt(m_server_tcp_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    setsockopt(m_server_udp_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    // ---- 2. bind + listen ----
    sockaddr_in server_address;
    std::memset(&server_address, 0, sizeof(server_address));
    server_address.sin_family      = AF_INET;
    server_address.sin_port        = htons(m_server_port);
    server_address.sin_addr.s_addr = INADDR_ANY;

    if (bind(m_server_tcp_fd, (sockaddr*)&server_address,
             sizeof(server_address)) < 0) {
        std::cerr << "绑定 TCP 端口失败！" << std::endl;
        return false;
    }
    if (bind(m_server_udp_fd, (sockaddr*)&server_address,
             sizeof(server_address)) < 0) {
        std::cerr << "绑定 UDP 端口失败！" << std::endl;
        return false;
    }
    if (listen(m_server_tcp_fd, SOMAXCONN) < 0) {
        std::cerr << "监听失败！" << std::endl;
        return false;
    }
    std::cout << "中继服务器已启动，监听 " << m_server_port << " 端口"
              << std::endl;

    // ---- 3. 创建 epoll 实例 ----
    m_epoll_fd = epoll_create1(0);
    if (m_epoll_fd < 0) {
        std::cerr << "epoll_create1 失败！" << std::endl;
        return false;
    }

    // 把 server fd 注册到 epoll
    set_nonblocking(m_server_tcp_fd);
    set_nonblocking(m_server_udp_fd);
    if (!epoll_add(m_server_tcp_fd) || !epoll_add(m_server_udp_fd)) {
        std::cerr << "epoll_add 服务端 fd 失败！" << std::endl;
        return false;
    }

    // TUN 设备也注册
    if (m_tun.enabled()) {
        for (int i = 0; i < m_tun.slot_count(); i++) {
            TUNDevice* tun = m_tun.device(i);
            if (tun && tun->valid()) {
                set_nonblocking(tun->fd());
                if (!epoll_add(tun->fd())) {
                    std::cerr << "epoll_add TUN fd 失败！" << std::endl;
                    return false;
                }
            }
        }
    }

    // Web 控制台
    if (m_web.enabled()) {
        set_nonblocking(m_web.fd());
        if (!epoll_add(m_web.fd())) {
            std::cerr << "epoll_add Web fd 失败！" << std::endl;
            return false;
        }
    }

    // ---- 4. 事件循环 ----
    constexpr int MaxEvents = 256;
    struct epoll_event events[MaxEvents];
    time_t last_udp_check = time(NULL);

    while (true) {
        // epoll_wait: 等 fd 就绪，最多等 2 秒（给 UDP 超时检查机会）
        int nfds = epoll_wait(m_epoll_fd, events, MaxEvents, 2000);
        if (nfds < 0) {
            if (errno == EINTR) continue;  // 被信号打断，继续
            std::cerr << "epoll_wait 出错！errno=" << errno << std::endl;
            break;
        }

        for (int i = 0; i < nfds; i++) {
            int fd = events[i].data.fd;

            // ===== 新 TCP 连接 =====
            if (fd == m_server_tcp_fd) {
                int client_fd = accept(m_server_tcp_fd, nullptr, nullptr);
                if (client_fd < 0) continue;

                std::cout << "【Server】新 TCP 连接 fd=" << client_fd
                          << std::endl;

                // TLS 握手（可选，非阻塞模式）
                SSL* new_ssl = nullptr;
                if (m_tls.enabled()) {
                    new_ssl = SSL_new(m_tls.ctx());
                    if (!new_ssl) {
                        std::cerr << "【Server】SSL_new 失败 fd="
                                  << client_fd << std::endl;
                        close(client_fd);
                        continue;
                    }
                    SSL_set_fd(new_ssl, client_fd);
                    // 非阻塞 SSL_accept：重试 WANT_READ/WANT_WRITE
                    int accept_ret;
                    int accept_attempts = 0;
                    while ((accept_ret = SSL_accept(new_ssl)) <= 0) {
                        int ssl_err = SSL_get_error(new_ssl, accept_ret);
                        if (ssl_err == SSL_ERROR_WANT_READ ||
                            ssl_err == SSL_ERROR_WANT_WRITE) {
                            if (++accept_attempts > 100) {
                                // 100 次重试还不行 → 放弃（防止死循环）
                                std::cerr << "【Server】TLS 握手超时 fd="
                                          << client_fd << std::endl;
                                break;
                            }
                            usleep(10000);  // 10ms 后重试
                            continue;
                        }
                        // 真正的错误
                        break;
                    }
                    if (accept_ret <= 0) {
                        std::cerr << "【Server】TLS 握手失败 fd="
                                  << client_fd << std::endl;
                        SSL_free(new_ssl);
                        close(client_fd);
                        continue;
                    }
                }

                // 读握手消息（阻塞模式，直接读即可）
                char hs_buf[256] = {0};
                int hs_len = tcp_read(client_fd, new_ssl, hs_buf,
                                      sizeof(hs_buf) - 1);
                if (hs_len <= 0) {
                    tcp_close(client_fd, new_ssl);
                    continue;
                }
                if (hs_len >= (int)sizeof(hs_buf)) hs_len = sizeof(hs_buf) - 1;
                hs_buf[hs_len] = '\0';

                // 找换行符
                char* nl = strchr(hs_buf, '\n');
                if (!nl) {
                    tcp_close(client_fd, new_ssl);
                    continue;
                }
                *nl = '\0';
                std::string msg(hs_buf);

                // ---- 0. 版本前缀检查（兼容旧客户端）----
                if (msg.find("CRFL/1 ") == 0) {
                    msg = msg.substr(7);
                }

                // ---- 1. 密码认证（HMAC challenge-response）----
                if (m_password.exist()) {
                    std::string challenge = m_password.generate_challenge();
                    if (challenge.empty()) {
                        const char* err = "ERROR:Internal error\n";
                        tcp_write(client_fd, new_ssl, err, strlen(err));
                        tcp_close(client_fd, new_ssl);
                        continue;
                    }
                    std::string chal_msg = "CHALLENGE:" + challenge + "\n";
                    if (tcp_write(client_fd, new_ssl, chal_msg.c_str(),
                                  chal_msg.size()) <= 0) {
                        tcp_close(client_fd, new_ssl);
                        continue;
                    }
                    char resp_buf[128] = {0};
                    int resp_len = tcp_read(client_fd, new_ssl, resp_buf,
                                            sizeof(resp_buf) - 1);
                    if (resp_len <= 0) {
                        tcp_close(client_fd, new_ssl);
                        continue;
                    }
                    resp_buf[resp_len] = '\0';
                    char* rnl = strchr(resp_buf, '\n');
                    if (!rnl || strncmp(resp_buf, "RESPONSE:", 9) != 0) {
                        const char* err = "ERROR:Bad auth response\n";
                        tcp_write(client_fd, new_ssl, err, strlen(err));
                        tcp_close(client_fd, new_ssl);
                        continue;
                    }
                    *rnl = '\0';
                    std::string resp_hex = resp_buf + 9;
                    if (!m_password.verify(challenge, resp_hex)) {
                        const char* err = "ERROR:Bad password\n";
                        tcp_write(client_fd, new_ssl, err, strlen(err));
                        tcp_close(client_fd, new_ssl);
                        continue;
                    }
                }

                // ===== 解析握手 =====

                // --- 监听端 SESSION 连接 ---
                //     新格式: ROLE:LISTEN:SESSION:<sid>:<slot>
                //     旧格式: ROLE:LISTEN:SESSION:<sid>
                //     新格式里 -l worker 已经知道 slot，发过来让服务器验证
                //     旧格式里服务器帮分配 slot
                if (msg.find("ROLE:LISTEN:SESSION:") == 0) {
                    uint16_t sid = std::atoi(msg.c_str() + 20);

                    // 检查是不是新格式（包含 :slot）
                    // ROLE:LISTEN:SESSION: 总共有 20 个字符在前面
                    size_t after_sid = msg.find(':', 20);
                    int slot = -1;

                    if (after_sid != std::string::npos) {
                        // 新格式：从消息里拿 slot
                        slot = std::atoi(msg.c_str() + after_sid + 1);
                    } else {
                        // 旧格式：找空闲 slot
                        std::vector<bool> used(m_max_listeners, false);
                        for (auto& c : m_tcp_clients) {
                            if (c.is_listener && c.fd >= 0
                                && c.slot < m_max_listeners)
                                used[c.slot] = true;
                        }
                        for (int j = 0; j < m_max_listeners; j++) {
                            if (!used[j]) { slot = j; break; }
                        }
                    }

                    if (slot < 0 || slot >= m_max_listeners) {
                        const char* err = "ERROR:No free slots\n";
                        tcp_write(client_fd, new_ssl, err, strlen(err));
                        tcp_close(client_fd, new_ssl);
                        continue;
                    }

                    // 不立即回 OK：等 -f worker 连上来路由就绪后再回
                    // 否则 -l worker 会立刻转发用户数据，
                    // 但此时 -f 还没连上 → 数据被丢弃

                    // 加入客户端列表
                    TCPClient tc;
                    tc.fd          = client_fd;
                    tc.is_listener = true;
                    tc.slot        = slot;
                    tc.session_id  = sid;
                    tc.ssl         = new_ssl;
                    tc.connected_time = time(NULL);
                    tc.rx_bytes    = 0;
                    tc.tx_bytes    = 0;
                    tc.frame_buf_len = 0;
                    m_tcp_clients.push_back(tc);

                    // 注册路由
                    route_register(slot, sid, client_fd);

                    // 通知 -f 端：新 session 来了
                    int ctrl_fd = control_get_fwd(slot);
                    if (ctrl_fd >= 0) {
                        SSL* ctrl_ssl = nullptr;
                        for (auto& c : m_tcp_clients) {
                            if (c.fd == ctrl_fd) {
                                ctrl_ssl = c.ssl;
                                break;
                            }
                        }
                        std::string note = "NEW_SESSION:"
                                         + std::to_string(sid) + "\n";
                        int w = tcp_write(ctrl_fd, ctrl_ssl,
                                         note.c_str(), note.size());
                        if (w <= 0) {
                            std::cerr << "【Server】通知 -f 端 NEW_SESSION"
                                      << " 发送失败 fd=" << ctrl_fd
                                      << std::endl;
                        }
                        std::cout << "【Server】通知 -f 端 slot="
                                  << slot << ": NEW_SESSION:" << sid
                                  << std::endl;
                    }

                    set_nonblocking(client_fd);
                    if (!epoll_add(client_fd)) {
                        // 注册失败，清理路由表 + 关闭连接
                        route_remove(slot, sid, client_fd);
                        tcp_close(client_fd, new_ssl);
                        m_tcp_clients.back().fd  = -1;
                        m_tcp_clients.back().ssl = nullptr;
                        continue;
                    }

                    std::cout << "【Server】新监听 session fd="
                              << client_fd << " slot=" << slot
                              << " sid=" << sid << std::endl;
                }

                // --- 转发端控制连接 ---
                //     格式: ROLE:FORWARD:<slot>:CONTROL
                else if (msg.find("ROLE:FORWARD:") == 0
                         && msg.find(":CONTROL") != std::string::npos) {
                    size_t colon1 = msg.find(':') + 1;  // skip "ROLE:"
                    colon1 = msg.find(':', colon1) + 1;  // skip "FORWARD:"
                    int slot = std::atoi(msg.c_str() + colon1);

                    if (0 <= slot && slot < m_max_listeners) {
                        // 取消该 slot 的延迟清理（-f 重连了！）
                        if (m_slot_drop_time.count(slot)) {
                            m_slot_drop_time.erase(slot);
                            std::cout << "【Server】-f 重连 slot=" << slot
                                      << "，已取消延迟清理" << std::endl;
                        }

                        const char* ok = "OK\n";
                        tcp_write(client_fd, new_ssl, ok, strlen(ok));

                        TCPClient tc;
                        tc.fd          = client_fd;
                        tc.is_listener = false;
                        tc.slot        = slot;
                        tc.session_id  = 0;     // 0 = 控制连接
                        tc.ssl         = new_ssl;
                        tc.connected_time = time(NULL);
                        tc.frame_buf_len = 0;
                        m_tcp_clients.push_back(tc);

                        control_register_fwd(slot, client_fd);

                        set_nonblocking(client_fd);
                        if (!epoll_add(client_fd)) {
                            tcp_close(client_fd, new_ssl);
                            m_tcp_clients.back().fd  = -1;
                            m_tcp_clients.back().ssl = nullptr;
                            {
                                std::lock_guard<std::mutex> lk(m_control_mutex);
                                m_fwd_control_fds.erase(slot);
                            }
                            continue;
                        }

                        std::cout << "【Server】-f 控制连接 fd="
                                  << client_fd << " slot=" << slot
                                  << std::endl;
                    } else {
                        const char* err = "ERROR:Invalid slot\n";
                        tcp_write(client_fd, new_ssl, err, strlen(err));
                        tcp_close(client_fd, new_ssl);
                    }
                }

                // --- 转发端 SESSION 连接 ---
                //     格式: ROLE:FORWARD:SESSION:<sid>:<slot>
                else if (msg.find("ROLE:FORWARD:SESSION:") == 0) {
                    uint16_t sid = std::atoi(msg.c_str() + 21);

                    // 从消息中找 slot（在第二个冒号后的第三个冒号后）
                    size_t pos1 = msg.find(':') + 1;  // skip "ROLE:"
                    pos1 = msg.find(':', pos1) + 1;    // skip "FORWARD:"
                    pos1 = msg.find(':', pos1) + 1;    // skip "SESSION:"
                    size_t pos2 = msg.find(':', pos1);
                    int slot = (pos2 != std::string::npos)
                               ? std::atoi(msg.c_str() + pos2 + 1)  // +1 跳过冒号
                               : -1;

                    if (0 <= slot && slot < m_max_listeners) {
                        // 取消该 session 的延迟清理（-f worker 重连了！）
                        auto sess_key = std::make_pair(slot, sid);
                        if (m_session_drop_time.count(sess_key)) {
                            m_session_drop_time.erase(sess_key);
                            std::cout << "【Server】-f session 重连 slot="
                                      << slot << " sid=" << sid
                                      << "，已取消延迟清理" << std::endl;
                        }

                        const char* ok = "OK\n";
                        tcp_write(client_fd, new_ssl, ok, strlen(ok));

                        TCPClient tc;
                        tc.fd          = client_fd;
                        tc.is_listener = false;
                        tc.slot        = slot;
                        tc.session_id  = sid;
                        tc.ssl         = new_ssl;
                        tc.connected_time = time(NULL);
                        tc.frame_buf_len = 0;
                        m_tcp_clients.push_back(tc);

                        route_register(slot, sid, client_fd);

                        // -l worker 已连上但在等 OK，现在双方路由就绪，唤醒它
                        {
                            auto targets = route_get_targets(slot, sid, client_fd);
                            for (int l_fd : targets) {
                                SSL* l_ssl = nullptr;
                                for (auto& c : m_tcp_clients) {
                                    if (c.fd == l_fd && c.is_listener
                                        && c.session_id == sid) {
                                        l_ssl = c.ssl;
                                        break;
                                    }
                                }
                                tcp_write(l_fd, l_ssl, "OK\n", 3);
                                std::cout << "【Server】通知 -l worker slot="
                                          << slot << " sid=" << sid
                                          << " (双方路由就绪)" << std::endl;
                            }
                        }

                        set_nonblocking(client_fd);
                        if (!epoll_add(client_fd)) {
                            route_remove(slot, sid, client_fd);
                            tcp_close(client_fd, new_ssl);
                            m_tcp_clients.back().fd  = -1;
                            m_tcp_clients.back().ssl = nullptr;
                            continue;
                        }

                        std::cout << "【Server】-f session fd="
                                  << client_fd << " slot=" << slot
                                  << " sid=" << sid << std::endl;
                    } else {
                        const char* err = "ERROR:Invalid slot\n";
                        tcp_write(client_fd, new_ssl, err, strlen(err));
                        tcp_close(client_fd, new_ssl);
                    }
                }

                // --- 旧格式兼容 ---
                //     ROLE:LISTEN\n 或 ROLE:FORWARD:<slot>\n
                else if (msg == "ROLE:LISTEN") {
                    // 旧式监听端（向后兼容，分配 slot）
                    std::vector<bool> used(m_max_listeners, false);
                    for (auto& c : m_tcp_clients)
                        if (c.is_listener && c.fd >= 0
                            && c.slot < m_max_listeners)
                            used[c.slot] = true;
                    int slot = -1;
                    for (int j = 0; j < m_max_listeners; j++)
                        if (!used[j]) { slot = j; break; }
                    if (slot >= 0) {
                        std::string r = "SLOT:" + std::to_string(slot)
                                      + "\n";
                        tcp_write(client_fd, new_ssl, r.c_str(), r.size());
                        m_tcp_clients.push_back({client_fd, true, slot, 0,
                                                 new_ssl, time(NULL),
                                                 0, 0, {0}, 0});
                        set_nonblocking(client_fd);
                        if (!epoll_add(client_fd)) {
                            tcp_close(client_fd, new_ssl);
                            m_tcp_clients.back().fd  = -1;
                            m_tcp_clients.back().ssl = nullptr;
                            continue;
                        }
                        std::cout << "【Server】旧式监听端 fd="
                                  << client_fd << " slot=" << slot
                                  << std::endl;
                    } else {
                        tcp_close(client_fd, new_ssl);
                    }
                }

                else if (msg.find("ROLE:FORWARD:") == 0
                         && msg.find(":CONTROL") == std::string::npos
                         && msg.find(":SESSION:") == std::string::npos) {
                    int slot = std::atoi(msg.c_str() + 13);
                    if (0 <= slot && slot < m_max_listeners) {
                        const char* ok = "OK\n";
                        tcp_write(client_fd, new_ssl, ok, strlen(ok));
                        m_tcp_clients.push_back({client_fd, false, slot, 0,
                                                 new_ssl, time(NULL),
                                                 0, 0, {0}, 0});
                        set_nonblocking(client_fd);
                        if (!epoll_add(client_fd)) {
                            tcp_close(client_fd, new_ssl);
                            m_tcp_clients.back().fd  = -1;
                            m_tcp_clients.back().ssl = nullptr;
                            continue;
                        }
                        std::cout << "【Server】旧式转发端 fd="
                                  << client_fd << " slot=" << slot
                                  << std::endl;
                    } else {
                        tcp_close(client_fd, new_ssl);
                    }
                }

                else {
                    const char* err = "ERROR:Bad handshake\n";
                    tcp_write(client_fd, new_ssl, err, strlen(err));
                    tcp_close(client_fd, new_ssl);
                }
            }

            // ===== 已有 TCP 客户端有数据 ----
            else {
                // 在 m_tcp_clients 里找对应的客户端
                int idx = -1;
                for (size_t j = 0; j < m_tcp_clients.size(); j++) {
                    if (m_tcp_clients[j].fd == fd) {
                        idx = (int)j;
                        break;
                    }
                }
                if (idx >= 0) {
                    handle_tcp_data(idx);
                }
            }
        }

        // ===== UDP 数据处理 =====
        // 不用 FD_ISSET，epoll 会直接告诉我们哪个 fd 就绪
        // 但 server_udp_fd 可能在 nfds 个事件中
        for (int i = 0; i < nfds; i++) {
            if (events[i].data.fd == m_server_udp_fd) {
                handle_udp_data();
                break;
            }
        }

        // ===== TUN 设备数据 =====
        if (m_tun.enabled()) {
            for (int i = 0; i < nfds; i++) {
                int fd = events[i].data.fd;
                int slot = m_tun.find_slot(fd);
                if (slot < 0) continue;

                TUNDevice* tun = m_tun.device(slot);
                if (!tun || !tun->valid()) continue;

                char tun_buf[FrameMaxPayload];  // 与帧容量一致
                int n = tun->read(tun_buf, sizeof(tun_buf));
                if (n <= 0) continue;
                if (n > FrameMaxPayload) {
                    std::cerr << "【Server】TUN 包过大 " << n
                              << " 字节，已丢弃" << std::endl;
                    continue;
                }

                char framed[FrameBufSize];
                // TUN 数据没有 session，用 sid=0（控制消息格式）
                build_frame(framed, 0, tun_buf, (uint16_t)n);

                // 发给该 slot 的 TUN 监听端（session_id==0 = TUN 连接）
                // session_id>0 的是 TCP 转发 worker，不应收到 TUN IP 包
                for (auto& cli : m_tcp_clients) {
                    if (cli.is_listener && cli.fd >= 0
                        && cli.slot == slot
                        && cli.session_id == 0) {
                        tcp_write(cli.fd, cli.ssl, framed,
                                  FrameHeaderLen + n);
                        cli.tx_bytes += FrameHeaderLen + n;
                    }
                }
                // UDP 监听端
                for (auto& uc : m_udp_clients) {
                    if (uc.is_listener && uc.slot == slot) {
                        sendto(m_server_udp_fd, framed,
                               FrameHeaderLen + n, 0,
                               (sockaddr*)&uc.addr, sizeof(uc.addr));
                    }
                }
            }
        }

        // ===== Web 控制台 =====
        if (m_web.enabled()) {
            for (int i = 0; i < nfds; i++) {
                if (events[i].data.fd == m_web.fd()) {
                    int client_fd = m_web.accept_client();
                    if (client_fd >= 0) {
                        ServerSnapshot snap = build_snapshot();
                        std::string html = m_web.build_page(snap);
                        m_web.send_response(client_fd, html);
                    }
                    break;
                }
            }
        }

        // ===== 定期维护: UDP 超时检查 + 延迟清理检查 =====
        time_t now = time(NULL);
        if (now - last_udp_check >= 5) {  // 每 5 秒检查一次
            udp_timeout_check(now);
            check_pending_cleanups(now);  // 清理超过 60 秒没重连的 -f session
            last_udp_check = now;
        }

        // ===== 清理已关闭的 TCP 客户端 =====
        // （fd == -1 的是 handle_tcp_data 中标记为断开的）
        for (size_t j = 0; j < m_tcp_clients.size(); ) {
            if (m_tcp_clients[j].fd < 0) {
                m_tcp_clients.erase(m_tcp_clients.begin() + j);
            } else {
                ++j;
            }
        }
    }

    // ---- 清理 ----
    close(m_server_tcp_fd);
    close(m_server_udp_fd);
    close(m_epoll_fd);
    return true;
}

// ================================================================
// build_snapshot — 收集服务器当前状态（供 Web 控制台）
// ================================================================
ServerSnapshot CRFLServer::build_snapshot() const {
    ServerSnapshot snap;
    snap.total_slots  = m_max_listeners;
    snap.active_slots = 0;
    snap.start_time   = m_start_time;
    snap.current_time = time(NULL);
    snap.tun_cidr     = m_tun_cidr_str;

    snap.slots.resize(m_max_listeners);
    for (int i = 0; i < m_max_listeners; i++) {
        snap.slots[i].slot             = i;
        snap.slots[i].listener_online  = false;
        snap.slots[i].listener_rx      = 0;
        snap.slots[i].listener_tx      = 0;
        snap.slots[i].listener_since   = 0;
        snap.slots[i].forwarder_count  = 0;
        snap.slots[i].forwarder_rx     = 0;
        snap.slots[i].forwarder_tx     = 0;

        if (!m_tun_cidr_str.empty()) {
            uint32_t base_ip;
            int prefix_len;
            if (TUNManager::parse_cidr(m_tun_cidr_str, base_ip,
                                       prefix_len)) {
                snap.slots[i].tun_ip =
                    TUNManager::slot_ip_str(base_ip, i);
            }
        }
    }

    for (const TCPClient& c : m_tcp_clients) {
        if (c.slot < 0 || c.slot >= m_max_listeners || c.fd < 0) continue;
        SlotInfo& info = snap.slots[c.slot];
        if (c.is_listener) {
            info.listener_online = true;
            info.listener_rx     = c.rx_bytes;
            info.listener_tx     = c.tx_bytes;
            info.listener_since  = c.connected_time;
            snap.active_slots++;
        } else {
            info.forwarder_count++;
            info.forwarder_rx += c.rx_bytes;
            info.forwarder_tx += c.tx_bytes;
        }
    }

    return snap;
}

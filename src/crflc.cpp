#include <iostream>
#include <unistd.h>
#include <cstring>
#include <vector>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>          // 新增: getaddrinfo 域名解析
#include "crflc.h"

CRFLClient::CRFLClient(std::string server_ip,int server_port,int forward ,std::vector<int> listen,int protocol ,int target_index, std::string password, bool enabled, std::string hostname, bool tun_mode, std::string tun_cidr)
    :m_server_ip(server_ip),m_server_port(server_port),m_forward_port(forward),m_listen_ports(listen),m_protocol(protocol),m_target_index(target_index),m_assigned_slot(-1), m_local_fd(-1),m_remote_fd(-1),m_password(password)
    , m_tls_enabled(enabled), m_tls_hostname(hostname), m_remote_ssl(nullptr), m_tun_mode(tun_mode), m_tun_cidr(tun_cidr){
        if(m_tls_enabled){
            m_tls.init_client();
        }
    }

// 握手协议 
// 发送 ROLE 消息给服务器, 接收响应
// 监听端: 发送 "ROLE:LISTEN\n" → 接收 "SLOT:N\n"
// 转发端: 发送 "ROLE:FORWARD:N\n" → 接收 "OK\n"
bool CRFLClient::do_handshake(){
    std::string hs_msg;
     if (!m_listen_ports.empty() || m_tun_mode) {
        // 监听模式
        hs_msg = "ROLE:LISTEN\n";
    } else {
        // 转发模式
        hs_msg = "ROLE:FORWARD:" + std::to_string(m_target_index) + "\n";
    }
    if(!m_password.empty()){
        hs_msg += "password:" + m_password + '\n';
    }
    // 发送握手
    if(m_protocol == 0){
        if (tcp_write(m_remote_fd, m_remote_ssl, hs_msg.c_str(), hs_msg.size()) < 0) {
            std::cerr << "【Client】握手发送失败！" << std::endl;
            return false;
        }
    }else {
        if(sendto(m_remote_fd, hs_msg.c_str(), hs_msg.size(), 0, (sockaddr*)&m_server_addr, sizeof(m_server_addr)) < 0){
            std::cerr << "【Client】握手发送失败！" << std::endl;
            return false;
        }
    }
    std::cout << "【Client】已发送握手: " << hs_msg;

    
    std::string line;
    if(m_protocol == 0){    
        // TCP: 逐字节读取响应（只读到换行符，不消费后续数据）
        char ch;
        for (int i = 0; i < 255; i++) {
            if (tcp_read(m_remote_fd, m_remote_ssl, &ch, 1) <= 0) {
                std::cerr << "【Client】握手响应读取失败！" << std::endl;
                return false;
            }
            if (ch == '\n') break;
            line += ch;
        }
    }
    else{
        // UDP: 一次性读整个数据报（不能逐字节读，会截断）
        char resp_buf[256] = {0};
        int len = recvfrom(m_remote_fd, resp_buf, sizeof(resp_buf)-1, 0, NULL, NULL);
        if (len <= 0) {
            std::cerr << "【Client】握手响应读取失败！" << std::endl;
            return false;
        }
        resp_buf[len] = '\0';
        line = resp_buf;
        if (!line.empty() && line.back() == '\n') line.pop_back();  
    }
    std::cout << "【Client】收到握手响应: " << line << std::endl;

    // 解析响应
    if (!m_listen_ports.empty()|| m_tun_mode) {
        // 监听端: 期望 "SLOT:N"
        if (line.find("SLOT:") == 0) {
            m_assigned_slot = std::atoi(line.c_str() + 5);
            std::cout << "【Client】分配到槽位: " << m_assigned_slot << std::endl;//从0开始
            return true;
        }
    } else {
        // 转发端: 期望 "OK"
        if (line == "OK") {
            return true;
        }
    }

    std::cerr << "【Client】握手失败，服务器返回: " << line << std::endl;
    return false;

}

//端口选择
int CRFLClient::select_port(int slot){
    if(m_listen_ports.empty()) return 0;
    int total = m_listen_ports.size();
    if(slot < total){
       return m_listen_ports[slot];
    }
    else{
        return m_listen_ports[total-1]+slot-total+1;
    }
}

// ==================== 连接服务器 ====================
// 核心变化: 域名 → DNS 解析 + TLS 握手; IP → 原有逻辑  
bool CRFLClient::connect_to_server(){
    int type_of_protocol = (m_protocol == 0) ? SOCK_STREAM : SOCK_DGRAM;
    //1.创建一个客户端套接字（socket）
    m_remote_fd = socket(AF_INET,type_of_protocol,0);
    if(m_remote_fd < 0){
        std::cerr<<"创建客户端失败！"<<std::endl;
        return false;
    }

    //2.配置目标IP地址和端口
    sockaddr_in server_address;
    std::memset(&server_address,0,sizeof(server_address));
    server_address.sin_family = AF_INET;
    server_address.sin_port = htons(m_server_port);
        // std::cout<<"!?"<<std::endl;

     //  域名 vs IP: 选择地址解析方式
    if (m_tls_enabled) {
        // 域名 → DNS 解析 (把 "example.com" 变成 IP 地址)
        // std::cout<<"!"<<std::endl;
        struct addrinfo hints, *res; //hints = 给 DNS 系统的一张"要求表"："我要查什么类型的地址？IPv4 还是 IPv6？TCP 还是 UDP？"
        std::memset(&hints, 0, sizeof(hints));
        hints.ai_family   = AF_INET;       // IPv4
        hints.ai_socktype = SOCK_STREAM;   // TCP
        std::string port_str = std::to_string(m_server_port);
        int ret = getaddrinfo(m_server_ip.c_str(), port_str.c_str(), &hints, &res);
        if (ret != 0) {
            std::cerr << "【Client】域名解析失败: " << m_server_ip
                      << " (" << gai_strerror(ret) << ")" << std::endl;
            close(m_remote_fd);
            return false;
        }
        std::memcpy(&server_address, res->ai_addr, res->ai_addrlen);
        freeaddrinfo(res);
    } else {
        // IP → inet_pton (原有逻辑)
        if(inet_pton(AF_INET,m_server_ip.c_str(),&server_address.sin_addr) <= 0){
            std::cerr<<"【client】IP地址转换失败，请检查格式！"<<std::endl;
            close(m_remote_fd);
            return false;
        }
    }
 
    //3.拨号呼叫，发起连接connect
    if (m_protocol == 0) {
    // TCP: 先 connect (无论是否有 TLS)
        if (connect(m_remote_fd, (sockaddr*)&server_address, sizeof(server_address)) < 0) {
            std::cerr << "【client】连接中继服务器" << m_server_ip << ":" << m_server_port << "失败！" << std::endl;
            close(m_remote_fd);
            return false;
        }
        // 然后 TLS 握手（如果启用）
        if (m_tls_enabled) {
            m_remote_ssl = SSL_new(m_tls.ctx());
            SSL_set_fd(m_remote_ssl, m_remote_fd); // 设置 SNI——告诉服务器要访问哪个域名（服务器用来选证书）
            SSL_set_tlsext_host_name(m_remote_ssl, m_tls_hostname.c_str()); // 设置域名验证——告诉 OpenSSL 检查证书里有没有这个域名（客户端安全验证）
            SSL_set1_host(m_remote_ssl, m_tls_hostname.c_str());
            if (SSL_connect(m_remote_ssl) <= 0) {
                std::cerr << "【Client】TLS 握手失败!" << std::endl;
                SSL_free(m_remote_ssl);
                m_remote_ssl = nullptr;
                close(m_remote_fd);
                return false;
            }
            std::cout << "【Client】TLS 握手成功, SNI=" << m_tls_hostname << std::endl;
        }
    }else {
    // UDP: 不 connect，保存服务器地址 + 显式 bind（避免 WSL NAT bug）
        m_server_addr = server_address;
        sockaddr_in local_addr;
        std::memset(&local_addr, 0, sizeof(local_addr));
        local_addr.sin_family = AF_INET;
        local_addr.sin_addr.s_addr = INADDR_ANY;
        local_addr.sin_port = 0;  // 内核自动分配端口
        if (bind(m_remote_fd, (sockaddr*)&local_addr, sizeof(local_addr)) < 0) {
            std::cerr << "【client】UDP bind 失败！" << std::endl;
            close(m_remote_fd);
            return false;
        }
    }
    std::cout<<"【client】成功连接到中继服务器! fd="<<m_remote_fd<<std::endl;

    return true;
}

// 新增：按需连接本地转发服务（-f 模式专用）
// 每次中继来数据时，如果本地服务没连上，就调这个函数连一次
bool CRFLClient::connect_to_local_forward(){
    int type_of_protocol = (m_protocol == 0) ? SOCK_STREAM : SOCK_DGRAM;
    m_local_fd = socket(AF_INET, type_of_protocol, 0);
    if(m_local_fd < 0){
        std::cerr<<"创建本地套接字失败!"<<std::endl;
        return false;
    }
    sockaddr_in local_address;
    std::memset(&local_address,0,sizeof(local_address));
    local_address.sin_family = AF_INET;
    local_address.sin_port = htons(m_forward_port);
    if(inet_pton(AF_INET, "127.0.0.1",&local_address.sin_addr) <= 0){
        std::cerr<<"转换本地IP失败！"<<std::endl;
        close(m_local_fd);
        m_local_fd = -1;
        return false;
    }
    if(connect(m_local_fd,(sockaddr*)&local_address,sizeof(local_address)) < 0){
        std::cerr<<"【Client】连接本地服务端口 "<<m_forward_port<<" 失败！"<<std::endl;
        close(m_local_fd);
        m_local_fd = -1;
        return false;
    }
    return true;
}

// ============================================================
// run_forward：持久中继 + 按需重连本地服务
// 新逻辑：连中继（持久）→ 等中继来数据时才连本地 → 本地断开不退出，
//         等下次中继来数据时自动重连 → 只有中继断了才退出
// ============================================================
bool CRFLClient::run_forward(){
    std::cout<<"当前运行于 -f 转发模式（持久中继 + 按需重连本地服务）"<<std::endl;

    // 1.右手先连中继服务器（持久连接，整个生命周期只连一次）
    if(!connect_to_server()){
        std::cerr<<"-f 端连接中继服务器失败！"<<std::endl;
        return false;
    }
    if(!do_handshake()){
        std::cerr<<"-f端握手失败！"<<std::endl;
         tcp_close(m_remote_fd, m_remote_ssl);
        return false;
    }  
    // UDP: 握手成功后 connect，锁定 NAT 映射
    if (m_protocol == 1) {
        if (connect(m_remote_fd, (sockaddr*)&m_server_addr, sizeof(m_server_addr)) < 0) {
            std::cerr << "【Client】UDP connect 后绑定失败！" << std::endl;
            tcp_close(m_remote_fd, m_remote_ssl);
            return false;
        }
        std::cout << "【Client】[UDP] 已锁定中继连接" << std::endl;
    }

    // 2.本地服务连接初始为空，等中继来数据时再按需连接
    m_local_fd = -1;
    char buffer[65536];

    // 3.主循环：中继连接一直活着，本地服务断开后自动重连
    while(true){
        fd_set read_fds;
        FD_ZERO(&read_fds);
        FD_SET(m_remote_fd, &read_fds);
        int max_fd = m_remote_fd;

        // 只有本地服务已连接时才监听它
        if(m_local_fd >= 0){
            FD_SET(m_local_fd, &read_fds);
            if(m_local_fd > max_fd) max_fd = m_local_fd;
        }

        struct timeval fwd_tv;
        fwd_tv.tv_sec = 20; fwd_tv.tv_usec = 0;
        int activity = select(max_fd+1, &read_fds, nullptr, nullptr,
                              (m_protocol == 1) ? &fwd_tv : nullptr);
        if(activity < 0){
            std::cerr << "select 报错了！" << std::endl;
            break;
        }
        if (activity == 0 && m_protocol == 1) {
            if (send(m_remote_fd, "KEEPALIVE\n", 10, 0) < 0) {
                std::cerr << "【Client】心跳发送失败(errno=" << errno << ")，继续..." << std::endl;
            }
            continue;
        }

        // 路线一：中继服务器来数据了
        if(FD_ISSET(m_remote_fd, &read_fds)){
            std::memset(buffer, 0, sizeof(buffer));
            int bytes =  tcp_read(m_remote_fd, m_remote_ssl, buffer, sizeof(buffer)-1);
            std::cout << "【Client-fwd】收到中继数据 " << bytes << " 字节" << std::endl;
            if(bytes <= 0){
                if(m_protocol == 0){
                    std::cerr<<"【Client】中继服务器挂断了！"<<std::endl;
                    break; // 中继断了，彻底退出
                }
                // UDP: 出错不退出，继续
                std::cerr << "【Client】[UDP] recv 异常(errno=" << errno << ")，休眠重试..." << std::endl;
                usleep(100000);  // 100ms
                continue;
            }
            // 本地还没连上？先连！
            if(m_local_fd < 0){
                if(!connect_to_local_forward()){
                    std::cerr<<"【Client】本地服务未就绪，丢弃本批数据，等下次重试。"<<std::endl;
                    continue;
                }
                std::cout<<"【Client】本地服务连接成功！fd="<<m_local_fd<<"，开始转发。"<<std::endl;
            }
            // 搬运：中继 → 本地
            if(send(m_local_fd, buffer, bytes, 0) < 0){
                std::cerr<<"【Client】中继→本地发送失败，关闭本地连接等待重连。"<<std::endl;
                close(m_local_fd);
                m_local_fd = -1;
            }
        }

        // 路线二：本地服务吐数据了
        if(m_local_fd >= 0 && FD_ISSET(m_local_fd, &read_fds)){
            std::memset(buffer, 0, sizeof(buffer));
            int bytes = recv(m_local_fd, buffer, sizeof(buffer)-1, 0);
            if(bytes <= 0){
                if(m_protocol == 0){
                    // TCP: 本地服务断开了（比如 HTTP/1.0 响应完就关连接）
                    // 不退出！等下一次中继来数据时自动重连
                    std::cerr<<"【Client】本地服务断开了，等待新会话自动重连..."<<std::endl;
                    close(m_local_fd);
                    m_local_fd = -1;
                    continue;
                }
                // UDP: 出错不退出
                continue;
            }
            // 搬运：本地 → 中继
            int ret = tcp_write(m_remote_fd, m_remote_ssl, buffer, bytes);
            if(ret < 0){
                std::cerr<<"【Client】本地→中继发送失败！中继可能断了。"<<std::endl;
                break;
            }
        }
    }

    // 清理
    if(m_local_fd >= 0) close(m_local_fd);
    tcp_close(m_remote_fd, m_remote_ssl);
    return true;
}

// ============================================================
// run_listen：持久中继 + 多次 accept
// 新逻辑：连中继（持久）→ welcome_fd 保持监听 → accept 一个用户 → 转发
//         → 用户断开后回到外层循环 accept 下一个 → 只有中继断了才退出
// ============================================================
bool CRFLClient::run_listen(){
    std::cout<<"当前运行于 -l 监听模式（持久中继 + 多次 accept）"<<std::endl;

    // 1_1.右手先连中继服务器（持久连接）
    if(!connect_to_server()){
        std::cerr<<"-l 端连接中继服务器失败！"<<std::endl;
        return false;
    }
    // 1_2. 握手 → 获取槽位号
    if (!do_handshake()) {
        std::cerr << "-l 端握手失败！" << std::endl;
         tcp_close(m_remote_fd, m_remote_ssl);
        return false;
    }
    // UDP: 握手成功后 connect，锁定 NAT 映射
    if (m_protocol == 1) {
        if (connect(m_remote_fd, (sockaddr*)&m_server_addr, sizeof(m_server_addr)) < 0) {
            std::cerr << "【Client】UDP connect 后绑定失败！" << std::endl;
             tcp_close(m_remote_fd, m_remote_ssl);
            return false;
        }
        std::cout << "【Client】[UDP] 已锁定中继连接" << std::endl;
    }
    // 1_3. 根据槽位选端口
    int selected_port = select_port(m_assigned_slot);
    std::cout << "【Client】槽位 " << m_assigned_slot<< " → 绑定本地端口 " << selected_port << std::endl;
    // 2.左手创建监听套接字（bind + listen，整个生命周期保持）
    int type_of_protocol = (m_protocol == 0) ? SOCK_STREAM : SOCK_DGRAM;
    int welcome_fd = socket(AF_INET, type_of_protocol, 0);
    if(welcome_fd < 0){
        std::cerr<<"创建本地监听套接字失败！"<<std::endl;
        tcp_close(m_remote_fd, m_remote_ssl);
        return false;
    }
    int opt = 1;
    setsockopt(welcome_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    sockaddr_in local_address;
    std::memset(&local_address, 0, sizeof(local_address));
    local_address.sin_family = AF_INET;
    local_address.sin_port = htons(selected_port);
    if(inet_pton(AF_INET,"0.0.0.0",&local_address.sin_addr) <= 0){
       std::cerr<<"转换本地IP失败！"<<std::endl;
       close(welcome_fd); tcp_close(m_remote_fd, m_remote_ssl);
       return false;
    }

    if(bind(welcome_fd,(sockaddr*)&local_address,sizeof(local_address)) < 0){
        std::cerr<<"绑定本地端口失败！"<<std::endl;
        close(welcome_fd); tcp_close(m_remote_fd, m_remote_ssl);
        return false;
    }

    if(m_protocol == 0){
        // TCP: listen，backlog 设为 5 支持多个排队
        if(listen(welcome_fd, 5) < 0){
            std::cerr<<"【Client】本地监听失败！"<<std::endl;
            close(welcome_fd);  tcp_close(m_remote_fd, m_remote_ssl);
            return false;
        }
        std::cout<<"【Client】[TCP]本地虚拟端口已拉起！请让朋友连接 127.0.0.1:"<<selected_port<<std::endl;
    }
    else{
        std::cout<<"【Client】[UDP]本地虚拟端口已拉起！"<<std::endl;
        m_local_fd = welcome_fd;
    }

    // 3.主循环
    char buffer[65536];
    sockaddr_in udp_user_addr;
    std::memset(&udp_user_addr,0,sizeof(udp_user_addr));
    socklen_t udp_user_len = sizeof(udp_user_addr);
    bool udp_user_exist = false;
    time_t udp_user_last = 0;  // 本地用户最后活跃时间

    if(m_protocol == 0){
        // ============ TCP 模式 ============
        bool relay_alive = true;
        std::vector<char> pending_data;
        while(relay_alive){
            // 等待：新用户连入 OR 中继有动静
            fd_set wait_fds;
            FD_ZERO(&wait_fds);
            FD_SET(welcome_fd, &wait_fds);
            FD_SET(m_remote_fd, &wait_fds);
            int max_fd = (welcome_fd > m_remote_fd) ? welcome_fd : m_remote_fd;

            int activity = select(max_fd+1, &wait_fds, nullptr, nullptr, nullptr);
            if(activity < 0){
                std::cerr<<"select 报错了！"<<std::endl;
                break;
            }

            // 中继有动静（可能是断开，也可能是无用户时来了数据）
            if(FD_ISSET(m_remote_fd, &wait_fds)){
                char drain[1024];
                std::memset(drain, 0, sizeof(drain));
                int n =  tcp_read(m_remote_fd, m_remote_ssl, drain, sizeof(drain)-1);
                if(n <= 0){
                    std::cerr<<"【Client】中继服务器挂断了！"<<std::endl;
                    relay_alive = false;
                    break;
                }
                // 有数据但还没用户连入
                pending_data.insert(pending_data.end(), drain, drain + n);
                std::cout << "【Client】收到中继数据但无本地用户，已缓存 " << n << " 字节。" << std::endl;
            }

            // 有新用户连入
            if(FD_ISSET(welcome_fd, &wait_fds)){
                m_local_fd = accept(welcome_fd, nullptr, nullptr);
                if(m_local_fd < 0){
                    std::cerr<<"【Client】accept 失败！"<<std::endl;
                    continue;
                }
                std::cout<<"【Client】新用户连入！fd="<<m_local_fd<<"，开始转发。"<<std::endl;
                // 先发送缓存的中继数据
                if(!pending_data.empty()){
                    send(m_local_fd, pending_data.data(), pending_data.size(), 0);
                    std::cout << "【Client】已转发缓存数据 " << pending_data.size() << " 字节。" << std::endl;
                    pending_data.clear();
                }
                // 内层循环：本次会话转发
                while(true){
                    fd_set fwd_fds;
                    FD_ZERO(&fwd_fds);
                    FD_SET(m_remote_fd, &fwd_fds);
                    FD_SET(m_local_fd, &fwd_fds);
                    int fwd_max = (m_local_fd > m_remote_fd) ? m_local_fd : m_remote_fd;

                    int fwd_act = select(fwd_max+1, &fwd_fds, nullptr, nullptr, nullptr);
                    if(fwd_act < 0){
                        std::cerr<<"select 报错了！"<<std::endl;
                        break;
                    }

                    // 中继 → 本地用户
                    if(FD_ISSET(m_remote_fd, &fwd_fds)){
                        std::memset(buffer, 0, sizeof(buffer));
                        int bytes = tcp_read(m_remote_fd, m_remote_ssl, buffer, sizeof(buffer)-1);
                        if(bytes <= 0){
                            std::cerr<<"【Client】中继服务器挂断了！"<<std::endl;
                            relay_alive = false;
                            break; // 退出内层循环
                        }
                        if(send(m_local_fd, buffer, bytes, 0) < 0){
                            std::cerr<<"【Client】中继→本地用户发送失败！"<<std::endl;
                            break;
                        }
                    }

                    // 本地用户 → 中继
                    if(FD_ISSET(m_local_fd, &fwd_fds)){
                        std::memset(buffer, 0, sizeof(buffer));
                        int bytes = recv(m_local_fd, buffer, sizeof(buffer)-1, 0);
                        if(bytes <= 0){
                            std::cerr<<"【Client】本地用户断开了，等待下一个用户..."<<std::endl;
                            break; // 用户走了，退出内层循环，回外层 accept 下一个
                        }
                        if(tcp_write(m_remote_fd, m_remote_ssl, buffer, bytes) < 0){
                            std::cerr<<"【Client】本地→中继发送失败！"<<std::endl;
                            relay_alive = false;
                            break;
                        }
                    }
                }

                // 本次会话结束，关闭用户连接
                close(m_local_fd);
                m_local_fd = -1;
                std::cout<<"【Client】等待下一个用户连入..."<<std::endl;
            }
        }
        close(welcome_fd);
    }
    else{
        // ============ UDP 模式 ============
        // UDP 无连接概念，本来就是持久的，只需保证不退出即可
        std::vector<std::vector<char>> pending_buffers;
        while(true){
            fd_set read_fds;
            FD_ZERO(&read_fds);
            FD_SET(m_remote_fd, &read_fds);
            FD_SET(m_local_fd, &read_fds);
            int max_fd = (m_local_fd > m_remote_fd) ? m_local_fd : m_remote_fd;

            struct timeval listen_tv;
            listen_tv.tv_sec = 20; listen_tv.tv_usec = 0;
            int activity = select(max_fd+1, &read_fds, nullptr, nullptr,
                                  (m_protocol == 1) ? &listen_tv : nullptr);
            if(activity < 0){
                std::cerr<<"select 报错了！"<<std::endl;
                break;
            }
            if (activity == 0 && m_protocol == 1) {
                if (send(m_remote_fd, "KEEPALIVE\n", 10, 0) < 0) {
                    std::cerr << "【Client】心跳发送失败(errno=" << errno << ")，继续..." << std::endl;
                }
                continue;
            }

            // 本地用户 60 秒无数据 → 回到 buffering 模式（防止往死地址发数据）
            if (udp_user_exist && time(NULL) - udp_user_last > 60) {
                std::cout << "【Client-listen】本地用户超时未活动，回到缓冲模式" << std::endl;
                udp_user_exist = false;
                std::memset(&udp_user_addr, 0, sizeof(udp_user_addr));
            }

            // 中继 → 本地
            if(FD_ISSET(m_remote_fd, &read_fds)){
                std::memset(buffer, 0, sizeof(buffer));
                int bytes = recv(m_remote_fd, buffer, sizeof(buffer)-1, 0);
                std::cout << "【Client-listen】收到中继数据 " << bytes << " 字节" << std::endl;
                if(bytes <= 0){
                    continue; // UDP 不退出
                }
                
                if(udp_user_exist){
                    // 先清缓存
                    for(auto& buf : pending_buffers){
                        sendto(m_local_fd, buf.data(), buf.size(), 0,(sockaddr*)&udp_user_addr, udp_user_len);
                    }
                    pending_buffers.clear();
                    // 再发当前数据
                    sendto(m_local_fd, buffer, bytes, 0,(sockaddr*)&udp_user_addr, udp_user_len);
                } else if(pending_buffers.size() < 64) {
                    pending_buffers.push_back(std::vector<char>(buffer, buffer+bytes));
                } else {
                    std::cerr << "【Client-listen】缓冲已满(64包)，丢弃数据" << std::endl;
                }
            }

            // 本地 → 中继
            if(FD_ISSET(m_local_fd, &read_fds)){
                std::memset(buffer, 0, sizeof(buffer));
                int bytes = recvfrom(m_local_fd, buffer, sizeof(buffer), 0, (sockaddr*)&udp_user_addr, &udp_user_len);
                if(bytes > 0){
                    std::cout << "【Client-listen】收到本地用户数据 " << bytes << " 字节，转发给中继" << std::endl;
                    udp_user_exist = true;
                    udp_user_last = time(NULL);
                    for(auto&buf:pending_buffers){
                        sendto(m_local_fd, buf.data(), buf.size(), 0, (sockaddr*)&udp_user_addr, udp_user_len);
                    }
                    pending_buffers.clear();
                    if(send(m_remote_fd, buffer, bytes, 0) < 0){
                        std::cerr<<"【Client】[UDP]本地→远端发送失败！"<<std::endl;
                    }
                }
            }
        }
        close(m_local_fd);
    }

    tcp_close(m_remote_fd, m_remote_ssl);
    return true;
}

bool CRFLClient::run_tun() {
    std::cout << "【Client】TUN 模式启动 (协议: " << (m_protocol == 0 ? "TCP" : "UDP") << ")" << std::endl;

    // 1. 连服务器 + 握手
    if (!connect_to_server()) return false;
    if (!do_handshake()) {
        tcp_close(m_remote_fd, m_remote_ssl);
        return false;
    }

    // UDP: 握手成功后 connect，锁定 NAT 映射（与 run_listen/run_forward 一致）
    if (m_protocol == 1) {
        if (connect(m_remote_fd, (sockaddr*)&m_server_addr, sizeof(m_server_addr)) < 0) {
            std::cerr << "【Client】UDP connect 绑定失败！" << std::endl;
            tcp_close(m_remote_fd, m_remote_ssl);
            return false;
        }
        std::cout << "【Client】[UDP] 已锁定中继连接" << std::endl;
    }

    // 2. 算本机 TUN IP
    uint32_t base_ip;
    int prefix_len;
    if (!TUNManager::parse_cidr(m_tun_cidr, base_ip, prefix_len)) {
        std::cerr << "【Client】CIDR 解析失败: " << m_tun_cidr << std::endl;
        tcp_close(m_remote_fd, m_remote_ssl);
        return false;
    }
    std::string my_ip   = TUNManager::slot_ip_str(base_ip, m_assigned_slot);
    std::string netmask = TUNManager::mask_from_prefix(prefix_len);

    // 3. 创建本机 TUN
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

    // 4. 主循环：TUN ↔ 中继双向转发 IP 包
    char buffer[65536];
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
            std::cerr << "【Client】select 出错" << std::endl;
            break;
        }
        if (nfds == 0 && m_protocol == 1) {
            if (send(m_remote_fd, "KEEPALIVE\n", 10, 0) < 0) {
                std::cerr << "【Client】心跳发送失败(errno=" << errno << ")，继续..." << std::endl;
            }
            continue;
        }

        // 中继 → TUN（按协议分发读写方式）
        if (FD_ISSET(m_remote_fd, &read_fds)) {
            std::memset(buffer, 0, sizeof(buffer));
            int n;
            if (m_protocol == 0) {
                n = tcp_read(m_remote_fd, m_remote_ssl, buffer, sizeof(buffer) - 1);
            } else {
                n = recv(m_remote_fd, buffer, sizeof(buffer) - 1, 0);
            }
            if (n <= 0) {
                if (m_protocol == 1) {
                    // UDP 不因单次 recv 失败退出（可能是网络抖动）
                    std::cerr << "【Client】[UDP] recv 异常(errno=" << errno << ")，继续..." << std::endl;
                    usleep(100000);
                    continue;
                }
                std::cerr << "【Client】中继断开" << std::endl;
                break;
            }
            m_tun_dev.write(buffer, n);
        }

        // TUN → 中继（按协议分发读写方式）
        if (m_tun_dev.valid() && FD_ISSET(m_tun_dev.fd(), &read_fds)) {
            std::memset(buffer, 0, sizeof(buffer));
            int n = m_tun_dev.read(buffer, sizeof(buffer) - 1);
            if (n <= 0) continue;
            int ret;
            if (m_protocol == 0) {
                ret = tcp_write(m_remote_fd, m_remote_ssl, buffer, n);
            } else {
                ret = send(m_remote_fd, buffer, n, 0);
            }
            if (ret < 0) {
                if (m_protocol == 1) {
                    std::cerr << "【Client】[UDP] send 失败(errno=" << errno << ")，继续..." << std::endl;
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

bool CRFLClient::run(){
    // TUN 模式优先：-l 传 CIDR 格式时走 TUN 通道
    if (m_tun_mode) {
        return run_tun();
    }
    if(m_forward_port != -1){
        return run_forward();
    }

    if(!m_listen_ports.empty()){
        return run_listen();
    }

    std::cerr<<"没有指定 -f/-l 模式！"<<std::endl;
    return false;
}

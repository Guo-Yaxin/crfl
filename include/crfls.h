#pragma once
#include <vector>
#include <netinet/in.h>
#include "password.h"
#include "tls_wrapper.h"
#include "tun_device.h"
#include "web_console.h"

struct TCPClient {
    int      fd;
    bool     is_listener;
    int      slot;
    SSL*     ssl;
    time_t   connected_time;   // 连接时间（Unix 时间戳，time(NULL) 获取）
    uint64_t rx_bytes;         // 从这个客户端收了多少字节
    uint64_t tx_bytes;         // 发给这个客户端多少字节
};
struct UDPClient{
    sockaddr_in addr;
    bool is_listener;
    int slot;
    time_t last_active;  // 最后活跃时间（心跳 + 超时淘汰）
};

class CRFLServer{
    int m_server_port;
    int m_max_listeners;
    int m_server_tcp_fd;
    int m_server_udp_fd;
    std::vector<TCPClient> m_tcp_clients;
    std::vector<UDPClient> m_udp_clients;
    Password m_password;
    TLSManager m_tls;
    TUNManager   m_tun;
    WebConsole   m_web;           // Web 控制台
    std::string  m_tun_cidr_str;  // TUN CIDR（给 build_snapshot 用）
    time_t       m_start_time;    // 服务器启动时间


public:
    CRFLServer(int port, int max_listeners, std::string password,
               std::string spec, std::string tun_cidr = "",
               int web_port = 0);
    bool start();
    ServerSnapshot build_snapshot() const;
    
};
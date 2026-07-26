#pragma once
#include <string>
#include <vector>
#include <netinet/in.h>
#include "tls_wrapper.h"
#include "tun_device.h"

class CRFLClient{
    std::string m_server_ip;
    int m_server_port;
    int m_forward_port;    
    sockaddr_in m_server_addr;   // UDP 模式用，存服务器地址
    std::vector<int> m_listen_ports;   // -l 端口列表 (解析后)
    int m_protocol;
    int m_target_index;               // -i 目标槽位索引, 默认 0
    int m_assigned_slot;              // 服务器分配的槽位号, -1=未分配
    int m_local_fd;
    int m_remote_fd;
    std::string m_password;
    bool m_tls_enabled;   // 是否启用 TLS (main 根据 -s 自动判断)
    std::string m_tls_hostname;  // SNI 域名 (即 -s 传入的域名)
    TLSManager m_tls;           // TLS 管理器
    SSL* m_remote_ssl;    // 远端 TLS 会话, nullptr=明文
    bool m_tun_mode;            // 是否 TUN 模式（-l 含 '/' 时触发）
    std::string m_tun_cidr;     // TUN CIDR 字符串，如 "10.0.0.0/24"
    TUNDevice m_tun_dev;        // 客户端的 TUN 设备（只有一个）
    
public:
    CRFLClient(std::string server_ip,int server_port,int forward ,std::vector<int> listen,int protocol = 0,int target_index = 0,std::string password = "", 
        bool enabled = false, std::string hostname = "", bool tun_mode = false, std::string tun_cidr = "");
    bool run();
private:
    bool run_forward();
    bool run_listen();
    bool connect_to_server();
    bool connect_to_local_forward(); 
    bool do_handshake();
    bool run_tun();
    int  select_port(int slot);

};

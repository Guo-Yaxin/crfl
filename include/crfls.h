#pragma once
#include <vector>
#include <netinet/in.h>
#include "password.h"
#include "tls_wrapper.h"
#include "tun_device.h"

struct TCPClient {
    int  fd;
    bool is_listener;   
    int  slot;         
    SSL* ssl; 
};
struct UDPClient{
    sockaddr_in addr;
    bool is_listener;
    int slot;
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
    TUNManager m_tun;


public:
    CRFLServer(int port, int max_listeners,std::string password, std::string spec, std::string tun_cidr = "");
    bool start();
    
};
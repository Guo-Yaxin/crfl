#include <iostream>
#include <unistd.h>
#include <cstring>
#include <sys/socket.h> //socket,bind
#include <netinet/in.h> //sockaddr,htons
#include <arpa/inet.h>  // inet_ntoa 转换标准IP字符串需要的头文件
#include "crfls.h"

CRFLServer::CRFLServer(int port, int max_listeners, std::string password,std::string cert_spec, std::string tun_cidr)
    :m_server_port(port),m_max_listeners(max_listeners),m_server_tcp_fd(-1),m_server_udp_fd(-1){
        m_password.set(password);
        if (!cert_spec.empty()) m_tls.init_server(cert_spec);
        if (!tun_cidr.empty())  m_tun.init(max_listeners, tun_cidr);
    }

bool CRFLServer::start(){
    std::cout<<"【Server】正在初始化中继服务器..."<<std::endl;

    // 1. 创建Socket（买手机）
    m_server_tcp_fd = socket(AF_INET,SOCK_STREAM,0);
    if(m_server_tcp_fd < 0){
        std::cerr<<"创建tcp中继服务器失败！"<<std::endl;
        return false;
    }
    m_server_udp_fd = socket(AF_INET,SOCK_DGRAM,0);
    if(m_server_udp_fd < 0){
        std::cerr<<"创建udp中继服务器失败！"<<std::endl;
        return false;
    }   

    // 允许端口重复使用，防止程序重启时报端口被占用
    int opt = 1;
    setsockopt(m_server_tcp_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    setsockopt(m_server_udp_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    //2.准备地址和端口信息
    sockaddr_in server_address;
    std::memset(&server_address,0,sizeof(server_address));
    server_address.sin_family = AF_INET;
    server_address.sin_port = htons(m_server_port);
    server_address.sin_addr.s_addr = INADDR_ANY;

    //3.bind绑定端口
    if(bind(m_server_tcp_fd,(sockaddr*)&server_address,sizeof(server_address)) < 0){
        std::cerr<<"绑定tcp端口失败！"<<std::endl;
        return false;
    }
    if(bind(m_server_udp_fd,(sockaddr*)&server_address,sizeof(server_address))< 0){
        std::cerr<<"绑定udp端口失败！"<<std::endl;
        return false;
    }

    //4.listen开始监听
    if(listen(m_server_tcp_fd, SOMAXCONN) < 0){
        std::cerr<<"监听失败！"<<std::endl;
        return false;
    }
    std::cout<<"中继服务器已启动，监听"<<m_server_port<<"端口"<<std::endl;
    
    //5.select多路复用
   

    char buffer[65536];

    while(true){
        // 创建一个篮子（fd_set 是系统自带的类型，代表文件描述符集合）
        fd_set read_fds;
        FD_ZERO(&read_fds);
        // 把总机 server_fd 放进篮子里（盯着有没有新客人来敲门）
        FD_SET(m_server_tcp_fd,&read_fds);
        FD_SET(m_server_udp_fd,&read_fds);

        int max_fd = (m_server_tcp_fd > m_server_udp_fd) ? m_server_tcp_fd : m_server_udp_fd;
        // 把所有已经连进来的老客人对讲机，通通也放进篮子里
        for(const TCPClient& client : m_tcp_clients){
            FD_SET(client.fd,&read_fds);
            if(client.fd > max_fd) max_fd = client.fd;
        }
        // TUN 虚拟网卡 fd 也加入 select 监视
        if (m_tun.enabled()) {
            m_tun.collect_fds(&read_fds, &max_fd);
        }

        // 召唤看门狗！程序会在这里卡住（阻塞），直到篮子里有任何一个传呼机响了
        // 第一个参数是最大编号+1，第二个参数是“读篮子”的指针
        int activity = select(max_fd+1,&read_fds,nullptr,nullptr,nullptr);
        if(activity < 0) {
            std::cout<<"select报错！"<<std::endl;
            break;
        }

        //TCP业务分流
        // ============ TCP: 新连接 → TLS握手 → 应用层握手 ============
        if(FD_ISSET(m_server_tcp_fd,&read_fds)){
            int new_client_fd = accept(m_server_tcp_fd,nullptr,nullptr);
            if (new_client_fd >= 0) {
                std::cout << "【Server】接纳了新客人，分发对讲机编号: " << new_client_fd << std::endl;
                 SSL* new_ssl = nullptr;
                if (m_tls.enabled()) {
                    // std::cout<<"www"<<std::endl;
                    new_ssl = SSL_new(m_tls.ctx());
                    SSL_set_fd(new_ssl, new_client_fd);
                    // std::cout<<"www"<<std::endl;
                    if (SSL_accept(new_ssl) <= 0) {
                        std::cerr << "【Server】TLS握手失败 fd=" << new_client_fd << std::endl;
                        SSL_free(new_ssl);
                        close(new_client_fd);
                        continue;
                    }
                }
                char hs_buf[256] = {0};
                int hs_len = tcp_read(new_client_fd,new_ssl,hs_buf,sizeof(hs_buf)-1);
                if(hs_len <= 0){
                    tcp_close(new_client_fd,new_ssl);
                    continue;
                }
                hs_buf[hs_len] = '\0';
                char *nl = strchr(hs_buf, '\n');
                if (!nl) {
                    const char* err = "ERROR:Bad handshake\n";
                    tcp_write(new_client_fd, new_ssl, err, strlen(err));
                    tcp_close(new_client_fd, new_ssl);
                    continue;
                }
                *nl = '\0';
                std::string msg(hs_buf);//将char*转为string
                if(m_password.exist()){
                    char *second = nl+1;
                    char* second_nl = strchr(second, '\n');
                    if (!second_nl) {
                        const char* err = "ERROR:Bad handshake\n";
                        tcp_write(new_client_fd, new_ssl, err, strlen(err));
                        tcp_close(new_client_fd, new_ssl);
                        continue;
                    }
                    *second_nl = '\0';
                    std::string password(second);
                    if(!m_password.check(password)){
                        const char* err = "ERROR:Bad password\n";
                        tcp_write(new_client_fd, new_ssl, err, strlen(err));
                        tcp_close(new_client_fd,new_ssl);
                        continue;
                    }

                }
                
                // ====== 监听端握手 ======
                if(msg.find("ROLE:LISTEN") == 0){
                    std::vector<bool> used(m_max_listeners, false);
                    for(const TCPClient& client : m_tcp_clients){
                        if(client.is_listener && client.slot < m_max_listeners) used[client.slot] = true;
                    }
                    int slot = -1;
                    for(int i = 0;i < m_max_listeners;i++){
                        if(!used[i]){slot = i;break;}
                    }
                    if(slot >= 0){
                        std::string resp = "SLOT:"+std::to_string(slot)+'\n';
                        tcp_write(new_client_fd, new_ssl, resp.c_str(), resp.size());
                        m_tcp_clients.push_back({new_client_fd, true, slot, new_ssl});
                        std::cout << "【Server】新监听客户端 fd=" << new_client_fd<< ", 分配 slot=" << slot << std::endl;
                    }
                    else{
                        const char* err = "ERROR:No free slots\n";
                        tcp_write(new_client_fd, new_ssl, err, strlen(err));
                        tcp_close(new_client_fd, new_ssl);
                    }  
                }
                // ====== 转发端握手 ======
                else if(msg.find("ROLE:FORWARD:") == 0){
                    int slot = std::atoi(msg.c_str()+13);
                    if(0 <= slot && slot < m_max_listeners){
                        const char*ok="OK\n";
                        tcp_write(new_client_fd, new_ssl, ok, strlen(ok));
                        m_tcp_clients.push_back({new_client_fd, false, slot, new_ssl});
                        std::cout << "【Server】新转发客户端 fd=" << new_client_fd<< ", 目标 slot=" << slot << std::endl;
                    }
                    else{
                        const char* err = "ERROR:Invalid slot\n";
                        tcp_write(new_client_fd, new_ssl, err, strlen(err));
                        tcp_close(new_client_fd, new_ssl);
                    }

                }
                else{
                    const char* err = "ERROR:Bad handshake\n";
                    tcp_write(new_client_fd, new_ssl, err, strlen(err));
                    tcp_close(new_client_fd, new_ssl);
                }


                
            }
        }

        // ============ TCP: 已有客户端数据转发 ============
        for(size_t i = 0; i < m_tcp_clients.size(); i++){
            TCPClient& sender = m_tcp_clients[i];
            if(FD_ISSET(sender.fd,&read_fds)){
                std::memset(buffer,0,sizeof(buffer));
                int bytes_recieved = tcp_read(sender.fd, sender.ssl, buffer,sizeof(buffer)-1);

                if(bytes_recieved <= 0){
                    // 如果收到 0 或小于 0，说明这个客人挂断电话（或者网络断了）
                    std::cout << "【Server】客户端" << sender.fd << " 挂断了(slot =" <<sender.slot<<")"<< std::endl;
                    tcp_close(sender.fd, sender.ssl);
                    m_tcp_clients.erase(m_tcp_clients.begin()+i);
                    --i;
                    continue;
                }
                
                if (sender.is_listener) {
                    // 监听端发来的数据 → 广播给所有转发端
                    for (const TCPClient& client:m_tcp_clients) {
                        if (!client.is_listener && client.slot == sender.slot)
                            tcp_write(client.fd, client.ssl, buffer, bytes_recieved);
                    }
                    // 同时写入 TUN（服务端本地进程可通过 TUN 观察/响应流量）
                    if (m_tun.enabled()) {
                        TUNDevice* tun = m_tun.device(sender.slot);
                        if (tun && tun->valid())
                            tun->write(buffer, bytes_recieved);
                    }
                }
                else {
                    // 转发端发来的数据 → 只发给监听端
                    for(const TCPClient& client:m_tcp_clients){
                        if(client.is_listener && client.slot == sender.slot){
                            tcp_write(client.fd, client.ssl, buffer, bytes_recieved);
                        }
                    }  
                    // ← 这里不需要 TUN 写入（tun 没有 -f 端）
                }
                
            }
        }
         // ============ TUN 设备 → TCP 客户端：内核路由后的 IP 包转发给客户端 ============
        // 原理：客户端 A 发来的 IP 包被写入 crfl[A]，内核路由到 crfl[B]
        //       然后从 crfl[B] 读出，发给客户端 B
        if (m_tun.enabled()) {
            for (int slot = 0; slot < m_tun.slot_count(); slot++) {
                TUNDevice* tun = m_tun.device(slot);
                if (!tun || !tun->valid()) continue;
                if (!FD_ISSET(tun->fd(), &read_fds)) continue;

                std::memset(buffer, 0, sizeof(buffer));
                int n = tun->read(buffer, sizeof(buffer) - 1);
                if (n <= 0) continue;

                // 找到 slot 对应的监听客户端，把 IP 包发给它
                for (const TCPClient& client : m_tcp_clients) {
                    if (client.is_listener && client.slot == slot) {
                        tcp_write(client.fd, client.ssl, buffer, n);
                    }
                }
            }
        }

        //UDP业务分流
        if(FD_ISSET(m_server_udp_fd,&read_fds)){
            sockaddr_in from_addr;
            socklen_t from_len = sizeof(from_addr);
            std::memset(&from_addr,0,sizeof(from_addr));
            std::memset(buffer,0,sizeof(buffer));
            int bytes_recieved = recvfrom(m_server_udp_fd,buffer,sizeof(buffer),0,(sockaddr*)&from_addr,&from_len);
            if(bytes_recieved <= 0) continue;
            UDPClient* sender = nullptr;
            bool new_client = true;           
            for(UDPClient& client : m_udp_clients){
                if(client.addr.sin_addr.s_addr == from_addr.sin_addr.s_addr && client.addr.sin_port == from_addr.sin_port){
                    new_client = false;
                    sender = &client;
                    break;
                }
            }
            
            if(new_client){
                char ip_str[INET_ADDRSTRLEN];
                inet_ntop(AF_INET, &from_addr.sin_addr, ip_str, sizeof(ip_str));
                std::cout << "【Server】新增udp客户端地址 " << ip_str << ":"<<ntohs(from_addr.sin_port)<< std::endl;
                char *nl = strchr(buffer, '\n');
                if (!nl) {
                    const char* err = "ERROR:Bad handshake\n";
                    sendto(m_server_udp_fd, err, strlen(err), 0, (sockaddr*)&from_addr, sizeof(from_addr));
                    continue;
                }
                *nl = '\0';
                std::string msg(buffer);//将char*转为string
                if(m_password.exist()){
                    char *second = nl+1;
                    char* second_nl = strchr(second, '\n');
                    if (!second_nl) {
                        const char* err = "ERROR:Bad handshake\n";
                        sendto(m_server_udp_fd, err, strlen(err), 0, (sockaddr*)&from_addr,sizeof(from_addr));
                        
                        continue;
                    }
                    *second_nl = '\0';
                    std::string password(second);
                    if(!m_password.check(password)){
                        const char* err = "ERROR:Bad password\n";
                        sendto(m_server_udp_fd, err, strlen(err), 0, (sockaddr*)&from_addr, sizeof(from_addr));
                        continue;
                    }

                }
                
  
                // ====== 监听端握手 ======
                if(msg.find("ROLE:LISTEN") == 0){
                    // 踢掉同 IP 的旧监听端僵尸（UDP 无连接，服务器不知道客户端已退出）
                    for (size_t i = 0; i < m_udp_clients.size(); ) {
                        if (m_udp_clients[i].is_listener &&
                            m_udp_clients[i].addr.sin_addr.s_addr == from_addr.sin_addr.s_addr) {
                            std::cout << "【Server】移除旧监听客户端 slot=" << m_udp_clients[i].slot << std::endl;
                            m_udp_clients.erase(m_udp_clients.begin() + i);
                        } else {
                            ++i;
                        }
                    }
                    std::vector<bool> used(m_max_listeners, false);
                    for(const UDPClient& client : m_udp_clients){
                        if(client.is_listener && client.slot < m_max_listeners) used[client.slot] = true;
                    }
                    int slot = -1;
                    for(int i = 0;i < m_max_listeners;i++){
                        if(!used[i]){slot = i;break;}
                    }
                    if(slot >= 0){
                        std::string resp = "SLOT:"+std::to_string(slot)+'\n';
                        sendto(m_server_udp_fd, resp.c_str(), resp.size(), 0, (sockaddr*)&from_addr, sizeof(from_addr));
                        m_udp_clients.push_back({from_addr, true, slot});
                        std::cout << "【Server】新监听客户端 slot=" << slot << std::endl;
                    }
                    else{
                        const char* err = "ERROR:No free slots\n";
                        sendto(m_server_udp_fd, err, strlen(err), 0, (sockaddr*)&from_addr, sizeof(from_addr));
                        
                    }  
                }
                // ====== 转发端握手 ======
                else if(msg.find("ROLE:FORWARD:") == 0){
                    int slot = std::atoi(msg.c_str()+13);
                    // 踢掉同 IP + 同 slot 的旧转发端僵尸
                    for (size_t i = 0; i < m_udp_clients.size(); ) {
                        if (!m_udp_clients[i].is_listener &&
                            m_udp_clients[i].addr.sin_addr.s_addr == from_addr.sin_addr.s_addr &&
                            m_udp_clients[i].slot == slot) {
                            std::cout << "【Server】移除旧转发客户端 slot=" << slot << std::endl;
                            m_udp_clients.erase(m_udp_clients.begin() + i);
                        } else {
                            ++i;
                        }
                    }
                    if(0 <= slot && slot < m_max_listeners){
                        const char*ok="OK\n";
                        sendto(m_server_udp_fd, ok, strlen(ok), 0, (sockaddr*)&from_addr, sizeof(from_addr));
                        m_udp_clients.push_back({from_addr, false, slot});
                        std::cout << "【Server】新转发客户端slot=" << slot << std::endl;
                    }
                    else{
                        const char* err = "ERROR:Invalid slot\n";
                        sendto(m_server_udp_fd, err, strlen(err), 0, (sockaddr*)&from_addr, sizeof(from_addr));
                        
                    }

                }
                else{
                    const char* err = "ERROR:Bad handshake\n";
                    sendto(m_server_udp_fd, err, strlen(err), 0, (sockaddr*)&from_addr, sizeof(from_addr));
                    
                }
                continue;//握手包不转发
            }

            //已知客户端
            std::cout << "【Server】收到已知客户端数据, sender slot=" << sender->slot
                      << " is_listener=" << sender->is_listener
                      << " bytes=" << bytes_recieved << std::endl;
            if (sender -> is_listener) {
                // 监听端发来的数据 → 广播给转发端
                for (const UDPClient& client:m_udp_clients) {
                    if (!client.is_listener && client.slot == sender -> slot) {
                        sendto(m_server_udp_fd, buffer, bytes_recieved, 0,(sockaddr*)&client.addr,sizeof(client.addr));
                        std::cout << "【Server】→ 转发给 forwarder slot=" << client.slot << std::endl;
                    }
                }
            }
            else {
                // 转发端发来的数据 → 发给监听端
                for(const UDPClient& client:m_udp_clients){
                    if(client.is_listener && client.slot == sender -> slot){
                        sendto(m_server_udp_fd, buffer, bytes_recieved, 0,(sockaddr*)&client.addr,sizeof(client.addr));
                        std::cout << "【Server】→ 转发给 listener slot=" << client.slot << std::endl;
                    }
                }
            }

        }

    }

    close(m_server_tcp_fd);
    close(m_server_udp_fd);

    return true;
}
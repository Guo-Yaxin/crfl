#include <iostream>
#include <string>
#include <cstdlib>
#include <vector>
#include <arpa/inet.h>    //新增: inet_pton 判断 IP vs 域名
#include "crflc.h"

std::vector<int> port_spec(std::string listen_spec){
    int temp = 0;
    std::vector<int> ports;
    int i=0;
    while(listen_spec[i]!='\0'){
        while(listen_spec[i]!='\0'&&listen_spec[i]!=','){
            temp = temp*10 + listen_spec[i]-'0';
            i++;
        }
        ports.push_back(temp);
        temp = 0;
        if(listen_spec[i] == ',') i++;
    }
    return ports;
}

int main(int argc,char* argv[]){
    std::string server_ip = "127.0.0.1";
    int server_port = 3862;
    int forward = -1;
    std::string listen_spec;
    std::vector<int> listen_ports;
    int tcp_udp = 0;
    int target_index = 0;
    std::string password = "";
    bool tun_mode = false;
    std::string tun_cidr;

    for(int i=1;i<argc;i++){
        std::string arg = argv[i];
        if(arg == "-s"){
            if(i+1 < argc){ server_ip = argv[i+1];i++;}
        }
        else if(arg == "-p"){
            if(i+1 < argc){ server_port = std::atoi(argv[i+1]); i++; }
        }
        else if(arg == "-f"){
            if(i+1 < argc){ forward = std::atoi(argv[i+1]); i++; }
        }
        else if(arg == "-l"){
            if(i+1 < argc){ 
                listen_spec = argv[i+1]; 
                // CIDR 检测：含 '/' → TUN 模式
                if (listen_spec.find('/') != std::string::npos) {
                    tun_mode = true;
                    tun_cidr = listen_spec;
                }
                i++; 
            }
        }
        else if(arg == "-t"){ tcp_udp = 0; }
        else if(arg == "-u"){ tcp_udp = 1; }
        else if(arg == "-i"){
            if(i+1 < argc){ target_index = std::atoi(argv[i+1]); i++; }
        }
        else if(arg == "-e"){
            if(i+1 < argc){ password = argv[i+1]; i++; }
        }
    }

    if(!listen_spec.empty()&& !tun_mode)//端口解析只在非 TUN 模式下执行（TUN 模式的 listen_spec 是 CIDR 不是端口号）
    { 
        listen_ports = port_spec(listen_spec);
    }

    // ============================================================
    // TLS 自动检测 
    // inet_pton(AF_INET, "1.2.3.4", &addr) == 1
    // inet_pton(AF_INET, "example.com", &addr) != 1 → 域名 → 启用 TLS
    // ============================================================
    bool tls_enabled = false;
    std::string tls_hostname = "";
    {
        struct in_addr dummy;
         if (inet_pton(AF_INET, server_ip.c_str(), &dummy) == 1) {
            tls_enabled = false;   // IP 地址 → 明文
        } else {
            tls_enabled  = true;   // 域名 → 自动启用 TLS
            tls_hostname = server_ip;
            std::cout << "【Client】检测到域名 " << server_ip
                      << ", 自动启用 TLS" << std::endl;
        }
    }

    std::cout << "【crflc 客户端】外壳启动成功！"<<std::endl;
    std::cout<<"目标服务器地址"<<server_ip<<":"<<server_port<<std::endl;

    if (forward != -1 &&  (!listen_ports.empty() || tun_mode)) {
        std::cerr << "错误：不能同时指定 -f 和 -l 模式！" << std::endl;
        return 1;
    }
    if(forward != -1){
        std::cout<<"运行状态：转发状态，喂数据给本地端口"<<forward<<std::endl;
    }
    else if(tun_mode){
        std::cout<<"运行状态：TUN 模式，虚拟网段 "<< tun_cidr << std::endl;
    }
    else if(!listen_ports.empty()){
        std::cout<<"运行状态：监听状态，在本地拉起端口";
        for(int x:listen_ports)std ::cout<<','<<x;
        std::cout<<std::endl;
    }
    else{
        std::cout<<"警告：没有指定 -f/-l !"<<std::endl;
    }

    // 传入 tls_enabled, tls_hostname
    CRFLClient client(server_ip,server_port,forward,listen_ports,
                      tcp_udp,target_index,password,
                      tls_enabled, tls_hostname,
                      tun_mode, tun_cidr);

    if(!client.run()){
        std::cerr<<"客户端启动失败！"<<std::endl;
        return 1;
    }
    return 0;
}

#include <iostream>
#include <string>    // 方便把 C 语言字符串转成标准 C++ string 比较
#include <cstdlib>   // std::atoi 的头文件（把字符串 "8888" 变成数字 8888）
#include "crfls.h"

int main(int argc, char* argv[]) {
    // 1. 先定好箱子（变量），装默认的值
    int port = 3862;       // 默认端口
    int max_listeners = 1; //-n 参数，默认只允许 1 个监听客户端
    std::string password = "";
    std::string cert_spec = "";
    std::string tun_cidr = "";
    int web_port = 0;             // Web 控制台端口（0 = 不启用）

    // 2. 从第 1 个单词开始（跳过程序名自己 argv[0]），挨个看用户输入了什么
    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i]; // 把当前的单词变成 C++ 字符串

        if (arg == "-p") {
            if (i + 1 < argc) {
                port = std::atoi(argv[i + 1]); // 搬出数字，装进 port 箱子里
                i++; // 数字已经看过了，跳过下一个单词
            }
        } 
        else if(arg == "-e"){
            if(i+1 < argc){
                password = argv[i+1];
                i++;
            }
        }
        else if (arg == "-n") {
            // 如果这个单词是 "-n"，说明下一个单词一定是【客户端数量】
            if (i + 1 < argc) {
                max_listeners = std::atoi(argv[i + 1]); // 装进 max_clients 箱子里
                i++; // 跳过下一个单词
            }
        }
        else if(arg == "-s"){
            if (i + 1 < argc) {
                cert_spec = argv[i + 1]; // 装进 max_clients 箱子里
                i++; // 跳过下一个单词
            }
        }
        else if (arg == "-t") {
            if (i + 1 < argc) {
                tun_cidr = argv[i + 1];
                i++;
            }
        }
        else if (arg == "--web") {
            if (i + 1 < argc) {
                web_port = std::atoi(argv[i + 1]);
                i++;
            }
        }
    }

    // 3. 大功告成，打印出来看看
    std::cout << "=========================================" << std::endl;
    std::cout << "【crfls 中继服务器】外壳启动成功！" << std::endl;
    std::cout << "正在监听端口: " << port << std::endl;
    std::cout << "最大允许监听客户端数: " << max_listeners<< std::endl;
    if (!cert_spec.empty()) std::cout << "TLS 证书: " << cert_spec << std::endl;
    if (!tun_cidr.empty())  std::cout << "TUN 模式: " << tun_cidr << std::endl;
    std::cout << "=========================================" << std::endl;

    //4.实例化服务器类
    CRFLServer server(port, max_listeners, password, cert_spec, tun_cidr, web_port);

    if(!server.start()){
        std::cerr<<"服务器启动失败！"<<std::endl;
        return 1;
    }

    return 0;
}
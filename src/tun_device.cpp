// ============================================================
// tun_device.cpp — TUN 虚拟网卡模块实现
//
// 需要用到的 Linux 系统调用一览：
//
//   open()      — 打开文件/设备
//   close()     — 关闭文件描述符
//   read()      — 从文件描述符读数据
//   write()     — 向文件描述符写数据
//   ioctl()     — 对设备发送控制命令（I/O Control）， ioctl 是 Linux 的"瑞士军刀"——所有无法归类为 read/write 的设备操作都通过它完成
//   socket()    — 创建套接字
//   inet_pton() — 点分十进制 IP 字符串 → 二进制（网络字节序）
//                 "10.0.0.1" → 0x0A000001
//   inet_ntop() — 二进制（网络字节序）→ 点分十进制 IP 字符串
//                 0x0A000001 → "10.0.0.1"
//   htonl()     — 主机字节序 → 网络字节序（32位）
//   ntohl()     — 网络字节序 → 主机字节序（32位）
//   perror()    — 打印 errno 对应的错误描述
//
// 用到的关键结构体和宏：
//
//   struct ifreq  — "Interface Request"，Linux 网络设备操作的核心结构体
//     包含：ifr_name（设备名）、ifr_flags（设备标志）、
//           ifr_addr（IP 地址，实际是 sockaddr_in）
//
//   struct sockaddr_in — "Socket Address (Internet)"
//     包含：sin_family（地址族=AF_INET）、sin_port（端口）、
//           sin_addr（IP 地址，struct in_addr）
//
//   struct in_addr — 一个 32 位 IP 地址
//     包含：s_addr（uint32_t，网络字节序）
// ============================================================

#include "tun_device.h"

// ---- 标准库 ----
#include <iostream>      // std::cout, std::cerr, std::endl
#include <cstring>       // std::memset, std::strncpy
#include <cstdlib>       // std::atoi

// ---- POSIX 系统调用 ----
#include <unistd.h>      // read(), write(), close()
#include <fcntl.h>       // open() 的标志：O_RDWR

// ---- 网络相关系统头 ----
#include <sys/ioctl.h>   // ioctl() 函数声明
#include <sys/socket.h>  // socket(), AF_INET, SOCK_DGRAM
#include <net/if.h>      // struct ifreq, IFNAMSIZ, IFF_UP, IFF_RUNNING,
                         // SIOCSIFADDR, SIOCSIFNETMASK,
                         // SIOCGIFFLAGS, SIOCSIFFLAGS
#include <linux/if_tun.h>// IFF_TUN, IFF_NO_PI, TUNSETIFF


// ═══════════════════════════════════════════════════════════
// TUNDevice 实现
// ═══════════════════════════════════════════════════════════

TUNDevice::TUNDevice()
    : m_fd(-1)           // -1 = "还没创建"
{
}

TUNDevice::~TUNDevice()
{
    // 析构函数：如果 fd 还开着（用户忘了 close()），自动关闭
    // 防止文件描述符泄漏
    if (m_fd >= 0) {
        std::cerr << "【TUN】" << m_name
                  << " 析构时未关闭，自动 close" << std::endl;
        close();
    }
}


bool TUNDevice::create(const std::string& name)
{
    // =====================================================
    // 步骤 1：打开克隆设备 /dev/net/tun
    // =====================================================
    // /dev/net/tun 是什么？
    //   它是 Linux TUN/TAP 驱动的"克隆入口"（clone device）。
    //   每次 open("/dev/net/tun", O_RDWR) 都会创建一个全新的
    //   虚拟网卡，返回的 fd 是这张网卡的"操纵杆"。
    //   可以多次 open，每次得到不同的网卡。
    m_fd = ::open("/dev/net/tun", O_RDWR);// O_RDWR = Open for both Reading and WRiting
    //     ↑ :: 前缀 = 调用全局 C 库的 open()，不是 std::open()

    if (m_fd < 0) {
        std::cerr << "【TUN】打开 /dev/net/tun 失败！可能原因：" << std::endl;
        std::cerr << "  1. 不是 Linux（/dev/net/tun 不存在）" << std::endl;
        std::cerr << "  2. 没 root 权限（需要 sudo）" << std::endl;
        std::cerr << "  3. tun 内核模块未加载（sudo modprobe tun）" << std::endl;
        perror("  open(/dev/net/tun)");
        return false;
    }

    // =====================================================
    // 步骤 2：ioctl 创建具体的 TUN 设备
    struct ifreq ifr;// struct ifreq = Interface Request，不同 ioctl 命令填入不同字段，实现不同操作。
    std::memset(&ifr, 0, sizeof(ifr));
    // ↑ 必须 memset 为 0！未初始化的垃圾数据可能导致 ioctl 行为异常

    // ifr_flags：设备类型和属性
    //   IFF_TUN   = TUN 设备（Layer-3，处理 IP 包）
    //   IFF_NO_PI = 不要在数据前附加 Packet Information（4 字节）
    ifr.ifr_flags = IFF_TUN | IFF_NO_PI; // TUNSETIFF = TUN SET InterFace Flags

    // ifr_name：设备名
    //   IFNAMSIZ = 16（Linux 网卡名最大 15 字符 + 结尾 \0）
    if (!name.empty()) {
        std::strncpy(ifr.ifr_name, name.c_str(), IFNAMSIZ - 1);
        ifr.ifr_name[IFNAMSIZ - 1] = '\0';  // 确保 null-terminated
    }
    // 如果 name 为空：ifr_name 全零 → 内核自动起名（如 tun0, tun1）

    if (ioctl(m_fd, TUNSETIFF, &ifr) < 0) {
        //    ↑ fd：/dev/net/tun 的操纵杆
        //    ↑ TUNSETIFF：命令码 = "TUN SET InterFace"
        //    ↑ &ifr：[输入]要创建的名字和属性 [输出]内核实际分配的名字
        std::cerr << "【TUN】ioctl(TUNSETIFF) 失败！" << std::endl;
        perror("  TUNSETIFF");
        ::close(m_fd);
        m_fd = -1;
        return false;
    }

    // ioctl 成功后，ifr.ifr_name 里是内核实际分配的设备名
    m_name = ifr.ifr_name;
    std::cout << "【TUN】" << m_name << " 创建成功, fd=" << m_fd << std::endl;
    return true;
}


bool TUNDevice::configure(const std::string& ip, const std::string& netmask)
{
    // =====================================================
    // 概述：给已创建的 TUN 网卡配 IP + 掩码 + 启用
    //
    // 为什么不能用 TUN 自己的 fd 来做这些？
    //   TUN fd 绑定的是 TUN 驱动（/dev/net/tun）。
    //   它只认 TUNSETIFF 这种 TUN 专属命令。
    //   SIOCSIFADDR/SIOCSIFNETMASK/SIOCSIFFLAGS 是通用网络设备
    //   管理命令，需要在普通的 AF_INET socket 上执行。
    //   内核通过 ifr_name 来识别你要操作的是哪张网卡，
    //   不关心你从哪个 socket 调用的。
    //   这是 Linux 的历史设计——所有网络设备的管理面统一走 socket ioctl。
    // =====================================================

    if (m_fd < 0) {
        std::cerr << "【TUN】configure 失败：设备尚未创建" << std::endl;
        return false;
    }

    // ---- 创建"管理通道" socket ----
    // 这个 socket 不会收发任何数据，只用来执行 ioctl 配置命令
    int sock = ::socket(AF_INET, SOCK_DGRAM, 0);//sock 的作用：纯粹是"通信管道"，AF_INET = 打给网络部门（不是文件部门、不是进程部门）
    if (sock < 0) {
        perror("【TUN】socket");
        return false;
    }

    struct ifreq ifr;
    bool ok = true;

    // ==== 配置 1/4：设置 IP 地址 ====
    // SIOCSIFADDR = Socket IO Control Set InterFace ADDRess
    // 把 IP 地址写入 crfl0 的内核数据结构

    std::memset(&ifr, 0, sizeof(ifr));
    std::strncpy(ifr.ifr_name, m_name.c_str(), IFNAMSIZ - 1);

    struct sockaddr_in* addr = (struct sockaddr_in*)&ifr.ifr_addr;
    addr->sin_family = AF_INET;

    //   ip.c_str() → 输入："10.0.0.1"
    //   &addr->sin_addr → 输出：0x0A000001（网络字节序）
    if (inet_pton(AF_INET, ip.c_str(), &addr->sin_addr) != 1) {
        std::cerr << "【TUN】无效的 IP: " << ip << std::endl;
        ok = false;
        goto done;  // goto 统一跳到清理代码，避免漏 close(sock)
    }

    if (ioctl(sock, SIOCSIFADDR, &ifr) < 0) {
        perror("  SIOCSIFADDR");
        ok = false;
        goto done;
    }

    // ==== 配置 2/4：设置子网掩码 ====
    // SIOCSIFNETMASK = Set InterFace NETMASK
    // 重新用同一个 ifr，只改 ifr_addr 部分
    // ifr_name 不变（还是 m_name，"crfl0"）

    std::memset(&ifr.ifr_addr, 0, sizeof(ifr.ifr_addr));
    // ↑ 先清掉 addr 字段（但 ifr_name 还保留着）
    addr->sin_family = AF_INET;
    if (inet_pton(AF_INET, netmask.c_str(), &addr->sin_addr) != 1) {
        std::cerr << "【TUN】无效的掩码: " << netmask << std::endl;
        ok = false;
        goto done;
    }

    if (ioctl(sock, SIOCSIFNETMASK, &ifr) < 0) {
        perror("  SIOCSIFNETMASK");
        ok = false;
        goto done;
    }

    // ==== 配置 3/4：获取当前 flags ====
    // SIOCGIFFLAGS = Get InterFace FLAGS
    // ★ 这是读操作！注意命令名中的 "G" = Get
    //   调用前 ifr.ifr_flags 可以是任意值（甚至是 0）
    //   调用后 ifr.ifr_flags 被内核填入 crfl0 当前的实际标志
    //
    // 为什么必须"先读-后改-再写"？
    //   因为直接覆盖 ifr_flags 可能清除内核设置的其他标志
    //   （如 IFF_BROADCAST、IFF_MULTICAST 等）
    //   正确做法：读当前值 → 在原有基础上加 IFF_UP|IFF_RUNNING → 写回

    if (ioctl(sock, SIOCGIFFLAGS, &ifr) < 0) {
        perror("  SIOCGIFFLAGS");
        ok = false;
        goto done;
    }

    // ==== 配置 4/4：写回修改后的 flags ====
    // SIOCSIFFLAGS = Set InterFace FLAGS
    // ★ 这是写操作！注意命令名中的 "S" = Set
    //
    // IFF_UP      = 接口已启用（相当于 ip link set crfl0 up）
    //               UP 状态是网卡能收发数据的前提
    // IFF_RUNNING = 接口正在运行（驱动已加载且正在工作）
    //               RUNNING 让内核和其他程序知道这个接口是活跃的
    //
    // |= 运算：在原有 flags 上"叠加"这两个标志，不改变其他标志

    ifr.ifr_flags |= (IFF_UP | IFF_RUNNING);

    if (ioctl(sock, SIOCSIFFLAGS, &ifr) < 0) {
        perror("  SIOCSIFFLAGS");
        ok = false;
        goto done;
    }

    std::cout << "【TUN】" << m_name << " → "
              << ip << "/" << netmask << std::endl;

done:
    ::close(sock);   // 管理 socket 用完了
    return ok;
}

// ============================================================
// up_only — 仅启用 TUN 设备，不配 IP（服务端专用）
//
// 和 configure() 的区别：
//   configure()：配 IP + 掩码 + UP  ← 客户端用（让本机程序通过 TUN 通信）
//   up_only()：  只 UP，不配 IP    ← 服务端用（纯转发管道，内核不拦截）
//
// 为什么分开？
//   服务端如果给 crfl0 配了 10.0.0.1，内核会认为 10.0.0.1 是本机地址。
//   当 A（slot=0）发给 B（slot=1）的包到达时：写入 crfl0 → 内核看到 dst=10.0.0.2
//   → "哦，crfl1 上有 10.0.0.2，这是本机 IP" → 内核自己处理了 → 不会转发给 B。
//
//   不配 IP + 加 /32 路由：内核看到 dst=10.0.0.2 → "这不是我的 IP"
//   → "但路由表说 10.0.0.2/32 走 crfl1" → 转发 → B 收到了 ✅
// ============================================================
bool TUNDevice::up_only()
{
    if (m_fd < 0) {
        std::cerr << "【TUN】up_only 失败：设备尚未创建" << std::endl;
        return false;
    }

    // ---- 创建管理通道 ----
    // 和 configure() 一样，配置操作必须在 AF_INET socket 上完成
    int sock = ::socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0) {
        perror("  socket");
        return false;
    }

    struct ifreq ifr;
    std::memset(&ifr, 0, sizeof(ifr));
    std::strncpy(ifr.ifr_name, m_name.c_str(), IFNAMSIZ - 1);

    // ---- 步骤 1：GET 当前 flags ----
    // 内核把 crflN 当前的 flags 填入 ifr.ifr_flags
    if (ioctl(sock, SIOCGIFFLAGS, &ifr) < 0) {
        perror("  SIOCGIFFLAGS");
        ::close(sock);
        return false;
    }

    // ---- 步骤 2：叠加 UP + RUNNING，写回 ----
    // IFF_UP      = 启用网卡（ip link set xxx up）
    // IFF_RUNNING = 网卡正在运行
    ifr.ifr_flags |= (IFF_UP | IFF_RUNNING);

    if (ioctl(sock, SIOCSIFFLAGS, &ifr) < 0) {
        perror("  SIOCSIFFLAGS");
        ::close(sock);
        return false;
    }

    ::close(sock);
    std::cout << "【TUN】" << m_name << " UP（无IP，纯转发管道）" << std::endl;
    return true;
}

// ---- 简单 getter ----
int TUNDevice::fd()    const { return m_fd; }
const std::string& TUNDevice::name() const { return m_name; }
bool TUNDevice::valid() const { return m_fd >= 0; }


int TUNDevice::read(char* buf, int len)
{
    // ::read = 系统调用 read
    // 当 crfl0 有数据要"发出"时，内核把 IP 包放到这个 fd 的读缓冲区
    // crfls 通过 select 发现 fd 可读 → 调用 read 取出 IP 包
    return ::read(m_fd, buf, len);
}


int TUNDevice::write(const char* buf, int len)
{
    // ::write = 系统调用 write
    // 写入的数据进入内核协议栈，就像从真网卡收到的一样
    // 内核会解析 IP 头 → 查路由表 → 转发/本机处理
    return ::write(m_fd, buf, len);
}


void TUNDevice::close()
{
    if (m_fd >= 0) {
        // ::close 关闭文件描述符
        // 关闭后，内核自动删除对应的虚拟网卡
        // 不需要额外的 delete 命令
        ::close(m_fd);
        std::cout << "【TUN】" << m_name << " 已关闭" << std::endl;
        m_fd = -1;
    }
}


// ═══════════════════════════════════════════════════════════
// TUNManager 实现
// ═══════════════════════════════════════════════════════════

TUNManager::TUNManager()
    : m_enabled(false)
    , m_max_slots(0)
    , m_base_ip(0)
    , m_prefix_len(0)
{
}

TUNManager::~TUNManager()
{
    cleanup();  // 确保所有设备都被关闭
}


// 改为：
bool TUNManager::init(int max_slots, const std::string& base_cidr)
{
    if (max_slots <= 0 || base_cidr.empty()) {
        std::cerr << "【TUNManager】参数无效" << std::endl;
        return false;
    }

    // ---- 1. 解析 CIDR ----
    if (!parse_cidr(base_cidr, m_base_ip, m_prefix_len)) {
        std::cerr << "【TUNManager】CIDR 格式错误: " << base_cidr << std::endl;
        std::cerr << "  正确格式举例: 10.0.0.1/24" << std::endl;
        return false;
    }

    m_max_slots = max_slots;
    m_devices.resize(max_slots);
    // 不再需要 mask，服务端 TUN 不配 IP
    // std::string mask = mask_from_prefix(m_prefix_len);  ← 删除这行

    // ---- 2. 逐个创建 → UP（不配IP）→ 加 /32 路由 ----
    for (int i = 0; i < max_slots; i++) {
        std::string dev_name = "crfl" + std::to_string(i);
        //    设备名 = "crfl" + 编号  例：crfl0, crfl1, crfl2 ...
        std::string ip = slot_ip_str(m_base_ip, i);
        //    例：m_base_ip=10.0.0.1, i=3 → "10.0.0.4"

        // ① 创建 TUN 设备
        if (!m_devices[i].create(dev_name)) {
            std::cerr << "【TUNManager】创建 #" << i
                      << " 失败，回滚所有" << std::endl;
            cleanup();
            return false;
        }

        // ② 只 UP，不配 IP（避免内核拦截！）
        if (!m_devices[i].up_only()) {
            std::cerr << "【TUNManager】UP #" << i
                      << " 失败，回滚所有" << std::endl;
            cleanup();
            return false;
        }

        // ③ 加 /32 精确路由：告诉内核 "去往 IP_X 的包走 crflX"
        //    例如：ip route add 10.0.0.3/32 dev crfl2
        //    这样内核看到 dst=10.0.0.3 → 查路由 → 匹配 /32 → 走 crfl2
        std::string cmd = "ip route add " + ip + "/32 dev " + dev_name;
        if (system(cmd.c_str()) != 0) {
            std::cerr << "【TUNManager】添加路由失败: " << cmd << std::endl;
            std::cerr << "  请确保有 root 权限" << std::endl;
            cleanup();
            return false;
        }
    }

    m_enabled = true;
    std::cout << "【TUNManager】就绪: " << max_slots
              << " 个设备, CIDR=" << base_cidr
              << "（服务端不配IP，/32路由已添加）" << std::endl;
    return true;
}

bool TUNManager::enabled()    const { return m_enabled; }
int  TUNManager::slot_count() const { return m_max_slots; }


TUNDevice* TUNManager::device(int slot)
{
    if (slot < 0 || slot >= m_max_slots) return nullptr;
    return &m_devices[slot];
}


void TUNManager::collect_fds(fd_set* set, int* max_fd) const
{
    if (!m_enabled) return;

    for (int i = 0; i < m_max_slots; i++) {
        int fd = m_devices[i].fd();
        if (fd >= 0) {
            FD_SET(fd, set);                     // 把 TUN fd "放进篮子"
            if (fd > *max_fd) *max_fd = fd;      // 更新 max_fd
        }
    }
}


int TUNManager::find_slot(int fd) const
{
    if (!m_enabled) return -1;

    // 遍历所有设备，查找匹配的 fd
    for (int i = 0; i < m_max_slots; i++) {
        if (m_devices[i].fd() == fd) {
            return i;
        }
    }
    return -1;   // 不是 TUN 的 fd
}


void TUNManager::cleanup()
{
    for (auto& dev : m_devices) {
        dev.close();
    }
    m_devices.clear();
    m_enabled = false;
}


// ═══════════════════════════════════════════════════════════
// 静态工具函数
// ═══════════════════════════════════════════════════════════


bool TUNManager::parse_cidr(const std::string& cidr,
                             uint32_t& base_ip, int& prefix_len)
{
    // -------------------------------------------------------
    // "10.0.0.1/24" → base_ip=0x0A000001(网络序), prefix_len=24
    //
    // 步骤：
    //   1. find('/') 定位分隔符
    //   2. substr(0, slash)  = "10.0.0.1" → inet_pton → 二进制
    //   3. substr(slash+1)    = "24"       → atoi → 整数
    // -------------------------------------------------------

    size_t slash = cidr.find('/');
    if (slash == std::string::npos) return false;  // 没斜杠，不是 CIDR

    std::string ip_part = cidr.substr(0, slash);
    std::string pf_part = cidr.substr(slash + 1);

    struct in_addr addr;
    if (inet_pton(AF_INET, ip_part.c_str(), &addr) != 1)
        return false;  // IP 部分不是合法的点分十进制

    base_ip = addr.s_addr;  // uint32_t，网络字节序（大端）

    prefix_len = std::atoi(pf_part.c_str());
    if (prefix_len < 0 || prefix_len > 32)
        return false;  // 前缀长度必须在 [0, 32] 范围内

    return true;
}


std::string TUNManager::slot_ip_str(uint32_t base_ip, int slot)
{
    // -------------------------------------------------------
    // 计算 slot N 的 IP：base_ip + N → 点分十进制字符串
    //
    // 例：base_ip=0x0A000001(10.0.0.1网络序), slot=3
    //   ntohl(0x0A000001)=0x0100000A(主机序) → +3=0x0100000D
    //   → htonl=0x0D000001 → inet_ntop → "10.0.0.4"
    //
    // 为什么必须在主机序下做加法？
    //   网络字节序的"加 1"不等于 IP 的"下一个地址"
    //   必须把大端转成本机字节序，做完算术，再转回大端
    // -------------------------------------------------------

    // 1. 网络序 → 主机序
    uint32_t host = ntohl(base_ip);

    // 2. 做加法（主机序）
    host += static_cast<uint32_t>(slot);

    // 3. 主机序 → 网络序
    uint32_t net = htonl(host);

    // 4. 网络序二进制 → 点分十进制字符串
    struct in_addr a;
    a.s_addr = net;
    char buf[INET_ADDRSTRLEN];  // INET_ADDRSTRLEN = 16
    inet_ntop(AF_INET, &a, buf, sizeof(buf));
    return std::string(buf);
}


std::string TUNManager::mask_from_prefix(int prefix_len)
{
    // -------------------------------------------------------
    // 前缀长度 → 子网掩码点分十进制字符串
    //
    // 例：24 → 0xFFFFFF00 → "255.255.255.0"
    //
    // 原理：
    //   掩码 = 32 位中前 prefix_len 位 = 1，后面 = 0
    //   prefix_len=24：
    //     11111111 11111111 11111111 00000000
    //     = 0xFFFFFF00
    //
    // 生成方法：
    //   0xFFFFFFFFU << (32 - prefix_len)
    //   0xFFFFFFFFU << 8 = 0xFFFFFF00
    //
    // 为什么有 U 后缀？
    //   0xFFFFFFFF   → 可能被编译器解释为 signed int（= -1）
    //                   对有符号负数做左移 → 未定义行为（UB）！
    //   0xFFFFFFFFU  → 明确告诉编译器：这是 unsigned int
    //                   无符号整数的左移 → 定义良好
    //   加 U 是防御性编程：明确意图，消除歧义，保证跨平台安全
    //
    // 为什么 prefix_len=0 要特殊处理？
    //   prefix_len=0 时：32 - 0 = 32
    //   在 C/C++ 中，对 32 位无符号整数左移 32 位是未定义行为！
    //   （移位量等于类型位宽 = UB，移位量大于位宽也 = UB）
    //   所以 prefix_len=0 直接返回 0（即 0.0.0.0）
    //
    // prefix_len=32 时：32 - 32 = 0，左移 0 位 = 原值 = 0xFFFFFFFF
    //   这是合法的 → "255.255.255.255" ✓
    // -------------------------------------------------------

    if (prefix_len < 0 || prefix_len > 32)
        return "255.255.255.255";   // 容错

    uint32_t mask;
    if (prefix_len == 0) {
        mask = 0;                    // /0 → 0.0.0.0
    } else {
        // 例：prefix_len=24
        //   32-24=8 → 0xFFFFFFFFU << 8 = 0xFFFFFF00
        //   htonl 转为网络序
        mask = htonl(0xFFFFFFFFU << (32 - prefix_len));
    }

    struct in_addr a;
    a.s_addr = mask;
    char buf[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &a, buf, sizeof(buf));
    return std::string(buf);
}

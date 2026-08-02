#pragma once
// ============================================================
// tun_device.h — TUN 虚拟网卡模块
// 在 crfl 项目中的角色
// ═══════════════════════════════════════════════════════════
// 服务端（crfls -t 10.0.0.1/24 -n 10）：
//   创建 10 个 TUN，slot 0 的客户端连到 crfl0，slot 1 连到 crfl1……
//   TUN 读出的 IP 包 → 转发给对应 slot 的客户端
//   客户端发来的数据 → 写入对应 slot 的 TUN
//
// 客户端（crflc -l 10.0.0.0/24）：
//   创建一个 TUN，IP 根据分配到的 slot 自动计算
//   本机任何程序的 IP 包 → 内核路由 → TUN → crflc → 服务器 → 朋友
// ═══════════════════════════════════════════════════════════
// ============================================================

#include <string>
#include <vector>
#include <cstdint>     // uint32_t
#include <sys/select.h>    // fd_set, FD_SET, FD_ISSET, select()
#include <arpa/inet.h>     // inet_pton, inet_ntop, struct in_addr

// ============================================================
// TUNDevice — 单个 TUN 虚拟网卡
//
// 生命周期：
//   1. create("crfl0")       — 向内核申请一张叫 crfl0 的虚拟网卡
//   2. configure("ip","掩码") — 给这张网卡配 IP、掩码，并启用它
//   3. read() / write()      — 收发 IP 包
//   4. close()               — 销毁这张虚拟网卡
//
//   create() 用 open("/dev/net/tun") + ioctl(TUNSETIFF) 在内核注册设备
//   configure() 用 socket() + ioctl(SIOCSIFADDR/...) 配 IP
//   为什么分开？因为 TUN fd 只能收发 IP 包，不能配置 IP。
//   配置 IP 需要另一个"管理用"的 socket。
// ============================================================
class TUNDevice {
public:
    TUNDevice();
    ~TUNDevice();

    // create — 向内核申请一张 TUN 虚拟网卡
    bool create(const std::string& name);

    // configure — 给已创建的 TUN 网卡配 IP + 掩码 + 启用
    //
    // 参数：
    //   ip:      "10.0.0.1"   (点分十进制 IP 字符串)
    //   netmask: "255.255.255.0" (点分十进制掩码字符串)
    //
    // 内部做的事（共 4 步 ioctl，都在一个独立控制 socket 上）：
    //
    //   ① sock = socket(AF_INET, SOCK_DGRAM, 0)
    //      创建一个 UDP socket 作为"配置通道"。
    //      这个 socket 不会实际收发数据，只用来承载 ioctl 命令。
    //      为什么不能复用 TUN fd？因为 TUN fd 绑定的是 TUN 驱动，
    //      不认识 SIOCSIFADDR 这类通用网络设备管理命令。
    //      Linux 的设计：所有网络设备配置都通过 AF_INET socket + ifr_name 来定位目标。
    //
    //   ② ioctl(sock, SIOCSIFADDR, &ifr)
    //      SIOCSIFADDR = "Socket IO Control Set InterFace ADDRess"
    //      给 ifr_name 指定的网卡设置 IP 地址
    //
    //   ③ ioctl(sock, SIOCSIFNETMASK, &ifr)
    //      SIOCSIFNETMASK = "Set InterFace NETMASK"
    //      给网卡设置子网掩码
    //
    //   ④ ioctl(sock, SIOCGIFFLAGS, &ifr)  先 GET（读内核当前 flags → 写入 ifr.ifr_flags）
    //      ioctl(sock, SIOCSIFFLAGS, &ifr)  再 SET（把修改后的 flags 写回内核）
    //      SIOCGIFFLAGS = "Get InterFace FLAGS"  （注意 G = Get = 读操作）
    //      SIOCSIFFLAGS = "Set InterFace FLAGS"  （注意 S = Set = 写操作）
    //      必须在原有 flags 基础上加 IFF_UP|IFF_RUNNING，不能直接覆盖，
    //      否则可能清除掉内核设置的其他重要标志。
    //
    // 返回值：true=成功，false=失败
    // --------------------------------------------------
    bool configure(const std::string& ip, const std::string& netmask);

    // up_only — 仅启用设备，不配 IP（服务端专用）
    //
    // 为什么服务端 TUN 不配 IP？
    //   服务端 TUN 只是"转发管道"——从客户端收到 IP 包 → 写入 TUN[slot]
    //   → 内核路由到目标 TUN → 读出 → 发给目标客户端。
    //   如果给 crfl0 配了 10.0.0.1，那内核会把 dst=10.0.0.1 的包当作
    //   "发给本机的包"拦截下来，不再转发——数据流就断了。
    //
    //   正确做法：
    //     服务端 TUN：不配 IP，只 UP（纯管道）
    //     客户端 TUN：配 IP（让客户端本机程序能通过 TUN 通信）
    //     服务端手动加 /32 路由：ip route add 10.0.0.1/32 dev crfl0
    //
    //   这样内核看到 dst=10.0.0.2 → "不是我的 IP → 查路由 → 走 crfl1 → 转发过去"
    //
    // 内部做的事：
    //   ① sock = socket(AF_INET, SOCK_DGRAM, 0)   — 创建管理通道
    //   ② ioctl(sock, SIOCGIFFLAGS, &ifr)         — GET：读当前 flags
    //   ③ ifr.ifr_flags |= (IFF_UP | IFF_RUNNING) — 加 UP + RUNNING
    //   ④ ioctl(sock, SIOCSIFFLAGS, &ifr)         — SET：写回修改后的 flags
    //   ⑤ close(sock)                             — 管理通道用完即关
    bool up_only();

    // ---- 属性查询 ----
    int         fd()    const;    // 返回 TUN 设备的文件描述符（给 select 用）
    const std::string& name() const; // 返回设备名（如 "crfl0"）
    bool        valid() const;   // fd >= 0 即有效（设备创建成功）

    // ---- 数据收发 ----
    // read：从 TUN 读一个 IP 包
    //   内核通过这张 TUN 网卡"发出"的 IP 包，会出现在这个 fd 里
    //   返回读取的字节数，-1 表示出错
    int read(char* buf, int len);

    // write：向 TUN 写入一个 IP 包
    //   写入的数据被内核当作"刚从网线收到的 IP 包"来处理
    //   内核会走完整的协议栈：解 IP 头、查路由表、交给上层
    //   返回写入的字节数，-1 表示出错
    int write(const char* buf, int len);

    // close：销毁 TUN 设备
    //   关闭 fd 后，内核自动清理这张虚拟网卡
    void close();

private:
    int         m_fd;       // TUN 设备的文件描述符（-1 表示未创建）
    std::string m_name;     // 设备名（如 "crfl0"）
};


// ============================================================
// TUNManager — 管理多个 TUN 设备（仅服务端使用）
//
// 服务端为每个 slot 创建一个"纯转发" TUN 设备（不配 IP）：
//   slot 0 → crfl0，route: 10.0.0.1/32 → crfl0
//   slot 1 → crfl1，route: 10.0.0.2/32 → crfl1
//
// 为什么服务端 TUN 不配 IP？
//   配了 IP 内核会把包拦截（当成本机包处理），不再转发。
//   服务端 TUN 是"转发管道"，不是通信端点。IP 配在客户端 TUN 上。
//
// TUNManager 做的事：
//   1. 解析 CIDR（如 "10.0.0.1/24"），算出每个 slot 的 IP
//   2. 批量创建 + UP（不配IP）+ ip route add /32 dev
//   3. 提供 collect_fds() 帮 crfls 把 TUN fd 加入 select()
//   4. 提供 find_slot() 帮 crfls 从 fd 反查 slot 号
//   5. 提供静态工具函数（客户端也能用）
// 
// ═══════════════════════════════════════════════════════════
// CIDR 相关知识
// ═══════════════════════════════════════════════════════════
//
// CIDR = Classless Inter-Domain Routing（无类别域间路由）
// 格式："IP/前缀长度"，如 "10.0.0.1/24"
//
//   10.0.0.1 = 起始 IP
//   /24      = 子网掩码有 24 个连续的 1 → 255.255.255.0
//             前 24 位（前 3 字节）是网络号
//             后 8 位（最后 1 字节）是主机号
//             可用地址：10.0.0.0 ~ 10.0.0.255（256 个）
//
//   常见前缀长度对照：
//     /32 = 255.255.255.255  → 1 个地址（精确指定单一 IP）
//     /24 = 255.255.255.0    → 256 个地址（最常用）
//     /16 = 255.255.0.0      → 65536 个地址
//     /8  = 255.0.0.0        → 约 1677 万个地址
//
// slot IP 计算公式：slot N 的 IP = base_ip + N
//   例如 base_cidr = "10.0.0.1/24"
//     slot 0 → 10.0.0.1
//     slot 1 → 10.0.0.2
//     slot 5 → 10.0.0.6
//
// ═══════════════════════════════════════════════════════════
// 字节序（Endianness）
// ═══════════════════════════════════════════════════════════
//
// 网络字节序 = 大端（Big Endian，高位字节在前）
//   例：IP 10.0.0.1
//     二进制：00001010 00000000 00000000 00000001
//     大端（网络）：0x0A 0x00 0x00 0x01 = 0x0A000001
//     小端（x86 内存）：0x01 0x00 0x00 0x0A = 0x0100000A
//
// inet_pton() 转换得到的 IP 是网络字节序（大端）
//
// htonl() = Host TO Network Long
//   主机字节序 → 网络字节序（32位无符号整数）
//   x86（小端）上：0x0100000A → 0x0A000001
//
// ntohl() = Network TO Host Long
//   网络字节序 → 主机字节序（32位无符号整数）
//   x86（小端）上：0x0A000001 → 0x0100000A
//
// 为什么做算术需要转换？
//   网络字节序 10.0.0.1 = 0x0A000001，在小端机器内存里是 0x0100000A
//   直接 0x0100000A + 1 = 0x0100000B → htonl 转回去 → 10.0.0.11？错！
//   正确做法：ntohl 转主机序 → 做加法 → htonl 转回网络序
// ============================================================
class TUNManager {
public:
    TUNManager();
    ~TUNManager();

    // --------------------------------------------------
    // init — 解析 CIDR → 创建 max_slots 个 TUN 设备
    //
    // 参数：
    //   max_slots: 最多允许多少个监听端（= 创建多少个 TUN 设备）
    //   base_cidr: IP 范围，如 "10.0.0.1/24"
    //
    // 做的事：
    //   1. parse_cidr() 解析出起始 IP 和子网前缀长度
    //   2. mask_from_prefix() 算出子网掩码字符串
    //   3. 循环 max_slots 次：
    //      a. TUNDevice::create("crflN")
    //      b. slot_ip_str() 算出 slot N 的 IP
    //      c. TUNDevice::configure(ip, mask)
    //   4. 任何一步失败 → cleanup() 回滚已创建的设备
    //
    // 返回值：true=全部成功，false=创建/配置有失败
    // --------------------------------------------------
    bool init(int max_slots, const std::string& base_cidr);

    bool enabled()    const;   // 是否初始化成功
    int  slot_count() const;   // 总共多少个 slot

    // 根据 slot 号取 TUN 设备指针，越界返回 nullptr
    TUNDevice* device(int slot);

    // --------------------------------------------------
    // collect_fds — 把所有 TUN 设备的 fd 加入 fd_set
    //
    // 用法（在 crfls.cpp 的 select 循环中）：
    //   if (m_tun.enabled())
    //       m_tun.collect_fds(&read_fds, &max_fd);
    //
    // 参数：
    //   set:    fd_set 指针（会被 FD_SET 修改）
    //   max_fd: 当前最大 fd，会被更新如果有更大的 TUN fd
    // --------------------------------------------------
    void collect_fds(fd_set* set, int* max_fd) const;

    // --------------------------------------------------
    // find_slot — 根据 fd 反查它是哪个 slot 的 TUN
    //
    // 用法：select 发现某个 fd 可读 → 看看是不是 TUN fd
    //   int slot = m_tun.find_slot(fd);
    //   if (slot >= 0) { ... } // 是 TUN fd，转发给 slot 的客户端
    //
    // 返回值：slot 号（0 ~ max_slots-1），-1 = 不是 TUN fd
    // --------------------------------------------------
    int find_slot(int fd) const;

    // 关闭所有 TUN 设备（错误回滚用）
    void cleanup();

    // =====================================================
    // 静态工具函数（客户端也能直接用，无需 TUNManager 实例）
    // =====================================================

    // 解析 "10.0.0.1/24" → base_ip（网络字节序）+ prefix_len
    // 返回 true 表示格式正确
    static bool parse_cidr(const std::string& cidr,
                           uint32_t& base_ip, int& prefix_len);

    // 计算 slot N 的 IP 字符串
    // 例：base_ip=10.0.0.1(网络序), slot=3 → "10.0.0.4"
    static std::string slot_ip_str(uint32_t base_ip, int slot);

    // 前缀长度 → 点分十进制掩码字符串
    // 例：24 → "255.255.255.0"
    static std::string mask_from_prefix(int prefix_len);

private:
    std::vector<TUNDevice> m_devices;   // TUN 设备数组，索引=slot号
    bool      m_enabled;                // 是否已全部创建成功
    int       m_max_slots;              // 最大 slot 数
    uint32_t  m_base_ip;                // 起始 IP（网络字节序）
    int       m_prefix_len;             // CIDR 前缀长度（如 /24 → 24）
};

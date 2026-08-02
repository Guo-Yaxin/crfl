# crfl 项目架构与函数手册

> **cloud reflection — 内网穿透中继工具**
> 版本日期：2026-08-02

---

## 第 1 章：项目是什么

crfl 是一个内网穿透工具，让你能从公网任何地方访问 NAT/防火墙后面的服务。

### 一句话概括

两台都在内网的机器，通过一台公网服务器中转，建立起透明隧道。

### 核心概念：slot（槽位）

服务器上有 N 个槽位（类似停车位）：
- slot 0, slot 1, slot 2, ... slot N-1
- 每个槽位最多有 1 个监听端 + 任意多个转发端
- 同槽位的监听端和转发端之间可以互相转发数据

### 核心概念：监听端 vs 转发端

| 角色 | 行为 | 数据流向 |
|------|------|---------|
| **监听端** (listen) | 在本地监听端口，等待外部访问 | 用户请求 → crfl 中继 → 转发端 |
| **转发端** (forward) | 连接本地服务，转发数据 | 中继来的数据 → 写入本地服务 |

```
┌────────┐     ┌────────┐     ┌────────┐
│ curl   │ ──> │ listen │ ──> │ crfls  │
│ :9000  │     │ :9000  │     │ :3862  │
└────────┘     └────────┘     └────────┘
                                  │
                                  ▼
                             ┌────────┐     ┌────────┐
                             │forward │ ──> │ httpd  │
                             │        │     │ :8000  │
                             └────────┘     └────────┘
```

> `curl localhost:9000` → listen → crfls → forward → `localhost:8000` → 返回 HTTP 响应 → 逆向回到 curl

### 核心概念：协议支持

| 协议 | 特点 |
|------|------|
| TCP | 有连接，基于 `select()` I/O 多路复用 |
| UDP | 无连接，基于 IP+Port 识别客户端身份 |

### 核心概念：编译产物

| 二进制 | 全称 | 运行位置 |
|--------|------|---------|
| `crfls` | crfl **S**erver | 公网 VPS |
| `crflc` | crfl **C**lient | 内网机器 |

---

## 第 2 章：文件结构

```
crfl_project/
│
├── README.md                 项目说明
├── Makefile                  编译脚本（g++ -lssl -lcrypto）
│
├── include/                  头文件
│   ├── crfls.h               服务端核心类
│   ├── crflc.h               客户端核心类
│   ├── password.h            密码认证模块
│   ├── tls_wrapper.h         TLS 加密模块 + 统一 I/O 函数
│   ├── tun_device.h          TUN 虚拟网卡模块
│   └── web_console.h         Web 控制台模块
│
├── src/                      源文件
│   ├── main_server.cpp       服务端入口（参数解析）
│   ├── main_client.cpp       客户端入口（参数解析 + TLS 自动检测）
│   ├── crfls.cpp             服务端核心逻辑（select 事件循环）
│   ├── crflc.cpp             客户端核心逻辑（三种运行模式）
│   ├── password.cpp          密码认证实现
│   ├── tls_wrapper.cpp       TLS 加密实现 + tcp_read/write/close
│   ├── tun_device.cpp        TUN 虚拟网卡实现
│   └── web_console.cpp       Web 控制台实现
│
└── test_local.*              测试用自签名 TLS 证书
```

---

## 第 3 章：模块总览（依赖关系）

```
        crfls.h ───────────── crflc.h
          │                      │
          ├── Password            ├── TLSManager
          ├── TLSManager          ├── TUNDevice
          ├── TUNManager          │
          └── WebConsole          │
                 │                │
              crfls.cpp        crflc.cpp
                 │                │
          main_server.cpp    main_client.cpp
                 │                │
            【编译: crfls】    【编译: crflc】
```

**通用工具模块（双方都用）：**

| 模块 | 文件 | 用途 |
|------|------|------|
| TLS 加密 | `tls_wrapper.h/cpp` | TLS 加密 + tcp_read/write/close |
| TUN 虚拟网卡 | `tun_device.h/cpp` | TUN 虚拟网卡（双方都可能创建 TUN） |
| 密码认证 | `password.h/cpp` | 密码认证 |

---

## 第 4 章：命令行参数全表

### crfls 服务端参数

| 参数 | 说明 | 默认值 |
|------|------|--------|
| `-p <port>` | 监听端口 | 3862 |
| `-n <count>` | 最大监听端数量/槽位数 | 1 |
| `-e <password>` | 密码认证 | 无 |
| `-s <cert:key>` | TLS 证书（多证书用逗号分隔） | 无 |
| `-t <CIDR>` | TUN 模式，指定 IP 范围（如 `10.0.0.1/24`） | 无 |
| `--web <port>` | Web 控制台端口（如 `8080`） | 无 |

### crflc 客户端参数

| 参数 | 说明 | 默认值 |
|------|------|--------|
| `-s <addr>` | 服务器地址（IP 或域名。域名 → 自动 TLS） | 127.0.0.1 |
| `-p <port>` | 服务器端口 | 3862 |
| `-f <port>` | 转发模式：连本地端口，暴露给中继 | 无 |
| `-l <ports>` | 监听模式：本地监听端口，接收中继来的请求 | 无 |
| `-t` | TCP only | 默认 |
| `-u` | UDP only | 无 |
| `-i <index>` | 指定目标槽位号（0-based） | 0 |
| `-e <password>` | 密码 | 无 |

---

## 第 5 章：每个文件详解

### 5.1 entry point（入口文件）

#### main_server.cpp — crfls 的 `main()` 函数

> **功能：** 解析命令行 → 创建 CRFLServer → 启动

- 遍历 argv，匹配 `-p`/`-e`/`-n`/`-s`/`-t`/`--web`
- 默认值：`port=3862`, `max_listeners=1`
- 最后调用 `CRFLServer` 构造函数 + `start()`

#### main_client.cpp — crflc 的 `main()` 函数

> **功能：** 解析命令行 → 创建 CRFLClient → 启动

- 遍历 argv，匹配 `-s`/`-p`/`-f`/`-l`/`-t`/`-u`/`-i`/`-e`
- `-l` 参数特殊处理：含 `/` → TUN 模式

**TLS 自动检测逻辑：**

```
inet_pton(参数) == 1  →  IP 地址 → 明文
inet_pton(参数) != 1  →  域名 → 启用 TLS
```

**`port_spec()` 辅助函数：**

把 `"7000,7010,7020"` → `vector<int>{7000, 7010, 7020}`

---

### 5.2 服务端核心

#### crfls.h — 服务端数据结构与类声明

**`struct TCPClient`：**

| 字段 | 类型 | 说明 |
|------|------|------|
| `fd` | `int` | TCP 连接的文件描述符 |
| `is_listener` | `bool` | 是否为监听端 |
| `slot` | `int` | 所属槽位号 |
| `ssl` | `SSL*` | TLS 会话（nullptr = 明文） |
| `connected_time` | `time_t` | 连接时间 |
| `rx_bytes` | `uint64_t` | 从此客户端收了多少字节 |
| `tx_bytes` | `uint64_t` | 发给此客户端多少字节 |

**`struct UDPClient`：**

| 字段 | 类型 | 说明 |
|------|------|------|
| `addr` | `sockaddr_in` | 客户端地址（IP+Port） |
| `is_listener` | `bool` | 是否为监听端 |
| `slot` | `int` | 所属槽位号 |

**`class CRFLServer`：**

| 成员 | 说明 |
|------|------|
| `m_server_tcp_fd` / `m_server_udp_fd` | 监听 socket |
| `m_tcp_clients` / `m_udp_clients` | 客户端列表 |
| `m_password`, `m_tls`, `m_tun`, `m_web` | 各功能模块 |
| `m_max_listeners` | 槽位数 |

| 成员函数 | 说明 |
|---------|------|
| `CRFLServer(...)` | 构造函数：初始化密码/TLS/TUN/Web |
| `start()` | 主循环：socket → bind → listen → select 死循环 |
| `build_snapshot()` | 收集当前状态给 Web 控制台 |

#### crfls.cpp — 服务端核心逻辑（494 行，最核心的文件）

##### CRFLServer::CRFLServer()

构造函数，做的事：存端口、初始化 Password/TLS/TUN/Web 各模块。

参数：`port`, `max_listeners`, `password`, `cert_spec`, `tun_cidr`, `web_port`

##### CRFLServer::start() — 主事件循环（最重要！）

```
1. socket()  创建 TCP+UDP 两个监听 socket
2. bind()    绑定端口
3. listen()  开始监听 TCP
4. 进入 while(true) 死循环：

   a. FD_ZERO → 把所有 fd 放进 select 篮子：
      - 两个服务器 fd
      - 所有 TCP 客户端 fd
      - TUN 设备 fd（如果有）
      - Web 控制台 fd（如果有）

   b. select() 阻塞等待

   c. 【TCP 新连接】
      - accept() 接受新 TCP 连接
      - 如果启用了 TLS：SSL_new → SSL_set_fd → SSL_accept
      - 读握手消息（256 字节）
      - 如果有密码：验证第二行
      - "ROLE:LISTEN" → 分配最小可用 slot → 回复 "SLOT:N"
      - "ROLE:FORWARD:N" → 验证 slot 范围 → 回复 "OK"
      - 其他 → "ERROR:Bad handshake"

   d. 【TCP 已有客户端数据转发】
      - 遍历 m_tcp_clients
      - 监听端发来的数据 → 广播给同 slot 的所有转发端
      - 转发端发来的数据 → 发给同 slot 的监听端
      - 同时可选：写入 TUN 设备

   e. 【TUN → TCP】 内核路由后的 IP 包发给客户端

   f. 【Web 控制台】 接受 HTTP 请求 → build_snapshot() → HTML

   g. 【UDP 新客户端】
      - recvfrom() 收数据
      - 匹配已知客户端（IP+Port）
      - 新客户端：解析握手 → 分配 slot → 加入列表

   h. 【UDP 已有客户端数据转发】
      - 监听端 → 广播给转发端
      - 转发端 → 发给监听端
```

##### CRFLServer::build_snapshot()

> 遍历 `m_tcp_clients`，统计每个 slot 的状态，返回 `ServerSnapshot` 供 WebConsole 使用。

**注意：只统计 TCP，不统计 UDP。**

---

### 5.3 客户端核心

#### crflc.h — CRFLClient 类声明

| 成员变量 | 说明 |
|---------|------|
| `m_server_ip`, `m_server_port` | 服务器地址 |
| `m_forward_port` | 转发目标端口 |
| `m_listen_ports` | 监听端口列表 |
| `m_protocol` | 0=TCP, 1=UDP |
| `m_target_index` | `-i` 指定的目标槽位 |
| `m_assigned_slot` | 服务器分配的槽位号 |
| `m_local_fd`, `m_remote_fd` | 本地/远端 socket |
| `m_password` | 密码 |
| `m_tls_enabled`, `m_tls_hostname` | TLS 相关 |
| `m_tls` | TLSManager 实例 |
| `m_remote_ssl` | 远端 TLS 会话 |
| `m_tun_mode`, `m_tun_cidr` | TUN 相关 |
| `m_tun_dev` | 客户端的 TUN 设备 |

| 成员函数 | 说明 |
|---------|------|
| `run()` | 总调度：根据模式选 run_forward/run_listen/run_tun |
| `run_forward()` | 转发模式主循环 |
| `run_listen()` | 监听模式主循环 |
| `run_tun()` | TUN 模式主循环 |
| `connect_to_server()` | 连中继服务器（含 DNS 解析 + TLS 握手） |
| `connect_to_local_forward()` | 按需连本地转发服务 |
| `do_handshake()` | 发送 ROLE → 接收 SLOT/OK |
| `select_port(slot)` | 根据槽位号选监听端口 |

#### crflc.cpp — 客户端核心逻辑（670 行）

##### CRFLClient::CRFLClient()

构造函数，初始化所有成员变量。如果 `m_tls_enabled`，调用 `m_tls.init_client()`。

##### CRFLClient::do_handshake() — 应用层握手

```
1. 构造握手消息：
   监听端：ROLE:LISTEN\n
   转发端：ROLE:FORWARD:N\n
   有密码时追加：password:xxx\n

2. 发送：
   TCP：tcp_write → 逐字节读响应（读到 \n 为止）
   UDP：sendto → recvfrom 收整个数据报

3. 解析响应：
   监听端期望 "SLOT:N"
   转发端期望 "OK"

4. 保存 m_assigned_slot
```

##### CRFLClient::select_port(slot) — 端口选择

```
如果 slot < 端口列表长度 → 直接用对应端口
否则用最后一个端口 + 偏移量。

例：ports=[7000,7010,7020], slot=3
    → 7020 - 1 + 3 - 1 + 1 = 7021
```

##### CRFLClient::connect_to_server() — 连接中继服务器

```
1. socket() 创建套接字
2. 地址解析：
   TLS 模式 → getaddrinfo() DNS 解析
   明文模式 → inet_pton() 直接转 IP
3. TCP：connect() → TLS 握手（SSL_new→SSL_set_fd→SSL_connect）
   UDP：不 connect（保存地址）+ bind 本地随机端口
4. 返回结果
```

##### CRFLClient::connect_to_local_forward() — 连接本地转发目标

```
socket() → 设置 127.0.0.1:m_forward_port → connect()
失败返回 false（不退出，等下次中继来数据再重试）
```

##### CRFLClient::run_forward() — 转发模式主循环

```
1. connect_to_server()  连中继（只连一次，持久连接）
2. do_handshake()       握手
3. UDP 时：connect() 锁定 NAT 映射
4. 进入 select 循环：
   - 中继来数据 → 如果本地没连则 connect_to_local_forward()
                → 已连则 send() 转发
   - 本地服务来数据 → tcp_write() 发给中继
   - 本地服务断开 → close() 继续循环，下次自动重连
   - 中继断开 → exit（唯一退出条件）
```

##### CRFLClient::run_listen() — 监听模式主循环

```
1. connect_to_server()  连中继
2. do_handshake()       握手 → 获知 slot 号
3. select_port()        根据 slot 选端口
4. socket()+bind()+listen() 创建本地监听

【TCP 模式】
5. 外层 select：等新用户 accept OR 中继来数据
   - 中继来数据但无用户 → 缓存到 pending_data
   - 有用户连入 → accept → 先发缓存 → 再进入内层 select 转发
   - 用户断开 → 回外层 select 等下一个用户
   - 中继断开 → exit

【UDP 模式】
5. select：中继 ↔ 本地直接双向转发
   - 中继来数据时如果还没用户 → 缓存到 pending_buffers（最多 64 个）
   - 用户来数据时 → 立即 flush 所有缓存 → 发给中继
```

##### CRFLClient::run_tun() — TUN 模式主循环

```
1. connect_to_server() + do_handshake()
2. parse_cidr() 解析 TUN 网段
3. slot_ip_str() 算出本机 IP
4. mask_from_prefix() 算出掩码
5. m_tun_dev.create() 创建 TUN 虚拟网卡
6. m_tun_dev.configure() 配 IP+掩码+启用
7. select 循环：
   - 中继 → TUN：tcp_read → m_tun_dev.write
   - TUN → 中继：m_tun_dev.read → tcp_write
```

##### CRFLClient::run() — 总调度

```
判断顺序：
  m_tun_mode == true        → run_tun()
  m_forward_port != -1      → run_forward()
  !m_listen_ports.empty()   → run_listen()
  都没有                    → 报错退出
```

---

### 5.4 密码认证模块

#### password.h / password.cpp — `Password` 类

> **职责：** 验证客户端发来的密码

| 成员变量 | 类型 | 说明 |
|---------|------|------|
| `m_password` | `string` | 正确的密码 |
| `m_on` | `bool` | 是否启用密码 |

| 函数 | 说明 |
|------|------|
| `set(password)` | 设置/禁用密码。空字符串→`m_on=false`；非空→存密码+`m_on=true` |
| `exist()` | 密码功能是否启用 |
| `check(line)` | 验证收到的密码行。格式必须以 `"password:"` 开头（9 个字符）。提取前缀后的内容与 `m_password` 比较 |

> 例：收到 `"password:mysecret"` → 提取 `"mysecret"` → 与 `m_password` 比较

---

### 5.5 TLS 加密模块

#### tls_wrapper.h / tls_wrapper.cpp — TLS 加密 + 统一 I/O

##### class TLSManager：管理 SSL_CTX（OpenSSL 的"工厂"）

> **职责：** 创建 SSL_CTX → 加载证书 → 配置 SNI → 验证策略

| 函数 | 说明 |
|------|------|
| `TLSManager()` / `~TLSManager()` | 构造：`m_ctx=nullptr`。析构：`SSL_CTX_free(m_ctx)` |
| `init_server(cert_spec)` | 服务端初始化。参数格式 `"cert1:key1,cert2:key2"`。解析逗号+冒号→加载证书→多证书时注册 SNI 回调 |
| `init_client(verify_peer=true)` | 客户端初始化。`true`=验证 CA 签名，`false`=自签名测试 |
| `ctx()` / `enabled()` | getter |

**静态函数 `on_sni(ssl, ad, arg)` — SNI 回调：**

触发时机：客户端 TLS 握手发 SNI 时。遍历 `m_certs` → 找域名匹配的证书 → 换上对应证书。匹配不到则用默认证书继续（不拒绝连接）。

**辅助函数 `guess_hostname(path)` — 从文件路径猜域名：**

| 情况 | 输入 | 输出 |
|------|------|------|
| 含目录 | `example.com/fullchain.pem` | `"example.com"` |
| 纯文件名 | `test.local.crt` | `"test.local"` |

##### 三个全局 I/O 工具函数

| 函数 | 有 SSL 时 | 无 SSL 时 |
|------|----------|----------|
| `tcp_read(fd, ssl, buf, len)` | `SSL_read()` 自动解密 | `recv()` 原始调用 |
| `tcp_write(fd, ssl, buf, len)` | `SSL_write()` 自动加密 | `send()` 原始调用 |
| `tcp_close(fd, ssl)` | `SSL_shutdown` + `SSL_free` + `close`，ssl 置 `nullptr` | `close(fd)` |

> **设计精妙之处：** `tcp_close` 的 `ssl` 参数是**引用** (`SSL*&`)，关了自动置空，防止外部持有野指针。

---

### 5.6 TUN 虚拟网卡模块

#### tun_device.h / tun_device.cpp — Linux TUN 虚拟网卡

##### class TUNDevice：单个 TUN 虚拟网卡的操作

| 成员变量 | 说明 |
|---------|------|
| `m_fd` | TUN 文件描述符 |
| `m_name` | 设备名（如 `"crfl0"`） |

| 函数 | 说明 |
|------|------|
| `create(name)` | 创建 TUN 设备。`open("/dev/net/tun")` → `ioctl(TUNSETIFF)`。flags：`IFF_TUN \| IFF_NO_PI` |
| `configure(ip, netmask)` | 配 IP + 掩码 + UP（**客户端用**）。创建管理 socket → 4 步 ioctl（`SIOCSIFADDR` → `SIOCSIFNETMASK` → `SIOCGIFFLAGS` → `SIOCSIFFLAGS`） |
| `up_only()` | 只 UP，不配 IP（**服务端用**）。配了 IP 内核会拦截包，服务端纯转发不需要 IP |
| `read(buf, len)` | 从 TUN 读 IP 包（`::read`） |
| `write(buf, len)` | 向 TUN 写入 IP 包（`::write`） |
| `close()` | 销毁 TUN 设备（`::close` → 内核自动清理网卡） |
| `fd()`, `name()`, `valid()` | getter |

> **为什么服务端用 `up_only()` 而不是 `configure()`？**
>
> 配了 IP → 内核把 `10.0.0.x` 当成本机地址 → 拦截包不再转发。
> 不配 IP + `/32` 路由 → 内核看到 `dst=10.0.0.x` → "不是我的 IP" → 查路由表 → "走 crflX" → 转发成功。

##### class TUNManager：管理多个 TUN 设备（服务端用）

| 成员变量 | 说明 |
|---------|------|
| `m_devices` | `vector<TUNDevice>`，索引 = slot 号 |
| `m_base_ip` | 起始 IP（网络字节序） |
| `m_prefix_len` | CIDR 前缀长度 |

| 函数 | 说明 |
|------|------|
| `init(max_slots, base_cidr)` | 批量创建 TUN。循环：`create("crflN")` → `up_only()` → `system("ip route add .../32 dev crflN")` |
| `collect_fds(set, max_fd)` | 把所有 TUN fd 加入 select 篮子 |
| `find_slot(fd)` | 从 fd 反查 slot 号 |
| `device(slot)` | 根据 slot 取 TUNDevice* |
| `cleanup()` | 关闭所有设备（错误回滚用） |
| `enabled()`, `slot_count()` | getter |

##### 静态工具函数（客户端也能用）

| 函数 | 说明 |
|------|------|
| `parse_cidr(cidr, base_ip, prefix_len)` | `"10.0.0.1/24"` → IP + 前缀。`find('/')` → 前半 `inet_pton` → 后半 `atoi` |
| `slot_ip_str(base_ip, slot)` | 算 slot N 的 IP 字符串。`ntohl` → `+slot` → `htonl` → `inet_ntop` |
| `mask_from_prefix(prefix_len)` | `/24` → `"255.255.255.0"`。`0xFFFFFFFFU << (32-prefix)`。`/0` 特殊处理（左移 32 位是 UB） |

> **为什么 `slot_ip_str` 必须在主机序做加法？**
>
> 网络字节序是**大端**。`10.0.0.1` = `0x0A000001`（网络序），在小端机器内存里是 `0x0100000A`。
> 直接加 1 等于 `0x0100000B` → `htonl` 转回去 → `11.0.0.1`？错！
> 正确做法：`ntohl` 转主机序 → 做加法 → `htonl` 转回网络序。

---

### 5.7 Web 控制台模块

#### web_console.h / web_console.cpp — 内嵌 HTTP 服务器

##### struct SlotInfo

| 字段 | 说明 |
|------|------|
| `slot` | slot 号（从 0 开始） |
| `tun_ip` | TUN IP 地址 |
| `listener_online` | 监听端是否在线 |
| `listener_rx/tx/since` | 监听端流量和时间 |
| `forwarder_count` | 转发端在线数量 |
| `forwarder_rx/tx` | 转发端总流量 |

##### struct ServerSnapshot

| 字段 | 说明 |
|------|------|
| `total_slots` | 总槽位数 |
| `active_slots` | 活跃槽位数 |
| `start_time` | 服务器启动时间 |
| `current_time` | 快照生成时间 |
| `tun_cidr` | TUN 网段 |
| `slots` | `vector<SlotInfo>` |

##### class WebConsole

| 成员变量 | 说明 |
|---------|------|
| `m_listen_fd` | 监听 socket fd |
| `m_port` | 监听端口号 |
| `m_enabled` | 是否启动成功 |

| 函数 | 说明 |
|------|------|
| `start(port)` | 启动 HTTP 服务器。`socket → setsockopt(SO_REUSEADDR) → bind → listen` |
| `accept_client()` | `accept()` 浏览器连接 |
| `build_page(snap)` | **核心：** 生成 HTML 页面。深色主题 CSS + `meta refresh=2` 自动刷新 + slot 卡片网格 + 流量统计 |
| `send_response(fd, body)` | 发送 `HTTP/1.1 200 OK` + `Content-Type` + `Content-Length` + body |

##### 三个静态工具函数

| 函数 | 说明 | 例 |
|------|------|-----|
| `fmt_bytes(bytes)` | 字节 → 人类可读 | `15300000` → `"15.3 MB"` |
| `fmt_duration(seconds)` | 秒 → 人类可读 | `9234` → `"2h 34m"` |
| `fmt_time(t)` | Unix 时间戳 → 日期字符串 | `1751464200` → `"2026-07-28 14:30:00"` |

---

## 第 6 章：网络协议

### 应用层握手协议（纯文本，换行分隔）

**TCP 握手格式：**

```
客户端 → 服务器：

  第一行：ROLE:LISTEN               ← 监听端
  第一行：ROLE:FORWARD:N            ← 转发端（N=目标slot号）
  第二行：password:xxx              ← 仅 -e 启用时有

服务器 → 客户端（单行应答）：

  SLOT:N                            ← 分配给监听端的槽位号
  OK                                ← 转发端连接确认
  ERROR:No free slots               ← 槽位满了
  ERROR:Bad password                ← 密码错误
  ERROR:Bad handshake               ← 握手格式错误
  ERROR:Invalid slot                ← 槽位号越界
```

**UDP 握手：** 内容相同，但整个握手包在一个 UDP 数据报中。

> 例：`ROLE:LISTEN\npassword:xxx\n`（两行在一个包里）

### 数据转发格式

| 模式 | 格式 |
|------|------|
| TCP | 收到什么就原样转发什么，二进制透明 |
| UDP | 收到什么数据报就原样转发什么数据报 |
| TUN | 转发完整 IP 包（包含 IP 头），由内核协议栈处理 |

---

## 第 7 章：运行模式速查

### 模式 1：TCP 穿透

```bash
# S  (Cloud): ./crfls -p 3862
# F1 (PC):    ./crflc -s S_IP -p 3862 -f 8000
# L1 (PC):    ./crflc -s S_IP -p 3862 -l 9000
# Test:       curl localhost:9000
```

### 模式 2：UDP 穿透

```bash
# S  (Cloud): ./crfls -p 3862
# F1 (PC):    ./crflc -s S_IP -p 3862 -f 8000 -u
# L1 (PC):    ./crflc -s S_IP -p 3862 -l 9000 -u
# Test:       nc -u localhost 9000
```

### 模式 3：密码认证

```bash
# 在所有命令后面加 -e <password>
./crfls -p 3862 -e mysecret
./crflc -s S_IP -p 3862 -f 8000 -e mysecret
./crflc -s S_IP -p 3862 -l 9000 -e mysecret
```

### 模式 4：TLS 加密

```bash
# S  (Cloud): ./crfls -s cert.pem:key.pem -p 3862
# C1 (PC):    ./crflc -s domain.com -p 3862 -l 9000
#             （域名 → 自动 TLS，CA 证书 → 安全验证）
```

### 模式 5：TUN 虚拟网卡

```bash
# S  (Cloud): sudo ./crfls -t 10.0.0.1/24 -n 4 -p 3862
# C1 (PC):    sudo ./crflc -s S_IP -p 3862 -l 10.0.0.1/24
# Test:       ping 10.0.0.2
```

### 模式 6：Web 控制台

```bash
# S  (Cloud): ./crfls -p 3862 --web 8080
# 浏览器:      http://S_IP:8080
```

---

## 第 8 章：技术要点

### I/O 多路复用 — select()

所有 TCP fd、UDP fd、TUN fd、Web fd 都加入同一个 `select()`。一个线程管理所有连接，避免多线程同步问题。

### TLS 无缝集成

`tcp_read`/`tcp_write`/`tcp_close` 内部自动判断有没有 `SSL*`。业务代码不需要关心当前是明文还是加密。SNI 支持多域名不同证书。

### TUN 字节序陷阱

网络字节序（大端）下不能直接做加法。必须：`ntohl` 转主机序 → 做加法 → `htonl` 转回网络序。

### UDP NAT 穿透

UDP 客户端必须先发数据才能建立 NAT 映射。握手（`sendto`）就是第一个包。握手后 `connect()` 锁定映射，避免 WSL NAT 端口漂移。

### TCP pending_data 缓存

`-l` 端可能先收到中继数据然后才有用户连上来。缓存到 `vector<char>`，用户连上后先 flush 缓存再进入转发循环，避免 HTTP 响应丢失。

### 服务端 TUN 不配 IP

如果配了 IP，内核会把发给该 IP 的包当"发给本机的包"拦截。正确做法：只 UP 不配 IP，加 `/32` 路由精确转发。

---

## 第 9 章：函数调用关系图

### 服务端 crfls 启动流程

```
main()
  └→ CRFLServer::CRFLServer()
       ├→ Password::set()
       ├→ TLSManager::init_server()     [if -s]
       │    ├→ guess_hostname()
       │    ├→ SSL_CTX_new()
       │    ├→ SSL_CTX_use_certificate_chain_file()
       │    └→ SSL_CTX_set_tlsext_servername_callback()
       ├→ TUNManager::init()            [if -t]
       │    ├→ parse_cidr()
       │    ├→ TUNDevice::create()
       │    ├→ TUNDevice::up_only()
       │    └→ system("ip route add ...")
       └→ WebConsole::start()           [if --web]
  └→ CRFLServer::start()  ← 主事件循环，永不返回
       ├→ select()  ← 阻塞在这里
       ├→ accept() + SSL_accept()    [TCP 新连接]
       ├→ Password::check()          [密码验证]
       ├→ tcp_read / tcp_write       [数据转发]
       ├→ TUNDevice::read / write    [TUN 数据]
       ├→ build_snapshot()           [Web 快照]
       └→ WebConsole::build_page()   [Web HTML]
```

### 客户端 crflc 启动流程

```
main()
  └→ CRFLClient::CRFLClient()
       └→ TLSManager::init_client()  [if -s 传域名]
  └→ CRFLClient::run()
       ├→ run_tun()                 [if -l 含 '/']
       │    ├→ connect_to_server()
       │    │    ├→ getaddrinfo()   [域名解析]
       │    │    ├→ connect()
       │    │    └→ SSL_connect()   [TLS 握手]
       │    ├→ do_handshake()
       │    ├→ TUNManager::parse_cidr()
       │    ├→ TUNManager::slot_ip_str()
       │    ├→ TUNDevice::create()
       │    ├→ TUNDevice::configure()
       │    └→ select() ← TUN↔中继 双向转发
       │
       ├→ run_forward()             [if -f]
       │    ├→ connect_to_server()
       │    ├→ do_handshake()
       │    ├→ connect_to_local_forward()
       │    └→ select() ← 中继↔本地 双向转发
       │
       └→ run_listen()              [if -l]
            ├→ connect_to_server()
            ├→ do_handshake()
            ├→ select_port()
            ├→ socket()+bind()+listen()
            └→ select() ← 用户↔中继 双向转发
```

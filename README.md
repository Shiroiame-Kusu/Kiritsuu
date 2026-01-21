# Kiritsuu - UDP over TCP Tunnel

高性能 UDP over TCP 隧道工具，使用 C# .NET 10 Native AOT 构建。

## 功能特性

- 🚀 **高性能**: Native AOT 编译，零 GC 压力设计
- 🔗 **多会话**: 支持多个并发 UDP 会话
- 💓 **心跳保活**: 自动心跳检测，保持连接活跃
- 🔄 **自动重连**: 客户端断线自动重连
- 📊 **会话管理**: 自动清理过期会话
- 🛡️ **可靠传输**: 基于 TCP 的可靠 UDP 数据传输

## 架构

```
┌─────────────────────────────────────────────────────────────────┐
│                          Client Mode                             │
├─────────────────────────────────────────────────────────────────┤
│  [UDP App] ◄─► [Kiritsuu Client] ◄─TCP─► [Kiritsuu Server]      │
└─────────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────────┐
│                          Server Mode                             │
├─────────────────────────────────────────────────────────────────┤
│  [Kiritsuu Client] ◄─TCP─► [Kiritsuu Server] ◄─► [UDP Server]   │
└─────────────────────────────────────────────────────────────────┘
```

## 协议格式

```
┌──────────────┬──────────────┬──────────────┬──────────────────┐
│ Length (2B)  │  Type (1B)   │ SessionID(4B)│   Payload (N)    │
│  BigEndian   │              │  BigEndian   │                  │
└──────────────┴──────────────┴──────────────┴──────────────────┘

Type:
  0x01 = Data          - UDP 数据帧
  0x02 = Heartbeat     - 心跳请求
  0x03 = HeartbeatAck  - 心跳响应
  0x04 = SessionClose  - 会话关闭
```

## 编译

### 调试版本
```bash
dotnet build
```

### Native AOT 发布
```bash
# Linux x64
dotnet publish -c Release -r linux-x64

# Linux ARM64
dotnet publish -c Release -r linux-arm64

# Windows x64
dotnet publish -c Release -r win-x64

# macOS x64
dotnet publish -c Release -r osx-x64
```

## 使用方法

### 服务端模式

在服务器上运行，监听 TCP 连接并将数据转发到目标 UDP 服务：

```bash
kiritsuu -s -l 0.0.0.0:9000 -t 127.0.0.1:1194
```

参数说明：
- `-s` / `--server`: 服务端模式
- `-l` / `--listen`: TCP 监听地址
- `-t` / `--target`: 目标 UDP 地址

### 客户端模式

在客户端运行，监听本地 UDP 并通过 TCP 隧道转发：

```bash
kiritsuu -c -l 0.0.0.0:1194 -r server.example.com:9000
```

参数说明：
- `-c` / `--client`: 客户端模式
- `-l` / `--listen`: 本地 UDP 监听地址
- `-r` / `--remote`: 远程服务器 TCP 地址

### 高级选项

```bash
--session-timeout <秒>   会话超时时间 (默认: 300)
--heartbeat <秒>         心跳间隔 (默认: 30)
--reconnect <秒>         重连间隔 (默认: 5, 仅客户端)
```

## 典型使用场景

### 场景 1: OpenVPN UDP 隧道

服务器端 (有公网IP):
```bash
# OpenVPN 服务运行在 1194/UDP
kiritsuu -s -l 0.0.0.0:443 -t 127.0.0.1:1194
```

客户端:
```bash
# 本地 1194/UDP 转发到服务器
kiritsuu -c -l 127.0.0.1:1194 -r server.com:443

# OpenVPN 客户端连接到本地
openvpn --remote 127.0.0.1 1194 udp ...
```

### 场景 2: WireGuard 隧道

服务器端:
```bash
kiritsuu -s -l 0.0.0.0:443 -t 127.0.0.1:51820
```

客户端:
```bash
kiritsuu -c -l 127.0.0.1:51820 -r server.com:443
```

## 模块结构

```
Kiritsuu/
├── Protocol/
│   ├── Frame.cs           # 帧结构与编解码
│   └── FrameType.cs       # 帧类型枚举
├── Session/
│   ├── UdpSession.cs      # UDP 会话封装
│   └── SessionManager.cs  # 会话生命周期管理
├── Transport/
│   ├── TcpConnection.cs   # TCP 连接封装 (Pipeline)
│   └── ConnectionPool.cs  # 连接池
├── Client/
│   └── TunnelClient.cs    # 客户端主逻辑
├── Server/
│   └── TunnelServer.cs    # 服务端主逻辑
├── Memory/
│   └── BufferPool.cs      # 内存池
├── Diagnostics/
│   ├── Statistics.cs      # 统计信息
│   └── Log.cs             # 日志
├── Utils/
│   ├── GracefulShutdown.cs # 优雅关闭
│   └── Helpers.cs         # 辅助工具
└── Program.cs             # 入口点
```

## 性能优化

1. **零拷贝**: 使用 `Span<T>` 和 `Memory<T>` 减少内存拷贝
2. **Pipeline**: 使用 `System.IO.Pipelines` 高效处理 TCP 流
3. **对象池**: `ArrayPool<byte>` 复用缓冲区
4. **无反射**: 完全兼容 Native AOT
5. **异步 I/O**: 全异步设计，高效利用线程

## MTU 计算

协议开销计算：

```
┌─────────────────────────────────────────────────────────────────┐
│                        协议封装开销                              │
├─────────────────────────────────────────────────────────────────┤
│  Kiritsuu Frame Header:  7 bytes (Length 2B + Type 1B + SID 4B) │
│  TCP Header:            20 bytes (无选项)                        │
│  IP Header:             20 bytes (IPv4) / 40 bytes (IPv6)       │
└─────────────────────────────────────────────────────────────────┘
```

### 常见 MTU 配置

| 网络环境 | 链路MTU | 可用UDP载荷 (IPv4) | 可用UDP载荷 (IPv6) |
|----------|---------|--------------------:|--------------------:|
| 以太网   | 1500    | 1453 bytes         | 1433 bytes         |
| PPPoE    | 1492    | 1445 bytes         | 1425 bytes         |
| VPN隧道  | 1400    | 1353 bytes         | 1333 bytes         |

### 计算公式

```
可用UDP载荷 = 链路MTU - IP头(20/40) - TCP头(20) - Kiritsuu头(7)

示例 (1500 MTU, IPv4):
  1500 - 20 - 20 - 7 = 1453 bytes
```

> **建议**: 对于 OpenVPN/WireGuard 等 VPN 应用，建议设置其 MTU 为上表中的可用载荷值，避免分片。

## 许可证

GPLv3 License

# Kiritsuu

Kiritsuu 是一个 UDP 隧道工具，当前有两条运行路径：

- `Raw v2`：默认模式。外层使用 Linux 风格 `FakeTCP` 拟态，内层使用版本化轻量传输层承载真实数据面。
- `TCP fallback`：保留的兼容路径，使用普通 TCP 隧道。

当前项目重点在 `Raw v2`。如果你只看一个模式，优先看它。

## 当前设计

### Raw v2

`Raw v2` 的核心不是“做一个真 TCP”，而是拆成两层：

- 外层：`FakeTcpPersona`
  - 负责 `SYN / SYN-ACK / ACK / PSH / ACK / FIN / RST`
  - 维持 Linux 风格 TCP 选项、窗口、时间戳和 `seq/ack` 自洽
  - 只承担伪装与外层窗口校验，不承担真正的可靠字节流语义
- 内层：`RawTransportSession`
  - 使用 `RawFrameHeaderV2`
  - 通过 `connId + packetNumber + ackBase + ackBits32` 做会话隔离、去重、丢包估计和轻量确认
  - 支持 batching、FEC、MTU probe、短乱序缓冲和不同交付策略

### TCP fallback

`--tcp` 模式保留原来的 TCP 隧道语义，适合作为兼容和兜底路径。它不使用 `FakeTCP`、raw socket 或 `RawFrameHeaderV2`。

## 功能概览

- 默认 `Raw v2`，`TCP fallback` 可切换
- Linux + IPv4 `FakeTCP` 外层拟态
- `connId` 会话隔离与串线保护
- `ackBits32` 驱动的轻量确认与丢包估计
- 批量聚合发送，降低 pps 与 syscall
- `FEC` 支持 `off / auto / fixed:N`
- 内置 raw 预设：`balanced / min-latency / loss-tolerant / bulk`
- `order-policy` 可切换交付行为：`reorder / drop-late / pass-through`
- MTU 探测与黑洞下调
- 保留 TCP 模式多 worker、自动重连、心跳、会话清理

## 限制与兼容性

- `Raw v2` 目前限定为 Linux + IPv4。
- `Raw v2` 通常需要 `root` 或等价的 raw socket 权限。
- 旧 raw wire 协议已经废弃，旧 raw 端点不能和 `Raw v2` 互通。
- `TCP fallback` 不受这个 wire protocol 变更影响。

## 架构

### Raw v2

```text
[UDP App]
    |
    v
[Kiritsuu Client UDP Socket]
    |
    v
[RawTransportSession]
    |
    v
[FakeTcpPersona]
    |
    v
========== Raw Socket / FakeTCP ==========
    |
    v
[FakeTcpPersona]
    |
    v
[RawTransportSession]
    |
    v
[Kiritsuu Server UDP Socket] <-> [UDP Server]
```

### TCP fallback

```text
[UDP App] <-> [Kiritsuu Client] <---- TCP ----> [Kiritsuu Server] <-> [UDP Server]
```

## Raw v2 协议概念

外层是拟态 TCP，内层是固定头的 `RawFrameHeaderV2`：

```text
version | type | connId | packetNumber | ackBase | ackBits32 |
sentTimestamp | fecGroupId | fecIndex | payloadLength | payload
```

`type` 支持：

- `Data`
- `Parity`
- `Ping`
- `Pong`
- `MtuProbe`
- `MtuProbeAck`
- `Close`
- `Auth`

数据面真正依赖的是 `packetNumber / ackBits32 / connId`，不是外层 TCP 的可靠传输语义。

## 编译

### 调试构建

```bash
dotnet build Kiritsuu.sln
```

### 运行测试

```bash
dotnet run --project Kiritsuu.Tests/Kiritsuu.Tests.csproj
```

### Native AOT 发布

```bash
dotnet publish -c Release -r linux-x64
```

项目当前 `.csproj` 默认 `RuntimeIdentifier` 是 `linux-x64`，因为 `Raw v2` 的目标平台就是 Linux。

## 快速开始

### Raw v2 服务端

```bash
sudo kiritsuu -s -l 0.0.0.0:9000 -t 127.0.0.1:1194
```

### Raw v2 客户端

```bash
sudo kiritsuu -c -l 0.0.0.0:1194 -r server.example.com:9000
```

### TCP fallback 服务端

```bash
kiritsuu -s --tcp -l 0.0.0.0:9000 -t 127.0.0.1:1194
```

### TCP fallback 客户端

```bash
kiritsuu -c --tcp -l 0.0.0.0:1194 -r server.example.com:9000
```

## 常用 Raw v2 参数

```text
--profile, --preset <name>   内置 raw 预设
--persona <name>             外层 FakeTCP 人格，当前默认 linux
--fec <off|auto|fixed:N>     FEC 模式
--order-policy <name>        reorder / drop-late / pass-through
--reorder-window-ms <n>      乱序等待窗口
--batch-us <n>               批量 flush 间隔
--mtu-probe                  启用 MTU 探测
--no-mtu-probe               禁用 MTU 探测
--local-raw-addr <addr>      本地 raw bind 地址
--local-raw-port <port>      客户端本地 raw 端口
--raw-listen-port <port>     服务端 raw 监听端口
--handshake-timeout <sec>    FakeTCP 握手超时
-p, --password <pass>        PSK，可选
```

完整参数以 `kiritsuu --help` 为准。

## 内置预设

| 预设 | 目标 | FEC | Order Policy | Reorder | Batch | MTU Probe |
| --- | --- | --- | --- | ---: | ---: | --- |
| `balanced` | 默认平衡配置 | `auto` | `reorder` | `4ms` | `1000us` | on |
| `min-latency` | 最小延迟优先 | `off` | `drop-late` | `0ms` | `0us` | off |
| `loss-tolerant` | 丢包容忍优先 | `fixed:6` | `reorder` | `8ms` | `1000us` | on |
| `bulk` | 吞吐/打包更积极 | `fixed:12` | `reorder` | `6ms` | `2000us` | on |

说明：

- 预设先应用，再允许你用显式参数覆盖。
- `--profile min-latency --fec fixed:8` 是合法的，最终以显式参数为准。

## order-policy 说明

### `reorder`

默认模式。对短时间乱序做等待和重排，到时或溢出再释放。

适合：

- 想降低 UDP 抖动
- 想让 `FEC` 更有机会补到缺口
- 可以接受几毫秒附加延迟

### `drop-late`

不等待缺口，保证交付单调，晚到包直接丢。

适合：

- 目标是最小延迟
- 不想让后到包把应用层顺序拉回去
- 能接受“把乱序转成丢包”

### `pass-through`

完全不等也不单调约束，包一到就交付。

适合：

- 应用层自己能处理乱序
- 只想把本地缓存和等待压到最低

## 延迟调优

### 最小延迟

直接用内置预设：

```bash
sudo kiritsuu -c -l 0.0.0.0:1194 -r server.example.com:9000 --profile min-latency
```

它等价于一组低延迟取舍：

- `--fec off`
- `--order-policy drop-late`
- `--reorder-window-ms 0`
- `--batch-us 0`
- `--no-mtu-probe`

这个模式的目标是尽快穿过去，不保证对乱序最友好。链路上的乱序更可能直接表现成丢包。

### 平衡模式

如果公网链路有轻微丢包或轻度乱序，推荐先从默认预设开始：

```bash
sudo kiritsuu -c -l 0.0.0.0:1194 -r server.example.com:9000 --profile balanced
```

### 显式覆盖示例

```bash
sudo kiritsuu -c \
  -l 0.0.0.0:1194 \
  -r server.example.com:9000 \
  --profile min-latency \
  --mtu-probe \
  --fec fixed:8
```

## 典型场景

### OpenVPN / UDP 服务端口伪装

服务端：

```bash
sudo kiritsuu -s -l 0.0.0.0:443 -t 127.0.0.1:1194 --profile balanced
```

客户端：

```bash
sudo kiritsuu -c -l 127.0.0.1:1194 -r server.com:443 --profile balanced

openvpn --remote 127.0.0.1 1194 udp ...
```

### WireGuard 最小延迟优先

服务端：

```bash
sudo kiritsuu -s -l 0.0.0.0:443 -t 127.0.0.1:51820 --profile min-latency
```

客户端：

```bash
sudo kiritsuu -c -l 127.0.0.1:51820 -r server.com:443 --profile min-latency
```

## 项目结构

```text
Auth/                  PSK 与认证辅助
Client/                TCP fallback 客户端
Server/                TCP fallback 服务端
Transport/             TCP fallback 传输层
Session/               TCP fallback 会话管理
Protocol/              TCP fallback 帧协议
RawTunnel/
  FakeTcp/             外层 FakeTCP persona 与状态机
  Raw/                 raw socket 与 BPF 相关
  V2/                  Raw v2 头、会话、FEC、ACK、重排
Kiritsuu.Tests/        轻量测试项目
Program.cs             CLI 入口与模式切换
```

## 运行建议

- raw 模式优先使用真实公网 IPv4。
- raw 模式下客户端和服务端都应同时升级到同一代 wire protocol。
- 如果目标是最低延迟，优先 `min-latency`，再按需一点点加功能。
- 如果目标是更稳的公网可用性，优先 `balanced` 或 `loss-tolerant`。
- 如果遇到中间盒或路径 MTU 问题，先观察 `--mtu-probe` 开关的差异。

## 许可证

GPLv3

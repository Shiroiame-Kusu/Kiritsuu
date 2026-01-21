using System.Buffers;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using Kiritsuu.Auth;
using Kiritsuu.Diagnostics;
using Kiritsuu.RawTunnel.FakeTcp;
using Kiritsuu.RawTunnel.Fec;
using Kiritsuu.RawTunnel.Raw;
using Kiritsuu.Utils;

namespace Kiritsuu.RawTunnel;

/// <summary>
/// Raw Tunnel 服务端
/// 使用 Raw Socket + Fake TCP + FEC 绕过 TCP 拥塞控制
/// 
/// 工作流程:
/// 1. 接收客户端的 Fake TCP 数据包
/// 2. FEC 解码
/// 3. 转发 UDP 到目标服务器
/// 4. 接收目标服务器的 UDP 响应
/// 5. FEC 编码
/// 6. 封装为 Fake TCP 发回客户端
/// </summary>
public sealed class RawTunnelServer : IDisposable
{
    private readonly IPAddress _listenRawAddress;
    private readonly ushort _listenRawPort;
    private readonly IPEndPoint _targetUdpEndPoint;
    private readonly int _fecDataShards;
    private readonly TimeSpan _sessionTimeout;
    private readonly int _workerCount;
    private readonly int _maxConnections;
    private readonly byte[]? _psk;  // PSK 认证密钥

    // Raw Socket
    private RawSocket? _rawSocket;

    // 客户端会话管理 (ClientEndPoint -> Session)
    private readonly ConcurrentDictionary<TcpTuple, RawClientSession> _sessions = new();

    // Worker 任务
    private readonly List<Task> _workerTasks = new();
    private Task? _rawRecvTask;
    private Task? _cleanupTask;
    private CancellationTokenSource? _cts;

    // 状态
    private volatile bool _isRunning;
    private bool _disposed;

    // 统计
    private long _rawPacketsReceived;
    private long _rawPacketsSent;
    private long _udpPacketsSent;
    private long _udpPacketsReceived;
    private long _activeConnections;
    private long _rejectedConnections;

    public bool IsRunning => _isRunning;
    public int WorkerCount => _workerCount;
    public long RawPacketsReceived => Interlocked.Read(ref _rawPacketsReceived);
    public long RawPacketsSent => Interlocked.Read(ref _rawPacketsSent);
    public long UdpPacketsSent => Interlocked.Read(ref _udpPacketsSent);
    public long UdpPacketsReceived => Interlocked.Read(ref _udpPacketsReceived);
    public long ActiveConnections => Interlocked.Read(ref _activeConnections);
    public long RejectedConnections => Interlocked.Read(ref _rejectedConnections);

    public RawTunnelServer(
        IPAddress listenRawAddress,
        ushort listenRawPort,
        IPEndPoint targetUdpEndPoint,
        int fecDataShards = 10,
        TimeSpan? sessionTimeout = null,
        int? workerCount = null,
        int? maxConnections = null,
        byte[]? psk = null)
    {
        _listenRawAddress = listenRawAddress;
        _listenRawPort = listenRawPort;
        _targetUdpEndPoint = targetUdpEndPoint;
        _fecDataShards = fecDataShards;
        _sessionTimeout = sessionTimeout ?? TimeSpan.FromMinutes(5);
        _workerCount = workerCount ?? SocketFactory.GetWorkerCount();
        _maxConnections = maxConnections ?? 10000; // 默认最大 10000 连接
        _psk = psk;
    }

    /// <summary>
    /// 启动 Raw Tunnel 服务端
    /// </summary>
    public async Task StartAsync(CancellationToken ct = default)
    {
        _cts = CancellationTokenSource.CreateLinkedTokenSource(ct);

        Log.Info($"[RawServer] Starting Raw Tunnel Server...");
        Log.Info($"[RawServer] Listen Raw: {_listenRawAddress}:{_listenRawPort}");
        Log.Info($"[RawServer] Target UDP: {_targetUdpEndPoint}");
        Log.Info($"[RawServer] FEC: {_fecDataShards}+1");
        Log.Info($"[RawServer] Workers: {_workerCount}");

        // 创建 Raw Socket
        _rawSocket = new RawSocket(_listenRawAddress);

        // 附加 BPF 过滤器（只过滤目标端口）
        int recvFd = _rawSocket.GetReceiveSocketFd();
        if (!BpfFilter.AttachServerFilter(recvFd, _listenRawPort))
        {
            Log.Warning("[RawServer] Failed to attach BPF filter, performance may be impacted");
        }

        _isRunning = true;

        // 启动 Raw 接收任务
        _rawRecvTask = Task.Run(() => RawReceiveLoopAsync(_cts.Token), _cts.Token);

        // 启动清理任务
        _cleanupTask = Task.Run(() => CleanupLoopAsync(_cts.Token), _cts.Token);

        Log.Info("[RawServer] Started, waiting for connections...");

        // 等待取消
        try
        {
            await Task.WhenAll(_rawRecvTask, _cleanupTask);
        }
        catch (OperationCanceledException)
        {
            // 正常关闭
        }
    }

    /// <summary>
    /// Raw 接收循环
    /// </summary>
    private async Task RawReceiveLoopAsync(CancellationToken ct)
    {
        var buffer = ArrayPool<byte>.Shared.Rent(65535);
        var sendBuffer = ArrayPool<byte>.Shared.Rent(65535);
        var payloadBuffer = ArrayPool<byte>.Shared.Rent(65535);

        try
        {
            Log.Debug("[RawServer] Raw receive loop started");

            while (!ct.IsCancellationRequested && _isRunning)
            {
                try
                {
                    var (received, _) = await _rawSocket!.ReceiveAsync(buffer, ct);
                    if (received <= 0) continue;

                    Interlocked.Increment(ref _rawPacketsReceived);

                    // 解析 IP 包
                    if (!IpPacket.TryParseFast(buffer.AsSpan(0, received), out var srcAddr, out var dstAddr, out _, out int ipHeaderLen, out _))
                        continue;

                    // 检查长度
                    if (received < ipHeaderLen + TcpPacket.HeaderSize)
                        continue;

                    // 解析 TCP
                    var tcpSpan = buffer.AsSpan(ipHeaderLen, received - ipHeaderLen);
                    var srcPort = TcpPacket.GetSourcePort(tcpSpan);
                    var dstPort = TcpPacket.GetDestPort(tcpSpan);
                    var flags = TcpPacket.GetFlags(tcpSpan);
                    var seqNum = TcpPacket.GetSeqNum(tcpSpan);
                    var ackNum = TcpPacket.GetAckNum(tcpSpan);
                    var tcpHeaderLen = TcpPacket.GetHeaderLength(tcpSpan);

                    // 检查目标端口
                    if (dstPort != _listenRawPort)
                        continue;

                    // 创建连接四元组
                    // 注意：使用实际接收到的目的 IP（dstAddr）而不是配置的监听地址
                    // 这样即使监听地址是 0.0.0.0，也能正确构建响应包
                    var clientEndPoint = new TcpEndPoint(srcAddr, srcPort);
                    var serverEndPoint = new TcpEndPoint(dstAddr, _listenRawPort);
                    var tuple = new TcpTuple(serverEndPoint, clientEndPoint);

                    // 处理 SYN（新连接）
                    if ((flags & TcpFlags.SYN) != 0 && (flags & TcpFlags.ACK) == 0)
                    {
                        HandleSyn(tuple, seqNum, sendBuffer);
                        continue;
                    }

                    // 获取现有会话
                    if (!_sessions.TryGetValue(tuple, out var session))
                    {
                        // 未知连接，发送 RST
                        SendRst(tuple, seqNum, tcpSpan.Length - tcpHeaderLen, sendBuffer);
                        continue;
                    }

                    // 更新活动时间
                    session.LastActivity = DateTime.UtcNow;

                    // 处理 RST
                    if ((flags & TcpFlags.RST) != 0)
                    {
                        Log.Debug($"[RawServer] RST from {clientEndPoint}");
                        RemoveSession(tuple);
                        continue;
                    }

                    // 处理 FIN
                    if ((flags & TcpFlags.FIN) != 0)
                    {
                        Log.Debug($"[RawServer] FIN from {clientEndPoint}");
                        SendFinAck(session, sendBuffer);
                        RemoveSession(tuple);
                        continue;
                    }

                    // 处理 ACK（完成握手或确认数据）
                    if ((flags & TcpFlags.ACK) != 0)
                    {
                        if (session.State == FakeTcpState.SynReceived)
                        {
                            // 如果启用了 PSK 认证，验证认证数据
                            if (PskAuth.IsEnabled(_psk))
                            {
                                // 提取认证 payload
                                var payloadLen = tcpSpan.Length - tcpHeaderLen;
                                if (payloadLen < PskAuth.AuthPayloadSize)
                                {
                                    Log.Warning($"[RawServer] Auth failed: payload too small from {clientEndPoint}");
                                    SendRst(tuple, seqNum, payloadLen, sendBuffer);
                                    RemoveSession(tuple);
                                    continue;
                                }
                                
                                var authPayload = tcpSpan.Slice(tcpHeaderLen, PskAuth.AuthPayloadSize);
                                // 使用 session 中保存的 server_nonce（即发送 SYN-ACK 时的 seq 号）
                                uint serverNonce = session.ServerNonce;
                                
                                if (!PskAuth.VerifyAuthPayload(authPayload, _psk!, serverNonce))
                                {
                                    Log.Warning($"[RawServer] Auth failed: invalid HMAC from {clientEndPoint}");
                                    SendRst(tuple, seqNum, payloadLen, sendBuffer);
                                    RemoveSession(tuple);
                                    Interlocked.Increment(ref _rejectedConnections);
                                    continue;
                                }
                                
                                Log.Debug($"[RawServer] Auth successful from {clientEndPoint}");
                            }
                            
                            session.State = FakeTcpState.Established;
                            // 处理握手完成
                            var result = session.FakeTcpConnection.ProcessPacket(flags, seqNum, ackNum, ReadOnlySpan<byte>.Empty);
                            Log.Info($"[RawServer] Connection established: {clientEndPoint}, ProcessPacket result={result}, FakeTcpState={session.FakeTcpConnection.State}");
                            continue;
                        }
                        
                        // 处理 TCP Keep-Alive 探测（纯 ACK 无数据）- 回复 ACK
                        // Keep-Alive 探测的特征：seq = expected_seq - 1，无 payload
                        if (tcpSpan.Length == tcpHeaderLen && session.State == FakeTcpState.Established)
                        {
                            // 发送 ACK 作为 Keep-Alive 响应（使用正常的 seq/ack 号）
                            SendKeepAliveResponse(session, sendBuffer);
                            continue;
                        }
                    }

                    // 处理数据
                    if (tcpSpan.Length > tcpHeaderLen && session.State == FakeTcpState.Established)
                    {
                        // 复制 payload 到缓冲区（避免 Span 在 async 中使用）
                        var payloadLen = tcpSpan.Length - tcpHeaderLen;
                        tcpSpan.Slice(tcpHeaderLen, payloadLen).CopyTo(payloadBuffer);

                        // 检查是否是 MTU 探测包
                        if (payloadLen >= MtuProbe.FecHeaderSize && 
                            MtuProbe.TryParseProbe(payloadBuffer.AsSpan(0, payloadLen), out var probeType, out var probeId, out var probeSize))
                        {
                            Log.Debug($"[RawServer] Received probe packet: type={probeType}, probeId={probeId}, payloadLen={payloadLen}");
                            if (probeType == Fec.FecPacketType.MtuProbe)
                            {
                                // 响应 MTU 探测
                                HandleMtuProbe(session, probeId, payloadLen, sendBuffer);
                                continue;
                            }
                        }

                        await HandleDataAsync(session, payloadBuffer.AsMemory(0, payloadLen), ct);
                    }
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch (Exception ex)
                {
                    Log.Warning($"[RawServer] Raw receive error: {ex.Message}");
                }
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
            ArrayPool<byte>.Shared.Return(sendBuffer);
            ArrayPool<byte>.Shared.Return(payloadBuffer);
        }

        Log.Debug("[RawServer] Raw receive loop stopped");
    }

    /// <summary>
    /// 处理 SYN 包（新连接）- 同步版本
    /// </summary>
    private void HandleSyn(TcpTuple tuple, uint clientSeq, byte[] sendBuffer)
    {
        var clientEndPoint = tuple.Remote;
        
        Log.Debug($"[RawServer] SYN from {clientEndPoint}");

        // 使用 GetOrAdd 配合 valueFactory 来正确处理连接数限制
        // 如果会话已存在，直接使用；如果需要创建新会话，在创建时检查限制
        var session = _sessions.GetOrAdd(tuple, t => 
        {
            // 检查连接数限制（在创建新会话时检查）
            if (Interlocked.Read(ref _activeConnections) >= _maxConnections)
            {
                // 返回 null 会导致 GetOrAdd 失败，我们需要另一种方式处理
                // 使用标记来表示需要拒绝
                return null!;
            }
            return CreateSession(t);
        });

        // 如果 valueFactory 返回 null（达到限制），需要移除并拒绝
        if (session == null)
        {
            _sessions.TryRemove(tuple, out _);
            Log.Warning($"[RawServer] Connection limit reached ({_maxConnections}), rejecting {clientEndPoint}");
            Interlocked.Increment(ref _rejectedConnections);
            
            // 发送 RST 拒绝连接
            int rstLen = TcpPacket.BuildFullPacket(
                sendBuffer,
                tuple.Local.Address,
                tuple.Local.Port,
                tuple.Remote.Address,
                tuple.Remote.Port,
                0,
                clientSeq + 1,
                TcpFlags.RST | TcpFlags.ACK,
                ReadOnlySpan<byte>.Empty,
                (ushort)Random.Shared.Next());
            SendRawPacket(sendBuffer.AsSpan(0, rstLen), new IPEndPoint(clientEndPoint.Address, clientEndPoint.Port));
            return;
        }

        // 生成 SYN-ACK
        int synAckLen = session.FakeTcpConnection.BuildSynAckPacket(sendBuffer, clientSeq);
        
        // 保存 ServerNonce 用于 PSK 认证（使用初始 seq 号）
        session.ServerNonce = session.FakeTcpConnection.InitialSeq;

        // 发送
        SendRawPacket(sendBuffer.AsSpan(0, synAckLen), new IPEndPoint(clientEndPoint.Address, clientEndPoint.Port));
        Interlocked.Increment(ref _rawPacketsSent);

        session.State = FakeTcpState.SynReceived;
        Log.Debug($"[RawServer] SYN-ACK sent to {clientEndPoint}");
    }

    /// <summary>
    /// 处理数据包 - 异步版本
    /// </summary>
    private async Task HandleDataAsync(RawClientSession session, ReadOnlyMemory<byte> payload, CancellationToken ct)
    {
        // FEC 解码
        var decodeBuffer = ArrayPool<byte>.Shared.Rent(65535);
        try
        {
            if (session.FecDecoder.Decode(payload.Span, decodeBuffer, out int decodedLen))
            {
                // 解码成功，转发到目标 UDP
                await ForwardToUdpAsync(session, decodeBuffer.AsMemory(0, decodedLen), ct);
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(decodeBuffer);
        }
    }

    /// <summary>
    /// 转发数据到目标 UDP 服务器
    /// </summary>
    private async Task ForwardToUdpAsync(RawClientSession session, ReadOnlyMemory<byte> data, CancellationToken ct)
    {
        try
        {
            await session.UdpSocket.SendToAsync(data, SocketFlags.None, _targetUdpEndPoint, ct);
            Interlocked.Increment(ref _udpPacketsSent);
        }
        catch (Exception ex)
        {
            Log.Warning($"[RawServer] UDP forward error: {ex.Message}");
        }
    }

    /// <summary>
    /// 发送 RST 包 - 同步版本
    /// </summary>
    private void SendRst(TcpTuple tuple, uint clientSeq, int payloadLen, byte[] sendBuffer)
    {
        int rstLen = TcpPacket.BuildFullPacket(
            sendBuffer,
            tuple.Local.Address,
            tuple.Local.Port,
            tuple.Remote.Address,
            tuple.Remote.Port,
            0,
            clientSeq + (uint)payloadLen + 1,
            TcpFlags.RST | TcpFlags.ACK,
            ReadOnlySpan<byte>.Empty,
            (ushort)Random.Shared.Next());

        SendRawPacket(sendBuffer.AsSpan(0, rstLen), new IPEndPoint(tuple.Remote.Address, tuple.Remote.Port));
        Interlocked.Increment(ref _rawPacketsSent);
    }

    /// <summary>
    /// 发送 FIN-ACK 包 - 同步版本
    /// </summary>
    private void SendFinAck(RawClientSession session, byte[] sendBuffer)
    {
        int finAckLen = session.FakeTcpConnection.BuildFinPacket(sendBuffer);
        var remoteEp = new IPEndPoint(session.Tuple.Remote.Address, session.Tuple.Remote.Port);
        SendRawPacket(sendBuffer.AsSpan(0, finAckLen), remoteEp);
        Interlocked.Increment(ref _rawPacketsSent);
    }

    /// <summary>
    /// 发送 TCP Keep-Alive 响应 ACK 包 - 同步版本
    /// 真实的 Keep-Alive 响应是一个正常的 ACK 包，携带当前期望的序列号
    /// </summary>
    private void SendKeepAliveResponse(RawClientSession session, byte[] sendBuffer)
    {
        int ackLen;
        lock (session.SendLock)
        {
            ackLen = session.FakeTcpConnection.BuildAckPacket(sendBuffer);
        }
        var remoteEp = new IPEndPoint(session.Tuple.Remote.Address, session.Tuple.Remote.Port);
        SendRawPacket(sendBuffer.AsSpan(0, ackLen), remoteEp);
        Interlocked.Increment(ref _rawPacketsSent);
        Log.Debug($"[RawServer] Keep-Alive response sent to {session.Tuple.Remote}");
    }

    /// <summary>
    /// 处理 MTU 探测包 - 回复同样大小的 ACK 包用于双向 MTU 测试
    /// </summary>
    private void HandleMtuProbe(RawClientSession session, uint probeId, int receivedSize, byte[] sendBuffer)
    {
        // receivedSize 是整个 FEC payload 大小（含 FEC header）
        // 需要计算出不含 header 的 payload 大小
        int payloadSize = receivedSize - MtuProbe.FecHeaderSize;
        if (payloadSize < 0) payloadSize = 0;
        
        // 更新 session 的 MaxPayloadSize（MTU 探测是二分查找，会逐步确定最大值）
        // 能收到探测包说明这个大小是双向支持的
        session.UpdateMaxPayloadSize(payloadSize);
        
        // 构建探测响应（与探测包相同大小，用于测试反向 MTU）
        var probeAckBuffer = ArrayPool<byte>.Shared.Rent(receivedSize);
        try
        {
            int probeAckLen = MtuProbe.BuildProbeAckPacket(probeAckBuffer, probeId, payloadSize);

            // 封装为 Fake TCP
            int tcpLen;
            lock (session.SendLock)
            {
                Log.Debug($"[RawServer] FakeTcpConnection.State={session.FakeTcpConnection.State}, session.State={session.State}");
                tcpLen = session.FakeTcpConnection.BuildDataPacket(sendBuffer, probeAckBuffer.AsSpan(0, probeAckLen));
            }

            var remoteEp = new IPEndPoint(session.Tuple.Remote.Address, session.Tuple.Remote.Port);
            SendRawPacket(sendBuffer.AsSpan(0, tcpLen), remoteEp);
            Interlocked.Increment(ref _rawPacketsSent);
            
            Log.Debug($"[RawServer] MTU probe ACK sent to {session.Tuple.Remote}, payloadSize={payloadSize}, totalLen={probeAckLen}");
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(probeAckBuffer);
        }
    }

    /// <summary>
    /// 发送原始 IP 包 - 同步版本
    /// </summary>
    private void SendRawPacket(ReadOnlySpan<byte> packet, IPEndPoint destination)
    {
        _rawSocket?.Send(packet, destination);
    }

    /// <summary>
    /// 发送原始 IP 包 - 异步版本
    /// </summary>
    private async ValueTask SendRawPacketAsync(ReadOnlyMemory<byte> packet, IPEndPoint destination, CancellationToken ct)
    {
        if (_rawSocket == null) return;
        await _rawSocket.SendAsync(packet, destination, ct);
    }

    /// <summary>
    /// 创建新会话
    /// </summary>
    private RawClientSession CreateSession(TcpTuple tuple)
    {
        var session = new RawClientSession(
            tuple, 
            _fecDataShards, 
            _targetUdpEndPoint,
            () => Interlocked.Increment(ref _udpPacketsSent));

        // 启动 UDP 接收任务
        session.UdpReceiveTask = Task.Run(() => UdpReceiveLoopAsync(session, _cts!.Token));

        Interlocked.Increment(ref _activeConnections);
        Log.Debug($"[RawServer] Session created: {tuple.Remote}");

        return session;
    }

    /// <summary>
    /// 移除会话
    /// </summary>
    private void RemoveSession(TcpTuple tuple)
    {
        if (_sessions.TryRemove(tuple, out var session))
        {
            session.Dispose();
            Interlocked.Decrement(ref _activeConnections);
            Log.Debug($"[RawServer] Session removed: {tuple.Remote}");
        }
    }

    /// <summary>
    /// UDP 接收循环（从目标服务器接收响应，转发回客户端）
    /// </summary>
    private async Task UdpReceiveLoopAsync(RawClientSession session, CancellationToken ct)
    {
        var buffer = ArrayPool<byte>.Shared.Rent(65535);
        var fecBuffer = ArrayPool<byte>.Shared.Rent(65535);
        var parityBuffer = ArrayPool<byte>.Shared.Rent(65535);
        var sendBuffer = ArrayPool<byte>.Shared.Rent(65535);

        try
        {
            // 设置 socket 接收超时代替 CancellationTokenSource
            session.UdpSocket.ReceiveTimeout = 1000; // 1 秒超时
            
            while (!ct.IsCancellationRequested && (session.State == FakeTcpState.Established || session.State == FakeTcpState.SynReceived))
            {
                try
                {
                    // 使用同步接收+超时代替异步+CancellationTokenSource
                    // 这样避免每次循环创建新的 CTS
                    int received;
                    EndPoint remoteEp = new IPEndPoint(IPAddress.Any, 0);
                    
                    try
                    {
                        received = session.UdpSocket.ReceiveFrom(buffer, SocketFlags.None, ref remoteEp);
                    }
                    catch (SocketException ex) when (ex.SocketErrorCode == SocketError.TimedOut || 
                                                       ex.SocketErrorCode == SocketError.WouldBlock)
                    {
                        // 超时，检查取消状态后继续
                        continue;
                    }

                    if (received <= 0) continue;

                    Interlocked.Increment(ref _udpPacketsReceived);

                    // 更新活动时间
                    session.LastActivity = DateTime.UtcNow;

                    // 只有在连接建立后才发送数据
                    if (session.State != FakeTcpState.Established)
                        continue;

                    // FEC 编码
                    session.FecEncoder.Encode(
                        buffer.AsSpan(0, received),
                        fecBuffer,
                        out int encodedLen,
                        parityBuffer,
                        out int parityLen);

                    // 发送数据包
                    if (encodedLen > 0)
                    {
                        int packetLen;
                        lock (session.SendLock)
                        {
                            packetLen = session.FakeTcpConnection.BuildDataPacket(sendBuffer, fecBuffer.AsSpan(0, encodedLen));
                        }
                        var clientEp = new IPEndPoint(session.Tuple.Remote.Address, session.Tuple.Remote.Port);
                        await SendRawPacketAsync(sendBuffer.AsMemory(0, packetLen), clientEp, ct);
                        Interlocked.Increment(ref _rawPacketsSent);
                    }

                    // 发送奇偶校验包
                    if (parityLen > 0)
                    {
                        int packetLen;
                        lock (session.SendLock)
                        {
                            packetLen = session.FakeTcpConnection.BuildDataPacket(sendBuffer, parityBuffer.AsSpan(0, parityLen));
                        }
                        var clientEp = new IPEndPoint(session.Tuple.Remote.Address, session.Tuple.Remote.Port);
                        await SendRawPacketAsync(sendBuffer.AsMemory(0, packetLen), clientEp, ct);
                        Interlocked.Increment(ref _rawPacketsSent);
                    }
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch (SocketException ex) when (ex.SocketErrorCode == SocketError.OperationAborted)
                {
                    break;
                }
                catch (ObjectDisposedException)
                {
                    // Session 已被释放，正常退出
                    break;
                }
                catch (Exception ex)
                {
                    // 忽略 disposed 对象的错误日志
                    if (!ex.Message.Contains("disposed", StringComparison.OrdinalIgnoreCase))
                    {
                        Log.Warning($"[RawServer] UDP receive error: {ex.Message}");
                    }
                }
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
            ArrayPool<byte>.Shared.Return(fecBuffer);
            ArrayPool<byte>.Shared.Return(parityBuffer);
            ArrayPool<byte>.Shared.Return(sendBuffer);
        }
    }

    /// <summary>
    /// 清理过期会话
    /// </summary>
    private async Task CleanupLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(TimeSpan.FromSeconds(30), ct);

                var now = DateTime.UtcNow;
                var expiredTuples = _sessions
                    .Where(kvp => now - kvp.Value.LastActivity > _sessionTimeout)
                    .Select(kvp => kvp.Key)
                    .ToList();

                foreach (var tuple in expiredTuples)
                {
                    Log.Debug($"[RawServer] Session timeout: {tuple.Remote}");
                    RemoveSession(tuple);
                }

                if (expiredTuples.Count > 0)
                {
                    Log.Info($"[RawServer] Cleaned up {expiredTuples.Count} expired sessions, active: {ActiveConnections}");
                }
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (Exception ex)
            {
                Log.Warning($"[RawServer] Cleanup error: {ex.Message}");
            }
        }
    }

    /// <summary>
    /// 获取统计信息
    /// </summary>
    public string GetStatistics()
    {
        return $"Connections: {ActiveConnections}, Rejected: {RejectedConnections}, Raw Recv: {RawPacketsReceived}, Raw Sent: {RawPacketsSent}, " +
               $"UDP Sent: {UdpPacketsSent}, UDP Recv: {UdpPacketsReceived}";
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;

        _isRunning = false;
        _cts?.Cancel();

        foreach (var session in _sessions.Values)
        {
            try { session.Dispose(); }
            catch { }
        }
        _sessions.Clear();

        _rawSocket?.Dispose();
        _cts?.Dispose();

        Log.Info("[RawServer] Disposed");
    }
}

/// <summary>
/// 客户端会话
/// </summary>
internal sealed class RawClientSession : IDisposable
{
    public TcpTuple Tuple { get; }
    public FakeTcpConnection FakeTcpConnection { get; }
    public FecEncoder FecEncoder { get; private set; }
    public FecDecoder FecDecoder { get; private set; }
    public Socket UdpSocket { get; }
    public Task? UdpReceiveTask { get; set; }
    public FakeTcpState State { get; set; }
    public DateTime LastActivity { get; set; }
    public object SendLock { get; } = new();
    public uint ServerNonce { get; set; }  // 用于 PSK 认证的 server nonce (SYN-ACK 的 seq 号)
    public int MaxPayloadSize { get; private set; }  // MTU 探测确定的最大负载大小
    
    private readonly int _fecDataShards;
    private readonly IPEndPoint _targetEndPoint;
    private readonly Action _onPacketForwarded;

    private bool _disposed;

    public RawClientSession(TcpTuple tuple, int fecDataShards, IPEndPoint targetEndPoint, Action onPacketForwarded)
    {
        Tuple = tuple;
        _fecDataShards = fecDataShards;
        _targetEndPoint = targetEndPoint;
        _onPacketForwarded = onPacketForwarded;
        FakeTcpConnection = new FakeTcpConnection(tuple, isServer: true);
        // 初始化时使用默认 MTU，待 MTU 探测完成后会更新
        MaxPayloadSize = MtuProbe.GetDefaultPayloadSize();
        FecEncoder = new FecEncoder(fecDataShards, maxPayloadSize: MaxPayloadSize);
        FecDecoder = new FecDecoder(fecDataShards, maxPayloadSize: MaxPayloadSize);
        State = FakeTcpState.Listen;
        LastActivity = DateTime.UtcNow;
        
        // 订阅 FEC 解码器的恢复包事件
        FecDecoder.OnPacketDecoded += OnFecPacketRecovered;

        // 创建 UDP Socket（连接到目标服务器）
        UdpSocket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        UdpSocket.Bind(new IPEndPoint(IPAddress.Any, 0));
    }
    
    /// <summary>
    /// FEC 恢复包回调 - 转发到目标 UDP
    /// </summary>
    private void OnFecPacketRecovered(uint groupId, int seqInGroup, ReadOnlyMemory<byte> data)
    {
        if (_disposed || State != FakeTcpState.Established)
            return;
            
        try
        {
            UdpSocket.SendTo(data.Span, SocketFlags.None, _targetEndPoint);
            _onPacketForwarded();
            Log.Debug($"[RawServer] Forwarded recovered FEC packet (group={groupId}, seq={seqInGroup})");
        }
        catch (Exception ex)
        {
            Log.Warning($"[RawServer] Failed to forward recovered packet: {ex.Message}");
        }
    }

    /// <summary>
    /// 更新最大负载大小（在 MTU 探测过程中调用）
    /// 如果新的大小大于当前值，会重新创建 FEC 编码器/解码器
    /// </summary>
    public void UpdateMaxPayloadSize(int payloadSize)
    {
        if (payloadSize <= MaxPayloadSize)
            return;  // 只在增大时更新（MTU 探测是递增的）
            
        Log.Debug($"[RawServer] Updating MaxPayloadSize: {MaxPayloadSize} -> {payloadSize}");
        MaxPayloadSize = payloadSize;
        
        // 重新创建 FEC 编码器和解码器
        var oldEncoder = FecEncoder;
        var oldDecoder = FecDecoder;
        
        FecEncoder = new FecEncoder(_fecDataShards, maxPayloadSize: MaxPayloadSize);
        
        var newDecoder = new FecDecoder(_fecDataShards, maxPayloadSize: MaxPayloadSize);
        newDecoder.OnPacketDecoded += OnFecPacketRecovered;
        FecDecoder = newDecoder;
        
        // 清理旧的
        oldDecoder.OnPacketDecoded -= OnFecPacketRecovered;
        oldEncoder.Dispose();
        oldDecoder.Dispose();
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        
        // 取消订阅
        FecDecoder.OnPacketDecoded -= OnFecPacketRecovered;

        try { UdpSocket.Dispose(); }
        catch { }

        FakeTcpConnection.Dispose();
        FecEncoder.Dispose();
        FecDecoder.Dispose();
    }
}

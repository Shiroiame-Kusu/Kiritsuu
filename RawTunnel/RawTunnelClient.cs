using System.Buffers;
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
/// Raw Tunnel 客户端
/// 使用 Raw Socket + Fake TCP + FEC 绕过 TCP 拥塞控制
/// 
/// 工作流程:
/// 1. 接收本地 UDP 数据包
/// 2. FEC 编码
/// 3. 封装为 Fake TCP 数据包
/// 4. 通过 Raw Socket 发送
/// 5. 接收服务端的 Fake TCP 响应
/// 6. FEC 解码
/// 7. 转发给原始 UDP 客户端
/// 
/// 注意：此客户端设计为单客户端模式，所有响应转发给最后活跃的客户端
/// </summary>
public sealed class RawTunnelClient : IDisposable
{
    private readonly IPEndPoint _localUdpEndPoint;
    private readonly IPEndPoint _serverRawEndPoint;
    private readonly IPAddress _localRawAddress;
    private readonly ushort _localRawPort;
    private readonly int _fecDataShards;
    private readonly TimeSpan _sessionTimeout;
    private readonly TimeSpan _handshakeTimeout;
    private readonly TimeSpan _heartbeatInterval;
    private readonly int _workerCount;
    private readonly bool _enableMtuProbe;
    private readonly byte[]? _psk;  // PSK 认证密钥

    // MTU 探测结果
    private int _maxPayloadSize;

    // UDP 层
    private readonly List<Socket> _udpSockets = new();
    
    // 最后一个活跃的 UDP 客户端（用于响应转发）
    private volatile IPEndPoint? _lastActiveClient;
    private DateTime _lastClientActivity;
    private readonly object _clientLock = new();

    // Raw Socket + Fake TCP
    private RawSocket? _rawSocket;
    private FakeTcpConnection? _fakeTcpConnection;

    // FEC - 每个 worker 独立的编码器，避免不同来源的数据混合到同一个 FEC 分组
    private FecEncoder[]? _fecEncoders;
    private FecDecoder? _fecDecoder;

    // Worker 任务
    private readonly List<Task> _workerTasks = new();
    private Task? _rawRecvTask;
    private Task? _heartbeatTask;
    private CancellationTokenSource? _cts;

    // 发送缓冲区 - 每个 worker 一个，避免竞争
    private readonly byte[][] _sendBuffers;
    private readonly object[] _sendLocks;

    // 状态
    private volatile bool _isConnected;
    private bool _disposed;

    // 统计
    private long _udpPacketsReceived;
    private long _rawPacketsSent;
    private long _rawPacketsReceived;
    private long _udpPacketsSent;

    public bool IsConnected => _isConnected;
    public int WorkerCount => _workerCount;
    public long UdpPacketsReceived => Interlocked.Read(ref _udpPacketsReceived);
    public long RawPacketsSent => Interlocked.Read(ref _rawPacketsSent);
    public long RawPacketsReceived => Interlocked.Read(ref _rawPacketsReceived);
    public long UdpPacketsSent => Interlocked.Read(ref _udpPacketsSent);
    public long FecPacketsRecovered => _fecDecoder?.PacketsRecovered ?? 0;

    public RawTunnelClient(
        IPEndPoint localUdpEndPoint,
        IPEndPoint serverRawEndPoint,
        IPAddress localRawAddress,
        ushort localRawPort,
        int fecDataShards = 10,
        TimeSpan? sessionTimeout = null,
        TimeSpan? handshakeTimeout = null,
        int? workerCount = null,
        bool enableMtuProbe = true,
        byte[]? psk = null)
    {
        _localUdpEndPoint = localUdpEndPoint;
        _serverRawEndPoint = serverRawEndPoint;
        _localRawAddress = localRawAddress;
        _localRawPort = localRawPort;
        _fecDataShards = fecDataShards;
        _sessionTimeout = sessionTimeout ?? TimeSpan.FromMinutes(5);
        _handshakeTimeout = handshakeTimeout ?? TimeSpan.FromSeconds(10);
        _heartbeatInterval = TimeSpan.FromSeconds(30); // 心跳间隔 30 秒
        _workerCount = workerCount ?? SocketFactory.GetWorkerCount();
        _enableMtuProbe = enableMtuProbe;
        _psk = psk;
        _maxPayloadSize = MtuProbe.GetDefaultPayloadSize(); // 默认值，探测后更新
        
        // 为每个 worker 分配独立的发送缓冲区和锁
        _sendBuffers = new byte[Math.Max(_workerCount, 1) + 1][]; // +1 for raw recv
        _sendLocks = new object[_sendBuffers.Length];
        for (int i = 0; i < _sendBuffers.Length; i++)
        {
            _sendBuffers[i] = new byte[65535];
            _sendLocks[i] = new object();
        }
    }

    /// <summary>
    /// 启动 Raw Tunnel 客户端
    /// </summary>
    public async Task StartAsync(CancellationToken ct = default)
    {
        _cts = CancellationTokenSource.CreateLinkedTokenSource(ct);

        Log.Info($"[RawClient] Starting Raw Tunnel Client...");
        Log.Info($"[RawClient] Local UDP: {_localUdpEndPoint}");
        Log.Info($"[RawClient] Server Raw: {_serverRawEndPoint}");
        Log.Info($"[RawClient] Local Raw: {_localRawAddress}:{_localRawPort}");
        Log.Info($"[RawClient] FEC: {_fecDataShards}+1");
        Log.Info($"[RawClient] Workers: {_workerCount}");
        Log.Info($"[RawClient] MTU Probe: {(_enableMtuProbe ? "Enabled" : "Disabled")}");

        // 创建 Raw Socket（FEC 在握手后根据 MTU 探测结果初始化）
        _rawSocket = new RawSocket(_localRawAddress);

        // 附加 BPF 过滤器
        int recvFd = _rawSocket.GetReceiveSocketFd();
        if (!BpfFilter.AttachFilter(recvFd, _serverRawEndPoint.Address, (ushort)_serverRawEndPoint.Port, _localRawPort))
        {
            Log.Warning("[RawClient] Failed to attach BPF filter, performance may be impacted");
        }

        // 创建 UDP Sockets
        for (int i = 0; i < _workerCount; i++)
        {
            var socket = SocketFactory.CreateUdpSocket(_localUdpEndPoint, reusePort: true);
            _udpSockets.Add(socket);
        }

        // 主循环
        await RunAsync(_cts.Token);
    }

    private async Task RunAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                // 创建 Fake TCP 连接
                await EstablishFakeTcpConnectionAsync(ct);

                if (!_isConnected)
                {
                    Log.Warning("[RawClient] Failed to establish Fake TCP connection, retrying...");
                    await Task.Delay(TimeSpan.FromSeconds(3), ct);
                    continue;
                }

                Log.Info("[RawClient] Fake TCP connection established");

                // MTU 探测（握手成功后）
                if (_enableMtuProbe && _rawSocket != null && _fakeTcpConnection != null)
                {
                    try
                    {
                        _maxPayloadSize = await MtuProbe.ProbeAsync(
                            _rawSocket, _fakeTcpConnection, _serverRawEndPoint, ct);
                    }
                    catch (Exception ex)
                    {
                        Log.Warning($"[RawClient] MTU probe failed, using default: {ex.Message}");
                        _maxPayloadSize = MtuProbe.GetDefaultPayloadSize();
                    }
                }

                // 初始化 FEC（使用探测到的 MTU）
                InitializeFec();

                // 启动 UDP Workers
                _workerTasks.Clear();
                for (int i = 0; i < _workerCount; i++)
                {
                    var workerId = i;
                    var socket = _udpSockets[i];
                    _workerTasks.Add(Task.Run(() => UdpWorkerLoopAsync(socket, workerId, ct), ct));
                }

                // 启动 Raw 接收任务
                _rawRecvTask = Task.Run(() => RawReceiveLoopAsync(ct), ct);

                // 启动心跳任务
                _heartbeatTask = Task.Run(() => HeartbeatLoopAsync(ct), ct);

                // 等待任务完成或取消
                await Task.WhenAny(_workerTasks.Concat(new[] { _rawRecvTask, _heartbeatTask }));

                // 如果有任务异常退出，重新建立连接
                if (!ct.IsCancellationRequested)
                {
                    Log.Warning("[RawClient] Connection lost, reconnecting...");
                    _isConnected = false;
                    
                    // 等待所有任务完成后再重连，避免旧任务访问已释放的 FEC 编码器
                    await WaitForTasksAsync();
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                Log.Error($"[RawClient] Error: {ex.Message}");
                _isConnected = false;
                await Task.Delay(TimeSpan.FromSeconds(3), ct);
            }
        }
    }

    /// <summary>
    /// 初始化 FEC 编码器和解码器（使用探测到的 MTU）
    /// </summary>
    private void InitializeFec()
    {
        // 释放旧的编码器
        if (_fecEncoders != null)
        {
            foreach (var encoder in _fecEncoders)
            {
                encoder?.Dispose();
            }
        }
        
        // 取消订阅旧的回调后再释放
        if (_fecDecoder != null)
        {
            _fecDecoder.OnPacketDecoded -= OnFecPacketDecoded;
            _fecDecoder.Dispose();
        }

        // 创建新的编码器（使用探测到的负载大小）
        // 每个 Worker 使用不同的 workerId，确保 GroupId 不冲突
        Log.Info($"[RawClient] Initializing FEC with max payload: {_maxPayloadSize} bytes");
        
        _fecEncoders = new FecEncoder[Math.Max(_workerCount, 1)];
        for (int i = 0; i < _fecEncoders.Length; i++)
        {
            _fecEncoders[i] = new FecEncoder(_fecDataShards, _maxPayloadSize, workerId: i);
        }
        
        _fecDecoder = new FecDecoder(_fecDataShards, _maxPayloadSize);
        _fecDecoder.OnPacketDecoded += OnFecPacketDecoded;
    }

    /// <summary>
    /// 建立 Fake TCP 连接（三次握手）
    /// </summary>
    private async Task EstablishFakeTcpConnectionAsync(CancellationToken ct)
    {
        var localEndPoint = new TcpEndPoint(_localRawAddress, _localRawPort);
        var remoteEndPoint = new TcpEndPoint(_serverRawEndPoint.Address, (ushort)_serverRawEndPoint.Port);
        var tuple = new TcpTuple(localEndPoint, remoteEndPoint);

        _fakeTcpConnection?.Dispose();
        _fakeTcpConnection = new FakeTcpConnection(tuple, isServer: false);

        // 使用最后一个发送缓冲区用于握手
        var handshakeBuffer = _sendBuffers[^1];
        var handshakeLock = _sendLocks[^1];

        // 发送 SYN
        int synLen;
        lock (handshakeLock)
        {
            synLen = _fakeTcpConnection.BuildSynPacket(handshakeBuffer);
        }
        await SendRawPacketAsync(handshakeBuffer.AsMemory(0, synLen), ct);
        Log.Debug("[RawClient] SYN sent");

        // 等待 SYN-ACK
        using var timeoutCts = new CancellationTokenSource(_handshakeTimeout);
        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(ct, timeoutCts.Token);

        var recvBuffer = ArrayPool<byte>.Shared.Rent(65535);
        try
        {
            while (!linkedCts.Token.IsCancellationRequested)
            {
                var (received, _) = await _rawSocket!.ReceiveAsync(recvBuffer, linkedCts.Token);
                if (received <= 0) continue;

                // 解析 IP 包
                if (!IpPacket.TryParseFast(recvBuffer.AsSpan(0, received), out var srcAddr, out _, out _, out int ipHeaderLen, out _))
                    continue;

                // 检查是否来自服务端
                if (!srcAddr.Equals(_serverRawEndPoint.Address))
                    continue;

                // 解析 TCP 头
                var tcpData = recvBuffer.AsSpan(ipHeaderLen, received - ipHeaderLen);
                if (tcpData.Length < TcpPacket.HeaderSize)
                    continue;

                var flags = TcpPacket.GetFlags(tcpData);
                var srcPort = TcpPacket.GetSourcePort(tcpData);
                var dstPort = TcpPacket.GetDestPort(tcpData);

                // 检查端口
                if (srcPort != _serverRawEndPoint.Port || dstPort != _localRawPort)
                    continue;

                // 处理 SYN-ACK
                if ((flags & (TcpFlags.SYN | TcpFlags.ACK)) == (TcpFlags.SYN | TcpFlags.ACK))
                {
                    Log.Debug("[RawClient] SYN-ACK received");

                    // 获取服务端序列号（用作 server_nonce）
                    uint serverSeq = TcpPacket.GetSeqNum(tcpData);

                    // 发送 ACK（如果启用 PSK，携带认证数据）
                    int ackLen;
                    lock (handshakeLock)
                    {
                        if (PskAuth.IsEnabled(_psk))
                        {
                            // 构建认证 payload
                            Span<byte> authPayload = stackalloc byte[PskAuth.AuthPayloadSize];
                            PskAuth.BuildAuthPayload(authPayload, _psk!, serverSeq);
                            ackLen = _fakeTcpConnection.BuildAckPacketWithPayload(handshakeBuffer, serverSeq + 1, authPayload);
                            Log.Debug("[RawClient] ACK with auth payload");
                        }
                        else
                        {
                            ackLen = _fakeTcpConnection.BuildAckPacket(handshakeBuffer, serverSeq + 1);
                        }
                    }
                    await SendRawPacketAsync(handshakeBuffer.AsMemory(0, ackLen), ct);
                    Log.Debug("[RawClient] ACK sent");

                    _isConnected = true;
                    return;
                }
            }
        }
        catch (OperationCanceledException)
        {
            Log.Warning("[RawClient] Handshake timeout");
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(recvBuffer);
        }
    }

    /// <summary>
    /// UDP Worker 循环（接收本地 UDP，转发到 Raw）
    /// </summary>
    private async Task UdpWorkerLoopAsync(Socket socket, int workerId, CancellationToken ct)
    {
        var buffer = ArrayPool<byte>.Shared.Rent(65535);
        var fecBuffer = ArrayPool<byte>.Shared.Rent(65535);
        var parityBuffer = ArrayPool<byte>.Shared.Rent(65535);
        
        // 使用 worker 专属的发送缓冲区
        var sendBuffer = _sendBuffers[workerId];
        var sendLock = _sendLocks[workerId];
        
        // 使用 worker 专属的 FEC 编码器
        var fecEncoder = _fecEncoders![workerId];

        try
        {
            Log.Debug($"[RawClient] UDP Worker {workerId} started");

            while (!ct.IsCancellationRequested && _isConnected && !_disposed)
            {
                try
                {
                    // 检查编码器是否仍然有效（可能在重连时被替换）
                    if (_fecEncoders == null || workerId >= _fecEncoders.Length || _fecEncoders[workerId] != fecEncoder)
                    {
                        Log.Debug($"[RawClient] UDP Worker {workerId} FEC encoder changed, exiting");
                        break;
                    }
                    
                    var result = await socket.ReceiveFromAsync(buffer, SocketFlags.None, new IPEndPoint(IPAddress.Any, 0), ct);
                    int received = result.ReceivedBytes;
                    var clientEndPoint = (IPEndPoint)result.RemoteEndPoint;

                    if (received <= 0) continue;

                    Interlocked.Increment(ref _udpPacketsReceived);

                    // 记录最后活跃的客户端（用于响应转发）
                    lock (_clientLock)
                    {
                        _lastActiveClient = clientEndPoint;
                        _lastClientActivity = DateTime.UtcNow;
                    }

                    // FEC 编码（使用 worker 专属编码器，避免不同来源数据混合）
                    fecEncoder.Encode(
                        buffer.AsSpan(0, received),
                        fecBuffer,
                        out int encodedLen,
                        parityBuffer,
                        out int parityLen);

                    // 发送数据包
                    if (encodedLen > 0)
                    {
                        await SendDataPacketAsync(sendBuffer, sendLock, fecBuffer.AsMemory(0, encodedLen), ct);
                    }

                    // 发送奇偶校验包（如果有）
                    if (parityLen > 0)
                    {
                        await SendDataPacketAsync(sendBuffer, sendLock, parityBuffer.AsMemory(0, parityLen), ct);
                    }
                }
                catch (SocketException ex) when (ex.SocketErrorCode == SocketError.OperationAborted)
                {
                    break;
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch (Exception ex)
                {
                    Log.Warning($"[RawClient] UDP Worker {workerId} error: {ex.Message}");
                }
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
            ArrayPool<byte>.Shared.Return(fecBuffer);
            ArrayPool<byte>.Shared.Return(parityBuffer);
        }

        Log.Debug($"[RawClient] UDP Worker {workerId} stopped");
    }

    /// <summary>
    /// 发送数据包（通过 Fake TCP）
    /// </summary>
    private async ValueTask SendDataPacketAsync(byte[] sendBuffer, object sendLock, ReadOnlyMemory<byte> data, CancellationToken ct)
    {
        if (!_isConnected || _fakeTcpConnection == null)
            return;

        int packetLen;
        lock (sendLock)
        {
            packetLen = _fakeTcpConnection.BuildDataPacket(sendBuffer, data.Span);
        }

        await SendRawPacketAsync(sendBuffer.AsMemory(0, packetLen), ct);
        Interlocked.Increment(ref _rawPacketsSent);
    }

    /// <summary>
    /// 发送原始 IP 包
    /// </summary>
    private async ValueTask SendRawPacketAsync(ReadOnlyMemory<byte> packet, CancellationToken ct)
    {
        if (_rawSocket == null) return;

        await _rawSocket.SendAsync(packet, _serverRawEndPoint, ct);
    }

    /// <summary>
    /// 心跳循环 - 定期发送 TCP Keep-Alive 风格的 ACK 包
    /// </summary>
    private async Task HeartbeatLoopAsync(CancellationToken ct)
    {
        // 使用最后一个发送缓冲区用于心跳
        var heartbeatBuffer = _sendBuffers[^1];
        var heartbeatLock = _sendLocks[^1];
        
        // 捕获当前连接引用，用于检测重连
        var currentConnection = _fakeTcpConnection;

        Log.Debug("[RawClient] Heartbeat loop started");

        try
        {
            while (!ct.IsCancellationRequested && _isConnected && !_disposed)
            {
                await Task.Delay(_heartbeatInterval, ct);

                // 检查连接是否仍然有效（未被替换）
                if (!_isConnected || _fakeTcpConnection == null || _fakeTcpConnection != currentConnection || _disposed)
                    break;

                try
                {
                    // 发送 TCP Keep-Alive 探测包（使用 seq-1 模拟真实 Keep-Alive）
                    int keepAliveLen;
                    lock (heartbeatLock)
                    {
                        keepAliveLen = _fakeTcpConnection.BuildKeepAlivePacket(heartbeatBuffer);
                    }
                    
                    if (keepAliveLen > 0)
                    {
                        await SendRawPacketAsync(heartbeatBuffer.AsMemory(0, keepAliveLen), ct);
                        Interlocked.Increment(ref _rawPacketsSent);
                        Log.Debug("[RawClient] Keep-Alive probe sent");
                    }
                }
                catch (Exception ex)
                {
                    Log.Warning($"[RawClient] Keep-Alive error: {ex.Message}");
                    break;
                }
            }
        }
        catch (OperationCanceledException)
        {
            // 正常取消
        }

        Log.Debug("[RawClient] Heartbeat loop stopped");
    }

    /// <summary>
    /// Raw 接收循环（接收服务端响应）
    /// </summary>
    private async Task RawReceiveLoopAsync(CancellationToken ct)
    {
        var buffer = ArrayPool<byte>.Shared.Rent(65535);
        var decodeBuffer = ArrayPool<byte>.Shared.Rent(65535);
        
        // 捕获当前解码器引用，用于检测重连
        var currentDecoder = _fecDecoder;

        try
        {
            Log.Debug("[RawClient] Raw receive loop started");

            while (!ct.IsCancellationRequested && _isConnected && !_disposed)
            {
                try
                {
                    // 检查解码器是否仍然有效（未被替换）
                    if (_fecDecoder != currentDecoder || _disposed)
                    {
                        Log.Debug("[RawClient] FEC decoder changed, exiting raw receive loop");
                        break;
                    }
                    
                    var (received, _) = await _rawSocket!.ReceiveAsync(buffer, ct);
                    if (received <= 0) continue;

                    Interlocked.Increment(ref _rawPacketsReceived);

                    // 解析 IP 包
                    if (!IpPacket.TryParseFast(buffer.AsSpan(0, received), out var srcAddr, out _, out _, out int ipHeaderLen, out _))
                        continue;

                    // 检查来源
                    if (!srcAddr.Equals(_serverRawEndPoint.Address))
                        continue;

                    // 检查长度
                    if (received < ipHeaderLen + TcpPacket.HeaderSize)
                        continue;

                    // 解析 TCP
                    var tcpSpan = buffer.AsSpan(ipHeaderLen, received - ipHeaderLen);
                    var srcPort = TcpPacket.GetSourcePort(tcpSpan);
                    var dstPort = TcpPacket.GetDestPort(tcpSpan);
                    var flags = TcpPacket.GetFlags(tcpSpan);

                    // 检查端口
                    if (srcPort != _serverRawEndPoint.Port || dstPort != _localRawPort)
                        continue;

                    // 计算 TCP 头长度
                    int tcpHeaderLen = TcpPacket.GetHeaderLength(tcpSpan);
                    if (tcpSpan.Length < tcpHeaderLen)
                        continue;

                    // 处理 RST
                    if ((flags & TcpFlags.RST) != 0)
                    {
                        Log.Warning("[RawClient] RST received, connection reset");
                        _isConnected = false;
                        break;
                    }

                    // 处理 FIN
                    if ((flags & TcpFlags.FIN) != 0)
                    {
                        Log.Info("[RawClient] FIN received, connection closing");
                        _isConnected = false;
                        break;
                    }

                    // 提取数据负载
                    var payload = tcpSpan.Slice(tcpHeaderLen);
                    if (payload.Length == 0)
                        continue;

                    // FEC 解码
                    if (_fecDecoder!.Decode(payload, decodeBuffer, out int decodedLen))
                    {
                        // 正常收到的包通过返回值处理
                        ForwardToClient(decodeBuffer.AsMemory(0, decodedLen));
                    }
                    // 恢复的包通过 OnFecPacketDecoded 回调处理
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch (Exception ex)
                {
                    Log.Warning($"[RawClient] Raw receive error: {ex.Message}");
                }
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
            ArrayPool<byte>.Shared.Return(decodeBuffer);
        }

        Log.Debug("[RawClient] Raw receive loop stopped");
    }

    /// <summary>
    /// 转发数据到本地 UDP 客户端
    /// </summary>
    private void ForwardToClient(ReadOnlyMemory<byte> data)
    {
        // 获取最后活跃的客户端
        IPEndPoint? targetClient;
        lock (_clientLock)
        {
            // 检查客户端是否超时
            if (_lastActiveClient == null || DateTime.UtcNow - _lastClientActivity > _sessionTimeout)
            {
                return;
            }
            targetClient = _lastActiveClient;
        }

        try
        {
            // 使用第一个 UDP socket 发送响应
            if (_udpSockets.Count > 0)
            {
                _udpSockets[0].SendTo(data.Span, SocketFlags.None, targetClient);
                Interlocked.Increment(ref _udpPacketsSent);
            }
        }
        catch (Exception ex)
        {
            Log.Warning($"[RawClient] Failed to forward to {targetClient}: {ex.Message}");
        }
    }

    /// <summary>
    /// FEC 数据包恢复完成回调（仅用于恢复的丢失包）
    /// </summary>
    private void OnFecPacketDecoded(uint groupId, int seqInGroup, ReadOnlyMemory<byte> data)
    {
        Log.Debug($"[RawClient] Forwarding recovered FEC packet (group={groupId}, seq={seqInGroup})");
        ForwardToClient(data);
    }

    /// <summary>
    /// 刷新 FEC 编码器（强制生成冗余包）
    /// </summary>
    public async Task FlushFecAsync(CancellationToken ct = default)
    {
        if (_fecEncoders == null || !_isConnected)
            return;

        var parityBuffer = ArrayPool<byte>.Shared.Rent(65535);
        // 使用最后一个缓冲区用于 flush
        var sendBuffer = _sendBuffers[^1];
        var sendLock = _sendLocks[^1];
        try
        {
            // 刷新所有 FEC 编码器
            foreach (var fecEncoder in _fecEncoders)
            {
                if (fecEncoder.Flush(parityBuffer, out int parityLen) && parityLen > 0)
                {
                    await SendDataPacketAsync(sendBuffer, sendLock, parityBuffer.AsMemory(0, parityLen), ct);
                }
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(parityBuffer);
        }
    }

    /// <summary>
    /// 获取统计信息
    /// </summary>
    public string GetStatistics()
    {
        return $"UDP Recv: {UdpPacketsReceived}, UDP Sent: {UdpPacketsSent}, Raw Sent: {RawPacketsSent}, " +
               $"Raw Recv: {RawPacketsReceived}, FEC Recovered: {FecPacketsRecovered}";
    }

    /// <summary>
    /// 等待所有 worker 任务完成（用于重连前的清理）
    /// </summary>
    private async Task WaitForTasksAsync()
    {
        var allTasks = new List<Task>(_workerTasks);
        if (_rawRecvTask != null) allTasks.Add(_rawRecvTask);
        if (_heartbeatTask != null) allTasks.Add(_heartbeatTask);
        
        if (allTasks.Count > 0)
        {
            try
            {
                // 给任务一些时间完成，最多等待 3 秒
                var timeoutTask = Task.Delay(TimeSpan.FromSeconds(3));
                await Task.WhenAny(Task.WhenAll(allTasks), timeoutTask);
            }
            catch
            {
                // 忽略任务中的异常
            }
        }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;

        _isConnected = false;
        _cts?.Cancel();

        foreach (var socket in _udpSockets)
        {
            try { socket.Dispose(); }
            catch { }
        }
        _udpSockets.Clear();

        _rawSocket?.Dispose();
        _fakeTcpConnection?.Dispose();
        
        // 释放所有 FEC 编码器
        if (_fecEncoders != null)
        {
            foreach (var encoder in _fecEncoders)
            {
                encoder?.Dispose();
            }
        }
        
        // 取消订阅回调后再释放
        if (_fecDecoder != null)
        {
            _fecDecoder.OnPacketDecoded -= OnFecPacketDecoded;
            _fecDecoder.Dispose();
        }
        
        _cts?.Dispose();

        Log.Info("[RawClient] Disposed");
    }
}

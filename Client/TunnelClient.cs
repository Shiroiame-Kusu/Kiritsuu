using System.Buffers;
using System.Net;
using System.Net.Sockets;
using Kiritsuu.Diagnostics;
using Kiritsuu.Protocol;
using Kiritsuu.Session;
using Kiritsuu.Transport;
using Kiritsuu.Utils;

namespace Kiritsuu.Client;

/// <summary>
/// 隧道客户端
/// 监听本地 UDP -> 封装 -> TCP -> 服务端
/// </summary>
public sealed class TunnelClient : IDisposable
{
    private readonly IPEndPoint _localUdpEndPoint;
    private readonly IPEndPoint _serverTcpEndPoint;
    private readonly TimeSpan _sessionTimeout;
    private readonly TimeSpan _heartbeatInterval;
    private readonly TimeSpan _reconnectInterval;

    private Socket? _udpSocket;
    private TcpConnection? _tcpConnection;
    private ClientSessionManager? _sessionManager;
    private CancellationTokenSource? _cts;
    private Task? _mainTask;
    private bool _disposed;

    public bool IsRunning => _mainTask != null && !_mainTask.IsCompleted;

    public TunnelClient(
        IPEndPoint localUdpEndPoint,
        IPEndPoint serverTcpEndPoint,
        TimeSpan? sessionTimeout = null,
        TimeSpan? heartbeatInterval = null,
        TimeSpan? reconnectInterval = null)
    {
        _localUdpEndPoint = localUdpEndPoint;
        _serverTcpEndPoint = serverTcpEndPoint;
        _sessionTimeout = sessionTimeout ?? TimeSpan.FromMinutes(5);
        _heartbeatInterval = heartbeatInterval ?? TimeSpan.FromSeconds(30);
        _reconnectInterval = reconnectInterval ?? TimeSpan.FromSeconds(5);
    }

    /// <summary>
    /// 启动客户端
    /// </summary>
    public async Task StartAsync(CancellationToken ct = default)
    {
        _cts = CancellationTokenSource.CreateLinkedTokenSource(ct);

        // 创建 UDP 监听 Socket
        _udpSocket = new Socket(_localUdpEndPoint.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
        _udpSocket.ReceiveBufferSize = SocketFactory.MaxReceiveBufferSize;
        _udpSocket.SendBufferSize = SocketFactory.MaxSendBufferSize;
        _udpSocket.Bind(_localUdpEndPoint);
        _udpSocket.Blocking = false;

        Log.Info($"[Client] UDP listening on {_localUdpEndPoint}");
        Log.Info($"[Client] Will connect to TCP server at {_serverTcpEndPoint}");

        _mainTask = RunAsync(_cts.Token);
        await _mainTask;
    }

    private async Task RunAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                // 每次重连时重置会话管理器（服务端不认识旧的会话ID）
                _sessionManager?.Dispose();
                _sessionManager = new ClientSessionManager(_sessionTimeout);

                // 连接到服务端
                Log.Info($"[Client] Connecting to {_serverTcpEndPoint}...");
                _tcpConnection = await TcpConnection.ConnectAsync(_serverTcpEndPoint, ct);
                Log.Info($"[Client] Connected to {_serverTcpEndPoint}");

                // 并行运行任务
                var udpReceiveTask = ReceiveUdpLoopAsync(ct);
                var tcpReceiveTask = _tcpConnection.StartReceiveLoopAsync(OnTcpFrameReceived, ct);
                var heartbeatTask = HeartbeatLoopAsync(ct);

                await Task.WhenAny(udpReceiveTask, tcpReceiveTask, heartbeatTask);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                Log.Error($"[Client] Error: {ex.Message}");
            }
            finally
            {
                _tcpConnection?.Dispose();
                _tcpConnection = null;
            }

            if (!ct.IsCancellationRequested)
            {
                Log.Warning($"[Client] Reconnecting in {_reconnectInterval.TotalSeconds}s...");
                await Task.Delay(_reconnectInterval, ct);
            }
        }
    }

    /// <summary>
    /// 接收 UDP 数据并转发到 TCP
    /// </summary>
    private async Task ReceiveUdpLoopAsync(CancellationToken ct)
    {
        // 使用 ArrayPool 避免分配 64KB 缓冲区
        var buffer = ArrayPool<byte>.Shared.Rent(65536);
        try
        {
            var remoteEp = new IPEndPoint(IPAddress.Any, 0);

            while (!ct.IsCancellationRequested && _tcpConnection?.IsConnected == true)
            {
                try
                {
                    var result = await _udpSocket!.ReceiveFromAsync(buffer, SocketFlags.None, remoteEp, ct);
                    var clientEp = (IPEndPoint)result.RemoteEndPoint;
                    var data = buffer.AsMemory(0, result.ReceivedBytes);

                    // 获取或创建会话
                    var session = _sessionManager!.GetOrCreateByEndPoint(clientEp);

                    // 封装并发送到 TCP
                    var frame = Frame.CreateData(session.SessionId, data);
                    await _tcpConnection.SendFrameAsync(frame, ct);
                }
                catch (OperationCanceledException) { break; }
                catch (SocketException ex)
                {
                    Log.Warning($"[Client] UDP receive error: {ex.Message}");
                }
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    /// <summary>
    /// 处理 TCP 帧
    /// </summary>
    private async ValueTask OnTcpFrameReceived(Frame frame)
    {
        switch (frame.Type)
        {
            case FrameType.Data:
                await HandleDataFrame(frame);
                break;
            case FrameType.HeartbeatAck:
                // 心跳响应，更新会话活动时间
                _sessionManager?.GetSession(frame.SessionId)?.UpdateActivity();
                break;
            case FrameType.SessionClose:
                _sessionManager?.CloseSession(frame.SessionId);
                break;
        }
    }

    /// <summary>
    /// 处理数据帧 - 将数据发回原始 UDP 客户端
    /// </summary>
    private async ValueTask HandleDataFrame(Frame frame)
    {
        var session = _sessionManager?.GetSession(frame.SessionId);
        if (session?.ClientEndPoint == null) return;

        // 确保 socket 已初始化
        var socket = _udpSocket;
        if (socket == null) return;

        try
        {
            await socket.SendToAsync(frame.Payload, SocketFlags.None, session.ClientEndPoint);
            session.UpdateActivity();
        }
        catch (SocketException ex)
        {
            Log.Warning($"[Client] UDP send error: {ex.Message}");
        }
    }

    /// <summary>
    /// 心跳循环
    /// </summary>
    private async Task HeartbeatLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested && _tcpConnection?.IsConnected == true)
        {
            await Task.Delay(_heartbeatInterval, ct);

            try
            {
                // 为所有活跃会话发送心跳
                foreach (var session in _sessionManager!.GetAllSessions())
                {
                    var frame = Frame.CreateHeartbeat(session.SessionId);
                    await _tcpConnection!.SendFrameAsync(frame, ct);
                }
            }
            catch (Exception ex)
            {
                Log.Error($"[Client] Heartbeat error: {ex.Message}");
                break;
            }
        }
    }

    /// <summary>
    /// 停止客户端
    /// </summary>
    public async Task StopAsync()
    {
        _cts?.Cancel();

        if (_mainTask != null)
        {
            try { await _mainTask; } catch { }
        }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;

        _cts?.Cancel();
        _cts?.Dispose();
        _tcpConnection?.Dispose();
        _sessionManager?.Dispose();

        try { _udpSocket?.Close(); } catch { }
        _udpSocket?.Dispose();
    }
}

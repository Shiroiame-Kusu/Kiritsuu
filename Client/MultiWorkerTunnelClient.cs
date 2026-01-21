using System.Buffers;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using Kiritsuu.Diagnostics;
using Kiritsuu.Protocol;
using Kiritsuu.Session;
using Kiritsuu.Transport;
using Kiritsuu.Utils;

namespace Kiritsuu.Client;

/// <summary>
/// 多 Worker 隧道客户端
/// 使用 SO_REUSEPORT 实现多核 UDP 接收负载均衡
/// </summary>
public sealed class MultiWorkerTunnelClient : IDisposable
{
    private readonly IPEndPoint _localUdpEndPoint;
    private readonly IPEndPoint _serverTcpEndPoint;
    private readonly TimeSpan _sessionTimeout;
    private readonly TimeSpan _heartbeatInterval;
    private readonly TimeSpan _reconnectInterval;
    private readonly int _workerCount;

    private readonly List<Socket> _udpSockets = new();
    private readonly List<Task> _workerTasks = new();
    private TcpConnection? _tcpConnection;
    private ClientSessionManager? _sessionManager;
    private CancellationTokenSource? _cts;
    private CancellationTokenSource? _workerCts; // 控制 UDP worker 生命周期
    private bool _disposed;

    public bool IsRunning => _workerTasks.Count > 0 && _workerTasks.Any(t => !t.IsCompleted);
    public int WorkerCount => _workerCount;

    public MultiWorkerTunnelClient(
        IPEndPoint localUdpEndPoint,
        IPEndPoint serverTcpEndPoint,
        TimeSpan? sessionTimeout = null,
        TimeSpan? heartbeatInterval = null,
        TimeSpan? reconnectInterval = null,
        int? workerCount = null)
    {
        _localUdpEndPoint = localUdpEndPoint;
        _serverTcpEndPoint = serverTcpEndPoint;
        _sessionTimeout = sessionTimeout ?? TimeSpan.FromMinutes(5);
        _heartbeatInterval = heartbeatInterval ?? TimeSpan.FromSeconds(30);
        _reconnectInterval = reconnectInterval ?? TimeSpan.FromSeconds(5);
        _workerCount = workerCount ?? SocketFactory.GetWorkerCount();
    }

    /// <summary>
    /// 启动多 worker 客户端
    /// </summary>
    public async Task StartAsync(CancellationToken ct = default)
    {
        _cts = CancellationTokenSource.CreateLinkedTokenSource(ct);

        Log.Info($"[Client] Starting with {_workerCount} UDP workers...");
        Log.Info($"[Client] UDP listening on {_localUdpEndPoint}");
        Log.Info($"[Client] Will connect to TCP server at {_serverTcpEndPoint}");

        // 创建多个 UDP Socket（使用 SO_REUSEPORT）
        for (int i = 0; i < _workerCount; i++)
        {
            var socket = SocketFactory.CreateUdpSocket(_localUdpEndPoint, reusePort: true);
            _udpSockets.Add(socket);
        }

        // 主循环（处理 TCP 连接和重连）
        await RunAsync(_cts.Token);
    }

    private async Task RunAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                // 重置会话管理器
                _sessionManager?.Dispose();
                _sessionManager = new ClientSessionManager(_sessionTimeout);

                // 连接到服务端
                Log.Info($"[Client] Connecting to {_serverTcpEndPoint}...");
                _tcpConnection = await TcpConnection.ConnectAsync(_serverTcpEndPoint, ct);
                Log.Info($"[Client] Connected to {_serverTcpEndPoint}");

                // 创建 worker 取消令牌（用于本次连接的 worker 生命周期）
                _workerCts?.Dispose();
                _workerCts = CancellationTokenSource.CreateLinkedTokenSource(ct);

                // 启动所有 UDP worker
                _workerTasks.Clear();
                for (int i = 0; i < _workerCount; i++)
                {
                    var workerId = i;
                    var socket = _udpSockets[i];
                    var workerTask = Task.Run(() => UdpWorkerLoopAsync(socket, workerId, _workerCts.Token));
                    _workerTasks.Add(workerTask);
                    Log.Debug($"[Client] UDP Worker {i} started");
                }

                // 启动 TCP 接收和心跳任务
                var tcpReceiveTask = _tcpConnection.StartReceiveLoopAsync(OnTcpFrameReceived, _workerCts.Token);
                var heartbeatTask = HeartbeatLoopAsync(_workerCts.Token);

                // 等待任意任务完成（表示连接断开）
                await Task.WhenAny(tcpReceiveTask, heartbeatTask);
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
                // 取消所有 worker
                _workerCts?.Cancel();

                // 等待所有 worker 完成
                if (_workerTasks.Count > 0)
                {
                    try { await Task.WhenAll(_workerTasks); } catch { }
                    _workerTasks.Clear();
                }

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
    /// 单个 UDP Worker 的接收循环
    /// </summary>
    private async Task UdpWorkerLoopAsync(Socket socket, int workerId, CancellationToken ct)
    {
        var buffer = ArrayPool<byte>.Shared.Rent(65536);
        try
        {
            var remoteEp = new IPEndPoint(IPAddress.Any, 0);

            while (!ct.IsCancellationRequested)
            {
                try
                {
                    // 等待 TCP 连接就绪
                    var connection = _tcpConnection;
                    if (connection == null || !connection.IsConnected)
                    {
                        await Task.Delay(100, ct);
                        continue;
                    }

                    var result = await socket.ReceiveFromAsync(buffer, SocketFlags.None, remoteEp, ct);
                    var clientEp = (IPEndPoint)result.RemoteEndPoint;
                    var data = buffer.AsMemory(0, result.ReceivedBytes);

                    // 获取或创建会话
                    var session = _sessionManager!.GetOrCreateByEndPoint(clientEp);

                    // 封装并发送到 TCP
                    var frame = Frame.CreateData(session.SessionId, data);
                    await connection.SendFrameAsync(frame, ct);
                }
                catch (OperationCanceledException) { break; }
                catch (SocketException ex)
                {
                    Log.Warning($"[Client:W{workerId}] UDP receive error: {ex.Message}");
                }
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
            Log.Debug($"[Client:W{workerId}] Worker stopped");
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
                _sessionManager?.GetSession(frame.SessionId)?.UpdateActivity();
                break;
            case FrameType.SessionClose:
                _sessionManager?.CloseSession(frame.SessionId);
                break;
        }
    }

    /// <summary>
    /// 处理数据帧 - 将数据发回原始 UDP 客户端
    /// 使用第一个 UDP socket 发送响应（所有 socket 绑定同一端口）
    /// </summary>
    private async ValueTask HandleDataFrame(Frame frame)
    {
        var session = _sessionManager?.GetSession(frame.SessionId);
        if (session?.ClientEndPoint == null) return;

        // 确保有可用的 socket
        if (_udpSockets.Count == 0) return;

        try
        {
            // 使用第一个 socket 发送（它们都绑定同一端口）
            await _udpSockets[0].SendToAsync(frame.Payload, SocketFlags.None, session.ClientEndPoint);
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
        while (!ct.IsCancellationRequested)
        {
            await Task.Delay(_heartbeatInterval, ct);

            var connection = _tcpConnection;
            if (connection == null || !connection.IsConnected) break;

            try
            {
                foreach (var session in _sessionManager!.GetAllSessions())
                {
                    var frame = Frame.CreateHeartbeat(session.SessionId);
                    await connection.SendFrameAsync(frame, ct);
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

        if (_workerTasks.Count > 0)
        {
            try { await Task.WhenAll(_workerTasks); } catch { }
        }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;

        _cts?.Cancel();
        _cts?.Dispose();
        _workerCts?.Cancel();
        _workerCts?.Dispose();
        _tcpConnection?.Dispose();
        _sessionManager?.Dispose();

        foreach (var socket in _udpSockets)
        {
            try { socket.Close(); } catch { }
            socket.Dispose();
        }
        _udpSockets.Clear();
    }
}

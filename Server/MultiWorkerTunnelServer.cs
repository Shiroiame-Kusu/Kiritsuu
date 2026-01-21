using System.Buffers;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using Kiritsuu.Diagnostics;
using Kiritsuu.Protocol;
using Kiritsuu.Session;
using Kiritsuu.Transport;
using Kiritsuu.Utils;

namespace Kiritsuu.Server;

/// <summary>
/// 多 Worker 隧道服务端
/// 使用 SO_REUSEPORT 实现多核负载均衡
/// </summary>
public sealed class MultiWorkerTunnelServer : IDisposable
{
    private readonly IPEndPoint _listenTcpEndPoint;
    private readonly IPEndPoint _targetUdpEndPoint;
    private readonly TimeSpan _sessionTimeout;
    private readonly int _workerCount;

    private readonly List<Socket> _tcpListeners = new();
    private readonly List<Task> _workerTasks = new();
    private readonly ConcurrentDictionary<TcpConnection, ClientState> _clients = new();
    private CancellationTokenSource? _cts;
    private bool _disposed;

    public bool IsRunning => _workerTasks.Count > 0 && _workerTasks.Any(t => !t.IsCompleted);
    public int ClientCount => _clients.Count;
    public int WorkerCount => _workerCount;

    public MultiWorkerTunnelServer(
        IPEndPoint listenTcpEndPoint,
        IPEndPoint targetUdpEndPoint,
        TimeSpan? sessionTimeout = null,
        int? workerCount = null)
    {
        _listenTcpEndPoint = listenTcpEndPoint;
        _targetUdpEndPoint = targetUdpEndPoint;
        _sessionTimeout = sessionTimeout ?? TimeSpan.FromMinutes(5);
        _workerCount = workerCount ?? SocketFactory.GetWorkerCount();
    }

    /// <summary>
    /// 启动多 worker 服务端
    /// </summary>
    public async Task StartAsync(CancellationToken ct = default)
    {
        _cts = CancellationTokenSource.CreateLinkedTokenSource(ct);

        Log.Info($"[Server] Starting with {_workerCount} workers...");
        Log.Info($"[Server] TCP listening on {_listenTcpEndPoint}");
        Log.Info($"[Server] Will forward UDP to {_targetUdpEndPoint}");

        // 创建多个 TCP 监听器（使用 SO_REUSEPORT）
        for (int i = 0; i < _workerCount; i++)
        {
            var listener = SocketFactory.CreateTcpListenerSocket(_listenTcpEndPoint, reusePort: true);
            _tcpListeners.Add(listener);

            var workerId = i;
            var workerTask = Task.Run(() => AcceptLoopAsync(listener, workerId, _cts.Token));
            _workerTasks.Add(workerTask);

            Log.Debug($"[Server] Worker {i} started");
        }

        // 等待所有 worker 完成
        try
        {
            await Task.WhenAll(_workerTasks);
        }
        catch (OperationCanceledException) { }
    }

    /// <summary>
    /// 单个 worker 的接受连接循环
    /// </summary>
    private async Task AcceptLoopAsync(Socket listener, int workerId, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                var clientSocket = await listener.AcceptAsync(ct);
                var connection = new TcpConnection(clientSocket);

                Log.Info($"[Server:W{workerId}] Client connected: {connection.RemoteEndPoint}");

                // 为每个客户端创建独立的会话管理器和状态
                var state = new ClientState(connection, _targetUdpEndPoint, _sessionTimeout);
                _clients[connection] = state;

                // 启动客户端处理任务
                _ = HandleClientAsync(state, workerId, ct);
            }
            catch (OperationCanceledException) { break; }
            catch (Exception ex)
            {
                Log.Error($"[Server:W{workerId}] Accept error: {ex.Message}");
            }
        }

        Log.Debug($"[Server:W{workerId}] Worker stopped");
    }

    /// <summary>
    /// 处理单个客户端
    /// </summary>
    private async Task HandleClientAsync(ClientState state, int workerId, CancellationToken ct)
    {
        var connection = state.Connection;

        try
        {
            var receiveTask = connection.StartReceiveLoopAsync(
                frame => OnFrameReceivedAsync(state, frame, ct),
                ct
            );

            await receiveTask;
        }
        catch (Exception ex)
        {
            Log.Warning($"[Server:W{workerId}] Client error: {ex.Message}");
        }
        finally
        {
            Log.Info($"[Server:W{workerId}] Client disconnected: {connection.RemoteEndPoint}");
            _clients.TryRemove(connection, out _);
            state.Dispose();
        }
    }

    /// <summary>
    /// 处理接收到的帧
    /// </summary>
    private async ValueTask OnFrameReceivedAsync(ClientState state, Frame frame, CancellationToken ct)
    {
        switch (frame.Type)
        {
            case FrameType.Data:
                await HandleDataFrame(state, frame, ct);
                break;
            case FrameType.Heartbeat:
                await HandleHeartbeat(state, frame, ct);
                break;
            case FrameType.SessionClose:
                state.SessionManager.CloseSession(frame.SessionId);
                break;
        }
    }

    /// <summary>
    /// 处理数据帧 - 转发 UDP 到目标
    /// </summary>
    private async ValueTask HandleDataFrame(ClientState state, Frame frame, CancellationToken ct)
    {
        var session = state.SessionManager.GetOrCreateById(frame.SessionId);

        // 首次创建会话时，启动 UDP 接收任务
        // 使用 GetOrAdd 确保原子性，避免 TryAdd + 赋值的竞态条件
        // 注意：这里故意不 await，UDP 接收任务在后台运行
        _ = state.UdpReceivers.GetOrAdd(frame.SessionId, _ => ReceiveUdpLoopAsync(state, session, ct));

        await session.SendAsync(frame.Payload, ct);
    }

    /// <summary>
    /// UDP 接收循环
    /// </summary>
    private async Task ReceiveUdpLoopAsync(ClientState state, UdpSession session, CancellationToken ct)
    {
        var buffer = ArrayPool<byte>.Shared.Rent(65536);
        try
        {
            while (!ct.IsCancellationRequested && !session.IsClosed && state.Connection.IsConnected)
            {
                try
                {
                    var received = await session.ReceiveAsync(buffer, ct);
                    if (received <= 0) continue;

                    var frame = Frame.CreateData(session.SessionId, buffer.AsMemory(0, received));
                    await state.Connection.SendFrameAsync(frame, ct);
                }
                catch (OperationCanceledException) { break; }
                catch (SocketException) { }
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    /// <summary>
    /// 处理心跳
    /// </summary>
    private async ValueTask HandleHeartbeat(ClientState state, Frame frame, CancellationToken ct)
    {
        state.SessionManager.GetSession(frame.SessionId)?.UpdateActivity();
        var ackFrame = Frame.CreateHeartbeatAck(frame.SessionId);
        await state.Connection.SendFrameAsync(ackFrame, ct);
    }

    /// <summary>
    /// 停止服务端
    /// </summary>
    public async Task StopAsync()
    {
        _cts?.Cancel();

        foreach (var state in _clients.Values)
        {
            state.Connection.Close();
        }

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

        foreach (var state in _clients.Values)
        {
            state.Dispose();
        }
        _clients.Clear();

        foreach (var listener in _tcpListeners)
        {
            try { listener.Close(); } catch { }
            listener.Dispose();
        }
        _tcpListeners.Clear();
    }

    /// <summary>
    /// 客户端状态
    /// </summary>
    private sealed class ClientState : IDisposable
    {
        public TcpConnection Connection { get; }
        public SessionManager SessionManager { get; }
        public ConcurrentDictionary<uint, Task> UdpReceivers { get; } = new();

        public ClientState(TcpConnection connection, IPEndPoint targetEndPoint, TimeSpan sessionTimeout)
        {
            Connection = connection;
            SessionManager = new SessionManager(targetEndPoint, sessionTimeout);
        }

        public void Dispose()
        {
            SessionManager.Dispose();
            Connection.Dispose();
        }
    }
}

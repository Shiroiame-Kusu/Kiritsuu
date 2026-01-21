using System.Buffers;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using Kiritsuu.Diagnostics;
using Kiritsuu.Protocol;
using Kiritsuu.Session;
using Kiritsuu.Transport;

namespace Kiritsuu.Server;

/// <summary>
/// 隧道服务端
/// TCP 监听 -> 解封装 -> UDP 转发到目标
/// </summary>
public sealed class TunnelServer : IDisposable
{
    private readonly IPEndPoint _listenTcpEndPoint;
    private readonly IPEndPoint _targetUdpEndPoint;
    private readonly TimeSpan _sessionTimeout;
    private readonly TimeSpan _heartbeatInterval;

    private Socket? _tcpListener;
    private readonly ConcurrentDictionary<TcpConnection, ClientState> _clients = new();
    private CancellationTokenSource? _cts;
    private Task? _mainTask;
    private bool _disposed;

    public bool IsRunning => _mainTask != null && !_mainTask.IsCompleted;
    public int ClientCount => _clients.Count;

    public TunnelServer(
        IPEndPoint listenTcpEndPoint,
        IPEndPoint targetUdpEndPoint,
        TimeSpan? sessionTimeout = null,
        TimeSpan? heartbeatInterval = null)
    {
        _listenTcpEndPoint = listenTcpEndPoint;
        _targetUdpEndPoint = targetUdpEndPoint;
        _sessionTimeout = sessionTimeout ?? TimeSpan.FromMinutes(5);
        _heartbeatInterval = heartbeatInterval ?? TimeSpan.FromSeconds(30);
    }

    /// <summary>
    /// 启动服务端
    /// </summary>
    public async Task StartAsync(CancellationToken ct = default)
    {
        _cts = CancellationTokenSource.CreateLinkedTokenSource(ct);

        _tcpListener = new Socket(_listenTcpEndPoint.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
        _tcpListener.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
        _tcpListener.Bind(_listenTcpEndPoint);
        _tcpListener.Listen(128);

        Log.Info($"[Server] TCP listening on {_listenTcpEndPoint}");
        Log.Info($"[Server] Will forward UDP to {_targetUdpEndPoint}");

        _mainTask = AcceptLoopAsync(_cts.Token);
        await _mainTask;
    }

    /// <summary>
    /// 接受连接循环
    /// </summary>
    private async Task AcceptLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                var clientSocket = await _tcpListener!.AcceptAsync(ct);
                var connection = new TcpConnection(clientSocket);

                Log.Info($"[Server] Client connected: {connection.RemoteEndPoint}");

                // 为每个客户端创建独立的会话管理器和状态
                var state = new ClientState(connection, _targetUdpEndPoint, _sessionTimeout);
                _clients[connection] = state;

                // 启动客户端处理任务
                _ = HandleClientAsync(state, ct);
            }
            catch (OperationCanceledException) { break; }
            catch (Exception ex)
            {
                Log.Error($"[Server] Accept error: {ex.Message}");
            }
        }
    }

    /// <summary>
    /// 处理单个客户端
    /// </summary>
    private async Task HandleClientAsync(ClientState state, CancellationToken ct)
    {
        var connection = state.Connection;

        try
        {
            // 并行运行 TCP 接收和心跳检查
            var receiveTask = connection.StartReceiveLoopAsync(
                frame => OnFrameReceivedAsync(state, frame, ct),
                ct
            );

            await receiveTask;
        }
        catch (Exception ex)
        {
            Log.Warning($"[Server] Client error: {ex.Message}");
        }
        finally
        {
            Log.Info($"[Server] Client disconnected: {connection.RemoteEndPoint}");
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
        // 获取或创建会话
        var session = state.SessionManager.GetOrCreateById(frame.SessionId);

        // 首次创建会话时，启动 UDP 接收任务
        // 使用 GetOrAdd 确保原子性，避免 TryAdd + 赋值的竞态条件
        // 注意：这里故意不 await，UDP 接收任务在后台运行
        _ = state.UdpReceivers.GetOrAdd(frame.SessionId, _ => ReceiveUdpLoopAsync(state, session, ct));

        // 发送 UDP 数据到目标
        await session.SendAsync(frame.Payload, ct);
    }

    /// <summary>
    /// UDP 接收循环 - 接收目标响应并发回客户端
    /// </summary>
    private async Task ReceiveUdpLoopAsync(ClientState state, UdpSession session, CancellationToken ct)
    {
        // 使用 ArrayPool 避免每个会话分配 64KB 缓冲区
        var buffer = ArrayPool<byte>.Shared.Rent(65536);
        try
        {
            while (!ct.IsCancellationRequested && !session.IsClosed && state.Connection.IsConnected)
            {
                try
                {
                    var received = await session.ReceiveAsync(buffer, ct);
                    if (received <= 0) continue;

                    // 封装并发送回 TCP 客户端
                    var frame = Frame.CreateData(session.SessionId, buffer.AsMemory(0, received));
                    await state.Connection.SendFrameAsync(frame, ct);
                }
                catch (OperationCanceledException) { break; }
                catch (SocketException)
                {
                    // UDP 错误，继续尝试
                }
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
        // 更新会话活动时间
        state.SessionManager.GetSession(frame.SessionId)?.UpdateActivity();

        // 发送心跳响应
        var ackFrame = Frame.CreateHeartbeatAck(frame.SessionId);
        await state.Connection.SendFrameAsync(ackFrame, ct);
    }

    /// <summary>
    /// 停止服务端
    /// </summary>
    public async Task StopAsync()
    {
        _cts?.Cancel();

        // 关闭所有客户端连接
        foreach (var state in _clients.Values)
        {
            state.Connection.Close();
        }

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

        foreach (var state in _clients.Values)
        {
            state.Dispose();
        }
        _clients.Clear();

        try { _tcpListener?.Close(); } catch { }
        _tcpListener?.Dispose();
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

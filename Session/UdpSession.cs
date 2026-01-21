using System.Net;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using Kiritsuu.Utils;

namespace Kiritsuu.Session;

/// <summary>
/// UDP 会话封装
/// </summary>
public sealed class UdpSession : IDisposable
{
    private readonly Socket _socket;
    private readonly IPEndPoint _targetEndPoint;
    private readonly CancellationTokenSource _cts;
    private long _lastActivity;
    private bool _disposed;

    public uint SessionId { get; }

    /// <summary>
    /// 客户端模式: 原始 UDP 发送者的端点
    /// </summary>
    public IPEndPoint? ClientEndPoint { get; }

    /// <summary>
    /// 最后活动时间 (Unix时间戳毫秒)
    /// </summary>
    public long LastActivityMs => Interlocked.Read(ref _lastActivity);

    /// <summary>
    /// 会话是否已关闭
    /// </summary>
    public bool IsClosed => _disposed || _cts.IsCancellationRequested;

    /// <summary>
    /// 取消令牌
    /// </summary>
    public CancellationToken CancellationToken => _cts.Token;

    /// <summary>
    /// 创建会话 (服务端模式 - 创建独立Socket转发到目标)
    /// </summary>
    public UdpSession(uint sessionId, IPEndPoint targetEndPoint)
    {
        SessionId = sessionId;
        _targetEndPoint = targetEndPoint;
        _cts = new CancellationTokenSource();

        _socket = new Socket(targetEndPoint.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
        _socket.Blocking = false;

        // 使用系统最大缓冲区（低内存设备友好）
        _socket.ReceiveBufferSize = SocketFactory.MaxReceiveBufferSize;
        _socket.SendBufferSize = SocketFactory.MaxSendBufferSize;

        // 连接到目标，这样可以使用 ReceiveAsync 接收回复
        _socket.Connect(targetEndPoint);

        UpdateActivity();
    }

    /// <summary>
    /// 创建会话 (客户端模式 - 记录原始UDP客户端端点)
    /// </summary>
    public UdpSession(uint sessionId, IPEndPoint clientEndPoint, IPEndPoint targetEndPoint)
        : this(sessionId, targetEndPoint)
    {
        ClientEndPoint = clientEndPoint;
    }

    /// <summary>
    /// 更新活动时间
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void UpdateActivity()
    {
        Interlocked.Exchange(ref _lastActivity, DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
    }

    /// <summary>
    /// 发送数据到目标
    /// </summary>
    public async ValueTask<int> SendAsync(ReadOnlyMemory<byte> data, CancellationToken ct = default)
    {
        if (_disposed) return 0;
        if (_cts.IsCancellationRequested) return 0;

        // 如果外部 ct 可取消，需要同时检查两个 token
        // 使用内部 token 作为基础，因为它始终有效
        var token = _cts.Token;
        if (ct.CanBeCanceled && ct != token)
        {
            // 检查外部 token 是否已取消
            if (ct.IsCancellationRequested) return 0;
            // 后续操作仍使用内部 token，因为外部取消会导致整个会话结束
        }

        try
        {
            // Socket 已连接，直接 SendAsync
            var sent = await _socket.SendAsync(data, SocketFlags.None, token);
            UpdateActivity();
            return sent;
        }
        catch (OperationCanceledException)
        {
            return 0;
        }
        catch (SocketException)
        {
            // UDP 发送失败，返回 0
            return 0;
        }
        catch (ObjectDisposedException)
        {
            return 0;
        }
    }

    /// <summary>
    /// 接收数据
    /// </summary>
    public async ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken ct = default)
    {
        if (_disposed) return 0;
        if (_cts.IsCancellationRequested) return 0;

        // 如果外部 ct 可取消，需要同时检查两个 token
        var token = _cts.Token;
        if (ct.CanBeCanceled && ct != token)
        {
            if (ct.IsCancellationRequested) return 0;
        }

        try
        {
            // Socket 已连接，直接 ReceiveAsync
            var received = await _socket.ReceiveAsync(buffer, SocketFlags.None, token);
            UpdateActivity();
            return received;
        }
        catch (OperationCanceledException)
        {
            return 0;
        }
        catch (SocketException)
        {
            // UDP 接收失败，返回 0
            return 0;
        }
        catch (ObjectDisposedException)
        {
            return 0;
        }
    }

    /// <summary>
    /// 关闭会话
    /// </summary>
    public void Close()
    {
        if (_disposed) return;
        _cts.Cancel();
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;

        _cts.Cancel();
        _cts.Dispose();

        try { _socket.Close(); } catch { }
        _socket.Dispose();
    }
}

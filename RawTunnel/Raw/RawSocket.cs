using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using Kiritsuu.Diagnostics;

namespace Kiritsuu.RawTunnel.Raw;

/// <summary>
/// Raw Socket 封装
/// 用于发送和接收原始 IP 包
/// </summary>
public sealed class RawSocket : IDisposable
{
    private readonly Socket _sendSocket;
    private readonly Socket _recvSocket;
    private readonly IPAddress _localAddress;
    private bool _disposed;

    // Linux socket 常量
    private const int IPPROTO_RAW = 255;
    private const int IPPROTO_TCP = 6;
    private const int IP_HDRINCL = 3;
    private const int SOL_IP = 0;

    public IPAddress LocalAddress => _localAddress;
    public bool IsDisposed => _disposed;

    /// <summary>
    /// 创建 Raw Socket
    /// </summary>
    /// <param name="localAddress">本地 IP 地址（用于接收过滤）</param>
    public RawSocket(IPAddress localAddress)
    {
        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Linux))
            throw new PlatformNotSupportedException("Raw socket only supported on Linux");

        _localAddress = localAddress;

        // 创建发送 socket (IPPROTO_RAW)
        // IP_HDRINCL = 我们提供完整的 IP 头
        _sendSocket = new Socket(AddressFamily.InterNetwork, SocketType.Raw, (ProtocolType)IPPROTO_RAW);
        _sendSocket.SetSocketOption(SocketOptionLevel.IP, (SocketOptionName)IP_HDRINCL, 1);
        _sendSocket.Blocking = false;

        // 创建接收 socket (IPPROTO_TCP)
        // 接收所有 TCP 包，我们用 BPF 过滤
        _recvSocket = new Socket(AddressFamily.InterNetwork, SocketType.Raw, ProtocolType.Tcp);
        _recvSocket.Blocking = false;

        // 绑定接收 socket 到本地地址
        _recvSocket.Bind(new IPEndPoint(localAddress, 0));

        Log.Debug($"[RawSocket] Created on {localAddress}");
    }

    /// <summary>
    /// 发送原始 IP 包
    /// 注意：此方法使用 SocketAsyncEventArgs 池来避免内存分配
    /// </summary>
    public int Send(ReadOnlySpan<byte> packet, IPEndPoint destination)
    {
        if (_disposed)
            throw new ObjectDisposedException(nameof(RawSocket));

        try
        {
            // 对于同步发送，我们需要将 Span 转换为 byte[]
            // 为了避免每次调用都分配，我们使用 ArrayPool
            var buffer = System.Buffers.ArrayPool<byte>.Shared.Rent(packet.Length);
            try
            {
                packet.CopyTo(buffer);
                return _sendSocket.SendTo(buffer, 0, packet.Length, SocketFlags.None, destination);
            }
            finally
            {
                System.Buffers.ArrayPool<byte>.Shared.Return(buffer);
            }
        }
        catch (SocketException ex)
        {
            Log.Warning($"[RawSocket] Send error: {ex.SocketErrorCode}");
            return -1;
        }
    }

    /// <summary>
    /// 异步发送原始 IP 包
    /// </summary>
    public async ValueTask<int> SendAsync(ReadOnlyMemory<byte> packet, IPEndPoint destination, CancellationToken ct = default)
    {
        if (_disposed)
            throw new ObjectDisposedException(nameof(RawSocket));

        try
        {
            return await _sendSocket.SendToAsync(packet, SocketFlags.None, destination, ct);
        }
        catch (SocketException ex)
        {
            Log.Warning($"[RawSocket] SendAsync error: {ex.SocketErrorCode}");
            return -1;
        }
    }

    /// <summary>
    /// 接收原始 IP 包
    /// 注意：此方法已被弃用，推荐使用 ReceiveAsync
    /// </summary>
    [Obsolete("Use ReceiveAsync instead for better performance")]
    public int Receive(Span<byte> buffer, out IPEndPoint? remoteEndPoint)
    {
        remoteEndPoint = null;

        if (_disposed)
            throw new ObjectDisposedException(nameof(RawSocket));

        try
        {
            // 注意：同步 ReceiveFrom 需要 byte[] 而非 Span<byte>
            // 这里需要创建临时数组，所以推荐使用异步版本
            var tempBuffer = new byte[buffer.Length];
            EndPoint remote = new IPEndPoint(IPAddress.Any, 0);
            int received = _recvSocket.ReceiveFrom(tempBuffer, SocketFlags.None, ref remote);
            tempBuffer.AsSpan(0, received).CopyTo(buffer);
            remoteEndPoint = (IPEndPoint)remote;
            return received;
        }
        catch (SocketException ex) when (ex.SocketErrorCode == SocketError.WouldBlock)
        {
            return 0;
        }
        catch (SocketException ex)
        {
            Log.Warning($"[RawSocket] Receive error: {ex.SocketErrorCode}");
            return -1;
        }
    }

    /// <summary>
    /// 异步接收原始 IP 包
    /// </summary>
    public async ValueTask<(int BytesReceived, IPEndPoint? RemoteEndPoint)> ReceiveAsync(
        Memory<byte> buffer,
        CancellationToken ct = default)
    {
        if (_disposed)
            throw new ObjectDisposedException(nameof(RawSocket));

        try
        {
            var result = await _recvSocket.ReceiveFromAsync(buffer, SocketFlags.None, new IPEndPoint(IPAddress.Any, 0), ct);
            return (result.ReceivedBytes, (IPEndPoint)result.RemoteEndPoint);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (SocketException ex)
        {
            Log.Warning($"[RawSocket] ReceiveAsync error: {ex.SocketErrorCode}");
            return (-1, null);
        }
    }

    /// <summary>
    /// 获取接收 socket 的文件描述符（用于 BPF）
    /// </summary>
    public int GetReceiveSocketFd()
    {
        return (int)_recvSocket.Handle;
    }

    /// <summary>
    /// 设置接收超时
    /// </summary>
    public void SetReceiveTimeout(TimeSpan timeout)
    {
        _recvSocket.ReceiveTimeout = (int)timeout.TotalMilliseconds;
    }

    /// <summary>
    /// 设置发送缓冲区大小
    /// </summary>
    public void SetSendBufferSize(int size)
    {
        _sendSocket.SendBufferSize = size;
    }

    /// <summary>
    /// 设置接收缓冲区大小
    /// </summary>
    public void SetReceiveBufferSize(int size)
    {
        _recvSocket.ReceiveBufferSize = size;
    }

    public void Dispose()
    {
        if (_disposed)
            return;

        _disposed = true;

        try
        {
            _sendSocket.Close();
            _sendSocket.Dispose();
        }
        catch { }

        try
        {
            _recvSocket.Close();
            _recvSocket.Dispose();
        }
        catch { }

        Log.Debug("[RawSocket] Disposed");
    }
}

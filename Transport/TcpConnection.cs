using System.Buffers;
using System.IO.Pipelines;
using System.Net;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Kiritsuu.Protocol;

namespace Kiritsuu.Transport;

/// <summary>
/// TCP 连接封装 - 使用 Pipeline 实现高效读写
/// </summary>
public sealed class TcpConnection : IDisposable
{
    private readonly Socket _socket;
    private readonly Pipe _receivePipe;
    private readonly SemaphoreSlim _sendLock = new(1, 1);
    private readonly CancellationTokenSource _cts = new();
    private readonly byte[] _sendBuffer;
    private bool _disposed;
    private bool _sendBufferReturned;

    // 接收缓冲区大小 - 增大以减少系统调用
    private const int ReceiveBufferSize = 16384;

    // Linux TCP_QUICKACK 选项
    private const int TCP_QUICKACK = 12;

    public bool IsConnected => _socket.Connected && !_disposed;
    public IPEndPoint? RemoteEndPoint => _socket.RemoteEndPoint as IPEndPoint;
    public CancellationToken CancellationToken => _cts.Token;

    public TcpConnection(Socket socket)
    {
        _socket = socket;
        _socket.NoDelay = true; // 禁用 Nagle 算法，降低延迟
        _socket.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.KeepAlive, true);

        // 增大 Socket 缓冲区
        _socket.ReceiveBufferSize = 262144; // 256KB
        _socket.SendBufferSize = 262144;    // 256KB

        // Linux: 启用 TCP_QUICKACK 禁用延迟 ACK
        if (RuntimeInformation.IsOSPlatform(OSPlatform.Linux))
        {
            try
            {
                _socket.SetSocketOption(SocketOptionLevel.Tcp, (SocketOptionName)TCP_QUICKACK, 1);
            }
            catch { /* 忽略不支持的情况 */ }
        }

        _receivePipe = new Pipe(new PipeOptions(
            pauseWriterThreshold: 131072,   // 128KB
            resumeWriterThreshold: 65536,   // 64KB
            minimumSegmentSize: 4096,
            useSynchronizationContext: false
        ));

        _sendBuffer = ArrayPool<byte>.Shared.Rent(Frame.MaxFrameSize);
    }

    /// <summary>
    /// 异步连接
    /// </summary>
    public static async Task<TcpConnection> ConnectAsync(IPEndPoint endPoint, CancellationToken ct = default)
    {
        var socket = new Socket(endPoint.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
        try
        {
            await socket.ConnectAsync(endPoint, ct);
            return new TcpConnection(socket);
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    /// <summary>
    /// 启动接收循环
    /// </summary>
    public async Task StartReceiveLoopAsync(Func<Frame, ValueTask> onFrameReceived, CancellationToken ct = default)
    {
        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(ct, _cts.Token);
        var token = linkedCts.Token;

        // 启动填充任务
        var fillTask = FillPipeAsync(token);

        // 读取并解析帧
        var reader = _receivePipe.Reader;
        try
        {
            while (!token.IsCancellationRequested)
            {
                var result = await reader.ReadAsync(token);
                var buffer = result.Buffer;

                while (TryReadFrame(ref buffer, out var frame))
                {
                    await onFrameReceived(frame);
                }

                reader.AdvanceTo(buffer.Start, buffer.End);

                if (result.IsCompleted)
                    break;
            }
        }
        catch (OperationCanceledException) { }
        finally
        {
            await reader.CompleteAsync();
            await fillTask;
        }
    }

    /// <summary>
    /// 从 Socket 填充 Pipe
    /// </summary>
    private async Task FillPipeAsync(CancellationToken ct)
    {
        var writer = _receivePipe.Writer;
        try
        {
            while (!ct.IsCancellationRequested)
            {
                // 使用更大的接收缓冲区减少系统调用次数
                var memory = writer.GetMemory(ReceiveBufferSize);
                var bytesRead = await _socket.ReceiveAsync(memory, SocketFlags.None, ct);

                if (bytesRead == 0)
                    break;

                writer.Advance(bytesRead);
                var result = await writer.FlushAsync(ct);

                if (result.IsCompleted)
                    break;
            }
        }
        catch (OperationCanceledException) { }
        catch (SocketException) { }
        finally
        {
            await writer.CompleteAsync();
        }
    }

    /// <summary>
    /// 尝试从缓冲区读取帧
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static bool TryReadFrame(ref ReadOnlySequence<byte> buffer, out Frame frame)
    {
        frame = default;

        if (buffer.Length < Frame.HeaderSize)
            return false;

        // 读取长度
        Span<byte> lengthBytes = stackalloc byte[2];
        buffer.Slice(0, 2).CopyTo(lengthBytes);
        var length = (lengthBytes[0] << 8) | lengthBytes[1];
        var totalLength = length + 2;

        if (buffer.Length < totalLength)
            return false;

        // 快速路径：如果 buffer 是连续的，直接使用 Memory 避免复制
        if (buffer.IsSingleSegment)
        {
            var memory = buffer.First.Slice(0, totalLength);
            if (!FrameCodec.TryDecode(memory, out frame, out _))
                return false;

            buffer = buffer.Slice(totalLength);
            return true;
        }

        // 慢速路径：需要复制到连续内存
        // 使用 ArrayPool 避免中等大小帧的堆分配
        byte[]? rentedBuffer = null;
        try
        {
            Span<byte> frameBytes = totalLength <= 1024
                ? stackalloc byte[totalLength]
                : (rentedBuffer = ArrayPool<byte>.Shared.Rent(totalLength)).AsSpan(0, totalLength);

            buffer.Slice(0, totalLength).CopyTo(frameBytes);

            if (!FrameCodec.TryDecode(frameBytes, out frame, out _))
                return false;

            buffer = buffer.Slice(totalLength);
            return true;
        }
        finally
        {
            if (rentedBuffer is not null)
                ArrayPool<byte>.Shared.Return(rentedBuffer);
        }
    }

    /// <summary>
    /// 发送帧
    /// </summary>
    public async ValueTask SendFrameAsync(Frame frame, CancellationToken ct = default)
    {
        if (_disposed) return;

        bool lockAcquired = false;
        try
        {
            await _sendLock.WaitAsync(ct);
            lockAcquired = true;
            
            if (_disposed) return; // 双重检查
            
            var length = FrameCodec.Encode(frame, _sendBuffer);
            await _socket.SendAsync(_sendBuffer.AsMemory(0, length), SocketFlags.None, ct);
        }
        catch (SocketException)
        {
            // 连接已断开，标记关闭
            _cts.Cancel();
            throw;
        }
        catch (ObjectDisposedException)
        {
            // Socket 已释放
        }
        catch (OperationCanceledException)
        {
            // 取消操作，不需要特殊处理
            throw;
        }
        finally
        {
            if (lockAcquired)
            {
                _sendLock.Release();
            }
        }
    }

    /// <summary>
    /// 关闭连接
    /// </summary>
    public void Close()
    {
        if (_disposed) return;
        _cts.Cancel();

        try
        {
            _socket.Shutdown(SocketShutdown.Both);
        }
        catch { }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;

        _cts.Cancel();
        _cts.Dispose();
        _sendLock.Dispose();

        try { _socket.Close(); } catch { }
        _socket.Dispose();

        if (!_sendBufferReturned)
        {
            _sendBufferReturned = true;
            ArrayPool<byte>.Shared.Return(_sendBuffer);
        }
    }
}

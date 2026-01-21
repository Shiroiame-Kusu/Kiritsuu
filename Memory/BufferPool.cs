using System.Buffers;

namespace Kiritsuu.Memory;

/// <summary>
/// 高性能缓冲区池 - 减少 GC 压力
/// </summary>
public static class BufferPool
{
    // 使用 ArrayPool 进行内存复用
    private static readonly ArrayPool<byte> Pool = ArrayPool<byte>.Shared;

    /// <summary>
    /// 租借缓冲区
    /// </summary>
    /// <param name="minimumLength">最小长度</param>
    /// <returns>缓冲区（可能比请求的大）</returns>
    public static byte[] Rent(int minimumLength)
    {
        return Pool.Rent(minimumLength);
    }

    /// <summary>
    /// 归还缓冲区
    /// </summary>
    /// <param name="buffer">缓冲区</param>
    /// <param name="clearArray">是否清空</param>
    public static void Return(byte[] buffer, bool clearArray = false)
    {
        Pool.Return(buffer, clearArray);
    }
}

/// <summary>
/// 可租借的缓冲区包装器 - 支持 using 语句
/// 注意：这是一个结构体，不要复制它，复制会导致双重释放问题
/// 建议使用 ref 传递或直接使用 BufferPool.Rent/Return
/// </summary>
public struct RentedBuffer : IDisposable
{
    private readonly byte[] _buffer;
    private bool _returned;
    public readonly int Length;

    public RentedBuffer(int minimumLength)
    {
        _buffer = BufferPool.Rent(minimumLength);
        Length = minimumLength;
        _returned = false;
    }

    public readonly Span<byte> Span => _buffer.AsSpan(0, Length);
    public readonly Memory<byte> Memory => _buffer.AsMemory(0, Length);
    public readonly byte[] Array => _buffer;

    public void Dispose()
    {
        if (!_returned && _buffer != null)
        {
            _returned = true;
            BufferPool.Return(_buffer);
        }
    }
}

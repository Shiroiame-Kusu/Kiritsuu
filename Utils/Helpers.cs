using System.Runtime.CompilerServices;

namespace Kiritsuu.Utils;

/// <summary>
/// 原子操作辅助类
/// </summary>
public static class AtomicHelper
{
    /// <summary>
    /// 原子递增并获取新值
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static uint IncrementAndGet(ref uint value)
    {
        return Interlocked.Increment(ref Unsafe.As<uint, int>(ref value)).AsUInt32();
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static uint AsUInt32(this int value) => unchecked((uint)value);
}

/// <summary>
/// 简单的速率限制器
/// </summary>
public sealed class RateLimiter
{
    private readonly int _maxRequestsPerSecond;
    private readonly object _lock = new();
    private long _windowStart;
    private int _requestCount;

    public RateLimiter(int maxRequestsPerSecond)
    {
        _maxRequestsPerSecond = maxRequestsPerSecond;
        _windowStart = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
    }

    /// <summary>
    /// 尝试获取许可
    /// </summary>
    /// <returns>是否允许请求</returns>
    public bool TryAcquire()
    {
        lock (_lock)
        {
            var now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();

            // 重置窗口
            if (now - _windowStart >= 1000)
            {
                _windowStart = now;
                _requestCount = 0;
            }

            if (_requestCount >= _maxRequestsPerSecond)
                return false;

            _requestCount++;
            return true;
        }
    }
}

using System.Collections.Concurrent;
using System.Net;
using System.Runtime.CompilerServices;

namespace Kiritsuu.Session;

/// <summary>
/// 会话管理器
/// </summary>
public sealed class SessionManager : IDisposable
{
    private readonly ConcurrentDictionary<uint, UdpSession> _sessions = new();
    private readonly ConcurrentDictionary<IPEndPoint, uint> _endpointToSession = new();
    private readonly IPEndPoint _targetEndPoint;
    private readonly TimeSpan _sessionTimeout;
    private readonly Timer _cleanupTimer;
    private readonly object _createLock = new(); // 用于创建会话的锁
    private uint _nextSessionId;
    private bool _disposed;

    public event Action<UdpSession>? OnSessionCreated;
    public event Action<UdpSession>? OnSessionClosed;

    public SessionManager(IPEndPoint targetEndPoint, TimeSpan sessionTimeout)
    {
        _targetEndPoint = targetEndPoint;
        _sessionTimeout = sessionTimeout;

        // 定期清理过期会话
        _cleanupTimer = new Timer(CleanupExpiredSessions, null, TimeSpan.FromSeconds(10), TimeSpan.FromSeconds(10));
    }

    /// <summary>
    /// 会话数量
    /// </summary>
    public int Count => _sessions.Count;

    /// <summary>
    /// 根据会话ID获取会话
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public UdpSession? GetSession(uint sessionId)
    {
        return _sessions.TryGetValue(sessionId, out var session) ? session : null;
    }

    /// <summary>
    /// 根据客户端端点获取或创建会话 (客户端模式)
    /// 使用锁避免竞态条件
    /// </summary>
    public UdpSession GetOrCreateByEndPoint(IPEndPoint clientEndPoint)
    {
        // 快速路径：已存在会话
        if (_endpointToSession.TryGetValue(clientEndPoint, out var sessionId) &&
            _sessions.TryGetValue(sessionId, out var existingSession) &&
            !existingSession.IsClosed)
        {
            existingSession.UpdateActivity();
            return existingSession;
        }

        // 慢路径：需要创建，使用锁避免竞态
        lock (_createLock)
        {
            // 双重检查
            if (_endpointToSession.TryGetValue(clientEndPoint, out sessionId) &&
                _sessions.TryGetValue(sessionId, out var existingSession2) &&
                !existingSession2.IsClosed)
            {
                existingSession2.UpdateActivity();
                return existingSession2;
            }

            return CreateNewSessionByEndPoint(clientEndPoint);
        }
    }

    private UdpSession CreateNewSessionByEndPoint(IPEndPoint clientEndPoint)
    {
        var newSessionId = Interlocked.Increment(ref _nextSessionId);
        var session = new UdpSession(newSessionId, clientEndPoint, _targetEndPoint);

        // 使用 TryAdd 确保原子性
        if (_sessions.TryAdd(newSessionId, session))
        {
            _endpointToSession[clientEndPoint] = newSessionId;
            OnSessionCreated?.Invoke(session);
            return session;
        }
        else
        {
            // 理论上不应该发生，但以防万一
            session.Dispose();
            return _sessions[newSessionId];
        }
    }

    /// <summary>
    /// 根据会话ID获取或创建会话 (服务端模式)
    /// 使用 GetOrAdd 减少锁竞争
    /// </summary>
    public UdpSession GetOrCreateById(uint sessionId)
    {
        // 使用 GetOrAdd 实现原子操作
        var session = _sessions.GetOrAdd(sessionId, id =>
        {
            var newSession = new UdpSession(id, _targetEndPoint);
            OnSessionCreated?.Invoke(newSession);
            return newSession;
        });

        if (!session.IsClosed)
        {
            session.UpdateActivity();
            return session;
        }

        // 会话已关闭，需要替换
        var newSession2 = new UdpSession(sessionId, _targetEndPoint);
        if (_sessions.TryUpdate(sessionId, newSession2, session))
        {
            session.Dispose();
            OnSessionCreated?.Invoke(newSession2);
            return newSession2;
        }

        newSession2.Dispose();
        return _sessions[sessionId];
    }

    /// <summary>
    /// 关闭会话
    /// </summary>
    public void CloseSession(uint sessionId)
    {
        if (_sessions.TryRemove(sessionId, out var session))
        {
            // 清理端点映射
            if (session.ClientEndPoint != null)
            {
                _endpointToSession.TryRemove(session.ClientEndPoint, out _);
            }

            OnSessionClosed?.Invoke(session);
            session.Dispose();
        }
    }

    /// <summary>
    /// 清理过期会话
    /// </summary>
    private void CleanupExpiredSessions(object? state)
    {
        if (_disposed) return;

        var now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        var timeoutMs = (long)_sessionTimeout.TotalMilliseconds;

        // 先收集过期的会话 ID，避免迭代时修改集合
        var expiredSessionIds = new List<uint>();
        foreach (var kvp in _sessions)
        {
            var session = kvp.Value;
            if (now - session.LastActivityMs > timeoutMs)
            {
                expiredSessionIds.Add(kvp.Key);
            }
        }

        // 然后删除
        foreach (var sessionId in expiredSessionIds)
        {
            CloseSession(sessionId);
        }
    }

    /// <summary>
    /// 获取所有活跃会话
    /// </summary>
    public IEnumerable<UdpSession> GetAllSessions()
    {
        return _sessions.Values.Where(s => !s.IsClosed);
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;

        _cleanupTimer.Dispose();

        foreach (var session in _sessions.Values)
        {
            session.Dispose();
        }

        _sessions.Clear();
        _endpointToSession.Clear();
    }
}

using System.Collections.Concurrent;
using System.Net;

namespace Kiritsuu.Session;

/// <summary>
/// 客户端会话管理器 (仅用于端点到会话ID的映射)
/// </summary>
public sealed class ClientSessionManager : IDisposable
{
    private readonly ConcurrentDictionary<uint, ClientSession> _sessions = new();
    private readonly ConcurrentDictionary<IPEndPoint, uint> _endpointToSession = new();
    private readonly TimeSpan _sessionTimeout;
    private readonly Timer _cleanupTimer;
    private uint _nextSessionId;
    private readonly object _createLock = new(); // 用于创建会话的锁
    private bool _disposed;

    public ClientSessionManager(TimeSpan sessionTimeout)
    {
        _sessionTimeout = sessionTimeout;
        _cleanupTimer = new Timer(CleanupExpiredSessions, null, TimeSpan.FromSeconds(10), TimeSpan.FromSeconds(10));
    }

    public int Count => _sessions.Count;

    /// <summary>
    /// 根据客户端端点获取或创建会话
    /// </summary>
    public ClientSession GetOrCreateByEndPoint(IPEndPoint clientEndPoint)
    {
        // 快速路径：检查现有会话
        if (_endpointToSession.TryGetValue(clientEndPoint, out var sessionId))
        {
            if (_sessions.TryGetValue(sessionId, out var existingSession) && !existingSession.IsClosed)
            {
                existingSession.UpdateActivity();
                return existingSession;
            }
        }

        // 慢路径：需要创建，使用锁避免竞态
        lock (_createLock)
        {
            // 双重检查
            if (_endpointToSession.TryGetValue(clientEndPoint, out sessionId))
            {
                if (_sessions.TryGetValue(sessionId, out var existingSession) && !existingSession.IsClosed)
                {
                    existingSession.UpdateActivity();
                    return existingSession;
                }
            }

            var newSessionId = Interlocked.Increment(ref _nextSessionId);
            var session = new ClientSession(newSessionId, clientEndPoint);

            _sessions[newSessionId] = session;
            _endpointToSession[clientEndPoint] = newSessionId;

            return session;
        }
    }

    /// <summary>
    /// 根据会话ID获取会话
    /// </summary>
    public ClientSession? GetSession(uint sessionId)
    {
        return _sessions.TryGetValue(sessionId, out var session) ? session : null;
    }

    /// <summary>
    /// 关闭会话
    /// </summary>
    public void CloseSession(uint sessionId)
    {
        if (_sessions.TryRemove(sessionId, out var session))
        {
            _endpointToSession.TryRemove(session.ClientEndPoint, out _);
            session.Close();
        }
    }

    /// <summary>
    /// 获取所有活跃会话
    /// </summary>
    public IEnumerable<ClientSession> GetAllSessions()
    {
        return _sessions.Values.Where(s => !s.IsClosed);
    }

    private void CleanupExpiredSessions(object? state)
    {
        if (_disposed) return;

        var now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        var timeoutMs = (long)_sessionTimeout.TotalMilliseconds;

        // 先收集过期的会话 ID，避免迭代时修改集合
        var expiredSessionIds = new List<uint>();
        foreach (var kvp in _sessions)
        {
            if (now - kvp.Value.LastActivityMs > timeoutMs)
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

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;

        _cleanupTimer.Dispose();
        _sessions.Clear();
        _endpointToSession.Clear();
    }
}

/// <summary>
/// 客户端会话 (轻量级，仅保存端点映射)
/// </summary>
public sealed class ClientSession
{
    private long _lastActivity;
    private volatile bool _closed;

    public uint SessionId { get; }
    public IPEndPoint ClientEndPoint { get; }
    public long LastActivityMs => Interlocked.Read(ref _lastActivity);
    public bool IsClosed => _closed;

    public ClientSession(uint sessionId, IPEndPoint clientEndPoint)
    {
        SessionId = sessionId;
        ClientEndPoint = clientEndPoint;
        UpdateActivity();
    }

    public void UpdateActivity()
    {
        Interlocked.Exchange(ref _lastActivity, DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
    }

    public void Close()
    {
        _closed = true;
    }
}

using System.Collections.Concurrent;
using System.Net;

namespace Kiritsuu.Transport;

/// <summary>
/// TCP 连接池 (客户端模式 - 多连接支持)
/// </summary>
public sealed class ConnectionPool : IDisposable
{
    private readonly IPEndPoint _serverEndPoint;
    private readonly int _maxConnections;
    private readonly ConcurrentQueue<TcpConnection> _availableConnections = new();
    private readonly ConcurrentDictionary<TcpConnection, byte> _allConnections = new();
    private readonly SemaphoreSlim _connectionSemaphore;
    private bool _disposed;

    public int TotalConnections => _allConnections.Count;
    public int AvailableConnections => _availableConnections.Count;

    public ConnectionPool(IPEndPoint serverEndPoint, int maxConnections = 4)
    {
        _serverEndPoint = serverEndPoint;
        _maxConnections = maxConnections;
        _connectionSemaphore = new SemaphoreSlim(maxConnections, maxConnections);
    }

    /// <summary>
    /// 获取连接（优先复用现有连接）
    /// </summary>
    public async ValueTask<PooledConnection> GetConnectionAsync(CancellationToken ct = default)
    {
        // 尝试获取现有连接
        while (_availableConnections.TryDequeue(out var existing))
        {
            if (existing.IsConnected)
            {
                return new PooledConnection(this, existing);
            }

            // 连接已断开，清理并释放信号量
            _allConnections.TryRemove(existing, out _);
            existing.Dispose();
            _connectionSemaphore.Release();
        }

        // 创建新连接
        await _connectionSemaphore.WaitAsync(ct);
        try
        {
            var connection = await TcpConnection.ConnectAsync(_serverEndPoint, ct);
            _allConnections[connection] = 0;
            return new PooledConnection(this, connection);
        }
        catch
        {
            _connectionSemaphore.Release();
            throw;
        }
    }

    /// <summary>
    /// 归还连接到池
    /// </summary>
    internal void ReturnConnection(TcpConnection connection)
    {
        if (_disposed || !connection.IsConnected)
        {
            _allConnections.TryRemove(connection, out _);
            connection.Dispose();
            _connectionSemaphore.Release();
            return;
        }

        // 归还到可用队列，连接保持占用信号量
        // 只有当连接被销毁时才释放信号量
        _availableConnections.Enqueue(connection);
    }

    /// <summary>
    /// 关闭并移除连接
    /// </summary>
    internal void RemoveConnection(TcpConnection connection)
    {
        _allConnections.TryRemove(connection, out _);
        connection.Dispose();
        _connectionSemaphore.Release();
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;

        foreach (var conn in _allConnections.Keys)
        {
            conn.Dispose();
        }

        _allConnections.Clear();
        _connectionSemaphore.Dispose();
    }
}

/// <summary>
/// 池化连接包装器
/// </summary>
public readonly struct PooledConnection : IDisposable
{
    private readonly ConnectionPool _pool;
    public readonly TcpConnection Connection;

    internal PooledConnection(ConnectionPool pool, TcpConnection connection)
    {
        _pool = pool;
        Connection = connection;
    }

    public void Dispose()
    {
        _pool.ReturnConnection(Connection);
    }

    /// <summary>
    /// 标记连接为无效（不归还到池）
    /// </summary>
    public void Invalidate()
    {
        _pool.RemoveConnection(Connection);
    }
}

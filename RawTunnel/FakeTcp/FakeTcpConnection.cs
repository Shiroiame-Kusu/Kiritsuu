using System.Net;

namespace Kiritsuu.RawTunnel.FakeTcp;

/// <summary>
/// 假 TCP 连接状态
/// </summary>
public enum FakeTcpState
{
    Closed,
    Listen,
    SynSent,
    SynReceived,
    Established,
    Closing
}

/// <summary>
/// 假 TCP 连接端点
/// </summary>
public readonly record struct TcpEndPoint(IPAddress Address, ushort Port)
{
    public override string ToString() => $"{Address}:{Port}";
}

/// <summary>
/// 假 TCP 连接四元组
/// </summary>
public readonly record struct TcpTuple(TcpEndPoint Local, TcpEndPoint Remote)
{
    public override string ToString() => $"{Local} -> {Remote}";
}

/// <summary>
/// 假 TCP 状态机
/// 只实现最基本的握手逻辑，数据传输不做可靠性保证
/// </summary>
public sealed class FakeTcpConnection : IDisposable
{
    private readonly object _lock = new();
    private readonly Random _random = new();

    public TcpTuple Tuple { get; }
    public FakeTcpState State { get; private set; }

    // 序列号管理
    private uint _localSeq;
    private uint _remoteSeq;
    private uint _localAck;

    // 初始序列号（握手时使用）
    private readonly uint _initialSeq;
    
    /// <summary>
    /// 获取初始序列号（用于 PSK 认证的 nonce）
    /// </summary>
    public uint InitialSeq => _initialSeq;

    // 窗口大小（用于伪装）
    public ushort WindowSize { get; set; } = 65535;

    // MSS
    public ushort Mss { get; set; } = 1460;

    // 包 ID（用于 IP 头）
    private ushort _identification;

    // 活动时间
    private DateTime _lastActivity;
    public DateTime LastActivity => _lastActivity;

    // 事件
    public event Action<FakeTcpConnection>? OnEstablished;
    public event Action<FakeTcpConnection>? OnClosed;

    public FakeTcpConnection(TcpTuple tuple, bool isServer = false)
    {
        Tuple = tuple;
        _initialSeq = (uint)_random.Next();
        _localSeq = _initialSeq;
        State = isServer ? FakeTcpState.Listen : FakeTcpState.Closed;
        _lastActivity = DateTime.UtcNow;
    }

    /// <summary>
    /// 生成 SYN 包（客户端发起连接）
    /// </summary>
    public int BuildSynPacket(Span<byte> buffer)
    {
        lock (_lock)
        {
            if (State != FakeTcpState.Closed)
                throw new InvalidOperationException($"Cannot send SYN in state {State}");

            int len = TcpPacket.BuildSynPacket(
                buffer,
                Tuple.Local.Address,
                Tuple.Local.Port,
                Tuple.Remote.Address,
                Tuple.Remote.Port,
                _localSeq,
                Mss,
                GetNextIdentification());

            State = FakeTcpState.SynSent;
            _lastActivity = DateTime.UtcNow;
            return len;
        }
    }

    /// <summary>
    /// 生成 SYN-ACK 包（服务端响应）
    /// </summary>
    public int BuildSynAckPacket(Span<byte> buffer, uint clientSeq)
    {
        lock (_lock)
        {
            if (State != FakeTcpState.Listen && State != FakeTcpState.SynReceived)
                throw new InvalidOperationException($"Cannot send SYN-ACK in state {State}");

            _remoteSeq = clientSeq;
            _localAck = clientSeq + 1;

            int len = TcpPacket.BuildSynAckPacket(
                buffer,
                Tuple.Local.Address,
                Tuple.Local.Port,
                Tuple.Remote.Address,
                Tuple.Remote.Port,
                _localSeq,
                _localAck,
                Mss,
                GetNextIdentification());

            State = FakeTcpState.SynReceived;
            _lastActivity = DateTime.UtcNow;
            return len;
        }
    }

    /// <summary>
    /// 生成 ACK 包（完成握手或确认数据）
    /// </summary>
    public int BuildAckPacket(Span<byte> buffer, uint ackNum = 0)
    {
        lock (_lock)
        {
            if (ackNum != 0)
                _localAck = ackNum;

            int len = TcpPacket.BuildFullPacket(
                buffer,
                Tuple.Local.Address,
                Tuple.Local.Port,
                Tuple.Remote.Address,
                Tuple.Remote.Port,
                _localSeq,
                _localAck,
                TcpFlags.ACK,
                ReadOnlySpan<byte>.Empty,
                GetNextIdentification());

            if (State == FakeTcpState.SynSent)
            {
                _localSeq++; // SYN 消耗一个序列号
                State = FakeTcpState.Established;
                OnEstablished?.Invoke(this);
            }

            _lastActivity = DateTime.UtcNow;
            return len;
        }
    }

    /// <summary>
    /// 生成 ACK 包并携带 payload（用于握手认证）
    /// </summary>
    public int BuildAckPacketWithPayload(Span<byte> buffer, uint ackNum, ReadOnlySpan<byte> payload)
    {
        lock (_lock)
        {
            _localAck = ackNum;

            int len = TcpPacket.BuildFullPacket(
                buffer,
                Tuple.Local.Address,
                Tuple.Local.Port,
                Tuple.Remote.Address,
                Tuple.Remote.Port,
                _localSeq,
                _localAck,
                TcpFlags.ACK | TcpFlags.PSH,
                payload,
                GetNextIdentification());

            if (State == FakeTcpState.SynSent)
            {
                _localSeq++; // SYN 消耗一个序列号
                State = FakeTcpState.Established;
                OnEstablished?.Invoke(this);
            }
            
            _localSeq += (uint)payload.Length; // payload 消耗序列号

            _lastActivity = DateTime.UtcNow;
            return len;
        }
    }

    /// <summary>
    /// 生成 TCP Keep-Alive 探测包
    /// 真实的 TCP Keep-Alive 发送 seq-1 的探测包，对方会回复正常 ACK
    /// 这样可以更好地模拟真实 TCP 行为，降低被检测风险
    /// </summary>
    public int BuildKeepAlivePacket(Span<byte> buffer)
    {
        lock (_lock)
        {
            if (State != FakeTcpState.Established)
                return 0;

            // TCP Keep-Alive 使用 seq-1 作为探测序列号
            // 这会触发对方发送一个正常的 ACK 响应
            int len = TcpPacket.BuildFullPacket(
                buffer,
                Tuple.Local.Address,
                Tuple.Local.Port,
                Tuple.Remote.Address,
                Tuple.Remote.Port,
                _localSeq - 1,  // Keep-Alive 探测使用 seq-1
                _localAck,
                TcpFlags.ACK,
                ReadOnlySpan<byte>.Empty,
                GetNextIdentification());

            _lastActivity = DateTime.UtcNow;
            return len;
        }
    }

    /// <summary>
    /// 生成数据包
    /// </summary>
    public int BuildDataPacket(Span<byte> buffer, ReadOnlySpan<byte> payload)
    {
        lock (_lock)
        {
            if (State != FakeTcpState.Established)
                throw new InvalidOperationException($"Cannot send data in state {State}");

            int len = TcpPacket.BuildFullPacket(
                buffer,
                Tuple.Local.Address,
                Tuple.Local.Port,
                Tuple.Remote.Address,
                Tuple.Remote.Port,
                _localSeq,
                _localAck,
                TcpFlags.ACK | TcpFlags.PSH,
                payload,
                GetNextIdentification());

            _localSeq += (uint)payload.Length;
            _lastActivity = DateTime.UtcNow;
            return len;
        }
    }

    /// <summary>
    /// 生成 RST 包（强制关闭）
    /// </summary>
    public int BuildRstPacket(Span<byte> buffer)
    {
        lock (_lock)
        {
            int len = TcpPacket.BuildFullPacket(
                buffer,
                Tuple.Local.Address,
                Tuple.Local.Port,
                Tuple.Remote.Address,
                Tuple.Remote.Port,
                _localSeq,
                _localAck,
                TcpFlags.RST | TcpFlags.ACK,
                ReadOnlySpan<byte>.Empty,
                GetNextIdentification());

            State = FakeTcpState.Closed;
            OnClosed?.Invoke(this);
            _lastActivity = DateTime.UtcNow;
            return len;
        }
    }

    /// <summary>
    /// 生成 FIN 包（正常关闭）
    /// </summary>
    public int BuildFinPacket(Span<byte> buffer)
    {
        lock (_lock)
        {
            int len = TcpPacket.BuildFullPacket(
                buffer,
                Tuple.Local.Address,
                Tuple.Local.Port,
                Tuple.Remote.Address,
                Tuple.Remote.Port,
                _localSeq,
                _localAck,
                TcpFlags.FIN | TcpFlags.ACK,
                ReadOnlySpan<byte>.Empty,
                GetNextIdentification());

            State = FakeTcpState.Closing;
            _localSeq++; // FIN 消耗一个序列号
            _lastActivity = DateTime.UtcNow;
            return len;
        }
    }

    /// <summary>
    /// 处理收到的 TCP 包
    /// </summary>
    public FakeTcpEvent ProcessPacket(
        TcpFlags flags,
        uint seqNum,
        uint ackNum,
        ReadOnlySpan<byte> payload)
    {
        lock (_lock)
        {
            _lastActivity = DateTime.UtcNow;

            // RST 处理
            if ((flags & TcpFlags.RST) != 0)
            {
                State = FakeTcpState.Closed;
                OnClosed?.Invoke(this);
                return FakeTcpEvent.ConnectionReset;
            }

            switch (State)
            {
                case FakeTcpState.SynSent:
                    // 期待 SYN+ACK
                    if ((flags & (TcpFlags.SYN | TcpFlags.ACK)) == (TcpFlags.SYN | TcpFlags.ACK))
                    {
                        if (ackNum == _localSeq + 1)
                        {
                            _remoteSeq = seqNum;
                            _localAck = seqNum + 1;
                            _localSeq++; // SYN 已被确认
                            State = FakeTcpState.Established;
                            OnEstablished?.Invoke(this);
                            return FakeTcpEvent.SynAckReceived;
                        }
                    }
                    break;

                case FakeTcpState.SynReceived:
                    // 期待 ACK
                    if ((flags & TcpFlags.ACK) != 0 && (flags & TcpFlags.SYN) == 0)
                    {
                        if (ackNum == _localSeq + 1)
                        {
                            _localSeq++; // SYN 已被确认
                            State = FakeTcpState.Established;
                            OnEstablished?.Invoke(this);
                            return FakeTcpEvent.Established;
                        }
                    }
                    break;

                case FakeTcpState.Established:
                    // FIN 处理
                    if ((flags & TcpFlags.FIN) != 0)
                    {
                        _localAck = seqNum + 1;
                        State = FakeTcpState.Closing;
                        return FakeTcpEvent.FinReceived;
                    }

                    // 数据处理
                    if (payload.Length > 0)
                    {
                        // 更新确认号（我们不真正跟踪序列号，只是简单递增）
                        _localAck = seqNum + (uint)payload.Length;
                        return FakeTcpEvent.DataReceived;
                    }

                    // 纯 ACK
                    if ((flags & TcpFlags.ACK) != 0)
                    {
                        return FakeTcpEvent.AckReceived;
                    }
                    break;

                case FakeTcpState.Closing:
                    if ((flags & TcpFlags.ACK) != 0)
                    {
                        State = FakeTcpState.Closed;
                        OnClosed?.Invoke(this);
                        return FakeTcpEvent.ConnectionClosed;
                    }
                    break;

                case FakeTcpState.Listen:
                    // 服务端期待 SYN
                    if ((flags & TcpFlags.SYN) != 0 && (flags & TcpFlags.ACK) == 0)
                    {
                        _remoteSeq = seqNum;
                        return FakeTcpEvent.SynReceived;
                    }
                    break;
            }

            return FakeTcpEvent.None;
        }
    }

    private ushort GetNextIdentification()
    {
        return _identification++;
    }

    public void Dispose()
    {
        State = FakeTcpState.Closed;
    }
}

/// <summary>
/// TCP 事件类型
/// </summary>
public enum FakeTcpEvent
{
    None,
    SynReceived,
    SynAckReceived,
    Established,
    DataReceived,
    AckReceived,
    FinReceived,
    ConnectionReset,
    ConnectionClosed
}

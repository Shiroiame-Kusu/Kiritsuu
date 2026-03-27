using System.Buffers;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using Kiritsuu.Diagnostics;
using Kiritsuu.RawTunnel.FakeTcp;
using Kiritsuu.RawTunnel.Raw;
using Kiritsuu.RawTunnel.V2;

namespace Kiritsuu.RawTunnel;

public sealed class RawTunnelServer : IDisposable
{
    private readonly IPAddress _listenRawAddress;
    private readonly ushort _listenRawPort;
    private readonly IPEndPoint _targetUdpEndPoint;
    private readonly RawFecMode _fecMode;
    private readonly RawOrderPolicy _orderPolicy;
    private readonly TimeSpan _sessionTimeout;
    private readonly int _reorderWindowMs;
    private readonly int _batchMicroseconds;
    private readonly string _personaName;
    private readonly int _maxConnections;
    private readonly byte[]? _psk;

    private readonly ConcurrentDictionary<TcpTuple, ServerSession> _sessions = new();
    private RawSocket? _rawSocket;
    private CancellationTokenSource? _cts;
    private bool _disposed;

    private long _rawPacketsReceived;
    private long _rawPacketsSent;
    private long _udpPacketsReceived;
    private long _udpPacketsSent;
    private long _rejectedConnections;

    public RawTunnelServer(
        IPAddress listenRawAddress,
        ushort listenRawPort,
        IPEndPoint targetUdpEndPoint,
        RawFecMode fecMode,
        RawOrderPolicy orderPolicy,
        TimeSpan sessionTimeout,
        int reorderWindowMs,
        int batchMicroseconds,
        string personaName,
        int maxConnections = 10000,
        byte[]? psk = null)
    {
        _listenRawAddress = listenRawAddress;
        _listenRawPort = listenRawPort;
        _targetUdpEndPoint = targetUdpEndPoint;
        _fecMode = fecMode;
        _orderPolicy = orderPolicy;
        _sessionTimeout = sessionTimeout;
        _reorderWindowMs = reorderWindowMs;
        _batchMicroseconds = batchMicroseconds;
        _personaName = personaName;
        _maxConnections = maxConnections;
        _psk = psk;
    }

    public async Task StartAsync(CancellationToken ct = default)
    {
        _cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        _rawSocket = new RawSocket(_listenRawAddress);

        var recvFd = _rawSocket.GetReceiveSocketFd();
        if (!BpfFilter.AttachServerFilter(recvFd, _listenRawPort))
        {
            Log.Warning("[RawServerV2] Failed to attach BPF filter");
        }

        Log.Info($"[RawServerV2] Listen Raw: {_listenRawAddress}:{_listenRawPort}");
        Log.Info($"[RawServerV2] Target UDP: {_targetUdpEndPoint}");
        Log.Info($"[RawServerV2] Persona: {_personaName}, FEC: {FormatFecMode(_fecMode)}, Order: {FormatOrderPolicy(_orderPolicy)}");

        var recvTask = Task.Run(() => RawReceiveLoopAsync(_cts.Token), _cts.Token);
        var cleanupTask = Task.Run(() => CleanupLoopAsync(_cts.Token), _cts.Token);

        await Task.WhenAll(recvTask, cleanupTask);
    }

    private async Task RawReceiveLoopAsync(CancellationToken ct)
    {
        var buffer = ArrayPool<byte>.Shared.Rent(65535);
        var sendBuffer = ArrayPool<byte>.Shared.Rent(4096);

        try
        {
            while (!ct.IsCancellationRequested)
            {
                var (received, _) = await _rawSocket!.ReceiveAsync(buffer, ct);
                if (received <= 0)
                {
                    continue;
                }

                Interlocked.Increment(ref _rawPacketsReceived);
                if (!TryParseClientPacket(buffer.AsSpan(0, received), out var tuple, out var tcpSegment, out var payload, out var flags))
                {
                    continue;
                }

                var seq = TcpPacket.GetSeqNum(tcpSegment);
                var ack = TcpPacket.GetAckNum(tcpSegment);
                FakeTcpPersona.TryReadTimestampOption(tcpSegment, out var tsVal, out _);

                if ((flags & TcpFlags.SYN) != 0 && (flags & TcpFlags.ACK) == 0)
                {
                    await HandleSynAsync(tuple, seq, tsVal, sendBuffer, ct);
                    continue;
                }

                if (!_sessions.TryGetValue(tuple, out var session))
                {
                    await SendStatelessRstAsync(tuple, seq, payload.Length, sendBuffer, ct);
                    continue;
                }

                session.LastActivity = DateTime.UtcNow;
                if (session.Persona.State == FakeTcpState.SynReceived)
                {
                    if (!session.Persona.AcceptHandshakeAck(seq, ack, tsVal))
                    {
                        await SendStatelessRstAsync(tuple, seq, payload.Length, sendBuffer, ct);
                        RemoveSession(tuple);
                        continue;
                    }

                    session.Transport!.Start(ct);
                    session.UdpReceiveTask = Task.Run(() => UdpReceiveLoopAsync(session, ct), ct);
                    Log.Info($"[RawServerV2] Session established: {tuple.Remote}, connId=0x{session.Persona.ConnId:X16}");
                    continue;
                }

                var result = session.Persona.ProcessEstablishedSegment(flags, seq, ack, payload.Length, tsVal);
                if (result.ShouldSendRst)
                {
                    var rstLen = session.Persona.BuildRstPacket(sendBuffer, ack, seq + (uint)payload.Length);
                    await session.SendRawPacketAsync(_rawSocket, sendBuffer.AsMemory(0, rstLen), ct);
                    Interlocked.Increment(ref _rawPacketsSent);
                    RemoveSession(tuple);
                    continue;
                }

                if (result.AcceptPayload)
                {
                    await session.Transport!.ProcessInboundAsync(payload.ToArray(), ct);
                }

                if (result.ShouldSendAck)
                {
                    var ackLen = session.Persona.BuildAckPacket(sendBuffer);
                    await session.SendRawPacketAsync(_rawSocket, sendBuffer.AsMemory(0, ackLen), ct);
                    Interlocked.Increment(ref _rawPacketsSent);
                }

                if (result.PeerClosed || (flags & TcpFlags.RST) != 0)
                {
                    RemoveSession(tuple);
                }
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
            ArrayPool<byte>.Shared.Return(sendBuffer);
        }
    }

    private async Task HandleSynAsync(TcpTuple tuple, uint clientSeq, uint clientTimestamp, byte[] sendBuffer, CancellationToken ct)
    {
        if (_sessions.Count >= _maxConnections)
        {
            await SendStatelessRstAsync(tuple, clientSeq, 0, sendBuffer, ct);
            Interlocked.Increment(ref _rejectedConnections);
            return;
        }

        RemoveSession(tuple);
        var session = CreateSession(tuple);
        _sessions[tuple] = session;

        var synAckLen = session.Persona.BuildSynAckPacket(sendBuffer, clientSeq, clientTimestamp);
        await session.SendRawPacketAsync(_rawSocket!, sendBuffer.AsMemory(0, synAckLen), ct);
        Interlocked.Increment(ref _rawPacketsSent);
    }

    private ServerSession CreateSession(TcpTuple tuple)
    {
        var persona = new FakeTcpPersona(tuple, isServer: true, _personaName, _psk);
        var udpSocket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        udpSocket.Connect(_targetUdpEndPoint);

        var session = new ServerSession(tuple, persona, udpSocket);
        session.Transport = new RawTransportSession(
            persona,
            _fecMode,
            _orderPolicy,
            _reorderWindowMs,
            _batchMicroseconds,
            enableMtuProbe: false,
            sendOuterPacketAsync: (packet, ct) => session.SendRawPacketAsync(_rawSocket!, packet, ct),
            datagramReceiver: datagram =>
            {
                udpSocket.Send(datagram.Span, SocketFlags.None);
                session.LastActivity = DateTime.UtcNow;
                Interlocked.Increment(ref _udpPacketsSent);
            });
        return session;
    }

    private async Task UdpReceiveLoopAsync(ServerSession session, CancellationToken ct)
    {
        var buffer = ArrayPool<byte>.Shared.Rent(65535);

        try
        {
            while (!ct.IsCancellationRequested)
            {
                var received = await session.UdpSocket.ReceiveAsync(buffer, SocketFlags.None, ct);
                if (received <= 0)
                {
                    continue;
                }

                session.LastActivity = DateTime.UtcNow;
                Interlocked.Increment(ref _udpPacketsReceived);
                await session.Transport!.QueueDatagramAsync(buffer.AsMemory(0, received), ct);
            }
        }
        catch (OperationCanceledException)
        {
            // Normal shutdown.
        }
        catch (ObjectDisposedException)
        {
            // Session removed.
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private async Task SendStatelessRstAsync(TcpTuple tuple, uint seqNum, int payloadLength, byte[] buffer, CancellationToken ct)
    {
        var rstLength = TcpPacket.BuildFullPacket(
            buffer,
            tuple.Local.Address,
            tuple.Local.Port,
            tuple.Remote.Address,
            tuple.Remote.Port,
            0,
            seqNum + (uint)Math.Max(payloadLength, 1),
            TcpFlags.RST | TcpFlags.ACK,
            ReadOnlySpan<byte>.Empty,
            (ushort)Random.Shared.Next());

        await _rawSocket!.SendAsync(buffer.AsMemory(0, rstLength), new IPEndPoint(tuple.Remote.Address, tuple.Remote.Port), ct);
        Interlocked.Increment(ref _rawPacketsSent);
    }

    private async Task CleanupLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(TimeSpan.FromSeconds(30), ct);
                var now = DateTime.UtcNow;
                foreach (var session in _sessions)
                {
                    if (now - session.Value.LastActivity > _sessionTimeout)
                    {
                        RemoveSession(session.Key);
                    }
                }
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }

    private void RemoveSession(TcpTuple tuple)
    {
        if (_sessions.TryRemove(tuple, out var session))
        {
            session.Dispose();
        }
    }

    private bool TryParseClientPacket(
        ReadOnlySpan<byte> packet,
        out TcpTuple tuple,
        out ReadOnlySpan<byte> tcpSegment,
        out ReadOnlyMemory<byte> payload,
        out TcpFlags flags)
    {
        tuple = default;
        tcpSegment = default;
        payload = default;
        flags = TcpFlags.None;

        if (!IpPacket.TryParseFast(packet, out var srcAddr, out var dstAddr, out _, out var ipHeaderLength, out _))
        {
            return false;
        }

        if (packet.Length < ipHeaderLength + TcpPacket.HeaderSize)
        {
            return false;
        }

        tcpSegment = packet[ipHeaderLength..];
        if (TcpPacket.GetDestPort(tcpSegment) != _listenRawPort)
        {
            return false;
        }

        var srcPort = TcpPacket.GetSourcePort(tcpSegment);
        tuple = new TcpTuple(
            new TcpEndPoint(dstAddr, _listenRawPort),
            new TcpEndPoint(srcAddr, srcPort));

        flags = TcpPacket.GetFlags(tcpSegment);
        var tcpHeaderLength = TcpPacket.GetHeaderLength(tcpSegment);
        if (tcpSegment.Length < tcpHeaderLength)
        {
            return false;
        }

        payload = packet[(ipHeaderLength + tcpHeaderLength)..packet.Length].ToArray();
        return true;
    }

    private static string FormatFecMode(RawFecMode mode)
    {
        return mode.Kind switch
        {
            RawFecModeKind.Off => "off",
            RawFecModeKind.Fixed => $"fixed:{mode.FixedDataShards}",
            _ => "auto"
        };
    }

    private static string FormatOrderPolicy(RawOrderPolicy policy)
    {
        return policy switch
        {
            RawOrderPolicy.DropLate => "drop-late",
            RawOrderPolicy.PassThrough => "pass-through",
            _ => "reorder"
        };
    }

    public string GetStatistics()
    {
        return $"Sessions={_sessions.Count}, Rejected={_rejectedConnections}, Raw Recv={_rawPacketsReceived}, Raw Sent={_rawPacketsSent}, UDP Recv={_udpPacketsReceived}, UDP Sent={_udpPacketsSent}";
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _cts?.Cancel();
        foreach (var session in _sessions.Values)
        {
            session.Dispose();
        }

        _sessions.Clear();
        _rawSocket?.Dispose();
        _cts?.Dispose();
    }

    private sealed class ServerSession : IDisposable
    {
        public ServerSession(TcpTuple tuple, FakeTcpPersona persona, Socket udpSocket)
        {
            Tuple = tuple;
            Persona = persona;
            UdpSocket = udpSocket;
            LastActivity = DateTime.UtcNow;
        }

        public TcpTuple Tuple { get; }
        public FakeTcpPersona Persona { get; }
        public Socket UdpSocket { get; }
        public SemaphoreSlim SendLock { get; } = new(1, 1);
        public RawTransportSession? Transport { get; set; }
        public Task? UdpReceiveTask { get; set; }
        public DateTime LastActivity { get; set; }

        public async ValueTask SendRawPacketAsync(RawSocket rawSocket, ReadOnlyMemory<byte> packet, CancellationToken ct)
        {
            await SendLock.WaitAsync(ct);
            try
            {
                await rawSocket.SendAsync(packet, new IPEndPoint(Tuple.Remote.Address, Tuple.Remote.Port), ct);
            }
            finally
            {
                SendLock.Release();
            }
        }

        public void Dispose()
        {
            Transport?.Dispose();
            SendLock.Dispose();
            UdpSocket.Dispose();
        }
    }
}

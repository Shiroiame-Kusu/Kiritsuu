using System.Buffers;
using System.Net;
using System.Net.Sockets;
using Kiritsuu.Diagnostics;
using Kiritsuu.RawTunnel.FakeTcp;
using Kiritsuu.RawTunnel.Raw;
using Kiritsuu.RawTunnel.V2;
using Kiritsuu.Utils;

namespace Kiritsuu.RawTunnel;

public sealed class RawTunnelClient : IDisposable
{
    private readonly IPEndPoint _localUdpEndPoint;
    private readonly IPEndPoint _serverRawEndPoint;
    private readonly IPAddress _localRawAddress;
    private readonly ushort _localRawPort;
    private readonly RawFecMode _fecMode;
    private readonly RawOrderPolicy _orderPolicy;
    private readonly TimeSpan _sessionTimeout;
    private readonly TimeSpan _handshakeTimeout;
    private readonly int _reorderWindowMs;
    private readonly int _batchMicroseconds;
    private readonly string _personaName;
    private readonly bool _enableMtuProbe;
    private readonly byte[]? _psk;

    private Socket? _udpSocket;
    private RawSocket? _rawSocket;
    private RawTransportSession? _transportSession;
    private FakeTcpPersona? _persona;
    private CancellationTokenSource? _cts;
    private readonly SemaphoreSlim _sendLock = new(1, 1);
    private IPEndPoint? _lastActiveClient;
    private DateTime _lastClientActivity;
    private bool _disposed;

    private long _rawPacketsSent;
    private long _rawPacketsReceived;
    private long _udpPacketsReceived;
    private long _udpPacketsSent;

    public RawTunnelClient(
        IPEndPoint localUdpEndPoint,
        IPEndPoint serverRawEndPoint,
        IPAddress localRawAddress,
        ushort localRawPort,
        RawFecMode fecMode,
        RawOrderPolicy orderPolicy,
        TimeSpan sessionTimeout,
        TimeSpan handshakeTimeout,
        int reorderWindowMs,
        int batchMicroseconds,
        string personaName,
        bool enableMtuProbe,
        byte[]? psk = null)
    {
        _localUdpEndPoint = localUdpEndPoint;
        _serverRawEndPoint = serverRawEndPoint;
        _localRawAddress = localRawAddress;
        _localRawPort = localRawPort;
        _fecMode = fecMode;
        _orderPolicy = orderPolicy;
        _sessionTimeout = sessionTimeout;
        _handshakeTimeout = handshakeTimeout;
        _reorderWindowMs = reorderWindowMs;
        _batchMicroseconds = batchMicroseconds;
        _personaName = personaName;
        _enableMtuProbe = enableMtuProbe;
        _psk = psk;
    }

    public async Task StartAsync(CancellationToken ct = default)
    {
        _cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        _udpSocket = SocketFactory.CreateUdpSocket(_localUdpEndPoint, reusePort: false);
        _rawSocket = new RawSocket(_localRawAddress);

        var recvFd = _rawSocket.GetReceiveSocketFd();
        if (!BpfFilter.AttachFilter(recvFd, _serverRawEndPoint.Address, (ushort)_serverRawEndPoint.Port, _localRawPort))
        {
            Log.Warning("[RawClientV2] Failed to attach BPF filter");
        }

        Log.Info($"[RawClientV2] Local UDP: {_localUdpEndPoint}");
        Log.Info($"[RawClientV2] Server Raw: {_serverRawEndPoint}");
        Log.Info($"[RawClientV2] Local Raw: {_localRawAddress}:{_localRawPort}");
        Log.Info($"[RawClientV2] Persona: {_personaName}, FEC: {FormatFecMode(_fecMode)}, Order: {FormatOrderPolicy(_orderPolicy)}");

        while (!_cts.IsCancellationRequested)
        {
            try
            {
                await RunConnectionAsync(_cts.Token);
            }
            catch (OperationCanceledException) when (_cts.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                Log.Warning($"[RawClientV2] Connection error: {ex.Message}");
            }
            finally
            {
                DisposeTransport();
            }

            if (!_cts.IsCancellationRequested)
            {
                await Task.Delay(TimeSpan.FromSeconds(3), _cts.Token);
            }
        }
    }

    private async Task RunConnectionAsync(CancellationToken ct)
    {
        var tuple = new TcpTuple(
            new TcpEndPoint(_localRawAddress, _localRawPort),
            new TcpEndPoint(_serverRawEndPoint.Address, (ushort)_serverRawEndPoint.Port));

        _persona = new FakeTcpPersona(tuple, isServer: false, _personaName, _psk);
        await EstablishConnectionAsync(ct);

        _transportSession = new RawTransportSession(
            _persona,
            _fecMode,
            _orderPolicy,
            _reorderWindowMs,
            _batchMicroseconds,
            _enableMtuProbe,
            SendOuterPacketAsync,
            ForwardToClient);
        _transportSession.Start(ct);

        if (_enableMtuProbe)
        {
            await _transportSession.ProbeMtuAsync(ct);
        }

        var udpTask = Task.Run(() => UdpReceiveLoopAsync(ct), ct);
        var rawTask = Task.Run(() => RawReceiveLoopAsync(ct), ct);
        var heartbeatTask = Task.Run(() => HeartbeatLoopAsync(ct), ct);

        await Task.WhenAny(udpTask, rawTask, heartbeatTask);
    }

    private async Task EstablishConnectionAsync(CancellationToken ct)
    {
        var sendBuffer = ArrayPool<byte>.Shared.Rent(4096);
        var recvBuffer = ArrayPool<byte>.Shared.Rent(65535);

        try
        {
            var synLength = _persona!.BuildSynPacket(sendBuffer);
            await SendRawPacketAsync(sendBuffer.AsMemory(0, synLength), ct);

            using var timeoutCts = new CancellationTokenSource(_handshakeTimeout);
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct, timeoutCts.Token);

            while (!linked.Token.IsCancellationRequested)
            {
                var (received, _) = await _rawSocket!.ReceiveAsync(recvBuffer, linked.Token);
                if (received <= 0)
                {
                    continue;
                }

                if (!TryParseServerPacket(recvBuffer.AsSpan(0, received), out var tcpSegment, out _, out var flags))
                {
                    continue;
                }

                if ((flags & (TcpFlags.SYN | TcpFlags.ACK)) != (TcpFlags.SYN | TcpFlags.ACK))
                {
                    continue;
                }

                var seq = TcpPacket.GetSeqNum(tcpSegment);
                var ack = TcpPacket.GetAckNum(tcpSegment);
                FakeTcpPersona.TryReadTimestampOption(tcpSegment, out var tsVal, out _);
                if (!_persona.AcceptSynAck(seq, ack, tsVal))
                {
                    continue;
                }

                var ackLength = _persona.BuildAckPacket(sendBuffer);
                await SendRawPacketAsync(sendBuffer.AsMemory(0, ackLength), ct);
                Log.Info($"[RawClientV2] Fake TCP established, connId=0x{_persona.ConnId:X16}");
                return;
            }

            throw new TimeoutException("Fake TCP handshake timed out");
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(sendBuffer);
            ArrayPool<byte>.Shared.Return(recvBuffer);
        }
    }

    private async Task UdpReceiveLoopAsync(CancellationToken ct)
    {
        var buffer = ArrayPool<byte>.Shared.Rent(65535);

        try
        {
            while (!ct.IsCancellationRequested)
            {
                var result = await _udpSocket!.ReceiveFromAsync(buffer, SocketFlags.None, new IPEndPoint(IPAddress.Any, 0), ct);
                if (result.ReceivedBytes <= 0)
                {
                    continue;
                }

                _lastActiveClient = (IPEndPoint)result.RemoteEndPoint;
                _lastClientActivity = DateTime.UtcNow;
                Interlocked.Increment(ref _udpPacketsReceived);
                await _transportSession!.QueueDatagramAsync(buffer.AsMemory(0, result.ReceivedBytes), ct);
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private async Task RawReceiveLoopAsync(CancellationToken ct)
    {
        var buffer = ArrayPool<byte>.Shared.Rent(65535);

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
                if (!TryParseServerPacket(buffer.AsSpan(0, received), out var tcpSegment, out var payload, out var flags))
                {
                    continue;
                }

                var seq = TcpPacket.GetSeqNum(tcpSegment);
                var ack = TcpPacket.GetAckNum(tcpSegment);
                FakeTcpPersona.TryReadTimestampOption(tcpSegment, out var tsVal, out _);
                var result = _persona!.ProcessEstablishedSegment(flags, seq, ack, payload.Length, tsVal);

                if (result.ShouldSendRst)
                {
                    var rstBuffer = ArrayPool<byte>.Shared.Rent(4096);
                    try
                    {
                        var rstLength = _persona.BuildRstPacket(rstBuffer, ack, seq + (uint)payload.Length);
                        await SendRawPacketAsync(rstBuffer.AsMemory(0, rstLength), ct);
                    }
                    finally
                    {
                        ArrayPool<byte>.Shared.Return(rstBuffer);
                    }
                    throw new IOException("Peer sent out-of-window ACK");
                }

                if (result.AcceptPayload)
                {
                    await _transportSession!.ProcessInboundAsync(payload.ToArray(), ct);
                }

                if (result.ShouldSendAck)
                {
                    var ackBuffer = ArrayPool<byte>.Shared.Rent(4096);
                    try
                    {
                        var ackLength = _persona.BuildAckPacket(ackBuffer);
                        await SendRawPacketAsync(ackBuffer.AsMemory(0, ackLength), ct);
                    }
                    finally
                    {
                        ArrayPool<byte>.Shared.Return(ackBuffer);
                    }
                }

                if (result.PeerClosed || (flags & TcpFlags.FIN) != 0 || (flags & TcpFlags.RST) != 0)
                {
                    throw new IOException("Peer closed fake TCP session");
                }
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private async Task HeartbeatLoopAsync(CancellationToken ct)
    {
        var buffer = ArrayPool<byte>.Shared.Rent(4096);

        try
        {
            while (!ct.IsCancellationRequested)
            {
                await Task.Delay(TimeSpan.FromSeconds(30), ct);
                var keepAliveLength = _persona!.BuildKeepAlivePacket(buffer);
                if (keepAliveLength > 0)
                {
                    await SendRawPacketAsync(buffer.AsMemory(0, keepAliveLength), ct);
                }
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private async ValueTask SendOuterPacketAsync(ReadOnlyMemory<byte> packet, CancellationToken ct)
    {
        await SendRawPacketAsync(packet, ct);
    }

    private async ValueTask SendRawPacketAsync(ReadOnlyMemory<byte> packet, CancellationToken ct)
    {
        await _sendLock.WaitAsync(ct);
        try
        {
            await _rawSocket!.SendAsync(packet, _serverRawEndPoint, ct);
            Interlocked.Increment(ref _rawPacketsSent);
        }
        finally
        {
            _sendLock.Release();
        }
    }

    private void ForwardToClient(ReadOnlyMemory<byte> datagram)
    {
        var target = _lastActiveClient;
        if (target == null || DateTime.UtcNow - _lastClientActivity > _sessionTimeout)
        {
            return;
        }

        _udpSocket!.SendTo(datagram.Span, SocketFlags.None, target);
        Interlocked.Increment(ref _udpPacketsSent);
    }

    private bool TryParseServerPacket(ReadOnlySpan<byte> packet, out ReadOnlySpan<byte> tcpSegment, out ReadOnlyMemory<byte> payload, out TcpFlags flags)
    {
        tcpSegment = default;
        payload = default;
        flags = TcpFlags.None;

        if (!IpPacket.TryParseFast(packet, out var srcAddr, out _, out _, out var ipHeaderLength, out _))
        {
            return false;
        }

        if (!srcAddr.Equals(_serverRawEndPoint.Address) || packet.Length < ipHeaderLength + TcpPacket.HeaderSize)
        {
            return false;
        }

        tcpSegment = packet[ipHeaderLength..];
        if (TcpPacket.GetSourcePort(tcpSegment) != _serverRawEndPoint.Port || TcpPacket.GetDestPort(tcpSegment) != _localRawPort)
        {
            return false;
        }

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

    private void DisposeTransport()
    {
        _transportSession?.Dispose();
        _transportSession = null;
        _persona = null;
    }

    public string GetStatistics()
    {
        var transport = _transportSession;
        return transport == null
            ? $"UDP Recv={_udpPacketsReceived}, UDP Sent={_udpPacketsSent}, Raw Recv={_rawPacketsReceived}, Raw Sent={_rawPacketsSent}"
            : $"UDP Recv={_udpPacketsReceived}, UDP Sent={_udpPacketsSent}, Raw Recv={_rawPacketsReceived}, Raw Sent={_rawPacketsSent}, {transport.GetStatistics()}";
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _cts?.Cancel();
        DisposeTransport();
        _cts?.Dispose();
        _udpSocket?.Dispose();
        _rawSocket?.Dispose();
        _sendLock.Dispose();
    }
}

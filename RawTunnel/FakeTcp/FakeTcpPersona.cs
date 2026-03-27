using System.Buffers.Binary;
using System.Net;
using System.Security.Cryptography;

namespace Kiritsuu.RawTunnel.FakeTcp;

public readonly record struct PersonaReceiveResult(
    bool AcceptPayload,
    bool ShouldSendAck,
    bool ShouldSendRst,
    bool PeerClosed);

public sealed class FakeTcpPersona
{
    private const ushort LinuxWindowSize = 64240;
    private const byte LinuxWindowScale = 7;
    private const ushort LinuxMss = 1460;
    private const int BaseTcpHeaderSize = 20;
    private const int TimestampOptionLength = 12;
    private const int SynOptionsLength = 20;

    private readonly object _lock = new();
    private readonly bool _isServer;
    private readonly byte[]? _psk;
    private uint _localSeq;
    private uint _remoteNextSeq;
    private uint _highestAckedByPeer;
    private ushort _ipIdentification;
    private uint _lastRemoteTimestamp;
    private readonly uint _initialSeq;
    private DateTime _lastActivity;

    public FakeTcpPersona(TcpTuple tuple, bool isServer, string personaName = "linux", byte[]? psk = null)
    {
        Tuple = tuple;
        PersonaName = string.IsNullOrWhiteSpace(personaName) ? "linux" : personaName;
        _isServer = isServer;
        _psk = psk;
        _initialSeq = (uint)Random.Shared.Next();
        _localSeq = _initialSeq;
        State = isServer ? FakeTcpState.Listen : FakeTcpState.Closed;
        _lastActivity = DateTime.UtcNow;
    }

    public TcpTuple Tuple { get; }
    public string PersonaName { get; }
    public FakeTcpState State { get; private set; }
    public ushort WindowSize => LinuxWindowSize;
    public byte WindowScale => LinuxWindowScale;
    public ushort Mss { get; private set; } = LinuxMss;
    public ulong ConnId { get; private set; }
    public DateTime LastActivity => _lastActivity;

    public int BuildSynPacket(Span<byte> buffer)
    {
        lock (_lock)
        {
            if (State != FakeTcpState.Closed)
            {
                throw new InvalidOperationException($"Cannot send SYN in state {State}");
            }

            Span<byte> options = stackalloc byte[SynOptionsLength];
            var optionsLength = WriteSynOptions(options, GetTimestampValue(), 0);
            var len = BuildPacketCore(buffer, _localSeq, 0, TcpFlags.SYN, options[..optionsLength], ReadOnlySpan<byte>.Empty);
            State = FakeTcpState.SynSent;
            _lastActivity = DateTime.UtcNow;
            return len;
        }
    }

    public int BuildSynAckPacket(Span<byte> buffer, uint clientSeq, uint clientTimestamp)
    {
        lock (_lock)
        {
            if (State != FakeTcpState.Listen && State != FakeTcpState.SynReceived)
            {
                throw new InvalidOperationException($"Cannot send SYN-ACK in state {State}");
            }

            _remoteNextSeq = clientSeq + 1;
            _lastRemoteTimestamp = clientTimestamp;
            ConnId = DeriveConnectionId(clientSeq, _initialSeq);

            Span<byte> options = stackalloc byte[SynOptionsLength];
            var optionsLength = WriteSynOptions(options, GetTimestampValue(), _lastRemoteTimestamp);
            var len = BuildPacketCore(
                buffer,
                _localSeq,
                _remoteNextSeq,
                TcpFlags.SYN | TcpFlags.ACK,
                options[..optionsLength],
                ReadOnlySpan<byte>.Empty);

            State = FakeTcpState.SynReceived;
            _lastActivity = DateTime.UtcNow;
            return len;
        }
    }

    public bool AcceptSynAck(uint serverSeq, uint ackNum, uint remoteTimestamp)
    {
        lock (_lock)
        {
            if (State != FakeTcpState.SynSent || ackNum != _initialSeq + 1)
            {
                return false;
            }

            _remoteNextSeq = serverSeq + 1;
            _highestAckedByPeer = ackNum;
            _lastRemoteTimestamp = remoteTimestamp;
            ConnId = DeriveConnectionId(_initialSeq, serverSeq);
            _lastActivity = DateTime.UtcNow;
            return true;
        }
    }

    public bool AcceptHandshakeAck(uint seqNum, uint ackNum, uint remoteTimestamp)
    {
        lock (_lock)
        {
            if (State != FakeTcpState.SynReceived)
            {
                return false;
            }

            if (seqNum != _remoteNextSeq || ackNum != _initialSeq + 1)
            {
                return false;
            }

            _localSeq++;
            _highestAckedByPeer = ackNum;
            _lastRemoteTimestamp = remoteTimestamp;
            State = FakeTcpState.Established;
            _lastActivity = DateTime.UtcNow;
            return true;
        }
    }

    public int BuildAckPacket(Span<byte> buffer)
    {
        lock (_lock)
        {
            if (State == FakeTcpState.SynSent)
            {
                Span<byte> handshakeOptions = stackalloc byte[TimestampOptionLength];
                WriteTimestampOptions(handshakeOptions);
                var len = BuildPacketCore(buffer, _localSeq + 1, _remoteNextSeq, TcpFlags.ACK, handshakeOptions, ReadOnlySpan<byte>.Empty);
                _localSeq++;
                _highestAckedByPeer = _localSeq;
                State = FakeTcpState.Established;
                _lastActivity = DateTime.UtcNow;
                return len;
            }

            if (State is not FakeTcpState.Established and not FakeTcpState.Closing)
            {
                throw new InvalidOperationException($"Cannot send ACK in state {State}");
            }

            Span<byte> options = stackalloc byte[TimestampOptionLength];
            WriteTimestampOptions(options);
            var packetLength = BuildPacketCore(buffer, _localSeq, _remoteNextSeq, TcpFlags.ACK, options, ReadOnlySpan<byte>.Empty);
            _lastActivity = DateTime.UtcNow;
            return packetLength;
        }
    }

    public int BuildDataPacket(Span<byte> buffer, ReadOnlySpan<byte> payload)
    {
        lock (_lock)
        {
            if (State != FakeTcpState.Established)
            {
                throw new InvalidOperationException($"Cannot send data in state {State}");
            }

            Span<byte> options = stackalloc byte[TimestampOptionLength];
            WriteTimestampOptions(options);
            var packetLength = BuildPacketCore(buffer, _localSeq, _remoteNextSeq, TcpFlags.ACK | TcpFlags.PSH, options, payload);
            _localSeq += (uint)payload.Length;
            _lastActivity = DateTime.UtcNow;
            return packetLength;
        }
    }

    public int BuildKeepAlivePacket(Span<byte> buffer)
    {
        lock (_lock)
        {
            if (State != FakeTcpState.Established)
            {
                return 0;
            }

            var probeSeq = _localSeq == 0 ? 0 : _localSeq - 1;
            Span<byte> options = stackalloc byte[TimestampOptionLength];
            WriteTimestampOptions(options);
            var packetLength = BuildPacketCore(buffer, probeSeq, _remoteNextSeq, TcpFlags.ACK, options, ReadOnlySpan<byte>.Empty);
            _lastActivity = DateTime.UtcNow;
            return packetLength;
        }
    }

    public int BuildFinPacket(Span<byte> buffer)
    {
        lock (_lock)
        {
            if (State != FakeTcpState.Established)
            {
                return 0;
            }

            Span<byte> options = stackalloc byte[TimestampOptionLength];
            WriteTimestampOptions(options);
            var packetLength = BuildPacketCore(buffer, _localSeq, _remoteNextSeq, TcpFlags.FIN | TcpFlags.ACK, options, ReadOnlySpan<byte>.Empty);
            _localSeq++;
            State = FakeTcpState.Closing;
            _lastActivity = DateTime.UtcNow;
            return packetLength;
        }
    }

    public int BuildRstPacket(Span<byte> buffer, uint seqNum, uint ackNum)
    {
        lock (_lock)
        {
            var packetLength = BuildPacketCore(buffer, seqNum, ackNum, TcpFlags.RST | TcpFlags.ACK, ReadOnlySpan<byte>.Empty, ReadOnlySpan<byte>.Empty);
            State = FakeTcpState.Closed;
            _lastActivity = DateTime.UtcNow;
            return packetLength;
        }
    }

    public PersonaReceiveResult ProcessEstablishedSegment(TcpFlags flags, uint seqNum, uint ackNum, int payloadLength, uint remoteTimestamp)
    {
        lock (_lock)
        {
            _lastActivity = DateTime.UtcNow;
            _lastRemoteTimestamp = remoteTimestamp;

            if ((flags & TcpFlags.RST) != 0)
            {
                State = FakeTcpState.Closed;
                return new PersonaReceiveResult(false, false, false, true);
            }

            if (!IsAckValid(ackNum))
            {
                return new PersonaReceiveResult(false, false, true, false);
            }

            if (ackNum > _highestAckedByPeer)
            {
                _highestAckedByPeer = ackNum;
            }

            if ((flags & TcpFlags.FIN) != 0)
            {
                if (seqNum != _remoteNextSeq)
                {
                    return new PersonaReceiveResult(false, true, false, false);
                }

                _remoteNextSeq++;
                State = FakeTcpState.Closing;
                return new PersonaReceiveResult(false, true, false, true);
            }

            if (payloadLength == 0)
            {
                var keepAlive = seqNum + 1 == _remoteNextSeq;
                if (seqNum != _remoteNextSeq && !keepAlive)
                {
                    return new PersonaReceiveResult(false, true, false, false);
                }

                return new PersonaReceiveResult(false, keepAlive, false, false);
            }

            if (seqNum != _remoteNextSeq)
            {
                return new PersonaReceiveResult(false, true, false, false);
            }

            _remoteNextSeq += (uint)payloadLength;
            return new PersonaReceiveResult(true, false, false, false);
        }
    }

    public static bool TryReadTimestampOption(ReadOnlySpan<byte> tcpSegment, out uint tsVal, out uint tsEcho)
    {
        tsVal = 0;
        tsEcho = 0;

        if (tcpSegment.Length < BaseTcpHeaderSize)
        {
            return false;
        }

        var headerLength = (tcpSegment[12] >> 4) * 4;
        if (headerLength <= BaseTcpHeaderSize || tcpSegment.Length < headerLength)
        {
            return false;
        }

        var offset = BaseTcpHeaderSize;
        while (offset < headerLength)
        {
            var kind = tcpSegment[offset];
            if (kind == 0)
            {
                break;
            }

            if (kind == 1)
            {
                offset++;
                continue;
            }

            if (offset + 1 >= headerLength)
            {
                break;
            }

            var length = tcpSegment[offset + 1];
            if (length < 2 || offset + length > headerLength)
            {
                break;
            }

            if (kind == 8 && length == 10)
            {
                tsVal = BinaryPrimitives.ReadUInt32BigEndian(tcpSegment[(offset + 2)..(offset + 6)]);
                tsEcho = BinaryPrimitives.ReadUInt32BigEndian(tcpSegment[(offset + 6)..(offset + 10)]);
                return true;
            }

            offset += length;
        }

        return false;
    }

    private bool IsAckValid(uint ackNum)
    {
        if (State == FakeTcpState.SynReceived)
        {
            return ackNum == _initialSeq + 1;
        }

        return ackNum >= _highestAckedByPeer && ackNum <= _localSeq;
    }

    private ulong DeriveConnectionId(uint clientNonce, uint serverNonce)
    {
        Span<byte> material = stackalloc byte[4 + 4 + 2 + 4 + 2 + 4];
        BinaryPrimitives.WriteUInt32BigEndian(material[0..4], clientNonce);
        BinaryPrimitives.WriteUInt32BigEndian(material[4..8], serverNonce);

        var client = _isServer ? Tuple.Remote : Tuple.Local;
        var server = _isServer ? Tuple.Local : Tuple.Remote;
        client.Address.TryWriteBytes(material[8..12], out _);
        BinaryPrimitives.WriteUInt16BigEndian(material[12..14], client.Port);
        server.Address.TryWriteBytes(material[14..18], out _);
        BinaryPrimitives.WriteUInt16BigEndian(material[18..20], server.Port);

        var hash = _psk is { Length: > 0 }
            ? HMACSHA256.HashData(_psk, material)
            : SHA256.HashData(material);

        return BinaryPrimitives.ReadUInt64BigEndian(hash.AsSpan(0, 8));
    }

    private int BuildPacketCore(
        Span<byte> packetBuffer,
        uint seqNum,
        uint ackNum,
        TcpFlags flags,
        ReadOnlySpan<byte> options,
        ReadOnlySpan<byte> payload)
    {
        var tcpHeaderLength = BaseTcpHeaderSize + options.Length;
        var tcpLength = tcpHeaderLength + payload.Length;
        var totalLength = IpPacket.HeaderSize + tcpLength;

        if (packetBuffer.Length < totalLength)
        {
            throw new ArgumentException("Packet buffer too small");
        }

        IpPacket.Build(packetBuffer, Tuple.Local.Address, Tuple.Remote.Address, IpPacket.ProtocolTcp, (ushort)totalLength, _ipIdentification++);

        var tcp = packetBuffer.Slice(IpPacket.HeaderSize, tcpLength);
        tcp.Clear();
        BinaryPrimitives.WriteUInt16BigEndian(tcp[0..2], Tuple.Local.Port);
        BinaryPrimitives.WriteUInt16BigEndian(tcp[2..4], Tuple.Remote.Port);
        BinaryPrimitives.WriteUInt32BigEndian(tcp[4..8], seqNum);
        BinaryPrimitives.WriteUInt32BigEndian(tcp[8..12], ackNum);
        tcp[12] = (byte)((tcpHeaderLength / 4) << 4);
        tcp[13] = (byte)flags;
        BinaryPrimitives.WriteUInt16BigEndian(tcp[14..16], LinuxWindowSize);

        if (!options.IsEmpty)
        {
            options.CopyTo(tcp[BaseTcpHeaderSize..tcpHeaderLength]);
        }

        if (!payload.IsEmpty)
        {
            payload.CopyTo(tcp[tcpHeaderLength..]);
        }

        var checksum = Checksum.ComputeTcpChecksum(tcp, Tuple.Local.Address, Tuple.Remote.Address);
        BinaryPrimitives.WriteUInt16BigEndian(tcp[16..18], checksum);
        return totalLength;
    }

    private void WriteTimestampOptions(Span<byte> options)
    {
        options.Clear();
        options[0] = 1;
        options[1] = 1;
        options[2] = 8;
        options[3] = 10;
        BinaryPrimitives.WriteUInt32BigEndian(options[4..8], GetTimestampValue());
        BinaryPrimitives.WriteUInt32BigEndian(options[8..12], _lastRemoteTimestamp);
    }

    private static int WriteSynOptions(Span<byte> options, uint tsVal, uint tsEcho)
    {
        options.Clear();
        options[0] = 2;
        options[1] = 4;
        BinaryPrimitives.WriteUInt16BigEndian(options[2..4], LinuxMss);
        options[4] = 4;
        options[5] = 2;
        options[6] = 8;
        options[7] = 10;
        BinaryPrimitives.WriteUInt32BigEndian(options[8..12], tsVal);
        BinaryPrimitives.WriteUInt32BigEndian(options[12..16], tsEcho);
        options[16] = 1;
        options[17] = 3;
        options[18] = 3;
        options[19] = LinuxWindowScale;
        return SynOptionsLength;
    }

    private static uint GetTimestampValue()
    {
        return unchecked((uint)Environment.TickCount64);
    }
}

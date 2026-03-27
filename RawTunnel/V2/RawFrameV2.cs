using System.Buffers.Binary;

namespace Kiritsuu.RawTunnel.V2;

public enum RawFrameType : byte
{
    Data = 0x01,
    Parity = 0x02,
    Ping = 0x03,
    Pong = 0x04,
    MtuProbe = 0x05,
    MtuProbeAck = 0x06,
    Close = 0x07,
    Auth = 0x08
}

public readonly record struct RawFrameHeaderV2(
    byte Version,
    RawFrameType Type,
    ulong ConnId,
    uint PacketNumber,
    uint AckBase,
    uint AckBits32,
    uint SentTimestamp,
    uint FecGroupId,
    byte FecIndex,
    ushort PayloadLength)
{
    public const byte CurrentVersion = 2;
    public const int HeaderSize = 33;

    public int TotalLength => HeaderSize + PayloadLength;

    public static bool TryParse(ReadOnlySpan<byte> buffer, out RawFrameHeaderV2 header)
    {
        header = default;

        if (buffer.Length < HeaderSize)
        {
            return false;
        }

        var version = buffer[0];
        if (version != CurrentVersion)
        {
            return false;
        }

        var payloadLength = BinaryPrimitives.ReadUInt16BigEndian(buffer[31..33]);
        if (buffer.Length < HeaderSize + payloadLength)
        {
            return false;
        }

        header = new RawFrameHeaderV2(
            version,
            (RawFrameType)buffer[1],
            BinaryPrimitives.ReadUInt64BigEndian(buffer[2..10]),
            BinaryPrimitives.ReadUInt32BigEndian(buffer[10..14]),
            BinaryPrimitives.ReadUInt32BigEndian(buffer[14..18]),
            BinaryPrimitives.ReadUInt32BigEndian(buffer[18..22]),
            BinaryPrimitives.ReadUInt32BigEndian(buffer[22..26]),
            BinaryPrimitives.ReadUInt32BigEndian(buffer[26..30]),
            buffer[30],
            payloadLength);

        return true;
    }

    public static int Write(Span<byte> buffer, in RawFrameHeaderV2 header)
    {
        if (buffer.Length < HeaderSize + header.PayloadLength)
        {
            throw new ArgumentException("Buffer too small for RawFrameHeaderV2");
        }

        buffer[0] = header.Version;
        buffer[1] = (byte)header.Type;
        BinaryPrimitives.WriteUInt64BigEndian(buffer[2..10], header.ConnId);
        BinaryPrimitives.WriteUInt32BigEndian(buffer[10..14], header.PacketNumber);
        BinaryPrimitives.WriteUInt32BigEndian(buffer[14..18], header.AckBase);
        BinaryPrimitives.WriteUInt32BigEndian(buffer[18..22], header.AckBits32);
        BinaryPrimitives.WriteUInt32BigEndian(buffer[22..26], header.SentTimestamp);
        BinaryPrimitives.WriteUInt32BigEndian(buffer[26..30], header.FecGroupId);
        buffer[30] = header.FecIndex;
        BinaryPrimitives.WriteUInt16BigEndian(buffer[31..33], header.PayloadLength);
        return HeaderSize;
    }
}

public static class RawDatagramBatchCodec
{
    public const int DatagramLengthSize = 2;

    public static bool TryAppendDatagram(Span<byte> buffer, ref int offset, ReadOnlySpan<byte> datagram)
    {
        if (datagram.Length > ushort.MaxValue)
        {
            return false;
        }

        var required = DatagramLengthSize + datagram.Length;
        if (offset + required > buffer.Length)
        {
            return false;
        }

        BinaryPrimitives.WriteUInt16BigEndian(buffer[offset..(offset + 2)], (ushort)datagram.Length);
        datagram.CopyTo(buffer[(offset + 2)..(offset + 2 + datagram.Length)]);
        offset += required;
        return true;
    }

    public static bool TryReadDatagram(ReadOnlySpan<byte> payload, ref int offset, out ReadOnlySpan<byte> datagram)
    {
        datagram = default;

        if (offset + DatagramLengthSize > payload.Length)
        {
            return false;
        }

        var length = BinaryPrimitives.ReadUInt16BigEndian(payload[offset..(offset + 2)]);
        offset += DatagramLengthSize;
        if (offset + length > payload.Length)
        {
            offset -= DatagramLengthSize;
            return false;
        }

        datagram = payload.Slice(offset, length);
        offset += length;
        return true;
    }
}


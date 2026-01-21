using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Runtime.CompilerServices;

namespace Kiritsuu.RawTunnel.FakeTcp;

/// <summary>
/// IPv4 包构造和解析
/// </summary>
public static class IpPacket
{
    public const int HeaderSize = 20; // 无选项的标准 IPv4 头
    public const byte ProtocolTcp = 6;
    public const byte ProtocolUdp = 17;

    /// <summary>
    /// 构建 IPv4 头
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void Build(
        Span<byte> buffer,
        IPAddress srcAddr,
        IPAddress dstAddr,
        byte protocol,
        ushort totalLength,
        ushort identification = 0,
        bool dontFragment = true)
    {
        if (buffer.Length < HeaderSize)
            throw new ArgumentException("Buffer too small for IP header");

        // Version (4) + IHL (5 = 20 bytes)
        buffer[0] = 0x45;

        // DSCP + ECN (0)
        buffer[1] = 0;

        // Total Length
        BinaryPrimitives.WriteUInt16BigEndian(buffer[2..], totalLength);

        // Identification
        BinaryPrimitives.WriteUInt16BigEndian(buffer[4..], identification);

        // Flags + Fragment Offset
        // DF = Don't Fragment (0x4000)
        ushort flagsFragment = dontFragment ? (ushort)0x4000 : (ushort)0;
        BinaryPrimitives.WriteUInt16BigEndian(buffer[6..], flagsFragment);

        // TTL
        buffer[8] = 64;

        // Protocol
        buffer[9] = protocol;

        // Header Checksum (先填0，后计算)
        buffer[10] = 0;
        buffer[11] = 0;

        // Source Address
        if (srcAddr.AddressFamily != AddressFamily.InterNetwork)
            throw new ArgumentException("Only IPv4 supported");
        srcAddr.TryWriteBytes(buffer[12..], out _);

        // Destination Address
        if (dstAddr.AddressFamily != AddressFamily.InterNetwork)
            throw new ArgumentException("Only IPv4 supported");
        dstAddr.TryWriteBytes(buffer[16..], out _);

        // 计算并填入校验和
        ushort checksum = Checksum.ComputeIpChecksum(buffer[..HeaderSize]);
        BinaryPrimitives.WriteUInt16BigEndian(buffer[10..], checksum);
    }

    /// <summary>
    /// 解析 IPv4 头
    /// </summary>
    public static bool TryParse(
        ReadOnlySpan<byte> buffer,
        out IPAddress srcAddr,
        out IPAddress dstAddr,
        out byte protocol,
        out int headerLength,
        out int totalLength)
    {
        srcAddr = IPAddress.Any;
        dstAddr = IPAddress.Any;
        protocol = 0;
        headerLength = 0;
        totalLength = 0;

        if (buffer.Length < HeaderSize)
            return false;

        // 检查版本
        byte versionIhl = buffer[0];
        int version = versionIhl >> 4;
        if (version != 4)
            return false;

        // IHL (头部长度，单位4字节)
        headerLength = (versionIhl & 0x0F) * 4;
        if (headerLength < HeaderSize || buffer.Length < headerLength)
            return false;

        totalLength = BinaryPrimitives.ReadUInt16BigEndian(buffer[2..]);
        protocol = buffer[9];

        // 验证校验和
        ushort receivedChecksum = BinaryPrimitives.ReadUInt16BigEndian(buffer[10..]);
        Span<byte> headerCopy = stackalloc byte[headerLength];
        buffer[..headerLength].CopyTo(headerCopy);
        headerCopy[10] = 0;
        headerCopy[11] = 0;
        ushort computedChecksum = Checksum.ComputeIpChecksum(headerCopy);
        if (receivedChecksum != computedChecksum)
            return false;

        // 解析地址
        srcAddr = new IPAddress(buffer.Slice(12, 4));
        dstAddr = new IPAddress(buffer.Slice(16, 4));

        return true;
    }

    /// <summary>
    /// 快速解析（跳过校验和验证）
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool TryParseFast(
        ReadOnlySpan<byte> buffer,
        out IPAddress srcAddr,
        out IPAddress dstAddr,
        out byte protocol,
        out int headerLength,
        out int totalLength)
    {
        srcAddr = IPAddress.Any;
        dstAddr = IPAddress.Any;
        protocol = 0;
        headerLength = 0;
        totalLength = 0;

        if (buffer.Length < HeaderSize)
            return false;

        byte versionIhl = buffer[0];
        if ((versionIhl >> 4) != 4)
            return false;

        headerLength = (versionIhl & 0x0F) * 4;
        if (headerLength < HeaderSize || buffer.Length < headerLength)
            return false;

        totalLength = BinaryPrimitives.ReadUInt16BigEndian(buffer[2..]);
        protocol = buffer[9];
        srcAddr = new IPAddress(buffer.Slice(12, 4));
        dstAddr = new IPAddress(buffer.Slice(16, 4));

        return true;
    }
}

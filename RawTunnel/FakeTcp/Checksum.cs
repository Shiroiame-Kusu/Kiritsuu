using System.Buffers.Binary;
using System.Net;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace Kiritsuu.RawTunnel.FakeTcp;

/// <summary>
/// IP/TCP 校验和计算
/// 使用优化的算法，支持硬件加速
/// </summary>
public static class Checksum
{
    /// <summary>
    /// 计算 IP 头校验和
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static ushort ComputeIpChecksum(ReadOnlySpan<byte> header)
    {
        return ComputeOnesComplement(header);
    }

    /// <summary>
    /// 计算 TCP 校验和（包含伪头部）
    /// </summary>
    public static ushort ComputeTcpChecksum(
        ReadOnlySpan<byte> tcpSegment,
        IPAddress srcAddr,
        IPAddress dstAddr)
    {
        // TCP 伪头部: SrcAddr(4) + DstAddr(4) + Zero(1) + Protocol(1) + TCP Length(2) = 12 bytes
        Span<byte> pseudoHeader = stackalloc byte[12];

        // Source Address
        srcAddr.TryWriteBytes(pseudoHeader[0..], out _);

        // Destination Address
        dstAddr.TryWriteBytes(pseudoHeader[4..], out _);

        // Zero
        pseudoHeader[8] = 0;

        // Protocol (TCP = 6)
        pseudoHeader[9] = IpPacket.ProtocolTcp;

        // TCP Length
        BinaryPrimitives.WriteUInt16BigEndian(pseudoHeader[10..], (ushort)tcpSegment.Length);

        // 计算伪头部的部分和
        uint sum = ComputePartialSum(pseudoHeader);

        // 加上 TCP 段的部分和
        sum += ComputePartialSum(tcpSegment);

        // 折叠成 16 位并取反
        return FoldAndComplement(sum);
    }

    /// <summary>
    /// 计算 UDP 校验和（包含伪头部）
    /// </summary>
    public static ushort ComputeUdpChecksum(
        ReadOnlySpan<byte> udpDatagram,
        IPAddress srcAddr,
        IPAddress dstAddr)
    {
        // UDP 伪头部: SrcAddr(4) + DstAddr(4) + Zero(1) + Protocol(1) + UDP Length(2) = 12 bytes
        Span<byte> pseudoHeader = stackalloc byte[12];

        srcAddr.TryWriteBytes(pseudoHeader[0..], out _);
        dstAddr.TryWriteBytes(pseudoHeader[4..], out _);
        pseudoHeader[8] = 0;
        pseudoHeader[9] = IpPacket.ProtocolUdp;
        BinaryPrimitives.WriteUInt16BigEndian(pseudoHeader[10..], (ushort)udpDatagram.Length);

        uint sum = ComputePartialSum(pseudoHeader);
        sum += ComputePartialSum(udpDatagram);

        ushort result = FoldAndComplement(sum);
        
        // UDP 校验和为 0 时应该发送 0xFFFF
        return result == 0 ? (ushort)0xFFFF : result;
    }

    /// <summary>
    /// 计算 1 的补码校验和
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static ushort ComputeOnesComplement(ReadOnlySpan<byte> data)
    {
        uint sum = ComputePartialSum(data);
        return FoldAndComplement(sum);
    }

    /// <summary>
    /// 计算部分和（不折叠）
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static uint ComputePartialSum(ReadOnlySpan<byte> data)
    {
        uint sum = 0;
        int length = data.Length;
        int i = 0;

        // 使用 ulong 批量处理（如果长度足够）
        if (length >= 8)
        {
            ReadOnlySpan<ulong> ulongSpan = MemoryMarshal.Cast<byte, ulong>(data[..(length & ~7)]);
            ulong ulongSum = 0;

            foreach (ulong val in ulongSpan)
            {
                // 将 64 位值拆分为 16 位块累加
                ulongSum += (val & 0xFFFF);
                ulongSum += ((val >> 16) & 0xFFFF);
                ulongSum += ((val >> 32) & 0xFFFF);
                ulongSum += ((val >> 48) & 0xFFFF);
            }

            // 折叠 ulong 到 uint
            sum = (uint)(ulongSum & 0xFFFFFFFF) + (uint)(ulongSum >> 32);
            i = length & ~7;
        }

        // 处理剩余的 16 位块
        for (; i + 1 < length; i += 2)
        {
            sum += (uint)(data[i] << 8 | data[i + 1]);
        }

        // 如果有奇数字节
        if (i < length)
        {
            sum += (uint)(data[i] << 8);
        }

        return sum;
    }

    /// <summary>
    /// 折叠 32 位和到 16 位并取反
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static ushort FoldAndComplement(uint sum)
    {
        // 折叠高 16 位到低 16 位
        while (sum > 0xFFFF)
        {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }

        // 取反
        return (ushort)~sum;
    }

    /// <summary>
    /// 增量更新校验和（用于修改单个字段）
    /// RFC 1624
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static ushort UpdateChecksum(ushort oldChecksum, ushort oldValue, ushort newValue)
    {
        // ~C' = ~C + ~m + m'
        uint sum = (uint)(~oldChecksum & 0xFFFF);
        sum += (uint)(~oldValue & 0xFFFF);
        sum += newValue;

        // 折叠
        while (sum > 0xFFFF)
        {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }

        return (ushort)~sum;
    }

    /// <summary>
    /// 增量更新校验和（用于修改 32 位字段，如 IP 地址）
    /// </summary>
    public static ushort UpdateChecksumLong(ushort oldChecksum, uint oldValue, uint newValue)
    {
        ushort result = UpdateChecksum(oldChecksum, (ushort)(oldValue >> 16), (ushort)(newValue >> 16));
        result = UpdateChecksum(result, (ushort)(oldValue & 0xFFFF), (ushort)(newValue & 0xFFFF));
        return result;
    }
}

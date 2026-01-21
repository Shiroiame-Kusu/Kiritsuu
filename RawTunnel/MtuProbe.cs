using System.Buffers;
using System.Buffers.Binary;
using System.Net;
using Kiritsuu.Diagnostics;
using Kiritsuu.RawTunnel.FakeTcp;
using Kiritsuu.RawTunnel.Fec;
using Kiritsuu.RawTunnel.Raw;

namespace Kiritsuu.RawTunnel;

/// <summary>
/// MTU 探测器
/// 使用二分查找确定路径 MTU，然后计算最大 FEC 负载大小
/// </summary>
public static class MtuProbe
{
    // MTU 探测范围
    public const int MinMtu = 576;      // IPv4 最小 MTU
    public const int MaxMtu = 1500;     // 以太网标准 MTU
    public const int DefaultMtu = 1400; // 保守默认值

    // 协议头部开销
    public const int IpHeaderSize = 20;     // IP 头（无选项）
    public const int TcpHeaderSize = 20;    // TCP 头（无选项）
    public const int FecHeaderSize = 8;     // FEC 头
    public const int TotalOverhead = IpHeaderSize + TcpHeaderSize + FecHeaderSize; // 48 bytes

    // 探测超时和重试
    private const int ProbeTimeoutMs = 1000;
    private const int ProbeRetries = 2;

    /// <summary>
    /// 构建 MTU 探测包
    /// 格式: FEC Header (8 bytes) + Padding (填充到指定大小)
    /// </summary>
    public static int BuildProbePacket(Span<byte> buffer, int payloadSize, uint probeId)
    {
        // FEC 探测包头
        buffer[0] = (byte)FecPacketType.MtuProbe;
        BinaryPrimitives.WriteUInt32BigEndian(buffer[1..], probeId);
        buffer[5] = 0; // 保留
        BinaryPrimitives.WriteUInt16BigEndian(buffer[6..], (ushort)payloadSize);

        // 填充数据（使用特定模式便于调试）
        var padding = buffer.Slice(FecHeaderSize, payloadSize);
        for (int i = 0; i < padding.Length; i++)
        {
            padding[i] = (byte)(i & 0xFF);
        }

        return FecHeaderSize + payloadSize;
    }

    /// <summary>
    /// 构建 MTU 探测响应包
    /// 响应包与探测包大小相同，用于测试双向 MTU
    /// </summary>
    /// <param name="buffer">输出缓冲区</param>
    /// <param name="probeId">探测 ID（用于匹配请求/响应）</param>
    /// <param name="payloadSize">负载大小（不含 FEC header）</param>
    public static int BuildProbeAckPacket(Span<byte> buffer, uint probeId, int payloadSize)
    {
        buffer[0] = (byte)FecPacketType.MtuProbeAck;
        BinaryPrimitives.WriteUInt32BigEndian(buffer[1..], probeId);
        buffer[5] = 0;
        BinaryPrimitives.WriteUInt16BigEndian(buffer[6..], (ushort)payloadSize);
        
        // 填充数据（与探测包相同大小，用于测试反向 MTU）
        if (payloadSize > 0)
        {
            var padding = buffer.Slice(FecHeaderSize, payloadSize);
            for (int i = 0; i < padding.Length; i++)
            {
                padding[i] = (byte)(i & 0xFF);
            }
        }
        
        return FecHeaderSize + payloadSize;
    }

    /// <summary>
    /// 解析探测包
    /// </summary>
    public static bool TryParseProbe(ReadOnlySpan<byte> data, out FecPacketType type, out uint probeId, out int size)
    {
        type = default;
        probeId = 0;
        size = 0;

        if (data.Length < FecHeaderSize)
            return false;

        type = (FecPacketType)data[0];
        if (type != FecPacketType.MtuProbe && type != FecPacketType.MtuProbeAck)
            return false;

        probeId = BinaryPrimitives.ReadUInt32BigEndian(data[1..]);
        size = BinaryPrimitives.ReadUInt16BigEndian(data[6..]);
        return true;
    }

    /// <summary>
    /// 执行 MTU 探测（客户端侧）
    /// 使用二分查找确定最大可通过的 MTU
    /// </summary>
    /// <returns>探测到的最大 FEC 负载大小</returns>
    public static async Task<int> ProbeAsync(
        RawSocket rawSocket,
        FakeTcpConnection fakeTcpConnection,
        IPEndPoint serverEndPoint,
        CancellationToken ct = default)
    {
        var sendBuffer = ArrayPool<byte>.Shared.Rent(MaxMtu);
        var recvBuffer = ArrayPool<byte>.Shared.Rent(65535);
        var tcpBuffer = ArrayPool<byte>.Shared.Rent(MaxMtu + TotalOverhead);

        try
        {
            Log.Info("[MtuProbe] Starting MTU discovery...");

            // 二分查找
            int low = MinMtu - TotalOverhead;  // 最小负载
            int high = MaxMtu - TotalOverhead; // 最大负载
            int maxSuccessful = low;           // 最大成功的负载大小
            uint probeId = (uint)Random.Shared.Next();

            while (low <= high)
            {
                int mid = (low + high) / 2;
                probeId++;

                bool success = await ProbeOnceAsync(
                    rawSocket, fakeTcpConnection, serverEndPoint,
                    sendBuffer, recvBuffer, tcpBuffer,
                    mid, probeId, ct);

                if (success)
                {
                    maxSuccessful = mid;
                    low = mid + 1;
                    Log.Debug($"[MtuProbe] Payload {mid} bytes: OK");
                }
                else
                {
                    high = mid - 1;
                    Log.Debug($"[MtuProbe] Payload {mid} bytes: Failed");
                }
            }

            // 如果结果是奇数，尝试 +1 验证（常见 MTU 通常是偶数）
            if ((maxSuccessful & 1) == 1 && maxSuccessful < MaxMtu - TotalOverhead)
            {
                probeId++;
                bool success = await ProbeOnceAsync(
                    rawSocket, fakeTcpConnection, serverEndPoint,
                    sendBuffer, recvBuffer, tcpBuffer,
                    maxSuccessful + 1, probeId, ct);
                
                if (success)
                {
                    maxSuccessful++;
                    Log.Debug($"[MtuProbe] Odd->Even adjustment: {maxSuccessful} bytes OK");
                }
            }
            
            Log.Info($"[MtuProbe] Discovery complete: max payload = {maxSuccessful} bytes (MTU ≈ {maxSuccessful + TotalOverhead})");
            return maxSuccessful;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(sendBuffer);
            ArrayPool<byte>.Shared.Return(recvBuffer);
            ArrayPool<byte>.Shared.Return(tcpBuffer);
        }
    }

    /// <summary>
    /// 单次探测
    /// </summary>
    private static async Task<bool> ProbeOnceAsync(
        RawSocket rawSocket,
        FakeTcpConnection fakeTcpConnection,
        IPEndPoint serverEndPoint,
        byte[] sendBuffer,
        byte[] recvBuffer,
        byte[] tcpBuffer,
        int payloadSize,
        uint probeId,
        CancellationToken ct)
    {
        for (int retry = 0; retry < ProbeRetries; retry++)
        {
            try
            {
                // 构建探测包
                int probeLen = BuildProbePacket(sendBuffer, payloadSize, probeId);
                Log.Debug($"[MtuProbe] Sending probe: payloadSize={payloadSize}, probeId={probeId}, fecLen={probeLen}");

                // 封装为 Fake TCP 数据包
                int tcpLen;
                lock (fakeTcpConnection)
                {
                    tcpLen = fakeTcpConnection.BuildDataPacket(tcpBuffer, sendBuffer.AsSpan(0, probeLen));
                }
                Log.Debug($"[MtuProbe] TCP packet built: tcpLen={tcpLen}, IP total={tcpLen}");

                // 发送
                var sent = await rawSocket.SendAsync(tcpBuffer.AsMemory(0, tcpLen), serverEndPoint, ct);
                Log.Debug($"[MtuProbe] Sent {sent} bytes to {serverEndPoint}");

                // 等待响应（带超时）
                using var timeoutCts = new CancellationTokenSource(ProbeTimeoutMs);
                using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(ct, timeoutCts.Token);

                while (!linkedCts.Token.IsCancellationRequested)
                {
                    var (received, _) = await rawSocket.ReceiveAsync(recvBuffer, linkedCts.Token);
                    if (received <= 0) continue;

                    // 解析 IP + TCP
                    if (!IpPacket.TryParseFast(recvBuffer.AsSpan(0, received), 
                        out var srcAddr, out _, out _, out int ipHeaderLen, out _))
                        continue;

                    if (received < ipHeaderLen + TcpPacket.HeaderSize)
                        continue;

                    var tcpSpan = recvBuffer.AsSpan(ipHeaderLen, received - ipHeaderLen);
                    var srcPort = TcpPacket.GetSourcePort(tcpSpan);
                    var dstPort = TcpPacket.GetDestPort(tcpSpan);
                    var tcpHeaderLen = TcpPacket.GetHeaderLength(tcpSpan);
                    
                    Log.Debug($"[MtuProbe] Recv: {received} bytes from {srcAddr}:{srcPort} -> port {dstPort}, tcpPayload={tcpSpan.Length - tcpHeaderLen}");

                    if (tcpSpan.Length <= tcpHeaderLen)
                        continue;

                    // 解析 FEC 负载
                    var payload = tcpSpan.Slice(tcpHeaderLen);
                    Log.Debug($"[MtuProbe] Payload[0]={(payload.Length > 0 ? payload[0] : 0):X2}, len={payload.Length}");
                    
                    if (TryParseProbe(payload, out var type, out var respProbeId, out var respSize))
                    {
                        Log.Debug($"[MtuProbe] Parsed probe response: type={type}, probeId={respProbeId}, expected={probeId}");
                        if (type == FecPacketType.MtuProbeAck && respProbeId == probeId)
                        {
                            // 探测成功
                            Log.Debug($"[MtuProbe] Probe success for payloadSize={payloadSize}");
                            return true;
                        }
                    }
                }
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                // 超时，重试
                continue;
            }
        }

        return false;
    }

    /// <summary>
    /// 计算默认的 FEC 负载大小（不做探测时使用）
    /// </summary>
    public static int GetDefaultPayloadSize()
    {
        return DefaultMtu - TotalOverhead; // 1400 - 48 = 1352
    }
}

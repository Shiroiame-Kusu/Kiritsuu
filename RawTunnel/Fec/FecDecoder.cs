using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using Kiritsuu.Diagnostics;

namespace Kiritsuu.RawTunnel.Fec;

/// <summary>
/// FEC 解码器
/// 接收编码后的数据包，尝试恢复丢失的包
/// </summary>
public sealed class FecDecoder : IDisposable
{
    private readonly int _dataShards;
    private readonly int _maxPayloadSize;
    private readonly TimeSpan _groupTimeout;

    // 活跃的 FEC 分组
    private readonly ConcurrentDictionary<uint, FecGroupState> _groups = new();

    // 分组清理计时器
    private readonly Timer? _cleanupTimer;

    // 统计
    private long _packetsReceived;
    private long _packetsRecovered;
    private long _packetsLost;

    public long PacketsReceived => Interlocked.Read(ref _packetsReceived);
    public long PacketsRecovered => Interlocked.Read(ref _packetsRecovered);
    public long PacketsLost => Interlocked.Read(ref _packetsLost);

    /// <summary>
    /// 数据包解码事件
    /// </summary>
    public event Action<uint, int, ReadOnlyMemory<byte>>? OnPacketDecoded;

    public FecDecoder(int dataShards = 10, int maxPayloadSize = 1400, TimeSpan? groupTimeout = null)
    {
        _dataShards = dataShards;
        _maxPayloadSize = maxPayloadSize;
        _groupTimeout = groupTimeout ?? TimeSpan.FromSeconds(5);

        _cleanupTimer = new Timer(CleanupExpiredGroups, null, TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(1));
    }

    /// <summary>
    /// 解码收到的 FEC 包
    /// </summary>
    /// <param name="encoded">编码后的数据（包含 FEC 头部）</param>
    /// <param name="decoded">解码后的原始数据</param>
    /// <returns>是否成功解码出数据</returns>
    public bool Decode(ReadOnlySpan<byte> encoded, Span<byte> decoded, out int decodedLength)
    {
        decodedLength = 0;

        if (encoded.Length < FecGroup.HeaderSize)
            return false;

        // 解析 FEC 头部
        var packetType = (FecPacketType)encoded[0];
        uint groupId = BinaryPrimitives.ReadUInt32BigEndian(encoded[1..]);
        byte seqOrShards = encoded[5];
        ushort payloadLen = BinaryPrimitives.ReadUInt16BigEndian(encoded[6..]);

        if (encoded.Length < FecGroup.HeaderSize + payloadLen)
            return false;

        var payload = encoded.Slice(FecGroup.HeaderSize, payloadLen);

        // 获取或创建分组状态
        var state = _groups.GetOrAdd(groupId, id => new FecGroupState(id, _dataShards, _maxPayloadSize));

        lock (state.Lock)
        {
            state.LastActivity = DateTime.UtcNow;

            if (packetType == FecPacketType.Data)
            {
                int seqInGroup = seqOrShards;

                // 边界检查：防止恶意或错误的包导致越界
                if (seqInGroup < 0 || seqInGroup >= _dataShards)
                    return false; // 无效的序列号

                // 检查是否已接收
                if (state.ReceivedData[seqInGroup])
                    return false; // 重复包

                // 保存数据
                payload.CopyTo(state.DataPackets[seqInGroup]);
                state.DataLengths[seqInGroup] = payloadLen;
                state.ReceivedData[seqInGroup] = true;
                state.ReceivedCount++;

                Interlocked.Increment(ref _packetsReceived);

                // 复制到输出
                payload.CopyTo(decoded);
                decodedLength = payloadLen;

                // 注意：正常收到的数据包不触发事件，通过返回值和 decoded 参数返回
                // OnPacketDecoded 事件只用于通知恢复的丢失包

                // 尝试恢复丢失的包
                TryRecover(state);

                return true;
            }
            else if (packetType == FecPacketType.Parity)
            {
                if (state.ParityReceived)
                    return false; // 重复

                // 保存冗余包
                state.ActualDataShards = seqOrShards;
                payload.CopyTo(state.ParityPacket);
                state.ParityLength = payloadLen;
                state.ParityReceived = true;

                // 尝试恢复
                TryRecover(state);

                return false; // 冗余包本身不返回数据
            }
        }

        return false;
    }

    /// <summary>
    /// 尝试恢复丢失的包
    /// </summary>
    private void TryRecover(FecGroupState state)
    {
        if (!state.ParityReceived)
            return;

        int actualShards = state.ActualDataShards > 0 ? state.ActualDataShards : _dataShards;

        // 检查是否恰好丢失一个包
        int missingCount = 0;
        int missingIndex = -1;

        for (int i = 0; i < actualShards; i++)
        {
            if (!state.ReceivedData[i])
            {
                missingCount++;
                missingIndex = i;
            }
        }

        if (missingCount != 1)
            return; // 无法恢复（丢失 0 个或 >1 个）

        // XOR 恢复
        var recovered = state.DataPackets[missingIndex].AsSpan(0, state.ParityLength);

        // 先复制 parity
        state.ParityPacket.AsSpan(0, state.ParityLength).CopyTo(recovered);

        // XOR 所有已收到的数据包
        for (int i = 0; i < actualShards; i++)
        {
            if (i != missingIndex && state.ReceivedData[i])
            {
                // 使用 Min 而非 Max：只能对实际存在的数据进行 XOR
                int len = Math.Min(state.DataLengths[i], state.ParityLength);
                XorInPlace(recovered, state.DataPackets[i].AsSpan(0, len));
            }
        }

        state.DataLengths[missingIndex] = state.ParityLength;
        state.ReceivedData[missingIndex] = true;
        state.ReceivedCount++;
        state.Recovered = true;

        Interlocked.Increment(ref _packetsRecovered);

        Log.Debug($"[FEC] Recovered packet {missingIndex} in group {state.GroupId}");

        // 通知恢复的包
        OnPacketDecoded?.Invoke(state.GroupId, missingIndex, recovered.ToArray());
    }

    private static void XorInPlace(Span<byte> dest, ReadOnlySpan<byte> src)
    {
        int len = Math.Min(dest.Length, src.Length);
        int i = 0;

        if (len >= 8)
        {
            var destLong = System.Runtime.InteropServices.MemoryMarshal.Cast<byte, ulong>(dest[..(len & ~7)]);
            var srcLong = System.Runtime.InteropServices.MemoryMarshal.Cast<byte, ulong>(src[..(len & ~7)]);

            for (int j = 0; j < destLong.Length; j++)
            {
                destLong[j] ^= srcLong[j];
            }

            i = len & ~7;
        }

        for (; i < len; i++)
        {
            dest[i] ^= src[i];
        }
    }

    private void CleanupExpiredGroups(object? state)
    {
        try
        {
            CleanupExpiredGroupsCore();
        }
        catch (Exception ex)
        {
            // 防止异常导致定时器停止工作
            Log.Warning($"[FEC] Cleanup error: {ex.Message}");
        }
    }

    private void CleanupExpiredGroupsCore()
    {
        var now = DateTime.UtcNow;
        var expiredGroups = new List<uint>();

        foreach (var kvp in _groups)
        {
            lock (kvp.Value.Lock)
            {
                if (now - kvp.Value.LastActivity > _groupTimeout)
                {
                    // 统计丢失的包
                    int actualShards = kvp.Value.ActualDataShards > 0 ? kvp.Value.ActualDataShards : _dataShards;
                    int lost = actualShards - kvp.Value.ReceivedCount;
                    if (lost > 0 && !kvp.Value.Recovered)
                    {
                        Interlocked.Add(ref _packetsLost, lost);
                    }

                    expiredGroups.Add(kvp.Key);
                }
            }
        }

        foreach (var groupId in expiredGroups)
        {
            if (_groups.TryRemove(groupId, out var group))
            {
                group.Dispose();
            }
        }
    }

    public void Dispose()
    {
        _cleanupTimer?.Dispose();

        foreach (var group in _groups.Values)
        {
            group.Dispose();
        }

        _groups.Clear();
    }

    /// <summary>
    /// FEC 分组状态
    /// </summary>
    private sealed class FecGroupState : IDisposable
    {
        public readonly object Lock = new();
        public readonly uint GroupId;
        public readonly byte[][] DataPackets;
        public readonly int[] DataLengths;
        public readonly bool[] ReceivedData;
        public readonly byte[] ParityPacket;
        private readonly int _dataShards;

        public int ReceivedCount;
        public bool ParityReceived;
        public int ParityLength;
        public int ActualDataShards;
        public DateTime LastActivity;
        public bool Recovered;
        private bool _disposed;

        public FecGroupState(uint groupId, int dataShards, int maxPayloadSize)
        {
            GroupId = groupId;
            _dataShards = dataShards;
            DataPackets = new byte[dataShards][];
            DataLengths = new int[dataShards];
            ReceivedData = new bool[dataShards];
            ParityPacket = ArrayPool<byte>.Shared.Rent(maxPayloadSize);
            LastActivity = DateTime.UtcNow;

            for (int i = 0; i < dataShards; i++)
            {
                DataPackets[i] = ArrayPool<byte>.Shared.Rent(maxPayloadSize);
            }
        }

        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;

            // 归还所有从池中租用的数组
            if (ParityPacket != null)
            {
                ArrayPool<byte>.Shared.Return(ParityPacket);
            }
            for (int i = 0; i < _dataShards; i++)
            {
                if (DataPackets[i] != null)
                {
                    ArrayPool<byte>.Shared.Return(DataPackets[i]);
                    DataPackets[i] = null!;
                }
            }
        }
    }
}

using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using Kiritsuu.Diagnostics;
using Kiritsuu.RawTunnel.FakeTcp;

namespace Kiritsuu.RawTunnel.V2;

public sealed class RawTransportSession : IDisposable
{
    private const int DefaultMaxTransportPayload = 1352;
    private const int MinProbePayload = 512;
    private const int MaxProbePayload = 1400;
    private const int ProbeTimeoutMs = 1000;
    private const int MaxBufferedDatagrams = 32;
    private const int ProbeMetadataSize = 6;

    private readonly FakeTcpPersona _persona;
    private readonly Func<ReadOnlyMemory<byte>, CancellationToken, ValueTask> _sendOuterPacketAsync;
    private readonly Action<ReadOnlyMemory<byte>> _datagramReceiver;
    private readonly AckTracker _ackTracker = new();
    private readonly SentPacketTracker _sentTracker = new();
    private readonly AdaptiveFecController _fecController;
    private readonly TransportFecSender _fecSender;
    private readonly TransportFecReceiver _fecReceiver;
    private readonly ReorderBuffer<BufferedDataPacket> _reorderBuffer;
    private readonly ConcurrentDictionary<uint, TaskCompletionSource<int>> _probeWaiters = new();
    private readonly Queue<PendingControlResponse> _pendingControlResponses = new();
    private readonly SemaphoreSlim _sendLock = new(1, 1);
    private readonly byte[] _batchPayloadBuffer;
    private readonly byte[] _innerFrameBuffer;
    private readonly byte[] _outerPacketBuffer;
    private readonly TimeSpan _batchInterval;
    private readonly TimeSpan _flushInterval;
    private readonly TimeSpan _reorderWindow;
    private readonly bool _enableMtuProbe;
    private CancellationTokenSource? _cts;
    private Task? _flushTask;
    private int _pendingPayloadLength;
    private int _pendingDatagramCount;
    private DateTime _pendingSinceUtc;
    private uint _nextPacketNumber = 1;
    private int _maxTransportPayload = DefaultMaxTransportPayload;
    private int _mtuDownshiftAttempts;
    private bool _disposed;

    private long _transportPacketsSent;
    private long _transportPacketsReceived;
    private long _transportPacketsRecovered;
    private long _udpDatagramsSent;
    private long _udpDatagramsReceived;

    public RawTransportSession(
        FakeTcpPersona persona,
        RawFecMode fecMode,
        RawOrderPolicy orderPolicy,
        int reorderWindowMs,
        int batchMicroseconds,
        bool enableMtuProbe,
        Func<ReadOnlyMemory<byte>, CancellationToken, ValueTask> sendOuterPacketAsync,
        Action<ReadOnlyMemory<byte>> datagramReceiver)
    {
        _persona = persona;
        _sendOuterPacketAsync = sendOuterPacketAsync;
        _datagramReceiver = datagramReceiver;
        _enableMtuProbe = enableMtuProbe;
        _batchInterval = batchMicroseconds <= 0
            ? TimeSpan.Zero
            : TimeSpan.FromTicks(Math.Max(1, batchMicroseconds) * 10L);
        _flushInterval = _batchInterval > TimeSpan.Zero ? _batchInterval : TimeSpan.FromMilliseconds(1);
        _reorderWindow = reorderWindowMs <= 0
            ? TimeSpan.Zero
            : TimeSpan.FromMilliseconds(reorderWindowMs);
        _fecController = new AdaptiveFecController(fecMode);
        _batchPayloadBuffer = new byte[MaxProbePayload];
        _innerFrameBuffer = new byte[65535];
        _outerPacketBuffer = new byte[65535];
        _fecSender = new TransportFecSender(_innerFrameBuffer.Length);
        _fecReceiver = new TransportFecReceiver(_innerFrameBuffer.Length);
        _fecReceiver.OnRecoveredPacket += packet => ProcessDecodedPacket(packet.Span, fromRecovery: true);
        _reorderBuffer = new ReorderBuffer<BufferedDataPacket>(_reorderWindow, orderPolicy);
    }

    public ulong ConnId => _persona.ConnId;
    public int MaxTransportPayload => _maxTransportPayload;
    public long TransportPacketsSent => Interlocked.Read(ref _transportPacketsSent);
    public long TransportPacketsReceived => Interlocked.Read(ref _transportPacketsReceived);
    public long TransportPacketsRecovered => Interlocked.Read(ref _transportPacketsRecovered);
    public long UdpDatagramsSent => Interlocked.Read(ref _udpDatagramsSent);
    public long UdpDatagramsReceived => Interlocked.Read(ref _udpDatagramsReceived);

    public void Start(CancellationToken ct)
    {
        _cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        if (_batchInterval > TimeSpan.Zero || _fecController.IsEnabled)
        {
            _flushTask = Task.Run(() => FlushLoopAsync(_cts.Token), _cts.Token);
        }
    }

    public async Task<int> ProbeMtuAsync(CancellationToken ct = default)
    {
        if (!_enableMtuProbe)
        {
            return _maxTransportPayload;
        }

        var best = _maxTransportPayload;
        var low = MinProbePayload;
        var high = MaxProbePayload;

        while (low <= high)
        {
            var candidate = (low + high) / 2;
            if (await ProbeOnceAsync(candidate, ct))
            {
                best = candidate;
                low = candidate + 1;
            }
            else
            {
                high = candidate - 1;
            }
        }

        _maxTransportPayload = Math.Max(_maxTransportPayload, best);
        Log.Info($"[RawV2] MTU probe complete, payload budget={_maxTransportPayload}");
        return _maxTransportPayload;
    }

    public async ValueTask QueueDatagramAsync(ReadOnlyMemory<byte> datagram, CancellationToken ct = default)
    {
        if (_disposed)
        {
            return;
        }

        if (datagram.Length + RawDatagramBatchCodec.DatagramLengthSize > _maxTransportPayload)
        {
            Log.Warning($"[RawV2] Datagram too large for transport payload budget: {datagram.Length} > {_maxTransportPayload}");
            return;
        }

        await _sendLock.WaitAsync(ct);
        try
        {
            if (_pendingPayloadLength == 0)
            {
                _pendingSinceUtc = DateTime.UtcNow;
            }

            if (!RawDatagramBatchCodec.TryAppendDatagram(_batchPayloadBuffer.AsSpan(0, _maxTransportPayload), ref _pendingPayloadLength, datagram.Span))
            {
                await FlushPendingLockedAsync(ct);
                _pendingSinceUtc = DateTime.UtcNow;
                if (!RawDatagramBatchCodec.TryAppendDatagram(_batchPayloadBuffer.AsSpan(0, _maxTransportPayload), ref _pendingPayloadLength, datagram.Span))
                {
                    Log.Warning("[RawV2] Failed to append datagram after flush");
                    return;
                }
            }

            _pendingDatagramCount++;
            if (_batchInterval == TimeSpan.Zero || _pendingDatagramCount >= MaxBufferedDatagrams || _pendingPayloadLength >= _maxTransportPayload)
            {
                await FlushPendingLockedAsync(ct);
            }
        }
        finally
        {
            _sendLock.Release();
        }
    }

    public async ValueTask ProcessInboundAsync(ReadOnlyMemory<byte> payload, CancellationToken ct = default)
    {
        ProcessDecodedPacket(payload.Span, fromRecovery: false);
        await HandleControlTailAsync(ct);
    }

    private void ProcessDecodedPacket(ReadOnlySpan<byte> encodedPacket, bool fromRecovery)
    {
        if (!RawFrameHeaderV2.TryParse(encodedPacket, out var header))
        {
            return;
        }

        if (header.ConnId != ConnId)
        {
            return;
        }

        var ackResult = _sentTracker.ApplyAck(new AckSnapshot(header.AckBase, header.AckBits32), GetTimestampValue());
        _fecController.Report(ackResult.Acked, ackResult.Lost, ackResult.RttMs);
        MaybeDownshiftPayloadBudget(ackResult);

        if (!_ackTracker.Observe(header.PacketNumber))
        {
            return;
        }

        Interlocked.Increment(ref _transportPacketsReceived);
        var payloadSlice = encodedPacket.Slice(RawFrameHeaderV2.HeaderSize, header.PayloadLength);

        if (header.Type == RawFrameType.Data && header.FecGroupId != 0 && !fromRecovery)
        {
            _fecReceiver.TrackData(header.FecGroupId, header.FecIndex, encodedPacket[..header.TotalLength]);
        }

        switch (header.Type)
        {
            case RawFrameType.Data:
                HandleDataPacket(header.PacketNumber, payloadSlice);
                break;

            case RawFrameType.Parity:
                if (!fromRecovery)
                {
                    _fecReceiver.TrackParity(header.FecGroupId, header.FecIndex, payloadSlice);
                }
                break;

            case RawFrameType.Ping:
                QueueControlResponse(RawFrameType.Pong, payloadSlice.ToArray());
                break;

            case RawFrameType.Pong:
                break;

            case RawFrameType.MtuProbe:
                HandleProbe(payloadSlice, ack: false);
                break;

            case RawFrameType.MtuProbeAck:
                HandleProbe(payloadSlice, ack: true);
                break;

            case RawFrameType.Close:
                break;

            case RawFrameType.Auth:
                break;
        }

        if (fromRecovery)
        {
            Interlocked.Increment(ref _transportPacketsRecovered);
        }
    }

    private async Task HandleControlTailAsync(CancellationToken ct)
    {
        while (TryDequeueControlResponse(out var control))
        {
            await SendControlPacketAsync(control.Type, control.Payload, ct);
        }
    }

    private void HandleDataPacket(uint packetNumber, ReadOnlySpan<byte> batchedPayload)
    {
        var copy = batchedPayload.ToArray();
        foreach (var packet in _reorderBuffer.Add(packetNumber, new BufferedDataPacket(packetNumber, copy), DateTime.UtcNow))
        {
            DeliverBatchedData(packet.Payload);
        }
    }

    private void DeliverBatchedData(ReadOnlyMemory<byte> payload)
    {
        var offset = 0;
        while (RawDatagramBatchCodec.TryReadDatagram(payload.Span, ref offset, out var datagram))
        {
            _datagramReceiver(datagram.ToArray());
            Interlocked.Increment(ref _udpDatagramsReceived);
        }
    }

    private async Task<bool> ProbeOnceAsync(int payloadSize, CancellationToken ct)
    {
        var probePayload = ArrayPool<byte>.Shared.Rent(payloadSize);
        var probeId = unchecked((uint)Random.Shared.Next());
        var waiter = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
        _probeWaiters[probeId] = waiter;

        try
        {
            BinaryPrimitives.WriteUInt32BigEndian(probePayload.AsSpan(0, 4), probeId);
            BinaryPrimitives.WriteUInt16BigEndian(probePayload.AsSpan(4, 2), (ushort)payloadSize);
            for (var i = ProbeMetadataSize; i < payloadSize; i++)
            {
                probePayload[i] = (byte)(i & 0xFF);
            }

            await SendControlPacketAsync(RawFrameType.MtuProbe, probePayload.AsMemory(0, payloadSize), ct);
            var timeoutTask = Task.Delay(ProbeTimeoutMs, ct);
            var completed = await Task.WhenAny(waiter.Task, timeoutTask);
            return completed == waiter.Task && waiter.Task.Result == payloadSize;
        }
        catch (OperationCanceledException)
        {
            return false;
        }
        finally
        {
            _probeWaiters.TryRemove(probeId, out _);
            ArrayPool<byte>.Shared.Return(probePayload);
        }
    }

    private void HandleProbe(ReadOnlySpan<byte> payload, bool ack)
    {
        if (payload.Length < ProbeMetadataSize)
        {
            return;
        }

        var probeId = BinaryPrimitives.ReadUInt32BigEndian(payload[0..4]);
        var payloadSize = BinaryPrimitives.ReadUInt16BigEndian(payload[4..6]);
        _maxTransportPayload = Math.Max(_maxTransportPayload, payload.Length);

        if (ack)
        {
            if (_probeWaiters.TryGetValue(probeId, out var waiter))
            {
                waiter.TrySetResult(payloadSize);
            }

            return;
        }

        QueueControlResponse(RawFrameType.MtuProbeAck, payload.ToArray());
    }

    private void QueueControlResponse(RawFrameType type, byte[] payload)
    {
        lock (_pendingControlResponses)
        {
            _pendingControlResponses.Enqueue(new PendingControlResponse(type, payload));
        }
    }

    private bool TryDequeueControlResponse(out PendingControlResponse response)
    {
        lock (_pendingControlResponses)
        {
            if (_pendingControlResponses.Count == 0)
            {
                response = default;
                return false;
            }

            response = _pendingControlResponses.Dequeue();
            return true;
        }
    }

    private async Task FlushLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(_flushInterval, ct);
                await _sendLock.WaitAsync(ct);
                try
                {
                    if (_pendingPayloadLength > 0 && (_batchInterval == TimeSpan.Zero || DateTime.UtcNow - _pendingSinceUtc >= _batchInterval))
                    {
                        await FlushPendingLockedAsync(ct);
                    }
                    else
                    {
                        await FlushPartialParityLockedAsync(ct);
                    }
                }
                finally
                {
                    _sendLock.Release();
                }

                while (TryDequeueControlResponse(out var control))
                {
                    await SendControlPacketAsync(control.Type, control.Payload, ct);
                }
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (Exception ex)
            {
                Log.Warning($"[RawV2] Flush loop error: {ex.Message}");
            }
        }
    }

    private async Task FlushPendingLockedAsync(CancellationToken ct)
    {
        if (_pendingPayloadLength == 0)
        {
            return;
        }

        if (!_fecController.IsEnabled)
        {
            var frameLength = BuildFrame(_innerFrameBuffer, RawFrameType.Data, _batchPayloadBuffer.AsSpan(0, _pendingPayloadLength), 0, 0);
            await SendInnerPacketLockedAsync(_innerFrameBuffer.AsMemory(0, frameLength), ct);
            _pendingPayloadLength = 0;
            _pendingDatagramCount = 0;
            return;
        }

        var assignment = _fecSender.AssignNextDataPacket(_fecController.CurrentDataShards);
        var dataPayload = _batchPayloadBuffer.AsMemory(0, _pendingPayloadLength);
        var innerLength = BuildFrame(
            _innerFrameBuffer,
            RawFrameType.Data,
            dataPayload.Span,
            assignment.GroupId,
            assignment.Index);

        await SendInnerPacketLockedAsync(_innerFrameBuffer.AsMemory(0, innerLength), ct);
        var parity = _fecSender.TrackAndMaybeCreateParity(_innerFrameBuffer.AsSpan(0, innerLength));
        if (parity.HasValue)
        {
            await SendParityLockedAsync(parity.Value, ct);
        }

        _pendingPayloadLength = 0;
        _pendingDatagramCount = 0;
    }

    private async Task FlushPartialParityLockedAsync(CancellationToken ct)
    {
        if (!_fecController.IsEnabled)
        {
            return;
        }

        var parity = _fecSender.FlushPartialParity();
        if (parity.HasValue)
        {
            await SendParityLockedAsync(parity.Value, ct);
        }
    }

    private async Task SendParityLockedAsync(FecParityPacket parity, CancellationToken ct)
    {
        try
        {
            var innerLength = BuildFrame(
                _innerFrameBuffer,
                RawFrameType.Parity,
                parity.Payload.AsSpan(0, parity.Length),
                parity.GroupId,
                parity.ActualDataPackets);

            await SendInnerPacketLockedAsync(_innerFrameBuffer.AsMemory(0, innerLength), ct);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(parity.Payload);
        }
    }

    private async Task SendControlPacketAsync(RawFrameType type, ReadOnlyMemory<byte> payload, CancellationToken ct)
    {
        await _sendLock.WaitAsync(ct);
        try
        {
            await FlushPendingLockedAsync(ct);
            var innerLength = BuildFrame(_innerFrameBuffer, type, payload.Span, 0, 0);
            await SendInnerPacketLockedAsync(_innerFrameBuffer.AsMemory(0, innerLength), ct);
        }
        finally
        {
            _sendLock.Release();
        }
    }

    private int BuildFrame(Span<byte> buffer, RawFrameType type, ReadOnlySpan<byte> payload, uint fecGroupId, byte fecIndex)
    {
        var ackSnapshot = _ackTracker.GetSnapshot();
        var header = new RawFrameHeaderV2(
            RawFrameHeaderV2.CurrentVersion,
            type,
            ConnId,
            _nextPacketNumber++,
            ackSnapshot.AckBase,
            ackSnapshot.AckBits32,
            GetTimestampValue(),
            fecGroupId,
            fecIndex,
            (ushort)payload.Length);

        RawFrameHeaderV2.Write(buffer, header);
        payload.CopyTo(buffer[RawFrameHeaderV2.HeaderSize..(RawFrameHeaderV2.HeaderSize + payload.Length)]);
        return header.TotalLength;
    }

    private async Task SendInnerPacketLockedAsync(ReadOnlyMemory<byte> innerPacket, CancellationToken ct)
    {
        var outerLength = _persona.BuildDataPacket(_outerPacketBuffer, innerPacket.Span);
        await _sendOuterPacketAsync(_outerPacketBuffer.AsMemory(0, outerLength), ct);
        Interlocked.Increment(ref _transportPacketsSent);

        if (RawFrameHeaderV2.TryParse(innerPacket.Span, out var header))
        {
            _sentTracker.Track(new SentPacketInfo(header.PacketNumber, header.SentTimestamp, header.PayloadLength));
            if (header.Type == RawFrameType.Data)
            {
                var offset = 0;
                var payload = innerPacket.Span.Slice(RawFrameHeaderV2.HeaderSize, header.PayloadLength);
                while (RawDatagramBatchCodec.TryReadDatagram(payload, ref offset, out _))
                {
                    Interlocked.Increment(ref _udpDatagramsSent);
                }
            }
        }
    }

    private void MaybeDownshiftPayloadBudget((int Acked, int Lost, long? RttMs) ackResult)
    {
        if (_mtuDownshiftAttempts > 0)
        {
            return;
        }

        if (ackResult.Lost >= 6 && ackResult.Acked == 0)
        {
            _maxTransportPayload = Math.Max(MinProbePayload, _maxTransportPayload - 128);
            _mtuDownshiftAttempts++;
            Log.Warning($"[RawV2] Detected potential MTU blackhole, downshifting payload budget to {_maxTransportPayload}");
        }
    }

    private static uint GetTimestampValue()
    {
        return unchecked((uint)Environment.TickCount64);
    }

    public string GetStatistics()
    {
        var fec = _fecController.IsEnabled ? $"{_fecController.CurrentDataShards}+1" : "off";
        return $"Transport Sent={TransportPacketsSent}, Transport Recv={TransportPacketsReceived}, Recovered={TransportPacketsRecovered}, UDP Sent={UdpDatagramsSent}, UDP Recv={UdpDatagramsReceived}, Budget={_maxTransportPayload}, FEC={fec}";
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _cts?.Cancel();
        try
        {
            _flushTask?.GetAwaiter().GetResult();
        }
        catch
        {
            // Ignore shutdown exceptions.
        }

        _cts?.Dispose();
        _sendLock.Dispose();
        _fecReceiver.Dispose();
        _fecSender.Dispose();
    }

    private readonly record struct BufferedDataPacket(uint PacketNumber, byte[] Payload);
    private readonly record struct PendingControlResponse(RawFrameType Type, byte[] Payload);
}

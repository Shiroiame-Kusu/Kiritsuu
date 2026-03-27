using System.Buffers;
using System.Net;
using Kiritsuu.RawTunnel.FakeTcp;
using Kiritsuu.RawTunnel.V2;

return await TestRunner.RunAsync();

internal static class TestRunner
{
    public static Task<int> RunAsync()
    {
        try
        {
            RawFrameHeaderRoundTrips();
            AckTrackerComputesAckBits();
            ReorderBufferFlushesInOrder();
            ReorderBufferDropLateDropsBackfill();
            ReorderBufferPassThroughDoesNotHoldGaps();
            RawModePresetsResolveExpectedDefaults();
            TransportFecRecoversSingleMissingPacket();
            FakeTcpPersonaHandshakesAndValidates();
            Console.WriteLine("All raw v2 tests passed.");
            return Task.FromResult(0);
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine(ex.Message);
            return Task.FromResult(1);
        }
    }

    private static void RawFrameHeaderRoundTrips()
    {
        var header = new RawFrameHeaderV2(
            RawFrameHeaderV2.CurrentVersion,
            RawFrameType.Data,
            0x0102_0304_0506_0708UL,
            123,
            120,
            0b1011,
            456,
            7,
            2,
            4);

        Span<byte> buffer = stackalloc byte[RawFrameHeaderV2.HeaderSize + 4];
        RawFrameHeaderV2.Write(buffer, header);
        buffer[RawFrameHeaderV2.HeaderSize..].Fill(0xAA);

        Expect(RawFrameHeaderV2.TryParse(buffer, out var parsed), "RawFrameHeaderV2 should parse");
        Expect(parsed == header, "RawFrameHeaderV2 roundtrip mismatch");
    }

    private static void AckTrackerComputesAckBits()
    {
        var tracker = new AckTracker();
        Expect(tracker.Observe(10), "first packet should be new");
        Expect(tracker.Observe(12), "higher packet should be new");
        Expect(tracker.Observe(11), "gap fill should be new");

        var snapshot = tracker.GetSnapshot();
        Expect(snapshot.AckBase == 12, $"ack base mismatch: {snapshot.AckBase}");
        Expect((snapshot.AckBits32 & 0b11) == 0b11, $"ack bits mismatch: {snapshot.AckBits32:b}");
        Expect(!tracker.Observe(11), "duplicate packet should not be new");
    }

    private static void ReorderBufferFlushesInOrder()
    {
        var buffer = new ReorderBuffer<int>(TimeSpan.FromMilliseconds(4), RawOrderPolicy.Reorder);

        var first = buffer.Add(100, 100, DateTime.UtcNow).ToArray();
        Expect(first.Length == 1 && first[0] == 100, "first packet should flush immediately");

        var second = buffer.Add(102, 102, DateTime.UtcNow).ToArray();
        Expect(second.Length == 0, "gap packet should be buffered");

        var third = buffer.Add(101, 101, DateTime.UtcNow).ToArray();
        Expect(third.SequenceEqual(new[] { 101, 102 }), "contiguous packets should flush in order");
    }

    private static void ReorderBufferDropLateDropsBackfill()
    {
        var buffer = new ReorderBuffer<int>(TimeSpan.Zero, RawOrderPolicy.DropLate);

        var first = buffer.Add(200, 200, DateTime.UtcNow).ToArray();
        Expect(first.SequenceEqual(new[] { 200 }), "drop-late should release first packet");

        var second = buffer.Add(202, 202, DateTime.UtcNow).ToArray();
        Expect(second.SequenceEqual(new[] { 202 }), "drop-late should release forward packet immediately");

        var late = buffer.Add(201, 201, DateTime.UtcNow).ToArray();
        Expect(late.Length == 0, "drop-late should discard backfill packets");
    }

    private static void ReorderBufferPassThroughDoesNotHoldGaps()
    {
        var buffer = new ReorderBuffer<int>(TimeSpan.Zero, RawOrderPolicy.PassThrough);

        var first = buffer.Add(300, 300, DateTime.UtcNow).ToArray();
        var second = buffer.Add(302, 302, DateTime.UtcNow).ToArray();
        var third = buffer.Add(301, 301, DateTime.UtcNow).ToArray();

        Expect(first.SequenceEqual(new[] { 300 }), "pass-through should release first packet");
        Expect(second.SequenceEqual(new[] { 302 }), "pass-through should not wait for gaps");
        Expect(third.SequenceEqual(new[] { 301 }), "pass-through should allow later backfill delivery");
    }

    private static void RawModePresetsResolveExpectedDefaults()
    {
        Expect(RawModePresetCatalog.TryGet("balanced", out var balanced), "balanced preset should resolve");
        Expect(balanced.OrderPolicy == RawOrderPolicy.Reorder, "balanced preset order policy mismatch");
        Expect(balanced.FecMode.Kind == RawFecModeKind.Auto, "balanced preset FEC mismatch");

        Expect(RawModePresetCatalog.TryGet("min-latency", out var minLatency), "min-latency preset should resolve");
        Expect(minLatency.OrderPolicy == RawOrderPolicy.DropLate, "min-latency order policy mismatch");
        Expect(minLatency.BatchMicroseconds == 0, "min-latency batch mismatch");
        Expect(minLatency.FecMode.Kind == RawFecModeKind.Off, "min-latency FEC should be off");
        Expect(!minLatency.EnableMtuProbe, "min-latency should disable MTU probe");

        Expect(RawModePresetCatalog.TryGet("lossy", out var lossyAlias), "lossy alias should resolve");
        Expect(lossyAlias.Name == "loss-tolerant", "lossy alias should point to loss-tolerant");
    }

    private static void TransportFecRecoversSingleMissingPacket()
    {
        var sender = new TransportFecSender(256);
        var receiver = new TransportFecReceiver(256);
        byte[]? recovered = null;
        receiver.OnRecoveredPacket += packet => recovered = packet.ToArray();

        var packets = new[]
        {
            new byte[] { 1, 2, 3, 4, 5 },
            new byte[] { 9, 8, 7 },
            new byte[] { 3, 1, 4, 1 }
        };

        FecParityPacket? parity = null;
        uint? groupId = null;
        for (var i = 0; i < packets.Length; i++)
        {
            var assignment = sender.AssignNextDataPacket(3);
            groupId ??= assignment.GroupId;
            parity = sender.TrackAndMaybeCreateParity(packets[i]);
        }

        Expect(parity.HasValue, "parity should be generated after full group");

        receiver.TrackData(groupId!.Value, 0, packets[0]);
        receiver.TrackData(groupId.Value, 2, packets[2]);
        receiver.TrackParity(groupId.Value, 3, parity!.Value.Payload.AsSpan(0, parity.Value.Length));

        Expect(recovered != null, "receiver should recover one missing packet");
        Expect(recovered!.AsSpan(0, packets[1].Length).SequenceEqual(packets[1]), "recovered packet content mismatch");

        sender.Dispose();
        receiver.Dispose();
        ArrayPool<byte>.Shared.Return(parity.Value.Payload);
    }

    private static void FakeTcpPersonaHandshakesAndValidates()
    {
        var clientEp = new TcpEndPoint(IPAddress.Parse("10.0.0.2"), 40000);
        var serverEp = new TcpEndPoint(IPAddress.Parse("10.0.0.1"), 443);
        var client = new FakeTcpPersona(new TcpTuple(clientEp, serverEp), isServer: false);
        var server = new FakeTcpPersona(new TcpTuple(serverEp, clientEp), isServer: true);

        Span<byte> syn = stackalloc byte[512];
        var synLength = client.BuildSynPacket(syn);
        var synTcp = syn[IpPacket.HeaderSize..synLength];
        FakeTcpPersona.TryReadTimestampOption(synTcp, out var clientTs, out _);

        Span<byte> synAck = stackalloc byte[512];
        var synAckLength = server.BuildSynAckPacket(synAck, TcpPacket.GetSeqNum(synTcp), clientTs);
        var synAckTcp = synAck[IpPacket.HeaderSize..synAckLength];
        FakeTcpPersona.TryReadTimestampOption(synAckTcp, out var serverTs, out _);

        Expect(client.AcceptSynAck(TcpPacket.GetSeqNum(synAckTcp), TcpPacket.GetAckNum(synAckTcp), serverTs), "client should accept SYN-ACK");

        Span<byte> ack = stackalloc byte[512];
        var ackLength = client.BuildAckPacket(ack);
        var ackTcp = ack[IpPacket.HeaderSize..ackLength];
        FakeTcpPersona.TryReadTimestampOption(ackTcp, out var ackTs, out _);
        Expect(server.AcceptHandshakeAck(TcpPacket.GetSeqNum(ackTcp), TcpPacket.GetAckNum(ackTcp), ackTs), "server should accept final ACK");
        Expect(client.ConnId == server.ConnId, "connId must match on both peers");

        var data = new byte[] { 1, 2, 3, 4 };
        Span<byte> dataPacket = stackalloc byte[512];
        var dataLength = client.BuildDataPacket(dataPacket, data);
        var dataTcp = dataPacket[IpPacket.HeaderSize..dataLength];
        FakeTcpPersona.TryReadTimestampOption(dataTcp, out var dataTs, out _);
        var result = server.ProcessEstablishedSegment(
            TcpPacket.GetFlags(dataTcp),
            TcpPacket.GetSeqNum(dataTcp),
            TcpPacket.GetAckNum(dataTcp),
            dataTcp.Length - TcpPacket.GetHeaderLength(dataTcp),
            dataTs);

        Expect(result.AcceptPayload, "server should accept in-window payload");
    }

    private static void Expect(bool condition, string message)
    {
        if (!condition)
        {
            throw new InvalidOperationException(message);
        }
    }
}

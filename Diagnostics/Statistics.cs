using System.Diagnostics;

namespace Kiritsuu.Diagnostics;

/// <summary>
/// 性能统计
/// </summary>
public sealed class Statistics
{
    private long _bytesSent;
    private long _bytesReceived;
    private long _packetsSent;
    private long _packetsReceived;
    private long _errors;
    private readonly Stopwatch _uptime = Stopwatch.StartNew();

    public static Statistics Instance { get; } = new();

    public long BytesSent => Interlocked.Read(ref _bytesSent);
    public long BytesReceived => Interlocked.Read(ref _bytesReceived);
    public long PacketsSent => Interlocked.Read(ref _packetsSent);
    public long PacketsReceived => Interlocked.Read(ref _packetsReceived);
    public long Errors => Interlocked.Read(ref _errors);
    public TimeSpan Uptime => _uptime.Elapsed;

    public void AddBytesSent(long bytes)
        => Interlocked.Add(ref _bytesSent, bytes);

    public void AddBytesReceived(long bytes)
        => Interlocked.Add(ref _bytesReceived, bytes);

    public void IncrementPacketsSent()
        => Interlocked.Increment(ref _packetsSent);

    public void IncrementPacketsReceived()
        => Interlocked.Increment(ref _packetsReceived);

    public void IncrementErrors()
        => Interlocked.Increment(ref _errors);

    public void PrintStats()
    {
        Console.WriteLine($"""
            === Statistics ===
            Uptime: {Uptime:hh\:mm\:ss}
            Bytes Sent: {FormatBytes(BytesSent)}
            Bytes Received: {FormatBytes(BytesReceived)}
            Packets Sent: {PacketsSent:N0}
            Packets Received: {PacketsReceived:N0}
            Errors: {Errors:N0}
            ==================
            """);
    }

    private static string FormatBytes(long bytes)
    {
        string[] sizes = ["B", "KB", "MB", "GB", "TB"];
        double len = bytes;
        int order = 0;
        while (len >= 1024 && order < sizes.Length - 1)
        {
            order++;
            len /= 1024;
        }
        return $"{len:0.##} {sizes[order]}";
    }
}

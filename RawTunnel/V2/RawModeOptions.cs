namespace Kiritsuu.RawTunnel.V2;

public enum RawOrderPolicy
{
    Reorder,
    DropLate,
    PassThrough
}

public readonly record struct RawModePreset(
    string Name,
    string Description,
    string Persona,
    RawFecMode FecMode,
    RawOrderPolicy OrderPolicy,
    int ReorderWindowMs,
    int BatchMicroseconds,
    bool EnableMtuProbe);

internal static class RawModePresetCatalog
{
    private static readonly RawModePreset[] Presets =
    [
        new(
            "balanced",
            "Short reorder hold, 1ms batching, adaptive FEC",
            "linux",
            RawFecMode.Auto,
            RawOrderPolicy.Reorder,
            4,
            1000,
            true),
        new(
            "min-latency",
            "Immediate flush, no reorder hold, drop late packets, FEC off",
            "linux",
            RawFecMode.Off,
            RawOrderPolicy.DropLate,
            0,
            0,
            false),
        new(
            "loss-tolerant",
            "Longer reorder hold with aggressive fixed FEC",
            "linux",
            RawFecMode.Fixed(6),
            RawOrderPolicy.Reorder,
            8,
            1000,
            true),
        new(
            "bulk",
            "Slightly larger batching with lighter fixed FEC",
            "linux",
            RawFecMode.Fixed(12),
            RawOrderPolicy.Reorder,
            6,
            2000,
            true)
    ];

    public static RawModePreset Default => Presets[0];

    public static IReadOnlyList<RawModePreset> All => Presets;

    public static bool TryGet(string? name, out RawModePreset preset)
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            preset = Default;
            return true;
        }

        foreach (var candidate in Presets)
        {
            if (string.Equals(candidate.Name, name, StringComparison.OrdinalIgnoreCase))
            {
                preset = candidate;
                return true;
            }
        }

        if (string.Equals(name, "default", StringComparison.OrdinalIgnoreCase))
        {
            preset = Default;
            return true;
        }

        if (string.Equals(name, "min", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(name, "low-latency", StringComparison.OrdinalIgnoreCase))
        {
            preset = Presets[1];
            return true;
        }

        if (string.Equals(name, "lossy", StringComparison.OrdinalIgnoreCase))
        {
            preset = Presets[2];
            return true;
        }

        preset = default;
        return false;
    }
}

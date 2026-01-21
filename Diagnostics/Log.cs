namespace Kiritsuu.Diagnostics;

/// <summary>
/// 简单日志器 (Native AOT 兼容)
/// </summary>
public enum LogLevel
{
    Debug,
    Info,
    Warning,
    Error
}

public static class Log
{
    private static LogLevel _minLevel = LogLevel.Info;
    private static readonly object _lock = new();

    public static LogLevel MinLevel
    {
        get => _minLevel;
        set => _minLevel = value;
    }

    public static void Debug(string message) => Write(LogLevel.Debug, message);
    public static void Info(string message) => Write(LogLevel.Info, message);
    public static void Warning(string message) => Write(LogLevel.Warning, message);
    public static void Error(string message) => Write(LogLevel.Error, message);
    public static void Error(string message, Exception ex) => Write(LogLevel.Error, $"{message}: {ex.Message}");

    private static void Write(LogLevel level, string message)
    {
        if (level < _minLevel) return;

        var timestamp = DateTime.Now.ToString("HH:mm:ss.fff");
        var levelStr = level switch
        {
            LogLevel.Debug => "DBG",
            LogLevel.Info => "INF",
            LogLevel.Warning => "WRN",
            LogLevel.Error => "ERR",
            _ => "???"
        };

        lock (_lock)
        {
            var originalColor = Console.ForegroundColor;
            Console.ForegroundColor = level switch
            {
                LogLevel.Debug => ConsoleColor.Gray,
                LogLevel.Info => ConsoleColor.White,
                LogLevel.Warning => ConsoleColor.Yellow,
                LogLevel.Error => ConsoleColor.Red,
                _ => originalColor
            };

            Console.WriteLine($"[{timestamp}] [{levelStr}] {message}");
            Console.ForegroundColor = originalColor;
        }
    }
}

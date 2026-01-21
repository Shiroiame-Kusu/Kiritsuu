namespace Kiritsuu.Utils;

/// <summary>
/// 优雅关闭处理器
/// </summary>
public sealed class GracefulShutdown : IDisposable
{
    private readonly CancellationTokenSource _cts = new();
    private readonly TaskCompletionSource _shutdownComplete = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private bool _disposed;

    public CancellationToken Token => _cts.Token;

    public GracefulShutdown()
    {
        // 注册信号处理
        Console.CancelKeyPress += OnCancelKeyPress;
        AppDomain.CurrentDomain.ProcessExit += OnProcessExit;
    }

    private void OnCancelKeyPress(object? sender, ConsoleCancelEventArgs e)
    {
        e.Cancel = true;
        TriggerShutdown();
    }

    private void OnProcessExit(object? sender, EventArgs e)
    {
        TriggerShutdown();
        // 等待关闭完成（最多5秒）
        _shutdownComplete.Task.Wait(TimeSpan.FromSeconds(5));
    }

    /// <summary>
    /// 触发关闭
    /// </summary>
    public void TriggerShutdown()
    {
        if (!_cts.IsCancellationRequested)
        {
            Console.WriteLine("\n[System] Initiating graceful shutdown...");
            _cts.Cancel();
        }
    }

    /// <summary>
    /// 标记关闭完成
    /// </summary>
    public void MarkShutdownComplete()
    {
        _shutdownComplete.TrySetResult();
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;

        Console.CancelKeyPress -= OnCancelKeyPress;
        AppDomain.CurrentDomain.ProcessExit -= OnProcessExit;

        _cts.Dispose();
    }
}

namespace Kiritsuu;

/// <summary>
/// 全局应用信息 - 方便在代码中获取
/// </summary>
public static class GlobalInfo
{
    /// <summary>
    /// 应用名称
    /// </summary>
    public const string AppName = "Kiritsuu";
    
    /// <summary>
    /// 版本号
    /// </summary>
    public const string Version = "1.0.0";
    
    /// <summary>
    /// 完整版本号（含构建号）
    /// </summary>
    public const string FullVersion = "1.0.0.0";
    
    /// <summary>
    /// 作者
    /// </summary>
    public const string Author = "Hakuu";
    
    /// <summary>
    /// 公司/组织
    /// </summary>
    public const string Company = "Hakuu";
    
    /// <summary>
    /// 应用描述
    /// </summary>
    public const string Description = "UDP over TCP Tunnel - High Performance Native AOT Application";
    
    /// <summary>
    /// 版权信息
    /// </summary>
    public const string Copyright = "Copyright © 2026 Hakuu. All rights reserved.";
    
    /// <summary>
    /// 项目主页
    /// </summary>
    public const string Homepage = "https://github.com/Shiroiame-Kusu/Kiritsuu";
    
    /// <summary>
    /// 获取完整的版本字符串（用于显示）
    /// </summary>
    public static string GetVersionString() => $"{AppName} v{Version}";
    
    /// <summary>
    /// 获取完整的启动横幅
    /// </summary>
    public static string GetBanner() => $"""
        ╔═══════════════════════════════════════════════════╗
        ║  {AppName,-10} v{Version,-30} ║
        ║  {Description,-49} ║
        ║  {Copyright,-49} ║
        ╚═══════════════════════════════════════════════════╝
        """;
}

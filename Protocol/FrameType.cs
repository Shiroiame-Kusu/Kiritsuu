namespace Kiritsuu.Protocol;

/// <summary>
/// 帧类型定义
/// </summary>
public enum FrameType : byte
{
    /// <summary>
    /// UDP 数据帧
    /// </summary>
    Data = 0x01,

    /// <summary>
    /// 心跳请求
    /// </summary>
    Heartbeat = 0x02,

    /// <summary>
    /// 心跳响应
    /// </summary>
    HeartbeatAck = 0x03,

    /// <summary>
    /// 会话关闭
    /// </summary>
    SessionClose = 0x04
}

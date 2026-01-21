using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace Kiritsuu.Auth;

/// <summary>
/// PSK (Pre-Shared Key) 握手认证
/// 
/// 认证流程：
/// 1. Client → Server: SYN
/// 2. Server → Client: SYN-ACK (server_nonce = TCP seq 号)
/// 3. Client → Server: ACK + AuthPayload
/// 4. Server 验证 AuthPayload，失败则 RST
/// 
/// AuthPayload 格式 (20 bytes):
/// ┌──────────────┬─────────────────────────────────┐
/// │ client_nonce │ HMAC-SHA256(PSK, data)[:16]     │
/// │   (4 bytes)  │         (16 bytes)              │
/// └──────────────┴─────────────────────────────────┘
/// 
/// HMAC 计算: HMAC-SHA256(PSK, client_nonce || server_nonce || timestamp_minutes)
/// timestamp_minutes 用于防止重放攻击（2分钟窗口）
/// </summary>
public static class PskAuth
{
    public const int AuthPayloadSize = 20;
    public const int ClientNonceSize = 4;
    public const int HmacSize = 16; // 截断的 HMAC
    
    // 时间窗口：允许 ±1 分钟的误差
    private const int TimeWindowMinutes = 1;

    /// <summary>
    /// 从密码派生 PSK 密钥
    /// </summary>
    public static byte[] DeriveKey(string password)
    {
        // 使用 HMAC-SHA256 派生固定长度的密钥（带固定 salt 防止彩虹表攻击）
        var passwordBytes = Encoding.UTF8.GetBytes(password);
        var salt = "Kiritsuu_PSK_Salt_v1"u8;
        return HMACSHA256.HashData(salt, passwordBytes);
    }

    /// <summary>
    /// 构建认证 payload（客户端侧）
    /// </summary>
    /// <param name="buffer">输出缓冲区（至少 20 字节）</param>
    /// <param name="psk">预共享密钥</param>
    /// <param name="serverNonce">服务端 nonce（来自 SYN-ACK 的 seq 号）</param>
    /// <returns>写入的字节数</returns>
    public static int BuildAuthPayload(Span<byte> buffer, byte[] psk, uint serverNonce)
    {
        if (buffer.Length < AuthPayloadSize)
            throw new ArgumentException("Buffer too small for auth payload");

        // 生成 client_nonce
        uint clientNonce = (uint)Random.Shared.Next();
        BinaryPrimitives.WriteUInt32BigEndian(buffer[..ClientNonceSize], clientNonce);

        // 计算 HMAC
        var hmac = ComputeHmac(psk, clientNonce, serverNonce);
        hmac.AsSpan(0, HmacSize).CopyTo(buffer.Slice(ClientNonceSize, HmacSize));

        return AuthPayloadSize;
    }

    /// <summary>
    /// 验证认证 payload（服务端侧）
    /// </summary>
    /// <param name="payload">收到的认证数据</param>
    /// <param name="psk">预共享密钥</param>
    /// <param name="serverNonce">服务端 nonce（发送的 SYN-ACK 的 seq 号）</param>
    /// <returns>验证是否通过</returns>
    public static bool VerifyAuthPayload(ReadOnlySpan<byte> payload, byte[] psk, uint serverNonce)
    {
        if (payload.Length < AuthPayloadSize)
            return false;

        // 提取 client_nonce
        uint clientNonce = BinaryPrimitives.ReadUInt32BigEndian(payload[..ClientNonceSize]);

        // 提取收到的 HMAC
        var receivedHmac = payload.Slice(ClientNonceSize, HmacSize);

        // 计算期望的 HMAC（尝试当前时间窗口和前后各1分钟）
        for (int offset = -TimeWindowMinutes; offset <= TimeWindowMinutes; offset++)
        {
            var expectedHmac = ComputeHmac(psk, clientNonce, serverNonce, offset);
            if (CryptographicOperations.FixedTimeEquals(receivedHmac, expectedHmac.AsSpan(0, HmacSize)))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// 计算 HMAC
    /// </summary>
    private static byte[] ComputeHmac(byte[] psk, uint clientNonce, uint serverNonce, int timeOffsetMinutes = 0)
    {
        // 获取当前时间（分钟级别）
        long timestampMinutes = DateTimeOffset.UtcNow.ToUnixTimeSeconds() / 60 + timeOffsetMinutes;

        // 构建待签名数据: client_nonce || server_nonce || timestamp_minutes
        Span<byte> data = stackalloc byte[16];
        BinaryPrimitives.WriteUInt32BigEndian(data[..4], clientNonce);
        BinaryPrimitives.WriteUInt32BigEndian(data[4..8], serverNonce);
        BinaryPrimitives.WriteInt64BigEndian(data[8..16], timestampMinutes);

        // 计算 HMAC-SHA256
        return HMACSHA256.HashData(psk, data);
    }

    /// <summary>
    /// 检查是否启用了认证
    /// </summary>
    public static bool IsEnabled(byte[]? psk)
    {
        return psk != null && psk.Length > 0;
    }
}

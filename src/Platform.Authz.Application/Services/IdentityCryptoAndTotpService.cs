using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Platform.Authz.Application.Services;

public sealed record SessionTokenPayload(
    string Purpose, // "session" | "mfa_challenge"
    string UserId,
    string OrgId,
    string Role,
    long ExpUnixSeconds);

/// <summary>
/// Trimmer-safe, zero-native-dependency cryptographic primitives for Sentinel human identity:
/// PBKDF2-SHA512 password hashing, AES-256-GCM secret protection, RFC 6238 TOTP (Google/Microsoft Authenticator),
/// and compact HMAC-SHA256 signed session &amp; MFA challenge tokens.
/// </summary>
public sealed class IdentityCryptoAndTotpService
{
    private const int Pbkdf2Iterations = 210_000;
    private const string Base32Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    private static readonly JsonSerializerOptions JsonOpts = new(JsonSerializerDefaults.Web);

    private readonly byte[] _jwtSigningKey;
    private readonly byte[] _aesEncryptionKey;
    private readonly byte[] _recoveryHmacKey;

    public IdentityCryptoAndTotpService(string? masterSigningSecret = null)
    {
        var masterBytes = !string.IsNullOrWhiteSpace(masterSigningSecret)
            ? Encoding.UTF8.GetBytes(masterSigningSecret)
            : RandomNumberGenerator.GetBytes(32);

        _jwtSigningKey = HKDF.DeriveKey(HashAlgorithmName.SHA256, masterBytes, 32, info: Encoding.UTF8.GetBytes("sentinel-session-jwt-v1"));
        _aesEncryptionKey = HKDF.DeriveKey(HashAlgorithmName.SHA256, masterBytes, 32, info: Encoding.UTF8.GetBytes("sentinel-secret-aesgcm-v1"));
        _recoveryHmacKey = HKDF.DeriveKey(HashAlgorithmName.SHA256, masterBytes, 32, info: Encoding.UTF8.GetBytes("sentinel-recovery-hmac-v1"));
    }

    // --- Password Hashing (PBKDF2-SHA512) ---
    public string HashPassword(string password)
    {
        var salt = RandomNumberGenerator.GetBytes(16);
        var hash = Rfc2898DeriveBytes.Pbkdf2(password, salt, Pbkdf2Iterations, HashAlgorithmName.SHA512, 32);
        return $"pbkdf2-sha512${Pbkdf2Iterations}${Convert.ToBase64String(salt)}${Convert.ToBase64String(hash)}";
    }

    public bool VerifyPassword(string password, string? storedHash)
    {
        if (string.IsNullOrWhiteSpace(password) || string.IsNullOrWhiteSpace(storedHash))
            return false;

        var parts = storedHash.Split('$');
        if (parts.Length != 4 || parts[0] != "pbkdf2-sha512" || !int.TryParse(parts[1], out var iterations))
            return false;

        try
        {
            var salt = Convert.FromBase64String(parts[2]);
            var expected = Convert.FromBase64String(parts[3]);
            var actual = Rfc2898DeriveBytes.Pbkdf2(password, salt, iterations, HashAlgorithmName.SHA512, expected.Length);
            return CryptographicOperations.FixedTimeEquals(actual, expected);
        }
        catch
        {
            return false;
        }
    }

    // --- AES-256-GCM Secret Protection (TOTP & OIDC Client Secrets at Rest) ---
    public string ProtectSecret(string plainText)
    {
        var nonce = RandomNumberGenerator.GetBytes(12);
        var plainBytes = Encoding.UTF8.GetBytes(plainText);
        var cipher = new byte[plainBytes.Length];
        var tag = new byte[16];
        using var aes = new AesGcm(_aesEncryptionKey, 16);
        aes.Encrypt(nonce, plainBytes, cipher, tag);
        return $"v1.{Base64UrlEncode(nonce)}.{Base64UrlEncode(cipher)}.{Base64UrlEncode(tag)}";
    }

    public string? UnprotectSecret(string? protectedValue)
    {
        if (string.IsNullOrWhiteSpace(protectedValue)) return null;
        var parts = protectedValue.Split('.');
        if (parts.Length != 4 || parts[0] != "v1") return null;
        try
        {
            var nonce = Base64UrlDecode(parts[1]);
            var cipher = Base64UrlDecode(parts[2]);
            var tag = Base64UrlDecode(parts[3]);
            var plain = new byte[cipher.Length];
            using var aes = new AesGcm(_aesEncryptionKey, 16);
            aes.Decrypt(nonce, cipher, tag, plain);
            return Encoding.UTF8.GetString(plain);
        }
        catch
        {
            return null;
        }
    }

    // --- RFC 6238 TOTP (Google Authenticator / Microsoft Authenticator / Authy) ---
    public string GenerateBase32Secret(int byteLength = 20) => Base32Encode(RandomNumberGenerator.GetBytes(byteLength));

    public string FormatManualKey(string base32Secret)
    {
        var sb = new StringBuilder();
        for (var i = 0; i < base32Secret.Length; i++)
        {
            if (i > 0 && i % 4 == 0) sb.Append(' ');
            sb.Append(base32Secret[i]);
        }
        return sb.ToString();
    }

    public string BuildOtpAuthUri(string issuer, string accountLabel, string base32Secret)
    {
        var encIssuer = Uri.EscapeDataString(issuer);
        var encLabel = Uri.EscapeDataString($"{issuer}:{accountLabel}");
        return $"otpauth://totp/{encLabel}?secret={base32Secret}&issuer={encIssuer}&algorithm=SHA1&digits=6&period=30";
    }

    public string ComputeTotpCode(string base32Secret, DateTimeOffset utcNow, long stepOffset = 0)
    {
        var key = Base32Decode(base32Secret);
        var step = (utcNow.ToUnixTimeSeconds() / 30) + stepOffset;
        Span<byte> counter = stackalloc byte[8];
        for (var i = 7; i >= 0; i--)
        {
            counter[i] = (byte)(step & 0xFF);
            step >>= 8;
        }

        var hash = HMACSHA1.HashData(key, counter);
        var offset = hash[^1] & 0x0F;
        var binary = ((hash[offset] & 0x7F) << 24)
                   | ((hash[offset + 1] & 0xFF) << 16)
                   | ((hash[offset + 2] & 0xFF) << 8)
                   | (hash[offset + 3] & 0xFF);
        var otp = binary % 1_000_000;
        return otp.ToString("D6");
    }

    public bool VerifyTotpCode(string base32Secret, string suppliedCode, DateTimeOffset utcNow, long? lastUsedStep, out long matchedStep)
    {
        matchedStep = 0;
        var clean = new string(suppliedCode.Where(char.IsDigit).ToArray());
        if (clean.Length != 6) return false;

        var currentStep = utcNow.ToUnixTimeSeconds() / 30;
        for (long delta = -1; delta <= 1; delta++)
        {
            var candidateStep = currentStep + delta;
            if (lastUsedStep.HasValue && candidateStep <= lastUsedStep.Value)
                continue;

            var expected = ComputeTotpCode(base32Secret, utcNow, delta);
            if (CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(clean), Encoding.ASCII.GetBytes(expected)))
            {
                matchedStep = candidateStep;
                return true;
            }
        }
        return false;
    }

    public IReadOnlyList<string> GenerateRecoveryCodes(int count = 8)
    {
        var codes = new List<string>(count);
        for (var i = 0; i < count; i++)
        {
            var hex = Convert.ToHexString(RandomNumberGenerator.GetBytes(8));
            codes.Add($"{hex[..4]}-{hex[4..8]}-{hex[8..12]}-{hex[12..16]}");
        }
        return codes;
    }

    public string HashRecoveryCode(string code)
    {
        var normalized = code.Trim().Replace("-", "").ToUpperInvariant();
        return Convert.ToHexStringLower(HMACSHA256.HashData(_recoveryHmacKey, Encoding.UTF8.GetBytes(normalized)));
    }

    // --- Compact Signed JWT Session & MFA Challenge Tokens ---
    public string CreateSessionToken(string userId, string orgId, string role, DateTimeOffset utcNow, TimeSpan? lifetime = null) =>
        SignToken(new SessionTokenPayload("session", userId, orgId, role, utcNow.Add(lifetime ?? TimeSpan.FromHours(12)).ToUnixTimeSeconds()));

    public string CreateMfaChallengeToken(string userId, string orgId, string role, DateTimeOffset utcNow) =>
        SignToken(new SessionTokenPayload("mfa_challenge", userId, orgId, role, utcNow.AddMinutes(5).ToUnixTimeSeconds()));

    public SessionTokenPayload? ValidateToken(string? token, string expectedPurpose, DateTimeOffset utcNow)
    {
        if (string.IsNullOrWhiteSpace(token)) return null;
        var parts = token.Split('.');
        if (parts.Length != 3) return null;

        var signingInput = $"{parts[0]}.{parts[1]}";
        var expectedSig = Base64UrlEncode(HMACSHA256.HashData(_jwtSigningKey, Encoding.UTF8.GetBytes(signingInput)));
        if (!CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(parts[2]), Encoding.ASCII.GetBytes(expectedSig)))
            return null;

        try
        {
            var payload = JsonSerializer.Deserialize<SessionTokenPayload>(Base64UrlDecode(parts[1]), JsonOpts);
            if (payload is null || payload.Purpose != expectedPurpose) return null;
            if (payload.ExpUnixSeconds <= utcNow.ToUnixTimeSeconds()) return null;
            return payload;
        }
        catch
        {
            return null;
        }
    }

    private string SignToken(SessionTokenPayload payload)
    {
        var header = Base64UrlEncode(Encoding.UTF8.GetBytes("{\"alg\":\"HS256\",\"typ\":\"JWT\"}"));
        var body = Base64UrlEncode(JsonSerializer.SerializeToUtf8Bytes(payload, JsonOpts));
        var sig = Base64UrlEncode(HMACSHA256.HashData(_jwtSigningKey, Encoding.UTF8.GetBytes($"{header}.{body}")));
        return $"{header}.{body}.{sig}";
    }

    public static string Base64UrlEncode(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    public static byte[] Base64UrlDecode(string input)
    {
        var padded = input.Replace('-', '+').Replace('_', '/');
        padded = (padded.Length % 4) switch { 2 => padded + "==", 3 => padded + "=", _ => padded };
        return Convert.FromBase64String(padded);
    }

    private static string Base32Encode(byte[] data)
    {
        var sb = new StringBuilder((data.Length * 8 + 4) / 5);
        int buffer = data[0], next = 1, bitsLeft = 8;
        while (bitsLeft > 0 || next < data.Length)
        {
            if (bitsLeft < 5)
            {
                if (next < data.Length)
                {
                    buffer = (buffer << 8) | data[next++];
                    bitsLeft += 8;
                }
                else
                {
                    buffer <<= (5 - bitsLeft);
                    bitsLeft = 5;
                }
            }
            var index = 0x1F & (buffer >> (bitsLeft - 5));
            bitsLeft -= 5;
            sb.Append(Base32Alphabet[index]);
        }
        return sb.ToString();
    }

    private static byte[] Base32Decode(string base32)
    {
        var clean = base32.Trim().Replace(" ", "").Replace("=", "").ToUpperInvariant();
        var output = new List<byte>(clean.Length * 5 / 8);
        int buffer = 0, bitsLeft = 0;
        foreach (var ch in clean)
        {
            var val = Base32Alphabet.IndexOf(ch);
            if (val < 0) continue;
            buffer = (buffer << 5) | val;
            bitsLeft += 5;
            if (bitsLeft >= 8)
            {
                output.Add((byte)((buffer >> (bitsLeft - 8)) & 0xFF));
                bitsLeft -= 8;
            }
        }
        return output.ToArray();
    }
}

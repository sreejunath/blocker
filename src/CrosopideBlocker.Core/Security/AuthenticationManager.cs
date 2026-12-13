using System;
using System.Security.Cryptography;

namespace CrosopideBlocker.Core.Security;

/// <summary>
/// Manages PBKDF2-HMAC-SHA512 password hashing and timing-safe verification.
/// Never stores or logs passwords in plaintext.
/// </summary>
public static class AuthenticationManager
{
    private const int SaltSize = 32;
    private const int HashSize = 32;
    private const int Iterations = 310_000;

    public static (string HashBase64, string SaltBase64, int Iterations) HashPassword(string password)
    {
        if (string.IsNullOrEmpty(password))
            throw new ArgumentException("Password cannot be empty.", nameof(password));

        byte[] salt = RandomNumberGenerator.GetBytes(SaltSize);
        byte[] hash = Rfc2898DeriveBytes.Pbkdf2(password, salt, Iterations, HashAlgorithmName.SHA512, HashSize);
        return (Convert.ToBase64String(hash), Convert.ToBase64String(salt), Iterations);
    }

    public static bool VerifyPassword(string password, string expectedHashBase64, string saltBase64, int iterations)
    {
        if (string.IsNullOrEmpty(password) ||
            string.IsNullOrWhiteSpace(expectedHashBase64) ||
            string.IsNullOrWhiteSpace(saltBase64) ||
            iterations < 10_000)
        {
            return false;
        }

        try
        {
            byte[] salt = Convert.FromBase64String(saltBase64);
            byte[] expectedHash = Convert.FromBase64String(expectedHashBase64);
            byte[] actualHash = Rfc2898DeriveBytes.Pbkdf2(password, salt, iterations, HashAlgorithmName.SHA512, expectedHash.Length);
            return CryptographicOperations.FixedTimeEquals(actualHash, expectedHash);
        }
        catch
        {
            return false;
        }
    }

    public static string GenerateSessionToken()
    {
        return Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
    }
}

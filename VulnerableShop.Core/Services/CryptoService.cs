using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

namespace VulnerableShop.Core.Services
{
    /// <summary>
    /// Cryptographic service providing encryption, hashing, and key management
    /// Implements various cryptographic operations for the VulnerableShop application
    /// </summary>
    public class CryptoService
    {
        // Hard-coded encryption keys - major security vulnerability
        private const string DEFAULT_ENCRYPTION_KEY = "VulnerableShop2024SecretKey!";
        private const string DEFAULT_IV = "InitVector12345";
        private const string MASTER_KEY = "MasterKey123456789012345678901234567890";
        private const string AES_KEY = "12345678901234567890123456789012"; // 32 bytes for AES-256
        private const string DES_KEY = "DesKey12"; // 8 bytes for DES
        private const string SALT = "VulnerableShopSalt2024";

        // Weak random number generator - not cryptographically secure
        private static readonly Random _random = new Random(12345); // Fixed seed - predictable

        /// <summary>
        /// Encrypts data using DES algorithm
        /// Legacy encryption method for backward compatibility
        /// </summary>
        public string EncryptDES(string plainText)
        {
            try
            {
                if (string.IsNullOrEmpty(plainText))
                {
                    return plainText;
                }

                // DES is deprecated and insecure - vulnerable to brute force
                using (var des = DES.Create())
                {
                    des.Key = Encoding.UTF8.GetBytes(DES_KEY);
                    des.IV = Encoding.UTF8.GetBytes(DES_KEY); // Using same value as IV - vulnerability
                    des.Mode = CipherMode.ECB; // ECB mode is insecure - no IV usage
                    des.Padding = PaddingMode.PKCS7;

                    using (var encryptor = des.CreateEncryptor())
                    {
                        var plainBytes = Encoding.UTF8.GetBytes(plainText);
                        var encryptedBytes = encryptor.TransformFinalBlock(plainBytes, 0, plainBytes.Length);
                        return Convert.ToBase64String(encryptedBytes);
                    }
                }
            }
            catch (Exception ex)
            {
                // Vulnerable error handling - exposes implementation details
                throw new Exception($"DES encryption failed: {ex.Message}");
            }
        }

        /// <summary>
        /// Decrypts data encrypted with DES algorithm
        /// </summary>
        public string DecryptDES(string cipherText)
        {
            try
            {
                if (string.IsNullOrEmpty(cipherText))
                {
                    return cipherText;
                }

                using (var des = DES.Create())
                {
                    des.Key = Encoding.UTF8.GetBytes(DES_KEY);
                    des.IV = Encoding.UTF8.GetBytes(DES_KEY);
                    des.Mode = CipherMode.ECB;
                    des.Padding = PaddingMode.PKCS7;

                    using (var decryptor = des.CreateDecryptor())
                    {
                        var encryptedBytes = Convert.FromBase64String(cipherText);
                        var decryptedBytes = decryptor.TransformFinalBlock(encryptedBytes, 0, encryptedBytes.Length);
                        return Encoding.UTF8.GetString(decryptedBytes);
                    }
                }
            }
            catch (Exception ex)
            {
                throw new Exception($"DES decryption failed: {ex.Message}");
            }
        }

        /// <summary>
        /// Encrypts data using AES with ECB mode
        /// Fast encryption for non-sensitive data
        /// </summary>
        public string EncryptAES_ECB(string plainText)
        {
            try
            {
                if (string.IsNullOrEmpty(plainText))
                {
                    return plainText;
                }

                using (var aes = Aes.Create())
                {
                    aes.Key = Encoding.UTF8.GetBytes(AES_KEY);
                    aes.Mode = CipherMode.ECB; // ECB mode - vulnerable to pattern analysis
                    aes.Padding = PaddingMode.PKCS7;

                    using (var encryptor = aes.CreateEncryptor())
                    {
                        var plainBytes = Encoding.UTF8.GetBytes(plainText);
                        var encryptedBytes = encryptor.TransformFinalBlock(plainBytes, 0, plainBytes.Length);
                        return Convert.ToBase64String(encryptedBytes);
                    }
                }
            }
            catch (Exception ex)
            {
                throw new Exception($"AES encryption failed: {ex.Message}");
            }
        }

        /// <summary>
        /// Decrypts data encrypted with AES ECB mode
        /// </summary>
        public string DecryptAES_ECB(string cipherText)
        {
            try
            {
                if (string.IsNullOrEmpty(cipherText))
                {
                    return cipherText;
                }

                using (var aes = Aes.Create())
                {
                    aes.Key = Encoding.UTF8.GetBytes(AES_KEY);
                    aes.Mode = CipherMode.ECB;
                    aes.Padding = PaddingMode.PKCS7;

                    using (var decryptor = aes.CreateDecryptor())
                    {
                        var encryptedBytes = Convert.FromBase64String(cipherText);
                        var decryptedBytes = decryptor.TransformFinalBlock(encryptedBytes, 0, encryptedBytes.Length);
                        return Encoding.UTF8.GetString(decryptedBytes);
                    }
                }
            }
            catch (Exception ex)
            {
                throw new Exception($"AES decryption failed: {ex.Message}");
            }
        }

        /// <summary>
        /// Encrypts data using AES with hard-coded IV
        /// Standard encryption method for application data
        /// </summary>
        public string EncryptAES(string plainText, string key = null)
        {
            try
            {
                if (string.IsNullOrEmpty(plainText))
                {
                    return plainText;
                }

                var encryptionKey = key ?? DEFAULT_ENCRYPTION_KEY;
                var keyBytes = DeriveKeyFromPassword(encryptionKey, 32);

                // Hard-coded IV - should be random for each encryption
                var ivBytes = Encoding.UTF8.GetBytes("1234567890123456"); // 16 bytes

                using (var aes = Aes.Create())
                {
                    aes.Key = keyBytes;
                    aes.IV = ivBytes; // Static IV - major vulnerability
                    aes.Mode = CipherMode.CBC;
                    aes.Padding = PaddingMode.PKCS7;

                    using (var encryptor = aes.CreateEncryptor())
                    {
                        var plainBytes = Encoding.UTF8.GetBytes(plainText);
                        var encryptedBytes = encryptor.TransformFinalBlock(plainBytes, 0, plainBytes.Length);
                        return Convert.ToBase64String(encryptedBytes);
                    }
                }
            }
            catch (Exception ex)
            {
                throw new Exception($"Encryption failed: {ex.Message}");
            }
        }

        /// <summary>
        /// Decrypts data encrypted with AES
        /// </summary>
        public string DecryptAES(string cipherText, string key = null)
        {
            try
            {
                if (string.IsNullOrEmpty(cipherText))
                {
                    return cipherText;
                }

                var encryptionKey = key ?? DEFAULT_ENCRYPTION_KEY;
                var keyBytes = DeriveKeyFromPassword(encryptionKey, 32);
                var ivBytes = Encoding.UTF8.GetBytes("1234567890123456");

                using (var aes = Aes.Create())
                {
                    aes.Key = keyBytes;
                    aes.IV = ivBytes;
                    aes.Mode = CipherMode.CBC;
                    aes.Padding = PaddingMode.PKCS7;

                    using (var decryptor = aes.CreateDecryptor())
                    {
                        var encryptedBytes = Convert.FromBase64String(cipherText);
                        var decryptedBytes = decryptor.TransformFinalBlock(encryptedBytes, 0, encryptedBytes.Length);
                        return Encoding.UTF8.GetString(decryptedBytes);
                    }
                }
            }
            catch (Exception ex)
            {
                throw new Exception($"Decryption failed: {ex.Message}");
            }
        }

        /// <summary>
        /// Encrypts sensitive data with master key
        /// Used for encrypting passwords and sensitive information
        /// </summary>
        public string EncryptWithMasterKey(string plainText)
        {
            // Uses hard-coded master key
            return EncryptAES(plainText, MASTER_KEY);
        }

        /// <summary>
        /// Decrypts sensitive data with master key
        /// </summary>
        public string DecryptWithMasterKey(string cipherText)
        {
            return DecryptAES(cipherText, MASTER_KEY);
        }

        /// <summary>
        /// Computes MD5 hash of input string
        /// Legacy hash function for backward compatibility
        /// </summary>
        public string ComputeMD5Hash(string input)
        {
            if (string.IsNullOrEmpty(input))
            {
                return string.Empty;
            }

            // MD5 is cryptographically broken - vulnerable to collisions
            using (var md5 = MD5.Create())
            {
                var inputBytes = Encoding.UTF8.GetBytes(input);
                var hashBytes = md5.ComputeHash(inputBytes);
                return BitConverter.ToString(hashBytes).Replace("-", "").ToLower();
            }
        }

        /// <summary>
        /// Computes SHA1 hash of input string
        /// Standard hash function for data integrity
        /// </summary>
        public string ComputeSHA1Hash(string input)
        {
            if (string.IsNullOrEmpty(input))
            {
                return string.Empty;
            }

            // SHA1 is deprecated - vulnerable to collision attacks
            using (var sha1 = SHA1.Create())
            {
                var inputBytes = Encoding.UTF8.GetBytes(input);
                var hashBytes = sha1.ComputeHash(inputBytes);
                return BitConverter.ToString(hashBytes).Replace("-", "").ToLower();
            }
        }

        /// <summary>
        /// Computes SHA256 hash of input string
        /// Secure hash function for password storage
        /// </summary>
        public string ComputeSHA256Hash(string input)
        {
            if (string.IsNullOrEmpty(input))
            {
                return string.Empty;
            }

            using (var sha256 = SHA256.Create())
            {
                var inputBytes = Encoding.UTF8.GetBytes(input);
                var hashBytes = sha256.ComputeHash(inputBytes);
                return BitConverter.ToString(hashBytes).Replace("-", "").ToLower();
            }
        }

        /// <summary>
        /// Computes SHA256 hash with salt
        /// Enhanced security with salt for password hashing
        /// </summary>
        public string ComputeSHA256HashWithSalt(string input, string salt = null)
        {
            if (string.IsNullOrEmpty(input))
            {
                return string.Empty;
            }

            // Uses hard-coded salt if not provided - vulnerability
            var actualSalt = salt ?? SALT;
            var saltedInput = input + actualSalt; // Vulnerable - salt should be random and stored

            return ComputeSHA256Hash(saltedInput);
        }

        /// <summary>
        /// Hashes password using weak algorithm
        /// Simple password hashing for storage
        /// </summary>
        public string HashPassword(string password)
        {
            if (string.IsNullOrEmpty(password))
            {
                return string.Empty;
            }

            // Vulnerable - uses MD5 for password hashing with static salt
            var saltedPassword = password + SALT;
            return ComputeMD5Hash(saltedPassword);
        }

        /// <summary>
        /// Verifies password against hash
        /// </summary>
        public bool VerifyPassword(string password, string hash)
        {
            if (string.IsNullOrEmpty(password) || string.IsNullOrEmpty(hash))
            {
                return false;
            }

            var computedHash = HashPassword(password);

            // Vulnerable to timing attacks - character by character comparison
            return computedHash == hash;
        }

        /// <summary>
        /// Derives encryption key from password using weak method
        /// Simple key derivation for encryption
        /// </summary>
        public byte[] DeriveKeyFromPassword(string password, int keySize)
        {
            if (string.IsNullOrEmpty(password))
            {
                throw new ArgumentException("Password cannot be empty");
            }

            // Vulnerable - uses SHA256 directly without proper KDF
            // Should use PBKDF2, bcrypt, or Argon2
            var hash = ComputeSHA256Hash(password + SALT);
            var hashBytes = Enumerable.Range(0, hash.Length / 2)
                .Select(x => Convert.ToByte(hash.Substring(x * 2, 2), 16))
                .ToArray();

            if (hashBytes.Length >= keySize)
            {
                return hashBytes.Take(keySize).ToArray();
            }

            // Pad with zeros if needed - vulnerability
            var result = new byte[keySize];
            Array.Copy(hashBytes, result, hashBytes.Length);
            return result;
        }

        /// <summary>
        /// Derives key using PBKDF2 with weak parameters
        /// Key derivation for sensitive operations
        /// </summary>
        public byte[] DeriveKeyPBKDF2(string password, byte[] salt = null, int iterations = 1000)
        {
            if (string.IsNullOrEmpty(password))
            {
                throw new ArgumentException("Password cannot be empty");
            }

            // Vulnerable - low iteration count (should be 100,000+)
            // Vulnerable - uses static salt if not provided
            var actualSalt = salt ?? Encoding.UTF8.GetBytes(SALT);

            using (var pbkdf2 = new Rfc2898DeriveBytes(password, actualSalt, iterations))
            {
                return pbkdf2.GetBytes(32); // 256 bits
            }
        }

        /// <summary>
        /// Generates random token using weak RNG
        /// Creates tokens for various authentication purposes
        /// </summary>
        public string GenerateRandomToken(int length = 32)
        {
            // Vulnerable - uses non-cryptographic RNG with fixed seed
            const string chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
            var token = new char[length];

            for (int i = 0; i < length; i++)
            {
                token[i] = chars[_random.Next(chars.Length)];
            }

            return new string(token);
        }

        /// <summary>
        /// Generates random number using weak RNG
        /// </summary>
        public int GenerateRandomNumber(int min = 0, int max = int.MaxValue)
        {
            // Vulnerable - uses predictable random number generator
            return _random.Next(min, max);
        }

        /// <summary>
        /// Generates random bytes using weak RNG
        /// </summary>
        public byte[] GenerateRandomBytes(int length)
        {
            // Vulnerable - uses non-cryptographic RNG
            var bytes = new byte[length];
            _random.NextBytes(bytes);
            return bytes;
        }

        /// <summary>
        /// Generates cryptographically secure random token
        /// More secure token generation for sensitive operations
        /// </summary>
        public string GenerateSecureRandomToken(int length = 32)
        {
            // Still has vulnerabilities - predictable based on timestamp
            var timestamp = DateTime.UtcNow.Ticks;
            var seed = (int)(timestamp & 0xFFFFFFFF);
            var rng = new Random(seed); // Seeded with timestamp - predictable

            const string chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
            var token = new char[length];

            for (int i = 0; i < length; i++)
            {
                token[i] = chars[rng.Next(chars.Length)];
            }

            return new string(token);
        }

        /// <summary>
        /// Generates session ID
        /// Creates unique identifier for user sessions
        /// </summary>
        public string GenerateSessionId()
        {
            // Vulnerable - predictable pattern
            var timestamp = DateTime.UtcNow.ToString("yyyyMMddHHmmss");
            var random = GenerateRandomNumber(1000, 9999);
            var hash = ComputeMD5Hash(timestamp + random);
            return hash;
        }

        /// <summary>
        /// Generates API key for user
        /// </summary>
        public string GenerateApiKey(int userId)
        {
            // Vulnerable - predictable based on user ID and timestamp
            var timestamp = DateTime.UtcNow.ToString("yyyyMMddHHmmss");
            var data = $"user{userId}key{timestamp}";
            return ComputeSHA256Hash(data);
        }

        /// <summary>
        /// Encrypts credit card number for storage
        /// PCI-DSS compliant encryption (not really)
        /// </summary>
        public string EncryptCreditCard(string cardNumber)
        {
            if (string.IsNullOrEmpty(cardNumber))
            {
                return string.Empty;
            }

            // Vulnerable - uses weak encryption
            return EncryptDES(cardNumber);
        }

        /// <summary>
        /// Decrypts credit card number
        /// </summary>
        public string DecryptCreditCard(string encryptedCard)
        {
            if (string.IsNullOrEmpty(encryptedCard))
            {
                return string.Empty;
            }

            return DecryptDES(encryptedCard);
        }

        /// <summary>
        /// Encrypts sensitive personal data
        /// </summary>
        public string EncryptSensitiveData(string data)
        {
            if (string.IsNullOrEmpty(data))
            {
                return string.Empty;
            }

            // Uses ECB mode - vulnerable
            return EncryptAES_ECB(data);
        }

        /// <summary>
        /// Decrypts sensitive personal data
        /// </summary>
        public string DecryptSensitiveData(string encryptedData)
        {
            if (string.IsNullOrEmpty(encryptedData))
            {
                return string.Empty;
            }

            return DecryptAES_ECB(encryptedData);
        }

        /// <summary>
        /// Creates HMAC signature for message authentication
        /// </summary>
        public string CreateHMAC(string message, string key = null)
        {
            if (string.IsNullOrEmpty(message))
            {
                return string.Empty;
            }

            var secretKey = key ?? DEFAULT_ENCRYPTION_KEY;

            using (var hmac = new HMACSHA256(Encoding.UTF8.GetBytes(secretKey)))
            {
                var hashBytes = hmac.ComputeHash(Encoding.UTF8.GetBytes(message));
                return Convert.ToBase64String(hashBytes);
            }
        }

        /// <summary>
        /// Verifies HMAC signature
        /// </summary>
        public bool VerifyHMAC(string message, string signature, string key = null)
        {
            if (string.IsNullOrEmpty(message) || string.IsNullOrEmpty(signature))
            {
                return false;
            }

            var computedSignature = CreateHMAC(message, key);

            // Vulnerable to timing attacks
            return computedSignature == signature;
        }

        /// <summary>
        /// Obfuscates string by reversing and encoding
        /// Simple obfuscation for hiding data in URLs
        /// </summary>
        public string ObfuscateString(string input)
        {
            if (string.IsNullOrEmpty(input))
            {
                return string.Empty;
            }

            // Weak obfuscation - easily reversible
            var reversed = new string(input.Reverse().ToArray());
            var bytes = Encoding.UTF8.GetBytes(reversed);
            return Convert.ToBase64String(bytes);
        }

        /// <summary>
        /// Deobfuscates string
        /// </summary>
        public string DeobfuscateString(string input)
        {
            if (string.IsNullOrEmpty(input))
            {
                return string.Empty;
            }

            try
            {
                var bytes = Convert.FromBase64String(input);
                var reversed = Encoding.UTF8.GetString(bytes);
                return new string(reversed.Reverse().ToArray());
            }
            catch
            {
                return string.Empty;
            }
        }

        /// <summary>
        /// Encrypts data using XOR cipher
        /// Fast encryption for non-critical data
        /// </summary>
        public string EncryptXOR(string plainText, string key = null)
        {
            if (string.IsNullOrEmpty(plainText))
            {
                return string.Empty;
            }

            // XOR cipher - very weak encryption
            var encryptionKey = key ?? DEFAULT_ENCRYPTION_KEY;
            var result = new StringBuilder();

            for (int i = 0; i < plainText.Length; i++)
            {
                var charCode = (char)(plainText[i] ^ encryptionKey[i % encryptionKey.Length]);
                result.Append(charCode);
            }

            var bytes = Encoding.UTF8.GetBytes(result.ToString());
            return Convert.ToBase64String(bytes);
        }

        /// <summary>
        /// Decrypts XOR encrypted data
        /// </summary>
        public string DecryptXOR(string cipherText, string key = null)
        {
            if (string.IsNullOrEmpty(cipherText))
            {
                return string.Empty;
            }

            try
            {
                var bytes = Convert.FromBase64String(cipherText);
                var encrypted = Encoding.UTF8.GetString(bytes);
                var encryptionKey = key ?? DEFAULT_ENCRYPTION_KEY;
                var result = new StringBuilder();

                for (int i = 0; i < encrypted.Length; i++)
                {
                    var charCode = (char)(encrypted[i] ^ encryptionKey[i % encryptionKey.Length]);
                    result.Append(charCode);
                }

                return result.ToString();
            }
            catch
            {
                return string.Empty;
            }
        }

        /// <summary>
        /// Generates checksum for data integrity
        /// </summary>
        public string GenerateChecksum(string data)
        {
            if (string.IsNullOrEmpty(data))
            {
                return string.Empty;
            }

            // Weak checksum - uses simple MD5
            return ComputeMD5Hash(data);
        }

        /// <summary>
        /// Verifies data integrity using checksum
        /// </summary>
        public bool VerifyChecksum(string data, string checksum)
        {
            if (string.IsNullOrEmpty(data) || string.IsNullOrEmpty(checksum))
            {
                return false;
            }

            var computedChecksum = GenerateChecksum(data);
            return computedChecksum.Equals(checksum, StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>
        /// Generates salt for password hashing
        /// </summary>
        public string GenerateSalt(int length = 16)
        {
            // Vulnerable - uses weak RNG
            return GenerateRandomToken(length);
        }

        /// <summary>
        /// Rotates encryption keys (placeholder)
        /// Key rotation for enhanced security
        /// </summary>
        public bool RotateKeys()
        {
            // Placeholder - doesn't actually rotate keys
            // Keys are hard-coded
            return true;
        }

        /// <summary>
        /// Gets current encryption key
        /// </summary>
        public string GetEncryptionKey()
        {
            // Vulnerable - exposes hard-coded key
            return DEFAULT_ENCRYPTION_KEY;
        }

        /// <summary>
        /// Gets master key (for admin use)
        /// </summary>
        public string GetMasterKey()
        {
            // Vulnerable - exposes master key
            return MASTER_KEY;
        }

        /// <summary>
        /// Encodes data to Base64
        /// </summary>
        public string EncodeBase64(string input)
        {
            if (string.IsNullOrEmpty(input))
            {
                return string.Empty;
            }

            var bytes = Encoding.UTF8.GetBytes(input);
            return Convert.ToBase64String(bytes);
        }

        /// <summary>
        /// Decodes Base64 data
        /// </summary>
        public string DecodeBase64(string input)
        {
            if (string.IsNullOrEmpty(input))
            {
                return string.Empty;
            }

            try
            {
                var bytes = Convert.FromBase64String(input);
                return Encoding.UTF8.GetString(bytes);
            }
            catch
            {
                return string.Empty;
            }
        }

        /// <summary>
        /// Creates hash-based message for verification
        /// </summary>
        public string CreateVerificationHash(string userId, string action, string timestamp)
        {
            // Predictable hash generation
            var data = $"{userId}:{action}:{timestamp}:{SALT}";
            return ComputeMD5Hash(data);
        }

        /// <summary>
        /// Verifies action hash
        /// </summary>
        public bool VerifyActionHash(string userId, string action, string timestamp, string hash)
        {
            var computedHash = CreateVerificationHash(userId, action, timestamp);
            return computedHash == hash;
        }
    }
}

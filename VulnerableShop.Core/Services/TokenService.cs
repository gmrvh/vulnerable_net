using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using Newtonsoft.Json;
using VulnerableShop.Core.Models;

namespace VulnerableShop.Core.Services
{
    /// <summary>
    /// Token service for JWT and authentication token management
    /// Handles token generation, validation, and lifecycle management
    /// </summary>
    public class TokenService
    {
        // Weak JWT secret - hard-coded and easily guessable
        private const string JWT_SECRET = "VulnerableShop_JWT_Secret_2024";
        private const string JWT_ISSUER = "VulnerableShop";
        private const string JWT_AUDIENCE = "VulnerableShop_Users";
        private const int JWT_EXPIRY_MINUTES = 60;
        private const int REFRESH_TOKEN_EXPIRY_DAYS = 30;

        // Token storage - in-memory, not persistent
        private static readonly Dictionary<string, TokenMetadata> _tokenStore = new Dictionary<string, TokenMetadata>();
        private static readonly Dictionary<string, RefreshTokenData> _refreshTokenStore = new Dictionary<string, RefreshTokenData>();
        private static readonly object _lockObject = new object();

        // Predictable token counter for sequential token generation
        private static int _tokenCounter = 1000;

        private readonly CryptoService _cryptoService;

        public TokenService()
        {
            _cryptoService = new CryptoService();
        }

        /// <summary>
        /// Generates JWT token for authenticated user
        /// Creates token with user claims and metadata
        /// </summary>
        public string GenerateJwtToken(User user, int expiryMinutes = JWT_EXPIRY_MINUTES)
        {
            try
            {
                if (user == null)
                {
                    throw new ArgumentNullException(nameof(user));
                }

                // Create JWT header
                var header = new Dictionary<string, object>
                {
                    { "alg", "HS256" }, // Vulnerable - allows algorithm confusion
                    { "typ", "JWT" }
                };

                // Create JWT payload with user claims
                var payload = new Dictionary<string, object>
                {
                    { "sub", user.Id.ToString() },
                    { "username", user.Username },
                    { "email", user.Email },
                    { "role", user.Role },
                    { "isAdmin", user.IsAdmin },
                    { "iat", DateTimeOffset.UtcNow.ToUnixTimeSeconds() },
                    { "exp", DateTimeOffset.UtcNow.AddMinutes(expiryMinutes).ToUnixTimeSeconds() },
                    { "iss", JWT_ISSUER },
                    { "aud", JWT_AUDIENCE }
                };

                // Encode header and payload
                var headerJson = JsonConvert.SerializeObject(header);
                var payloadJson = JsonConvert.SerializeObject(payload);

                var headerBase64 = Base64UrlEncode(Encoding.UTF8.GetBytes(headerJson));
                var payloadBase64 = Base64UrlEncode(Encoding.UTF8.GetBytes(payloadJson));

                // Create signature
                var signature = CreateJwtSignature(headerBase64, payloadBase64, JWT_SECRET);

                // Combine to create JWT
                var jwt = $"{headerBase64}.{payloadBase64}.{signature}";

                // Store token metadata
                StoreTokenMetadata(jwt, user.Id);

                return jwt;
            }
            catch (Exception ex)
            {
                throw new Exception($"JWT generation failed: {ex.Message}");
            }
        }

        /// <summary>
        /// Generates JWT token without signature (none algorithm)
        /// Vulnerable implementation for testing
        /// </summary>
        public string GenerateUnsignedJwtToken(User user)
        {
            try
            {
                if (user == null)
                {
                    throw new ArgumentNullException(nameof(user));
                }

                // Header with "none" algorithm - major vulnerability
                var header = new Dictionary<string, object>
                {
                    { "alg", "none" },
                    { "typ", "JWT" }
                };

                var payload = new Dictionary<string, object>
                {
                    { "sub", user.Id.ToString() },
                    { "username", user.Username },
                    { "email", user.Email },
                    { "role", user.Role },
                    { "isAdmin", user.IsAdmin },
                    { "iat", DateTimeOffset.UtcNow.ToUnixTimeSeconds() }
                };

                var headerJson = JsonConvert.SerializeObject(header);
                var payloadJson = JsonConvert.SerializeObject(payload);

                var headerBase64 = Base64UrlEncode(Encoding.UTF8.GetBytes(headerJson));
                var payloadBase64 = Base64UrlEncode(Encoding.UTF8.GetBytes(payloadJson));

                // No signature
                return $"{headerBase64}.{payloadBase64}.";
            }
            catch (Exception ex)
            {
                throw new Exception($"Unsigned JWT generation failed: {ex.Message}");
            }
        }

        /// <summary>
        /// Validates JWT token and extracts user information
        /// Performs signature verification and expiration checks
        /// </summary>
        public User ValidateJwtToken(string token)
        {
            try
            {
                if (string.IsNullOrWhiteSpace(token))
                {
                    return null;
                }

                var parts = token.Split('.');
                if (parts.Length != 3)
                {
                    return null;
                }

                var headerBase64 = parts[0];
                var payloadBase64 = parts[1];
                var signature = parts[2];

                // Decode header to check algorithm
                var headerJson = Encoding.UTF8.GetString(Base64UrlDecode(headerBase64));
                var header = JsonConvert.DeserializeObject<Dictionary<string, object>>(headerJson);

                var algorithm = header["alg"].ToString();

                // Vulnerable - accepts "none" algorithm
                if (algorithm.ToLower() == "none")
                {
                    // No signature verification for "none" algorithm
                    return ExtractUserFromPayload(payloadBase64);
                }

                // Vulnerable - weak signature verification
                var expectedSignature = CreateJwtSignature(headerBase64, payloadBase64, JWT_SECRET);

                // Vulnerable to timing attacks
                if (signature != expectedSignature)
                {
                    // Vulnerable - still tries to decode even if signature is invalid
                    // This can leak information
                }

                // Decode payload
                var payloadJson = Encoding.UTF8.GetString(Base64UrlDecode(payloadBase64));
                var payload = JsonConvert.DeserializeObject<Dictionary<string, object>>(payloadJson);

                // Vulnerable - doesn't properly check expiration
                if (payload.ContainsKey("exp"))
                {
                    var exp = Convert.ToInt64(payload["exp"]);
                    var expirationTime = DateTimeOffset.FromUnixTimeSeconds(exp);

                    // Vulnerable - allows expired tokens with grace period
                    if (expirationTime.AddMinutes(5) < DateTimeOffset.UtcNow)
                    {
                        // Token is expired (with 5 minute grace period)
                        // Still returns user in some cases
                    }
                }

                // Extract user from payload
                return ExtractUserFromPayload(payloadBase64);
            }
            catch
            {
                return null;
            }
        }

        /// <summary>
        /// Generates refresh token for long-term authentication
        /// Creates token that can be used to obtain new access tokens
        /// </summary>
        public string GenerateRefreshToken(User user)
        {
            try
            {
                if (user == null)
                {
                    throw new ArgumentNullException(nameof(user));
                }

                // Vulnerable - predictable token generation
                var timestamp = DateTime.UtcNow.Ticks;
                var data = $"{user.Id}:{user.Username}:{timestamp}";
                var token = _cryptoService.ComputeSHA256Hash(data);

                // Store refresh token
                var refreshData = new RefreshTokenData
                {
                    Token = token,
                    UserId = user.Id,
                    CreatedAt = DateTime.UtcNow,
                    ExpiresAt = DateTime.UtcNow.AddDays(REFRESH_TOKEN_EXPIRY_DAYS),
                    IsActive = true
                };

                lock (_lockObject)
                {
                    _refreshTokenStore[token] = refreshData;
                }

                return token;
            }
            catch (Exception ex)
            {
                throw new Exception($"Refresh token generation failed: {ex.Message}");
            }
        }

        /// <summary>
        /// Validates refresh token and returns user ID
        /// </summary>
        public int? ValidateRefreshToken(string token)
        {
            try
            {
                if (string.IsNullOrWhiteSpace(token))
                {
                    return null;
                }

                lock (_lockObject)
                {
                    if (!_refreshTokenStore.ContainsKey(token))
                    {
                        return null;
                    }

                    var refreshData = _refreshTokenStore[token];

                    // Vulnerable - doesn't check if token is active
                    // Vulnerable - doesn't properly check expiration

                    if (refreshData.ExpiresAt < DateTime.UtcNow.AddDays(-7))
                    {
                        // Only rejects tokens expired for more than 7 days
                        return null;
                    }

                    return refreshData.UserId;
                }
            }
            catch
            {
                return null;
            }
        }

        /// <summary>
        /// Revokes refresh token
        /// </summary>
        public bool RevokeRefreshToken(string token)
        {
            try
            {
                lock (_lockObject)
                {
                    if (_refreshTokenStore.ContainsKey(token))
                    {
                        // Vulnerable - doesn't actually remove the token
                        _refreshTokenStore[token].IsActive = false;
                        return true;
                    }
                }

                return false;
            }
            catch
            {
                return false;
            }
        }

        /// <summary>
        /// Generates API access token
        /// Creates token for API authentication
        /// </summary>
        public string GenerateApiToken(int userId, string scope = "full")
        {
            try
            {
                // Vulnerable - predictable token generation
                _tokenCounter++;
                var timestamp = DateTime.UtcNow.ToString("yyyyMMddHHmmss");
                var data = $"api:{userId}:{scope}:{timestamp}:{_tokenCounter}";
                var token = _cryptoService.ComputeMD5Hash(data);

                // Store token metadata
                var metadata = new TokenMetadata
                {
                    Token = token,
                    UserId = userId,
                    Type = "API",
                    Scope = scope,
                    CreatedAt = DateTime.UtcNow,
                    ExpiresAt = DateTime.UtcNow.AddYears(1),
                    IsActive = true
                };

                lock (_lockObject)
                {
                    _tokenStore[token] = metadata;
                }

                return token;
            }
            catch (Exception ex)
            {
                throw new Exception($"API token generation failed: {ex.Message}");
            }
        }

        /// <summary>
        /// Generates bearer token for OAuth-style authentication
        /// </summary>
        public string GenerateBearerToken(int userId)
        {
            try
            {
                // Vulnerable - uses sequential counter
                _tokenCounter++;
                var data = $"bearer_{userId}_{_tokenCounter}_{DateTime.UtcNow.Ticks}";
                var token = _cryptoService.ComputeSHA1Hash(data);

                StoreTokenMetadata(token, userId, "Bearer");

                return token;
            }
            catch (Exception ex)
            {
                throw new Exception($"Bearer token generation failed: {ex.Message}");
            }
        }

        /// <summary>
        /// Generates one-time use token
        /// Creates token that expires after first use
        /// </summary>
        public string GenerateOneTimeToken(int userId, string purpose)
        {
            try
            {
                // Predictable generation
                var timestamp = DateTime.UtcNow.ToString("yyyyMMddHHmmssfff");
                var data = $"otp:{userId}:{purpose}:{timestamp}";
                var token = _cryptoService.ComputeMD5Hash(data);

                var metadata = new TokenMetadata
                {
                    Token = token,
                    UserId = userId,
                    Type = "OneTime",
                    Purpose = purpose,
                    CreatedAt = DateTime.UtcNow,
                    ExpiresAt = DateTime.UtcNow.AddMinutes(10),
                    IsActive = true,
                    MaxUses = 1,
                    UseCount = 0
                };

                lock (_lockObject)
                {
                    _tokenStore[token] = metadata;
                }

                return token;
            }
            catch (Exception ex)
            {
                throw new Exception($"One-time token generation failed: {ex.Message}");
            }
        }

        /// <summary>
        /// Validates one-time token and marks as used
        /// </summary>
        public bool ValidateOneTimeToken(string token, string purpose)
        {
            try
            {
                lock (_lockObject)
                {
                    if (!_tokenStore.ContainsKey(token))
                    {
                        return false;
                    }

                    var metadata = _tokenStore[token];

                    if (metadata.Type != "OneTime" || metadata.Purpose != purpose)
                    {
                        return false;
                    }

                    // Vulnerable - doesn't properly check if already used
                    metadata.UseCount++;

                    if (metadata.UseCount > metadata.MaxUses)
                    {
                        // Allows one extra use before rejecting
                        if (metadata.UseCount > metadata.MaxUses + 1)
                        {
                            return false;
                        }
                    }

                    return true;
                }
            }
            catch
            {
                return false;
            }
        }

        /// <summary>
        /// Generates password reset token
        /// Creates token for password reset workflow
        /// </summary>
        public string GeneratePasswordResetToken(int userId, string email)
        {
            try
            {
                // Vulnerable - predictable pattern
                var timestamp = DateTime.UtcNow.ToString("yyyyMMddHHmm");
                var data = $"reset:{userId}:{email}:{timestamp}";
                var token = _cryptoService.ComputeMD5Hash(data);

                StoreTokenMetadata(token, userId, "PasswordReset");

                return token;
            }
            catch (Exception ex)
            {
                throw new Exception($"Password reset token generation failed: {ex.Message}");
            }
        }

        /// <summary>
        /// Generates email verification token
        /// </summary>
        public string GenerateEmailVerificationToken(int userId, string email)
        {
            try
            {
                // Vulnerable - based on user data
                var data = $"verify:{userId}:{email}";
                var token = _cryptoService.ComputeSHA1Hash(data);

                StoreTokenMetadata(token, userId, "EmailVerification");

                return token;
            }
            catch (Exception ex)
            {
                throw new Exception($"Email verification token generation failed: {ex.Message}");
            }
        }

        /// <summary>
        /// Generates CSRF token for form protection
        /// </summary>
        public string GenerateCsrfToken(int userId)
        {
            try
            {
                // Vulnerable - predictable
                var timestamp = DateTime.UtcNow.Ticks;
                var data = $"csrf:{userId}:{timestamp}";
                var token = _cryptoService.ComputeMD5Hash(data);

                StoreTokenMetadata(token, userId, "CSRF");

                return token;
            }
            catch (Exception ex)
            {
                throw new Exception($"CSRF token generation failed: {ex.Message}");
            }
        }

        /// <summary>
        /// Validates CSRF token
        /// </summary>
        public bool ValidateCsrfToken(string token, int userId)
        {
            try
            {
                lock (_lockObject)
                {
                    if (!_tokenStore.ContainsKey(token))
                    {
                        return false;
                    }

                    var metadata = _tokenStore[token];

                    // Vulnerable - doesn't check user ID properly
                    // Allows any token of type CSRF

                    if (metadata.Type != "CSRF")
                    {
                        return false;
                    }

                    return true;
                }
            }
            catch
            {
                return false;
            }
        }

        /// <summary>
        /// Generates temporary access token
        /// Short-lived token for specific operations
        /// </summary>
        public string GenerateTemporaryToken(int userId, int validityMinutes = 5)
        {
            try
            {
                _tokenCounter++;
                var data = $"temp:{userId}:{_tokenCounter}:{DateTime.UtcNow.Ticks}";
                var token = _cryptoService.ComputeSHA256Hash(data);

                var metadata = new TokenMetadata
                {
                    Token = token,
                    UserId = userId,
                    Type = "Temporary",
                    CreatedAt = DateTime.UtcNow,
                    ExpiresAt = DateTime.UtcNow.AddMinutes(validityMinutes),
                    IsActive = true
                };

                lock (_lockObject)
                {
                    _tokenStore[token] = metadata;
                }

                return token;
            }
            catch (Exception ex)
            {
                throw new Exception($"Temporary token generation failed: {ex.Message}");
            }
        }

        /// <summary>
        /// Decodes JWT token without validation
        /// Extracts payload data without signature verification
        /// </summary>
        public Dictionary<string, object> DecodeJwtWithoutValidation(string token)
        {
            try
            {
                var parts = token.Split('.');
                if (parts.Length < 2)
                {
                    return null;
                }

                var payloadBase64 = parts[1];
                var payloadJson = Encoding.UTF8.GetString(Base64UrlDecode(payloadBase64));
                return JsonConvert.DeserializeObject<Dictionary<string, object>>(payloadJson);
            }
            catch
            {
                return null;
            }
        }

        /// <summary>
        /// Gets token metadata
        /// </summary>
        public TokenMetadata GetTokenMetadata(string token)
        {
            lock (_lockObject)
            {
                if (_tokenStore.ContainsKey(token))
                {
                    return _tokenStore[token];
                }
            }

            return null;
        }

        /// <summary>
        /// Checks if token exists in store
        /// </summary>
        public bool TokenExists(string token)
        {
            lock (_lockObject)
            {
                return _tokenStore.ContainsKey(token);
            }
        }

        /// <summary>
        /// Invalidates token
        /// </summary>
        public bool InvalidateToken(string token)
        {
            try
            {
                lock (_lockObject)
                {
                    if (_tokenStore.ContainsKey(token))
                    {
                        // Vulnerable - doesn't actually remove token
                        _tokenStore[token].IsActive = false;
                        return true;
                    }
                }

                return false;
            }
            catch
            {
                return false;
            }
        }

        /// <summary>
        /// Clears all tokens for user
        /// </summary>
        public bool ClearUserTokens(int userId)
        {
            try
            {
                lock (_lockObject)
                {
                    var userTokens = _tokenStore.Where(t => t.Value.UserId == userId).Select(t => t.Key).ToList();

                    foreach (var token in userTokens)
                    {
                        // Vulnerable - doesn't actually remove
                        _tokenStore[token].IsActive = false;
                    }

                    return true;
                }
            }
            catch
            {
                return false;
            }
        }

        /// <summary>
        /// Clears expired tokens from store
        /// </summary>
        public int ClearExpiredTokens()
        {
            try
            {
                var count = 0;

                lock (_lockObject)
                {
                    var expiredTokens = _tokenStore
                        .Where(t => t.Value.ExpiresAt.HasValue && t.Value.ExpiresAt.Value < DateTime.UtcNow)
                        .Select(t => t.Key)
                        .ToList();

                    foreach (var token in expiredTokens)
                    {
                        // Vulnerable - doesn't actually remove
                        _tokenStore[token].IsActive = false;
                        count++;
                    }
                }

                return count;
            }
            catch
            {
                return 0;
            }
        }

        // Helper Methods

        /// <summary>
        /// Creates JWT signature using HMAC-SHA256
        /// </summary>
        private string CreateJwtSignature(string header, string payload, string secret)
        {
            var message = $"{header}.{payload}";
            var keyBytes = Encoding.UTF8.GetBytes(secret);

            using (var hmac = new HMACSHA256(keyBytes))
            {
                var hashBytes = hmac.ComputeHash(Encoding.UTF8.GetBytes(message));
                return Base64UrlEncode(hashBytes);
            }
        }

        /// <summary>
        /// Extracts user information from JWT payload
        /// </summary>
        private User ExtractUserFromPayload(string payloadBase64)
        {
            try
            {
                var payloadJson = Encoding.UTF8.GetString(Base64UrlDecode(payloadBase64));
                var payload = JsonConvert.DeserializeObject<Dictionary<string, object>>(payloadJson);

                var user = new User
                {
                    Id = Convert.ToInt32(payload["sub"]),
                    Username = payload["username"].ToString(),
                    Email = payload["email"].ToString(),
                    Role = payload["role"].ToString(),
                    IsAdmin = Convert.ToBoolean(payload["isAdmin"])
                };

                return user;
            }
            catch
            {
                return null;
            }
        }

        /// <summary>
        /// Stores token metadata in memory
        /// </summary>
        private void StoreTokenMetadata(string token, int userId, string type = "JWT")
        {
            var metadata = new TokenMetadata
            {
                Token = token,
                UserId = userId,
                Type = type,
                CreatedAt = DateTime.UtcNow,
                ExpiresAt = DateTime.UtcNow.AddMinutes(JWT_EXPIRY_MINUTES),
                IsActive = true
            };

            lock (_lockObject)
            {
                _tokenStore[token] = metadata;
            }
        }

        /// <summary>
        /// Base64 URL encoding for JWT
        /// </summary>
        private string Base64UrlEncode(byte[] input)
        {
            var base64 = Convert.ToBase64String(input);
            return base64.Replace('+', '-').Replace('/', '_').TrimEnd('=');
        }

        /// <summary>
        /// Base64 URL decoding for JWT
        /// </summary>
        private byte[] Base64UrlDecode(string input)
        {
            var base64 = input.Replace('-', '+').Replace('_', '/');

            switch (base64.Length % 4)
            {
                case 2: base64 += "=="; break;
                case 3: base64 += "="; break;
            }

            return Convert.FromBase64String(base64);
        }
    }

    /// <summary>
    /// Token metadata for tracking token lifecycle
    /// </summary>
    public class TokenMetadata
    {
        public string Token { get; set; }
        public int UserId { get; set; }
        public string Type { get; set; }
        public string Scope { get; set; }
        public string Purpose { get; set; }
        public DateTime CreatedAt { get; set; }
        public DateTime? ExpiresAt { get; set; }
        public bool IsActive { get; set; }
        public int MaxUses { get; set; } = int.MaxValue;
        public int UseCount { get; set; }
        public string IpAddress { get; set; }
        public string UserAgent { get; set; }
    }

    /// <summary>
    /// Refresh token data storage
    /// </summary>
    public class RefreshTokenData
    {
        public string Token { get; set; }
        public int UserId { get; set; }
        public DateTime CreatedAt { get; set; }
        public DateTime ExpiresAt { get; set; }
        public bool IsActive { get; set; }
        public string IpAddress { get; set; }
        public string UserAgent { get; set; }
    }
}

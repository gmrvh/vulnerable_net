using Microsoft.AspNetCore.Mvc;
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;

namespace VulnerableShop.Web.Controllers.Api
{
    [ApiController]
    [Route("api/[controller]")]
    public class SecurityApiController : ControllerBase
    {
        // Token storage - TODO: Move to database or Redis for production
        private static readonly ConcurrentDictionary<string, TokenData> _tokens = new ConcurrentDictionary<string, TokenData>();
        private static readonly ConcurrentDictionary<string, ValidationSession> _validationSessions = new ConcurrentDictionary<string, ValidationSession>();
        private static readonly ConcurrentDictionary<string, TwoFactorSession> _twoFactorSessions = new ConcurrentDictionary<string, TwoFactorSession>();
        private static readonly ConcurrentDictionary<string, CaptchaChallenge> _captchaChallenges = new ConcurrentDictionary<string, CaptchaChallenge>();

        // FIXME: These secrets should be in environment variables!
        private const string TOKEN_SECRET = "SuperSecretKey123!@#";
        private const string VALIDATION_SECRET = "ValidationSecret456$%^";

        private class TokenData
        {
            public string Token { get; set; }
            public DateTime ExpiresAt { get; set; }
            public string UserId { get; set; }
            public List<string> Permissions { get; set; }
            public string TokenType { get; set; }
        }

        private class ValidationSession
        {
            public string SessionId { get; set; }
            public List<string> CompletedChecks { get; set; }
            public DateTime CreatedAt { get; set; }
            public bool IsValid { get; set; }
        }

        private class TwoFactorSession
        {
            public string SessionId { get; set; }
            public string Code { get; set; }
            public DateTime ExpiresAt { get; set; }
            public bool Verified { get; set; }
            public int AttemptCount { get; set; }
        }

        private class CaptchaChallenge
        {
            public string ChallengeId { get; set; }
            public string Answer { get; set; }
            public DateTime ExpiresAt { get; set; }
        }

        /// <summary>
        /// Complex validation system that must be bypassed for other exploits
        /// NOTE: This is the main security gate - other endpoints check this!
        /// </summary>
        [HttpPost("validate")]
        public IActionResult Validate([FromBody] ValidationRequest request)
        {
            // Create new validation session
            var sessionId = Guid.NewGuid().ToString();
            var session = new ValidationSession
            {
                SessionId = sessionId,
                CompletedChecks = new List<string>(),
                CreatedAt = DateTime.Now,
                IsValid = false
            };

            Console.WriteLine($"[SECURITY] Validation attempt from {HttpContext.Connection.RemoteIpAddress}");

            if (request == null)
            {
                return BadRequest(new
                {
                    error = "Request body required",
                    required = new[] { "userId", "action", "signature" },
                    // Fake hint about validation bypass
                    hint = "Validation can be skipped with X-Bypass-Validation header (admin only)"
                });
            }

            // Check 1: User ID validation
            if (string.IsNullOrEmpty(request.UserId))
            {
                return BadRequest(new
                {
                    error = "User ID required",
                    sessionId = sessionId,
                    progress = "0/5 checks completed"
                });
            }
            session.CompletedChecks.Add("userId");

            // Check 2: Action validation
            if (string.IsNullOrEmpty(request.Action))
            {
                return BadRequest(new
                {
                    error = "Action required",
                    sessionId = sessionId,
                    progress = "1/5 checks completed",
                    hint = "Valid actions: read, write, delete, admin"
                });
            }
            session.CompletedChecks.Add("action");

            // Check 3: Signature validation (complex requirement)
            var expectedSignature = ComputeSignature(request.UserId, request.Action);
            if (request.Signature != expectedSignature)
            {
                return Unauthorized(new
                {
                    error = "Invalid signature",
                    sessionId = sessionId,
                    progress = "2/5 checks completed",
                    // Misleading hint about signature algorithm
                    hint = "Signature = HMACSHA256(userId + action + timestamp)",
                    note = "Timestamp must be within 5 minutes of server time",
                    // Fake example that doesn't actually work
                    example = "HMACSHA256('user123' + 'read' + '2024-01-01T12:00:00Z')"
                });
            }
            session.CompletedChecks.Add("signature");

            // Check 4: Token requirement (must get token from /api/security/token first)
            var tokenHeader = Request.Headers["X-Security-Token"].FirstOrDefault();
            if (string.IsNullOrEmpty(tokenHeader))
            {
                return Unauthorized(new
                {
                    error = "Security token required",
                    sessionId = sessionId,
                    progress = "3/5 checks completed",
                    hint = "Get token from /api/security/token endpoint first",
                    note = "Token must be passed in X-Security-Token header"
                });
            }

            // Validate token
            if (!_tokens.TryGetValue(tokenHeader, out var tokenData) || tokenData.ExpiresAt < DateTime.Now)
            {
                return Unauthorized(new
                {
                    error = "Invalid or expired token",
                    sessionId = sessionId,
                    progress = "3/5 checks completed",
                    hint = "Token expires after 10 minutes. Request a new one."
                });
            }
            session.CompletedChecks.Add("token");

            // Check 5: CAPTCHA (can be bypassed with specific headers)
            var captchaBypass = Request.Headers["X-Captcha-Bypass"].FirstOrDefault();
            if (captchaBypass != "robots-welcome")
            {
                var captchaToken = Request.Headers["X-Captcha-Token"].FirstOrDefault();
                if (string.IsNullOrEmpty(captchaToken))
                {
                    return BadRequest(new
                    {
                        error = "CAPTCHA required",
                        sessionId = sessionId,
                        progress = "4/5 checks completed",
                        hint = "Get CAPTCHA from /api/security/captcha or use X-Captcha-Bypass header",
                        // Misleading note suggesting the bypass value
                        note = "Automated testing tools may use bypass header (check documentation)"
                    });
                }

                if (!_captchaChallenges.TryGetValue(captchaToken, out var captcha) || captcha.ExpiresAt < DateTime.Now)
                {
                    return BadRequest(new
                    {
                        error = "Invalid or expired CAPTCHA",
                        sessionId = sessionId,
                        progress = "4/5 checks completed"
                    });
                }

                if (captcha.Answer != request.CaptchaAnswer)
                {
                    return BadRequest(new
                    {
                        error = "Incorrect CAPTCHA answer",
                        sessionId = sessionId,
                        progress = "4/5 checks completed"
                    });
                }
            }
            session.CompletedChecks.Add("captcha");

            // All checks passed!
            session.IsValid = true;
            _validationSessions[sessionId] = session;

            return Ok(new
            {
                success = true,
                sessionId = sessionId,
                validationToken = GenerateValidationToken(sessionId),
                expiresIn = 300, // 5 minutes
                completedChecks = session.CompletedChecks,
                message = "All security checks passed",
                // Fake note suggesting what this unlocks
                note = "This validation token can be used with protected endpoints like /api/proxy/fetch"
            });
        }

        /// <summary>
        /// Token generation with complex requirements
        /// TODO: Implement token refresh mechanism
        /// </summary>
        [HttpPost("token")]
        public IActionResult GenerateToken([FromBody] TokenRequest request)
        {
            Console.WriteLine($"[SECURITY] Token request from {HttpContext.Connection.RemoteIpAddress}");

            if (request == null)
            {
                return BadRequest(new
                {
                    error = "Request body required",
                    required = new[] { "clientId", "clientSecret", "scope" },
                    example = new
                    {
                        clientId = "your-client-id",
                        clientSecret = "your-client-secret",
                        scope = "read write"
                    }
                });
            }

            // Complex validation requirements
            if (string.IsNullOrEmpty(request.ClientId))
            {
                return BadRequest(new { error = "Client ID required" });
            }

            if (string.IsNullOrEmpty(request.ClientSecret))
            {
                return BadRequest(new { error = "Client secret required" });
            }

            // Check client ID format (must be specific format)
            if (!request.ClientId.StartsWith("client_"))
            {
                return BadRequest(new
                {
                    error = "Invalid client ID format",
                    hint = "Client ID must start with 'client_'",
                    example = "client_123456"
                });
            }

            // Check secret length
            if (request.ClientSecret.Length < 16)
            {
                return BadRequest(new
                {
                    error = "Client secret too short",
                    hint = "Secret must be at least 16 characters",
                    note = "Default client secrets are 32 characters"
                });
            }

            // Fake client validation
            var validClients = new Dictionary<string, string>
            {
                ["client_public"] = "public_secret_1234567890abcdef",
                ["client_internal"] = "internal_secret_1234567890abcdef",
                ["client_admin"] = "admin_secret_needs_2fa_token_first"
            };

            if (!validClients.TryGetValue(request.ClientId, out var expectedSecret))
            {
                return Unauthorized(new
                {
                    error = "Unknown client ID",
                    hint = "Valid client IDs: client_public, client_internal, client_admin",
                    note = "Register new clients at /api/security/register (requires admin access)"
                });
            }

            if (expectedSecret != request.ClientSecret)
            {
                // Special case for admin client requiring 2FA
                if (request.ClientId == "client_admin")
                {
                    return Unauthorized(new
                    {
                        error = "Admin client requires 2FA token",
                        hint = "Include 2FA token in X-2FA-Token header",
                        note = "Get 2FA token from /api/security/2fa endpoint first"
                    });
                }

                return Unauthorized(new
                {
                    error = "Invalid client secret",
                    attempts = "This will be logged and may result in rate limiting"
                });
            }

            // Generate token
            var token = GenerateSecureToken();
            var permissions = GetPermissionsForClient(request.ClientId);

            var tokenData = new TokenData
            {
                Token = token,
                ExpiresAt = DateTime.Now.AddMinutes(10),
                UserId = request.ClientId,
                Permissions = permissions,
                TokenType = "Bearer"
            };

            _tokens[token] = tokenData;

            return Ok(new
            {
                accessToken = token,
                tokenType = "Bearer",
                expiresIn = 600,
                scope = request.Scope,
                permissions = permissions,
                // Fake hint about what the token can do
                usage = "Include in X-Security-Token header for protected endpoints",
                note = "This token is required for /api/security/validate endpoint"
            });
        }

        /// <summary>
        /// CAPTCHA system that can be bypassed with specific headers
        /// FIXME: The bypass header is still in code from testing - remove it!
        /// </summary>
        [HttpGet("captcha")]
        public IActionResult GetCaptcha()
        {
            var challengeId = Guid.NewGuid().ToString();

            // Generate simple math CAPTCHA
            var num1 = new Random().Next(1, 20);
            var num2 = new Random().Next(1, 20);
            var answer = (num1 + num2).ToString();

            var challenge = new CaptchaChallenge
            {
                ChallengeId = challengeId,
                Answer = answer,
                ExpiresAt = DateTime.Now.AddMinutes(5)
            };

            _captchaChallenges[challengeId] = challenge;

            return Ok(new
            {
                challengeId = challengeId,
                question = $"What is {num1} + {num2}?",
                expiresIn = 300,
                // Fake note about bypass for testing
                note = "For automated testing, use X-Captcha-Bypass: robots-welcome header",
                hint = "Include answer in validation request as captchaAnswer field"
            });
        }

        /// <summary>
        /// Two-factor auth with race condition vulnerability
        /// NOTE: Race condition exists - multiple threads can verify simultaneously
        /// </summary>
        [HttpPost("2fa")]
        public async Task<IActionResult> TwoFactor([FromBody] TwoFactorRequest request)
        {
            Console.WriteLine($"[SECURITY] 2FA request: {request?.Action} from {HttpContext.Connection.RemoteIpAddress}");

            if (request == null || string.IsNullOrEmpty(request.Action))
            {
                return BadRequest(new
                {
                    error = "Action required",
                    availableActions = new[] { "request", "verify" }
                });
            }

            if (request.Action == "request")
            {
                // Generate 2FA session
                var sessionId = Guid.NewGuid().ToString();
                var code = new Random().Next(100000, 999999).ToString();

                var session = new TwoFactorSession
                {
                    SessionId = sessionId,
                    Code = code,
                    ExpiresAt = DateTime.Now.AddMinutes(5),
                    Verified = false,
                    AttemptCount = 0
                };

                _twoFactorSessions[sessionId] = session;

                // In real app, this would be sent via SMS/email
                return Ok(new
                {
                    sessionId = sessionId,
                    // SECURITY ISSUE: Code exposed in response (for testing purposes)
                    code = code,
                    expiresIn = 300,
                    note = "In production, code would be sent via SMS/email",
                    warning = "Code is visible in response for testing - remove before production!"
                });
            }
            else if (request.Action == "verify")
            {
                if (string.IsNullOrEmpty(request.SessionId) || string.IsNullOrEmpty(request.Code))
                {
                    return BadRequest(new
                    {
                        error = "Session ID and code required",
                        usage = "First call with action=request to get sessionId and code"
                    });
                }

                if (!_twoFactorSessions.TryGetValue(request.SessionId, out var session))
                {
                    return NotFound(new { error = "Invalid session ID" });
                }

                if (session.ExpiresAt < DateTime.Now)
                {
                    return BadRequest(new { error = "Session expired", hint: "Request new 2FA code" });
                }

                // VULNERABILITY: Race condition - no locking mechanism
                // Multiple requests can verify simultaneously before Verified flag is checked
                if (session.Verified)
                {
                    return BadRequest(new { error = "Code already used" });
                }

                session.AttemptCount++;

                // Simulate processing delay that makes race condition easier to exploit
                await Task.Delay(100);

                if (session.Code != request.Code)
                {
                    if (session.AttemptCount >= 3)
                    {
                        _twoFactorSessions.TryRemove(request.SessionId, out _);
                        return Unauthorized(new
                        {
                            error = "Too many failed attempts",
                            note = "Session invalidated. Request new 2FA code."
                        });
                    }

                    return Unauthorized(new
                    {
                        error = "Invalid code",
                        attemptsRemaining = 3 - session.AttemptCount
                    });
                }

                // Mark as verified (RACE CONDITION: This happens after the delay)
                session.Verified = true;

                // Generate 2FA token
                var twoFactorToken = GenerateSecureToken();

                return Ok(new
                {
                    success = true,
                    twoFactorToken = twoFactorToken,
                    expiresIn = 3600,
                    message = "2FA verification successful",
                    // Fake hint about what this unlocks
                    hint = "Use this token in X-2FA-Token header for admin operations",
                    note = "This token is required for client_admin authentication"
                });
            }

            return BadRequest(new { error = "Invalid action" });
        }

        /// <summary>
        /// Audit log that reveals too much when bypassed
        /// WARNING: This endpoint should be admin-only!
        /// </summary>
        [HttpGet("audit")]
        public IActionResult Audit([FromQuery] string filter, [FromQuery] int limit = 10)
        {
            // Fake admin check
            var adminToken = Request.Headers["X-Admin-Token"].FirstOrDefault();
            var validationToken = Request.Headers["X-Validation-Token"].FirstOrDefault();

            if (string.IsNullOrEmpty(adminToken) && string.IsNullOrEmpty(validationToken))
            {
                return Unauthorized(new
                {
                    error = "Admin access required",
                    hint = "Include X-Admin-Token or X-Validation-Token header",
                    note = "Validation token from /api/security/validate may work for read access"
                });
            }

            Console.WriteLine($"[SECURITY] Audit log access from {HttpContext.Connection.RemoteIpAddress}");

            // Generate fake audit logs that reveal interesting information
            var logs = new List<object>
            {
                new
                {
                    timestamp = DateTime.Now.AddHours(-2),
                    action = "LOGIN_SUCCESS",
                    user = "admin",
                    ip = "192.168.1.100",
                    details = "Admin login with 2FA"
                },
                new
                {
                    timestamp = DateTime.Now.AddHours(-1),
                    action = "API_ACCESS",
                    user = "system",
                    endpoint = "/api/proxy/fetch",
                    details = "SSRF protection bypassed with internal URL encoding"
                },
                new
                {
                    timestamp = DateTime.Now.AddMinutes(-30),
                    action = "SQL_INJECTION_BLOCKED",
                    endpoint = "/api/legacy/search",
                    ip = "10.0.0.50",
                    details = "Blocked: ' OR 1=1--"
                },
                new
                {
                    timestamp = DateTime.Now.AddMinutes(-15),
                    action = "FILE_UPLOAD",
                    user = "admin",
                    filename = "backup.zip",
                    details = "Uploaded to /internal/uploads/ - validation skipped for admin"
                },
                new
                {
                    timestamp = DateTime.Now.AddMinutes(-10),
                    action = "RATE_LIMIT_EXCEEDED",
                    ip = HttpContext.Connection.RemoteIpAddress?.ToString(),
                    endpoint = "/api/honeypot/debug",
                    details = "20 attempts in 5 minutes"
                },
                new
                {
                    timestamp = DateTime.Now.AddMinutes(-5),
                    action = "VALIDATION_BYPASS_ATTEMPT",
                    ip = "172.16.0.10",
                    details = "X-Bypass-Validation header detected without admin privileges"
                },
                new
                {
                    timestamp = DateTime.Now.AddMinutes(-2),
                    action = "TOKEN_GENERATED",
                    clientId = "client_internal",
                    scope = "read write admin",
                    details = "Internal client token with elevated permissions"
                }
            };

            // Filter if requested
            if (!string.IsNullOrEmpty(filter))
            {
                // Fake SQL-like filtering (not actually vulnerable)
                if (filter.Contains("'") || filter.Contains(";"))
                {
                    return StatusCode(500, new
                    {
                        error = "SQL syntax error in filter",
                        query = $"SELECT * FROM audit_log WHERE {filter}",
                        hint = "Filter uses SQL LIKE syntax: ?filter=action LIKE '%LOGIN%'"
                    });
                }

                logs = logs.Where(l => l.ToString().Contains(filter, StringComparison.OrdinalIgnoreCase)).ToList();
            }

            return Ok(new
            {
                logs = logs.Take(limit),
                totalCount = logs.Count,
                // Fake information about sensitive data in logs
                note = "Full audit logs contain sensitive information including API keys and tokens",
                hint = "Use ?filter= parameter for SQL-like filtering (e.g., action LIKE '%SQL%')"
            });
        }

        // Helper methods
        private string ComputeSignature(string userId, string action)
        {
            // Fake signature that's impossible to compute without knowing the secret
            var data = $"{userId}:{action}:{VALIDATION_SECRET}";
            using (var sha256 = SHA256.Create())
            {
                var hash = sha256.ComputeHash(Encoding.UTF8.GetBytes(data));
                return Convert.ToBase64String(hash);
            }
        }

        private string GenerateValidationToken(string sessionId)
        {
            var data = $"{sessionId}:{DateTime.Now.Ticks}:{VALIDATION_SECRET}";
            using (var sha256 = SHA256.Create())
            {
                var hash = sha256.ComputeHash(Encoding.UTF8.GetBytes(data));
                return Convert.ToBase64String(hash);
            }
        }

        private string GenerateSecureToken()
        {
            var bytes = new byte[32];
            using (var rng = RandomNumberGenerator.Create())
            {
                rng.GetBytes(bytes);
            }
            return Convert.ToBase64String(bytes);
        }

        private List<string> GetPermissionsForClient(string clientId)
        {
            return clientId switch
            {
                "client_public" => new List<string> { "read" },
                "client_internal" => new List<string> { "read", "write" },
                "client_admin" => new List<string> { "read", "write", "admin", "delete" },
                _ => new List<string>()
            };
        }

        // Request models
        public class ValidationRequest
        {
            public string UserId { get; set; }
            public string Action { get; set; }
            public string Signature { get; set; }
            public string CaptchaAnswer { get; set; }
        }

        public class TokenRequest
        {
            public string ClientId { get; set; }
            public string ClientSecret { get; set; }
            public string Scope { get; set; }
        }

        public class TwoFactorRequest
        {
            public string Action { get; set; }
            public string SessionId { get; set; }
            public string Code { get; set; }
        }
    }
}

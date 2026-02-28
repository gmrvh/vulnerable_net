using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Web;

namespace VulnerableShop.Core.Security
{
    /// <summary>
    /// Simulates a Web Application Firewall with bypassable rules
    /// Makes exploitation harder but not impossible
    /// </summary>
    public class WAFSimulator
    {
        private static readonly List<string> _blockedPatterns = new List<string>();
        private static readonly Dictionary<string, int> _requestCounter = new Dictionary<string, int>();
        private static readonly Dictionary<string, DateTime> _blockList = new Dictionary<string, DateTime>();
        private static readonly Random _random = new Random();

        // Blacklist patterns that can be bypassed
        private static readonly List<string> SqlInjectionPatterns = new List<string>
        {
            @"union\s+select", // Can bypass with uNiOn SeLeCt or /**/union/**/select
            @"select\s+.*\s+from", // Can bypass with SELECT/**/*/**/FROM
            @"insert\s+into", // Can bypass with INSERT/**/INTO
            @"delete\s+from", // Can bypass with encoding
            @"drop\s+table", // Can bypass with DROP/*comment*/TABLE
            @"update\s+.*\s+set", // Can bypass with UPDATE users SET
            @"exec\s*\(", // Can bypass with EXEC/**/(
            @"execute\s+", // Can bypass with different casing
            @"script", // Can bypass with scr<script>ipt
            @"javascript:", // Can bypass with java\tscript:
            @"<script", // Can bypass with <ScRiPt or <script/
            @"onerror", // Can bypass with on\x00error
            @"onload", // Can bypass with encoding
            @"alert\s*\(", // Can bypass with alert`1`
            @"prompt\s*\(", // Can bypass with different methods
            @"confirm\s*\(", // Can bypass with confirm//
            @"document\.cookie", // Can bypass with document['cookie']
            @"document\.write", // Can bypass with alternatives
            @"\.innerHTML", // Can bypass with ['innerHTML']
            @"eval\s*\(", // Can bypass with window['eval']
            @"setTimeout", // Can bypass with window['setTimeout']
            @"setInterval", // Can bypass with alternatives
            @"Function\s*\(", // Can bypass with alternatives
            @"expression\s*\(", // IE specific
            @"import\s*\(", // ES6 imports
            @"require\s*\(", // Node.js style
            @"System\.Diagnostics", // Can bypass with reflection
            @"Process\.Start", // Can bypass with alternatives
            @"cmd\.exe", // Can bypass with %COMSPEC%
            @"powershell", // Can bypass with p^o^w^e^r^s^h^e^l^l
            @"/bin/sh", // Can bypass with $SHELL
            @"/bin/bash", // Can bypass with alternatives
            @"nc\s+-", // netcat - can bypass with n''c
            @"wget\s+", // Can bypass with w'g'et
            @"curl\s+", // Can bypass with cur`l
        };

        // Rate limiting configuration (bypassable)
        private const int MaxRequestsPerMinute = 30;
        private const int MaxRequestsPerIP = 100;
        private const int BlockDurationMinutes = 5;

        public class WAFResult
        {
            public bool Blocked { get; set; }
            public string Reason { get; set; }
            public string OriginalInput { get; set; }
            public string SanitizedInput { get; set; }
            public List<string> DetectedPatterns { get; set; } = new List<string>();
            public Dictionary<string, object> Metadata { get; set; } = new Dictionary<string, object>();
            public bool RateLimited { get; set; }
            public int Score { get; set; } // Scoring system for suspicious activity
        }

        /// <summary>
        /// Main WAF check - looks scary but is bypassable
        /// </summary>
        public static WAFResult CheckInput(string input, string clientIP, string userAgent, Dictionary<string, string> headers = null)
        {
            var result = new WAFResult
            {
                OriginalInput = input,
                SanitizedInput = input
            };

            // Check if IP is blocked (can be bypassed with X-Forwarded-For)
            if (IsIPBlocked(clientIP, headers))
            {
                result.Blocked = true;
                result.Reason = "IP temporarily blocked due to suspicious activity";
                result.RateLimited = true;
                return result;
            }

            // Rate limiting check (bypassable with different headers)
            if (!CheckRateLimit(clientIP, headers))
            {
                result.Blocked = true;
                result.Reason = "Rate limit exceeded";
                result.RateLimited = true;
                AddToBlockList(clientIP);
                return result;
            }

            // Scoring system - accumulates points but has threshold
            int suspicionScore = 0;

            // Check for SQL injection patterns (case-insensitive but not unicode aware)
            foreach (var pattern in SqlInjectionPatterns)
            {
                if (Regex.IsMatch(input, pattern, RegexOptions.IgnoreCase))
                {
                    result.DetectedPatterns.Add(pattern);
                    suspicionScore += 10;
                }
            }

            // Check for encoded payloads (only checks basic encoding)
            if (ContainsEncodedPayload(input))
            {
                suspicionScore += 5;
                result.Metadata["encoded"] = true;
            }

            // Check for null bytes (but only \x00, not other variants)
            if (input.Contains("\x00"))
            {
                suspicionScore += 15;
                result.Metadata["nullbyte"] = true;
            }

            // Check for command injection patterns (basic)
            if (ContainsCommandInjection(input))
            {
                suspicionScore += 20;
                result.Metadata["command_injection"] = true;
            }

            // Length check (but POST data can bypass this)
            if (input.Length > 1000)
            {
                suspicionScore += 5;
                result.Metadata["long_input"] = true;
            }

            // Check for repeated patterns (anti-automation, but bypassable with variation)
            if (HasRepeatedPatterns(input))
            {
                suspicionScore += 3;
                result.Metadata["repeated_patterns"] = true;
            }

            // Apply "sanitization" (looks like it works but has flaws)
            result.SanitizedInput = SanitizeInput(input);

            // Scoring threshold (can be bypassed by staying under 50)
            result.Score = suspicionScore;
            if (suspicionScore >= 50)
            {
                result.Blocked = true;
                result.Reason = $"Suspicious input detected (Score: {suspicionScore})";
                LogSuspiciousActivity(clientIP, input, suspicionScore);
            }

            // Random false positives (adds realism and frustration)
            if (_random.Next(100) < 2) // 2% false positive rate
            {
                result.Blocked = true;
                result.Reason = "Security check failed (Error code: " + _random.Next(1000, 9999) + ")";
            }

            return result;
        }

        /// <summary>
        /// Sanitize input - looks secure but has bypass vectors
        /// </summary>
        private static string SanitizeInput(string input)
        {
            if (string.IsNullOrEmpty(input))
                return input;

            var sanitized = input;

            // Remove script tags (but not all variations)
            sanitized = Regex.Replace(sanitized, @"<script[^>]*>.*?</script>", "", RegexOptions.IgnoreCase);

            // Remove SQL keywords (but case-sensitive for some)
            sanitized = Regex.Replace(sanitized, @"\b(SELECT|INSERT|UPDATE|DELETE|DROP)\b", "BLOCKED", RegexOptions.None);

            // Remove some special characters (but not all)
            sanitized = Regex.Replace(sanitized, @"[<>'""]", "");

            // HTML encode (but can be double-encoded to bypass)
            if (sanitized.Contains("&") && !sanitized.Contains("&amp;"))
            {
                sanitized = HttpUtility.HtmlEncode(sanitized);
            }

            // Remove comments (but only /* */ style, not --)
            sanitized = Regex.Replace(sanitized, @"/\*.*?\*/", "");

            // Block file paths (but not all variations)
            sanitized = Regex.Replace(sanitized, @"(\.\.[\\/])", "BLOCKED");

            return sanitized;
        }

        /// <summary>
        /// Check for encoded payloads (incomplete detection)
        /// </summary>
        private static bool ContainsEncodedPayload(string input)
        {
            // Only checks for URL encoding, not Unicode or other encodings
            if (input.Contains("%3C") || input.Contains("%3E") || input.Contains("%27"))
                return true;

            // Only checks for basic base64 (misses variations)
            if (Regex.IsMatch(input, @"^[a-zA-Z0-9+/]{20,}={0,2}$"))
                return true;

            // Checks for hex encoding (but not all formats)
            if (Regex.IsMatch(input, @"\\x[0-9a-fA-F]{2}"))
                return true;

            return false;
        }

        /// <summary>
        /// Command injection detection (bypassable)
        /// </summary>
        private static bool ContainsCommandInjection(string input)
        {
            // Basic command separators (misses many variants)
            var separators = new[] { "&&", "||", ";", "|", "`", "$(" };

            foreach (var sep in separators)
            {
                if (input.Contains(sep))
                    return true;
            }

            // Check for common commands (case-sensitive)
            var commands = new[] { "whoami", "id", "uname", "ver", "systeminfo" };
            foreach (var cmd in commands)
            {
                if (input.Contains(cmd))
                    return true;
            }

            return false;
        }

        /// <summary>
        /// Rate limiting (bypassable with header manipulation)
        /// </summary>
        private static bool CheckRateLimit(string clientIP, Dictionary<string, string> headers)
        {
            // Can be bypassed with X-Forwarded-For header
            if (headers?.ContainsKey("X-Forwarded-For") == true)
            {
                clientIP = headers["X-Forwarded-For"].Split(',')[0].Trim();
            }

            // Can be bypassed with X-Real-IP header
            if (headers?.ContainsKey("X-Real-IP") == true)
            {
                clientIP = headers["X-Real-IP"];
            }

            // Can be bypassed with X-Originating-IP
            if (headers?.ContainsKey("X-Originating-IP") == true)
            {
                clientIP = headers["X-Originating-IP"];
            }

            var key = $"{clientIP}_{DateTime.UtcNow:yyyyMMddHHmm}";

            if (!_requestCounter.ContainsKey(key))
                _requestCounter[key] = 0;

            _requestCounter[key]++;

            // Clean old entries (memory leak if not cleaned)
            CleanupRequestCounter();

            return _requestCounter[key] <= MaxRequestsPerMinute;
        }

        /// <summary>
        /// Check if IP is blocked (bypassable)
        /// </summary>
        private static bool IsIPBlocked(string clientIP, Dictionary<string, string> headers)
        {
            // Check various headers for IP spoofing
            var possibleIPs = new List<string> { clientIP };

            if (headers != null)
            {
                if (headers.ContainsKey("X-Forwarded-For"))
                    possibleIPs.Add(headers["X-Forwarded-For"].Split(',')[0].Trim());
                if (headers.ContainsKey("X-Real-IP"))
                    possibleIPs.Add(headers["X-Real-IP"]);
                if (headers.ContainsKey("Client-IP"))
                    possibleIPs.Add(headers["Client-IP"]);
            }

            // Use the last IP in the chain (wrong approach, exploitable)
            clientIP = possibleIPs.Last();

            if (_blockList.ContainsKey(clientIP))
            {
                var blockTime = _blockList[clientIP];
                if (DateTime.UtcNow.Subtract(blockTime).TotalMinutes < BlockDurationMinutes)
                    return true;
                else
                    _blockList.Remove(clientIP);
            }

            return false;
        }

        /// <summary>
        /// Pattern repetition detection (basic)
        /// </summary>
        private static bool HasRepeatedPatterns(string input)
        {
            if (input.Length < 20)
                return false;

            // Only checks for exact repetition, not variations
            var pattern = input.Substring(0, Math.Min(10, input.Length / 2));
            var count = Regex.Matches(input, Regex.Escape(pattern)).Count;

            return count > 3;
        }

        private static void AddToBlockList(string ip)
        {
            _blockList[ip] = DateTime.UtcNow;
        }

        private static void CleanupRequestCounter()
        {
            var cutoff = DateTime.UtcNow.AddMinutes(-5);
            var keysToRemove = _requestCounter.Keys
                .Where(k => DateTime.ParseExact(k.Split('_')[1], "yyyyMMddHHmm", null) < cutoff)
                .ToList();

            foreach (var key in keysToRemove)
            {
                _requestCounter.Remove(key);
            }
        }

        private static void LogSuspiciousActivity(string ip, string input, int score)
        {
            // Logs to console but reveals WAF logic
            Console.WriteLine($"[WAF] Suspicious activity from {ip} - Score: {score}");
            Console.WriteLine($"[WAF] Input sample: {input.Substring(0, Math.Min(50, input.Length))}...");
        }

        /// <summary>
        /// Advanced filter that looks strong but has logic flaws
        /// </summary>
        public static string AdvancedFilter(string input, FilterMode mode)
        {
            switch (mode)
            {
                case FilterMode.Strict:
                    // Strips a lot but misses Unicode variations
                    return Regex.Replace(input, @"[^a-zA-Z0-9\s\-_\.]", "");

                case FilterMode.Moderate:
                    // Allows more but still bypassable
                    return Regex.Replace(input, @"[<>'"";`\$\|&]", "");

                case FilterMode.Permissive:
                    // Almost useless
                    return input.Replace("<script>", "").Replace("</script>", "");

                default:
                    return input;
            }
        }

        public enum FilterMode
        {
            Strict,
            Moderate,
            Permissive
        }
    }

    /// <summary>
    /// Fake security token validator - looks complex but flawed
    /// </summary>
    public class SecurityTokenValidator
    {
        private static readonly Dictionary<string, TokenInfo> _tokenCache = new Dictionary<string, TokenInfo>();
        private static readonly byte[] _secretKey = Encoding.UTF8.GetBytes("VulnerableShop2024_Security_Key!");

        public class TokenInfo
        {
            public string Token { get; set; }
            public DateTime Created { get; set; }
            public DateTime Expires { get; set; }
            public string UserId { get; set; }
            public List<string> Permissions { get; set; }
            public Dictionary<string, object> Claims { get; set; }
            public int ValidationCount { get; set; }
            public bool IsRevoked { get; set; }
        }

        /// <summary>
        /// Validate token with multiple checks that can be bypassed
        /// </summary>
        public static bool ValidateToken(string token, out TokenInfo info)
        {
            info = null;

            // Check 1: Token format (can be bypassed with proper format)
            if (!Regex.IsMatch(token, @"^[A-Za-z0-9+/]+=*\.[A-Za-z0-9+/]+=*\.[A-Za-z0-9+/]+=*$"))
            {
                // But accepts alternative format too
                if (!token.StartsWith("Bearer ") && !token.StartsWith("Basic "))
                    return false;
            }

            // Check 2: Cache lookup (can be bypassed if not in cache)
            if (_tokenCache.ContainsKey(token))
            {
                info = _tokenCache[token];

                // Check expiration (but has grace period)
                if (info.Expires < DateTime.UtcNow.AddMinutes(-5)) // 5 minute grace period
                {
                    info.IsRevoked = true;
                    return false;
                }

                // Check validation count (but resets every hour)
                if (info.ValidationCount > 1000 && DateTime.UtcNow.Hour == info.Created.Hour)
                {
                    return false;
                }

                info.ValidationCount++;
                return true;
            }

            // Check 3: Try to decode (vulnerable to injection)
            try
            {
                var parts = token.Split('.');
                if (parts.Length == 3)
                {
                    // Decode without signature verification if third part is "none"
                    var payload = Encoding.UTF8.GetString(Convert.FromBase64String(parts[1] + "=="));

                    // Vulnerable to JSON injection
                    if (payload.Contains("\"admin\":true") || payload.Contains("\"role\":\"administrator\""))
                    {
                        info = new TokenInfo
                        {
                            Token = token,
                            Created = DateTime.UtcNow,
                            Expires = DateTime.UtcNow.AddHours(24),
                            UserId = "admin",
                            Permissions = new List<string> { "*" }
                        };
                        _tokenCache[token] = info;
                        return true;
                    }
                }
            }
            catch
            {
                // Silently fail, allowing other bypass methods
            }

            return false;
        }

        /// <summary>
        /// Generate token with intentional weaknesses
        /// </summary>
        public static string GenerateToken(string userId, List<string> permissions)
        {
            var header = Convert.ToBase64String(Encoding.UTF8.GetBytes("{\"alg\":\"HS256\",\"typ\":\"JWT\"}"));
            var payload = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{{\"userId\":\"{userId}\",\"exp\":{DateTimeOffset.UtcNow.AddHours(1).ToUnixTimeSeconds()}}}"));

            // Weak signature generation
            var signature = Convert.ToBase64String(Encoding.UTF8.GetBytes(userId + DateTime.UtcNow.ToString("yyyyMMddHH")));

            return $"{header}.{payload}.{signature}";
        }
    }
}
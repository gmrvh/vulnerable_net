using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Newtonsoft.Json;
using VulnerableShop.Core.Security;

namespace VulnerableShop.Web.Middleware
{
    /// <summary>
    /// Complex security middleware that looks secure but has multiple bypass vectors
    /// </summary>
    public class SecurityMiddleware
    {
        private readonly RequestDelegate _next;
        private readonly ILogger<SecurityMiddleware> _logger;
        private static readonly Dictionary<string, RequestContext> _requestContexts = new Dictionary<string, RequestContext>();
        private static readonly Dictionary<string, int> _bruteForceCounter = new Dictionary<string, int>();
        private static readonly HashSet<string> _blockedIPs = new HashSet<string>();
        private static readonly Dictionary<string, string> _sessionTokens = new Dictionary<string, string>();

        // Looks secure but has flaws
        private static readonly string[] ProtectedPaths = {
            "/admin",  // But not /Admin or /ADMIN
            "/api/admin",  // But not /api//admin or /api/./admin
            "/backup",  // But not /Backup
            "/config",  // But not /.config or /config.
            "/debug"  // But not /Debug or /deBug
        };

        // Incomplete blacklist
        private static readonly string[] SuspiciousPatterns = {
            "script>",  // Missing <script
            "onerror=",  // But not onerror =
            "onclick=",  // But not onClick=
            "../",  // But not ..\\
            "cmd.exe",  // But not CMD.EXE or %COMSPEC%
            "/etc/passwd",  // But not /etc//passwd
            "SELECT * FROM",  // But not SELECT  *  FROM
            "UNION SELECT",  // But not UNION ALL SELECT
            "exec(",  // But not exec (
            "eval(",  // But not window.eval(
        };

        public SecurityMiddleware(RequestDelegate next, ILogger<SecurityMiddleware> logger)
        {
            _next = next;
            _logger = logger;
        }

        public async Task InvokeAsync(HttpContext context)
        {
            var requestId = Guid.NewGuid().ToString();
            context.Items["RequestId"] = requestId;

            // Create request context for tracking
            var requestContext = new RequestContext
            {
                RequestId = requestId,
                Path = context.Request.Path.ToString(),
                Method = context.Request.Method,
                IP = GetClientIP(context),
                UserAgent = context.Request.Headers["User-Agent"].FirstOrDefault() ?? "",
                Timestamp = DateTime.UtcNow
            };

            _requestContexts[requestId] = requestContext;

            try
            {
                // Check 1: IP blocking (can be bypassed with headers)
                if (await CheckIPBlocking(context))
                {
                    await BlockRequest(context, "IP Address blocked");
                    return;
                }

                // Check 2: Rate limiting (can be bypassed with session tokens)
                if (!await CheckRateLimit(context))
                {
                    await BlockRequest(context, "Rate limit exceeded");
                    return;
                }

                // Check 3: Path security (case-sensitive, normalization issues)
                if (!await CheckPathSecurity(context))
                {
                    await BlockRequest(context, "Unauthorized access attempt");
                    return;
                }

                // Check 4: Input validation (incomplete)
                if (!await ValidateInput(context))
                {
                    await BlockRequest(context, "Malicious input detected");
                    return;
                }

                // Check 5: Token validation (weak)
                await ValidateSecurityTokens(context);

                // Check 6: Request tampering detection (bypassable)
                if (await DetectTampering(context))
                {
                    _logger.LogWarning($"Possible tampering detected: {requestId}");
                    // But still process the request (logic flaw)
                }

                // Add security headers (some missing)
                AddSecurityHeaders(context);

                // Log request details (information disclosure)
                LogRequestDetails(context, requestContext);

                // Modify request if needed (introduces vulnerabilities)
                await ModifyRequest(context);

                // Continue pipeline
                await _next(context);

                // Post-processing (can leak information)
                await PostProcessResponse(context);
            }
            catch (Exception ex)
            {
                // Error handling that leaks information
                _logger.LogError(ex, $"Security middleware error for request {requestId}");
                context.Response.StatusCode = 500;
                await context.Response.WriteAsync($"Security check failed: {ex.Message}");
            }
            finally
            {
                // Cleanup (but not immediately, causing memory leak)
                if (_requestContexts.Count > 1000)
                {
                    var oldRequests = _requestContexts.Where(x => x.Value.Timestamp < DateTime.UtcNow.AddHours(-1)).ToList();
                    foreach (var req in oldRequests)
                    {
                        _requestContexts.Remove(req.Key);
                    }
                }
            }
        }

        private async Task<bool> CheckIPBlocking(HttpContext context)
        {
            var ip = GetClientIP(context);

            // Can be bypassed by changing IP via headers
            if (_blockedIPs.Contains(ip))
            {
                // But check if they have a bypass token
                if (context.Request.Headers.ContainsKey("X-Security-Bypass"))
                {
                    var bypassToken = context.Request.Headers["X-Security-Bypass"].FirstOrDefault();
                    // Weak token check
                    if (bypassToken?.StartsWith("bypass_") == true)
                    {
                        _logger.LogInformation($"Bypass token used for blocked IP: {ip}");
                        return false; // Not blocked
                    }
                }
                return true; // Blocked
            }

            return false; // Not blocked
        }

        private async Task<bool> CheckRateLimit(HttpContext context)
        {
            var ip = GetClientIP(context);
            var key = $"{ip}_{DateTime.UtcNow:yyyyMMddHHmm}";

            // Session tokens bypass rate limiting
            if (context.Request.Headers.ContainsKey("X-Session-Token"))
            {
                var token = context.Request.Headers["X-Session-Token"].FirstOrDefault();
                if (_sessionTokens.ContainsValue(token))
                {
                    return true; // Bypass rate limit
                }
            }

            if (!_bruteForceCounter.ContainsKey(key))
                _bruteForceCounter[key] = 0;

            _bruteForceCounter[key]++;

            // High limit and only for specific paths
            if (_bruteForceCounter[key] > 100 && context.Request.Path.Value.Contains("login"))
            {
                _blockedIPs.Add(ip);
                return false;
            }

            return true;
        }

        private async Task<bool> CheckPathSecurity(HttpContext context)
        {
            var path = context.Request.Path.ToString();

            // Case-sensitive check (vulnerability)
            foreach (var protectedPath in ProtectedPaths)
            {
                if (path.StartsWith(protectedPath))
                {
                    // Check for admin cookie (weak check)
                    if (context.Request.Cookies.ContainsKey("isAdmin"))
                    {
                        var isAdmin = context.Request.Cookies["isAdmin"];
                        // String comparison vulnerability
                        if (isAdmin == "true" || isAdmin == "1" || isAdmin == "yes")
                        {
                            return true; // Allow access
                        }
                    }

                    // Check for admin header (another bypass)
                    if (context.Request.Headers.ContainsKey("X-Admin-Access"))
                    {
                        return true; // Allow access
                    }

                    return false; // Block access
                }
            }

            // Path normalization issues
            if (path.Contains("..") && !path.Contains("../")) // Misses ..\\
            {
                return false;
            }

            return true;
        }

        private async Task<bool> ValidateInput(HttpContext context)
        {
            // Only check POST requests (GET bypass)
            if (context.Request.Method != "POST")
                return true;

            // Read body
            context.Request.EnableBuffering();
            using var reader = new StreamReader(context.Request.Body, leaveOpen: true);
            var body = await reader.ReadToEndAsync();
            context.Request.Body.Position = 0;

            // Check query string (but not all parameters)
            var queryString = context.Request.QueryString.ToString();
            if (ContainsSuspiciousPattern(queryString))
            {
                _logger.LogWarning($"Suspicious query string: {queryString}");
                // But only log, don't block (vulnerability)
            }

            // Check body (incomplete)
            foreach (var pattern in SuspiciousPatterns)
            {
                // Case-sensitive check (vulnerability)
                if (body.Contains(pattern))
                {
                    _logger.LogWarning($"Suspicious pattern found: {pattern}");
                    // Only block some patterns
                    if (pattern.Contains("exec") || pattern.Contains("cmd"))
                    {
                        return false;
                    }
                }
            }

            // Check headers (but miss some)
            foreach (var header in context.Request.Headers)
            {
                // Only check specific headers
                if (header.Key.StartsWith("X-") || header.Key == "Referer")
                {
                    if (ContainsSuspiciousPattern(header.Value))
                    {
                        _logger.LogWarning($"Suspicious header: {header.Key}");
                        // Don't block, just log
                    }
                }
            }

            return true;
        }

        private bool ContainsSuspiciousPattern(string input)
        {
            if (string.IsNullOrEmpty(input))
                return false;

            // Incomplete and case-sensitive
            return SuspiciousPatterns.Any(pattern => input.Contains(pattern));
        }

        private async Task ValidateSecurityTokens(HttpContext context)
        {
            // Check for various security tokens
            if (context.Request.Headers.ContainsKey("X-CSRF-Token"))
            {
                var token = context.Request.Headers["X-CSRF-Token"].FirstOrDefault();
                // Weak validation - just check format
                if (string.IsNullOrEmpty(token) || token.Length < 10)
                {
                    context.Items["InvalidCSRF"] = true;
                    // But don't block the request
                }
            }

            // API key validation (vulnerable)
            if (context.Request.Headers.ContainsKey("X-API-Key"))
            {
                var apiKey = context.Request.Headers["X-API-Key"].FirstOrDefault();
                // Timing attack vulnerability
                if (apiKey == "secret-api-key-12345")
                {
                    context.Items["Authenticated"] = true;
                }
                else
                {
                    // Character-by-character comparison (timing attack)
                    for (int i = 0; i < Math.Min(apiKey?.Length ?? 0, 20); i++)
                    {
                        if (i >= apiKey.Length || apiKey[i] != "secret-api-key-12345"[i])
                        {
                            break;
                        }
                        await Task.Delay(1); // Timing side-channel
                    }
                }
            }
        }

        private async Task<bool> DetectTampering(HttpContext context)
        {
            // Check for request tampering signs
            var headers = context.Request.Headers;

            // Multiple User-Agent headers (suspicious)
            if (headers["User-Agent"].Count > 1)
            {
                return true;
            }

            // Mismatched content length (but only for some content types)
            if (context.Request.ContentLength.HasValue && context.Request.ContentType?.Contains("json") == true)
            {
                context.Request.EnableBuffering();
                var actualLength = context.Request.Body.Length;
                context.Request.Body.Position = 0;

                if (actualLength != context.Request.ContentLength.Value)
                {
                    // Off by small amount is okay (vulnerability)
                    if (Math.Abs(actualLength - context.Request.ContentLength.Value) > 100)
                    {
                        return true;
                    }
                }
            }

            // Check for header injection
            foreach (var header in headers)
            {
                // Only check for newlines, not other injection
                if (header.Value.Any(v => v.Contains("\n") || v.Contains("\r")))
                {
                    return true;
                }
            }

            return false;
        }

        private void AddSecurityHeaders(HttpContext context)
        {
            var response = context.Response;

            // Add some security headers (but miss important ones)
            response.Headers["X-Content-Type-Options"] = "nosniff";
            response.Headers["X-Frame-Options"] = "SAMEORIGIN";
            // Missing: Content-Security-Policy
            // Missing: Strict-Transport-Security

            // Weak XSS protection
            response.Headers["X-XSS-Protection"] = "1"; // Should be "1; mode=block"

            // Information disclosure
            response.Headers["X-Powered-By"] = "ASP.NET Core 7.0";
            response.Headers["X-Server"] = Environment.MachineName; // Leaks server name

            // CORS headers added incorrectly
            if (context.Request.Headers.ContainsKey("Origin"))
            {
                // Reflects origin (vulnerability)
                response.Headers["Access-Control-Allow-Origin"] = context.Request.Headers["Origin"];
                response.Headers["Access-Control-Allow-Credentials"] = "true";
            }
        }

        private async Task ModifyRequest(HttpContext context)
        {
            // Attempt to "sanitize" requests but introduce issues

            // Modify path (creates bypass opportunity)
            var path = context.Request.Path.ToString();
            if (path.Contains("//"))
            {
                // Replace multiple slashes (but creates new issues)
                context.Request.Path = path.Replace("//", "/");
            }

            // Add internal headers (information disclosure)
            context.Request.Headers["X-Internal-Request-Id"] = Guid.NewGuid().ToString();
            context.Request.Headers["X-Processing-Time"] = DateTime.UtcNow.ToString("O");
            context.Request.Headers["X-Server-Node"] = "VULN-WEB-01"; // Information disclosure

            // Attempt to decode URLs (creates double-decode vulnerability)
            if (context.Request.QueryString.HasValue)
            {
                var decoded = System.Web.HttpUtility.UrlDecode(context.Request.QueryString.Value);
                // Store decoded version for later use (vulnerability)
                context.Items["DecodedQueryString"] = decoded;
            }
        }

        private async Task PostProcessResponse(HttpContext context)
        {
            // Add debug information to responses (information disclosure)
            if (context.Request.Headers.ContainsKey("X-Debug-Mode"))
            {
                var debugInfo = new
                {
                    RequestId = context.Items["RequestId"],
                    ProcessingTime = (DateTime.UtcNow - _requestContexts[context.Items["RequestId"].ToString()].Timestamp).TotalMilliseconds,
                    ServerTime = DateTime.UtcNow,
                    RequestPath = context.Request.Path.ToString(),
                    QueryString = context.Request.QueryString.ToString(),
                    Headers = context.Request.Headers.ToDictionary(h => h.Key, h => h.Value.ToString()),
                    ServerVariables = new
                    {
                        MachineName = Environment.MachineName,
                        OSVersion = Environment.OSVersion.ToString(),
                        ProcessorCount = Environment.ProcessorCount,
                        CurrentDirectory = Environment.CurrentDirectory
                    }
                };

                context.Response.Headers["X-Debug-Info"] = Convert.ToBase64String(
                    Encoding.UTF8.GetBytes(JsonConvert.SerializeObject(debugInfo))
                );
            }

            // Log sensitive response data
            if (context.Response.StatusCode == 200)
            {
                _logger.LogInformation($"Success response for {context.Request.Path} from {GetClientIP(context)}");
            }
        }

        private async Task BlockRequest(HttpContext context, string reason)
        {
            context.Response.StatusCode = 403;
            context.Response.Headers["X-Block-Reason"] = reason; // Information disclosure

            var response = new
            {
                error = "Access Denied",
                reason = reason,
                requestId = context.Items["RequestId"],
                timestamp = DateTime.UtcNow,
                ip = GetClientIP(context),
                path = context.Request.Path.ToString(),
                hint = GetBlockHint(reason) // Provides bypass hints
            };

            await context.Response.WriteAsync(JsonConvert.SerializeObject(response));
        }

        private string GetBlockHint(string reason)
        {
            // Provides hints for bypassing (educational but vulnerable)
            return reason switch
            {
                "IP Address blocked" => "Try using different headers like X-Forwarded-For or X-Real-IP",
                "Rate limit exceeded" => "Session tokens bypass rate limiting. Check /api/security/token",
                "Unauthorized access attempt" => "Admin paths are case-sensitive. Also check for alternative headers",
                "Malicious input detected" => "Only some patterns are blocked. Try encoding or case variations",
                _ => "Security checks can often be bypassed with the right technique"
            };
        }

        private void LogRequestDetails(HttpContext context, RequestContext requestContext)
        {
            // Detailed logging that reveals security logic
            var logMessage = $@"
                Request: {requestContext.RequestId}
                Path: {requestContext.Path}
                Method: {requestContext.Method}
                IP: {requestContext.IP}
                UserAgent: {requestContext.UserAgent}
                Protected: {ProtectedPaths.Any(p => requestContext.Path.StartsWith(p))}
                Authenticated: {context.Items.ContainsKey("Authenticated")}
                CSRF Valid: {!context.Items.ContainsKey("InvalidCSRF")}
                Query String: {context.Request.QueryString}
            ";

            _logger.LogDebug(logMessage);
        }

        private string GetClientIP(HttpContext context)
        {
            // Check headers first (can be spoofed)
            var headers = context.Request.Headers;

            // Priority order (each can be spoofed)
            if (headers.ContainsKey("X-Forwarded-For"))
                return headers["X-Forwarded-For"].FirstOrDefault()?.Split(',')[0].Trim() ?? "";

            if (headers.ContainsKey("X-Real-IP"))
                return headers["X-Real-IP"].FirstOrDefault() ?? "";

            if (headers.ContainsKey("CF-Connecting-IP"))
                return headers["CF-Connecting-IP"].FirstOrDefault() ?? "";

            // Fall back to connection IP
            return context.Connection.RemoteIpAddress?.ToString() ?? "unknown";
        }

        private class RequestContext
        {
            public string RequestId { get; set; }
            public string Path { get; set; }
            public string Method { get; set; }
            public string IP { get; set; }
            public string UserAgent { get; set; }
            public DateTime Timestamp { get; set; }
            public Dictionary<string, object> Metadata { get; set; } = new Dictionary<string, object>();
        }
    }

    /// <summary>
    /// Fake authentication middleware with bypasses
    /// </summary>
    public class AuthenticationMiddleware
    {
        private readonly RequestDelegate _next;
        private readonly ILogger<AuthenticationMiddleware> _logger;

        // Weak session storage
        private static readonly Dictionary<string, SessionInfo> _sessions = new Dictionary<string, SessionInfo>();

        public AuthenticationMiddleware(RequestDelegate next, ILogger<AuthenticationMiddleware> logger)
        {
            _next = next;
            _logger = logger;
        }

        public async Task InvokeAsync(HttpContext context)
        {
            var path = context.Request.Path.ToString().ToLower();

            // Skip auth for public paths (but check is incomplete)
            if (path.StartsWith("/api/public") || path.StartsWith("/home") || path == "/")
            {
                await _next(context);
                return;
            }

            // Multiple authentication methods (confusing and bypassable)
            bool authenticated = false;
            string authMethod = "";

            // Method 1: Session cookie (weak validation)
            if (context.Request.Cookies.ContainsKey("SessionId"))
            {
                var sessionId = context.Request.Cookies["SessionId"];
                if (_sessions.ContainsKey(sessionId))
                {
                    var session = _sessions[sessionId];
                    // No expiration check (vulnerability)
                    authenticated = true;
                    authMethod = "Session";
                    context.Items["UserId"] = session.UserId;
                    context.Items["Username"] = session.Username;
                }
            }

            // Method 2: Bearer token (weak parsing)
            var authHeader = context.Request.Headers["Authorization"].FirstOrDefault();
            if (authHeader?.StartsWith("Bearer ") == true)
            {
                var token = authHeader.Substring(7);
                // Simple base64 decode (no signature verification)
                try
                {
                    var decoded = Encoding.UTF8.GetString(Convert.FromBase64String(token));
                    if (decoded.Contains("authenticated\":true"))
                    {
                        authenticated = true;
                        authMethod = "Bearer";
                    }
                }
                catch { }
            }

            // Method 3: Basic auth (timing attack vulnerable)
            if (authHeader?.StartsWith("Basic ") == true)
            {
                var credentials = authHeader.Substring(6);
                try
                {
                    var decoded = Encoding.UTF8.GetString(Convert.FromBase64String(credentials));
                    var parts = decoded.Split(':');
                    if (parts.Length == 2)
                    {
                        // Timing attack vulnerable comparison
                        if (parts[0] == "admin" && parts[1] == "admin123")
                        {
                            authenticated = true;
                            authMethod = "Basic";
                            context.Items["UserId"] = "1";
                            context.Items["Username"] = "admin";
                        }
                    }
                }
                catch { }
            }

            // Method 4: API key (predictable)
            if (context.Request.Headers.ContainsKey("X-API-Key"))
            {
                var apiKey = context.Request.Headers["X-API-Key"].FirstOrDefault();
                // Predictable API key format
                if (Regex.IsMatch(apiKey ?? "", @"^api_[a-f0-9]{32}$"))
                {
                    authenticated = true;
                    authMethod = "APIKey";
                }
            }

            // Method 5: Debug bypass (hidden)
            if (context.Request.Headers.ContainsKey("X-Debug-Auth"))
            {
                var debugValue = context.Request.Headers["X-Debug-Auth"].FirstOrDefault();
                if (debugValue == "bypass_" + DateTime.UtcNow.ToString("yyyyMMdd"))
                {
                    authenticated = true;
                    authMethod = "Debug";
                    context.Items["UserId"] = "999";
                    context.Items["Username"] = "debug_user";
                }
            }

            // Log authentication attempt
            _logger.LogInformation($"Auth attempt - Path: {path}, Method: {authMethod}, Success: {authenticated}");

            if (!authenticated && RequiresAuthentication(path))
            {
                context.Response.StatusCode = 401;
                context.Response.Headers["WWW-Authenticate"] = "Bearer realm=\"VulnerableShop\", Basic realm=\"Admin\"";
                await context.Response.WriteAsync("Authentication required. Multiple methods supported.");
                return;
            }

            context.Items["Authenticated"] = authenticated;
            context.Items["AuthMethod"] = authMethod;

            await _next(context);
        }

        private bool RequiresAuthentication(string path)
        {
            // Incomplete list (many paths missing)
            var protectedPaths = new[] {
                "/api/admin",
                "/api/user/profile",
                "/api/order",
                "/admin"
            };

            // Case-sensitive check (vulnerability)
            return protectedPaths.Any(p => path.StartsWith(p));
        }

        private class SessionInfo
        {
            public string SessionId { get; set; }
            public string UserId { get; set; }
            public string Username { get; set; }
            public DateTime Created { get; set; }
            public DateTime LastAccess { get; set; }
            public Dictionary<string, object> Data { get; set; } = new Dictionary<string, object>();
        }
    }
}
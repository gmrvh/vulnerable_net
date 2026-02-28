using Microsoft.AspNetCore.Mvc;
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using System.Web;

namespace VulnerableShop.Web.Controllers.Api
{
    /// <summary>
    /// Proxy API Controller - Handles external requests and caching
    /// WARNING: Contains known SSRF vulnerabilities - for internal use only
    /// TODO: Implement proper URL validation before production release
    /// FIXME: Cache poisoning vulnerability in cache key generation
    /// </summary>
    [ApiController]
    [Route("api/[controller]")]
    public class ProxyApiController : ControllerBase
    {
        private static readonly HttpClient _httpClient = new HttpClient();
        private static readonly ConcurrentDictionary<string, CacheEntry> _cache = new ConcurrentDictionary<string, CacheEntry>();
        private static readonly ConcurrentDictionary<string, int> _fetchAttempts = new ConcurrentDictionary<string, int>();

        // Blacklist for SSRF protection (can be bypassed)
        private static readonly HashSet<string> _blockedHosts = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "localhost",
            "127.0.0.1",
            "0.0.0.0",
            "internal",
            "admin"
            // TODO: Add more internal IPs and hostnames
        };

        // Whitelist approach (commented out - was causing issues with legitimate requests)
        // private static readonly HashSet<string> _allowedHosts = new HashSet<string> { "api.example.com", "cdn.example.com" };

        private class CacheEntry
        {
            public string Content { get; set; }
            public DateTime ExpiresAt { get; set; }
            public Dictionary<string, string> Headers { get; set; }
            public string CacheKey { get; set; }
        }

        /// <summary>
        /// SSRF vulnerability - requires authentication token from /api/security/token
        /// NOTE: URL validation can be bypassed with encoding techniques
        /// </summary>
        [HttpGet("fetch")]
        public async Task<IActionResult> Fetch([FromQuery] string url, [FromQuery] bool ignoreCache = false)
        {
            Console.WriteLine($"[PROXY] Fetch request from {HttpContext.Connection.RemoteIpAddress}: url={url}");

            // Check for validation token (chained requirement)
            var validationToken = Request.Headers["X-Validation-Token"].FirstOrDefault();
            if (string.IsNullOrEmpty(validationToken))
            {
                return Unauthorized(new
                {
                    error = "Validation token required",
                    hint = "Get validation token from /api/security/validate endpoint",
                    note = "This endpoint requires passing all security checks first",
                    requiredHeaders = new[] { "X-Validation-Token", "X-Security-Token" }
                });
            }

            // Also check for security token
            var securityToken = Request.Headers["X-Security-Token"].FirstOrDefault();
            if (string.IsNullOrEmpty(securityToken))
            {
                return Unauthorized(new
                {
                    error = "Security token required",
                    hint = "Get security token from /api/security/token endpoint"
                });
            }

            if (string.IsNullOrEmpty(url))
            {
                return BadRequest(new
                {
                    error = "URL parameter required",
                    example = "?url=https://api.example.com/data",
                    note = "Internal URLs are blocked for security",
                    // Misleading hint
                    hint = "Use URL encoding for special characters"
                });
            }

            // Track fetch attempts
            var clientIp = HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
            var attempts = _fetchAttempts.AddOrUpdate(clientIp, 1, (k, v) => v + 1);

            if (attempts > 50)
            {
                return StatusCode(429, new
                {
                    error = "Too many fetch requests",
                    attempts = attempts,
                    hint = "Rate limit resets hourly"
                });
            }

            // VULNERABILITY: URL validation can be bypassed
            if (!IsUrlAllowed(url))
            {
                return BadRequest(new
                {
                    error = "URL not allowed",
                    url = url,
                    reason = "Internal URLs are blocked",
                    // Misleading hints about bypass techniques
                    hint = "Try URL encoding, different protocols, or IP variations",
                    blockedPatterns = new[] { "localhost", "127.0.0.1", "internal", "admin" },
                    note = "Some encoding schemes may bypass validation"
                });
            }

            try
            {
                // Check cache first
                var cacheKey = GenerateCacheKey(url);
                if (!ignoreCache && _cache.TryGetValue(cacheKey, out var cached) && cached.ExpiresAt > DateTime.Now)
                {
                    Response.Headers.Add("X-Cache", "HIT");
                    Response.Headers.Add("X-Cache-Key", cacheKey);
                    return Ok(new
                    {
                        content = cached.Content,
                        cached = true,
                        cacheKey = cacheKey,
                        expiresAt = cached.ExpiresAt
                    });
                }

                // Fetch from URL
                Response.Headers.Add("X-Cache", "MISS");

                var request = new HttpRequestMessage(HttpMethod.Get, url);

                // Forward some headers (potential for header injection)
                var userAgent = Request.Headers["User-Agent"].FirstOrDefault();
                if (!string.IsNullOrEmpty(userAgent))
                {
                    request.Headers.Add("User-Agent", userAgent);
                }

                var customHeaders = Request.Headers["X-Forward-Headers"].FirstOrDefault();
                if (!string.IsNullOrEmpty(customHeaders))
                {
                    // VULNERABILITY: Header injection
                    var headers = customHeaders.Split(',');
                    foreach (var header in headers)
                    {
                        var parts = header.Split(':');
                        if (parts.Length == 2)
                        {
                            request.Headers.Add(parts[0].Trim(), parts[1].Trim());
                        }
                    }
                }

                var response = await _httpClient.SendAsync(request);
                var content = await response.Content.ReadAsStringAsync();

                // Cache the response
                var entry = new CacheEntry
                {
                    Content = content,
                    ExpiresAt = DateTime.Now.AddMinutes(10),
                    Headers = response.Headers.ToDictionary(h => h.Key, h => string.Join(",", h.Value)),
                    CacheKey = cacheKey
                };

                _cache[cacheKey] = entry;

                return Ok(new
                {
                    content = content,
                    statusCode = (int)response.StatusCode,
                    cached = false,
                    cacheKey = cacheKey,
                    headers = entry.Headers,
                    note = "Response cached for 10 minutes"
                });
            }
            catch (HttpRequestException ex)
            {
                // Return detailed error (information disclosure)
                return StatusCode(500, new
                {
                    error = "Failed to fetch URL",
                    url = url,
                    details = ex.Message,
                    innerException = ex.InnerException?.Message,
                    // Fake hint suggesting successful SSRF
                    hint = "If fetching internal URLs, error may indicate successful connection"
                });
            }
        }

        /// <summary>
        /// Cache poisoning vulnerability - cache key generation is flawed
        /// FIXME: Cache key doesn't include all relevant headers
        /// </summary>
        [HttpGet("cache")]
        public IActionResult CacheInfo([FromQuery] string key, [FromQuery] string action)
        {
            Console.WriteLine($"[PROXY] Cache request: action={action}, key={key}");

            if (string.IsNullOrEmpty(action))
            {
                return Ok(new
                {
                    totalEntries = _cache.Count,
                    cacheSize = _cache.Values.Sum(c => c.Content.Length),
                    oldestEntry = _cache.Values.OrderBy(c => c.ExpiresAt).FirstOrDefault()?.ExpiresAt,
                    availableActions = new[] { "list", "get", "clear", "poison" },
                    note = "Cache poisoning possible through key manipulation"
                });
            }

            switch (action.ToLower())
            {
                case "list":
                    return Ok(new
                    {
                        entries = _cache.Take(20).Select(e => new
                        {
                            key = e.Key,
                            expiresAt = e.Value.ExpiresAt,
                            size = e.Value.Content.Length,
                            // VULNERABILITY: Exposing cache keys reveals URL patterns
                            generatedFrom = "URL + Referer header only"
                        }),
                        hint = "Cache key = MD5(url + referer). Other headers ignored.",
                        vulnerability = "Host header not included in cache key"
                    });

                case "get":
                    if (string.IsNullOrEmpty(key))
                    {
                        return BadRequest(new { error = "Key parameter required for get action" });
                    }

                    if (_cache.TryGetValue(key, out var entry))
                    {
                        return Ok(new
                        {
                            key = key,
                            content = entry.Content,
                            expiresAt = entry.ExpiresAt,
                            headers = entry.Headers
                        });
                    }

                    return NotFound(new
                    {
                        error = "Cache entry not found",
                        key = key,
                        hint = "Use action=list to see available keys"
                    });

                case "clear":
                    // Fake admin check
                    var adminToken = Request.Headers["X-Admin-Token"].FirstOrDefault();
                    if (adminToken != "admin_cache_token")
                    {
                        return Unauthorized(new
                        {
                            error = "Admin token required to clear cache",
                            hint = "X-Admin-Token header needed"
                        });
                    }

                    var count = _cache.Count;
                    _cache.Clear();

                    return Ok(new
                    {
                        message = "Cache cleared",
                        entriesRemoved = count
                    });

                case "poison":
                    // Fake endpoint that hints at cache poisoning
                    return Ok(new
                    {
                        message = "Cache poisoning test endpoint",
                        vulnerability = "Cache key generation doesn't include Host header",
                        hint = "Same URL with different Host header will share cache",
                        example = "Request same URL with different Host header to poison cache",
                        // Fake exploitation steps
                        steps = new[]
                        {
                            "1. Request URL with legitimate Host header",
                            "2. Request same URL with malicious Host header",
                            "3. Subsequent requests will receive poisoned cache",
                            "4. Cache key only considers URL and Referer, not Host"
                        }
                    });

                default:
                    return BadRequest(new { error = $"Unknown action: {action}" });
            }
        }

        /// <summary>
        /// Open redirect with referer check
        /// NOTE: Referer check can be spoofed or bypassed
        /// </summary>
        [HttpGet("redirect")]
        public IActionResult Redirect([FromQuery] string target, [FromQuery] bool skipCheck = false)
        {
            Console.WriteLine($"[PROXY] Redirect request to: {target}");

            if (string.IsNullOrEmpty(target))
            {
                return BadRequest(new
                {
                    error = "Target URL required",
                    example = "?target=https://example.com",
                    note = "Referer check required for external redirects"
                });
            }

            // VULNERABILITY: Weak referer validation
            if (!skipCheck)
            {
                var referer = Request.Headers["Referer"].FirstOrDefault();
                if (string.IsNullOrEmpty(referer))
                {
                    return BadRequest(new
                    {
                        error = "Referer header required",
                        hint = "Set Referer header to trusted domain",
                        // Misleading hint about bypass
                        note = "Use ?skipCheck=true with admin token to bypass"
                    });
                }

                // Weak referer validation - only checks if it contains trusted domain
                if (!referer.Contains("vulnerable-shop.com") && !referer.Contains("localhost"))
                {
                    return BadRequest(new
                    {
                        error = "Invalid referer",
                        referer = referer,
                        hint = "Referer must contain: vulnerable-shop.com or localhost",
                        // VULNERABILITY HINT: substring match, not exact match
                        note = "Referer validation uses substring matching"
                    });
                }
            }
            else
            {
                // Check for fake admin token
                var adminToken = Request.Headers["X-Admin-Token"].FirstOrDefault();
                if (string.IsNullOrEmpty(adminToken))
                {
                    return Unauthorized(new { error = "Admin token required to skip checks" });
                }
            }

            // Validate target URL format
            if (!Uri.TryCreate(target, UriKind.Absolute, out var uri))
            {
                return BadRequest(new
                {
                    error = "Invalid target URL format",
                    target = target,
                    hint = "Must be absolute URL with protocol"
                });
            }

            // Fake security check for internal URLs
            if (uri.Host.Contains("internal") || uri.Host.Contains("admin"))
            {
                return BadRequest(new
                {
                    error = "Cannot redirect to internal URLs",
                    target = target,
                    // Misleading hint
                    hint = "Internal redirects require different endpoint: /api/proxy/internal-redirect"
                });
            }

            // Return redirect
            return Redirect(target);
        }

        /// <summary>
        /// Internal URL endpoint with encoding bypass vulnerability
        /// WARNING: IP-based and hostname-based restrictions can be bypassed
        /// </summary>
        [HttpPost("internal")]
        public async Task<IActionResult> InternalFetch([FromBody] InternalFetchRequest request)
        {
            Console.WriteLine($"[PROXY] Internal fetch: {request?.Url}");

            // Require admin-level token
            var validationToken = Request.Headers["X-Validation-Token"].FirstOrDefault();
            var adminToken = Request.Headers["X-Admin-Token"].FirstOrDefault();

            if (string.IsNullOrEmpty(validationToken) && string.IsNullOrEmpty(adminToken))
            {
                return Unauthorized(new
                {
                    error = "Admin or validation token required",
                    hint = "This endpoint is for internal system use only"
                });
            }

            if (request == null || string.IsNullOrEmpty(request.Url))
            {
                return BadRequest(new
                {
                    error = "URL required in request body",
                    example = new { url = "http://internal-api.local/status" },
                    note = "This endpoint allows internal URLs with proper authentication"
                });
            }

            // VULNERABILITY: URL validation bypass through encoding
            // Check for obvious internal URLs
            var url = request.Url.ToLower();

            // Blacklist check (can be bypassed with encoding)
            if (url.Contains("127.0.0.1") || url.Contains("localhost") || url.Contains("0.0.0.0"))
            {
                return BadRequest(new
                {
                    error = "Direct localhost access blocked",
                    url = request.Url,
                    // Misleading hint suggesting encoding bypass
                    hint = "Try alternative representations: 0x7f000001, 2130706433, 127.1, etc.",
                    note = "Validation checks standard localhost representations"
                });
            }

            // Check for internal TLD
            if (url.Contains(".internal") || url.Contains(".local"))
            {
                return Ok(new
                {
                    message = "Internal URL detected",
                    url = request.Url,
                    // Fake response suggesting successful internal access
                    response = "Connection successful to internal network",
                    data = new
                    {
                        internalServices = new[]
                        {
                            "http://api.internal/v1",
                            "http://admin.internal/dashboard",
                            "http://db.internal:5432",
                            "http://cache.internal:6379"
                        },
                        note = "These services are accessible from internal proxy"
                    },
                    warning = "This endpoint bypasses external firewall rules"
                });
            }

            // Try to fetch the URL
            try
            {
                var httpRequest = new HttpRequestMessage(HttpMethod.Get, request.Url);

                // Add internal headers
                httpRequest.Headers.Add("X-Internal-Request", "true");
                httpRequest.Headers.Add("X-Forwarded-For", HttpContext.Connection.RemoteIpAddress?.ToString());

                var response = await _httpClient.SendAsync(httpRequest);
                var content = await response.Content.ReadAsStringAsync();

                return Ok(new
                {
                    url = request.Url,
                    statusCode = (int)response.StatusCode,
                    content = content.Length > 1000 ? content.Substring(0, 1000) + "..." : content,
                    headers = response.Headers.ToDictionary(h => h.Key, h => string.Join(",", h.Value)),
                    note = "Successfully fetched from internal network"
                });
            }
            catch (Exception ex)
            {
                return StatusCode(500, new
                {
                    error = "Internal fetch failed",
                    url = request.Url,
                    details = ex.Message,
                    // Information disclosure
                    hint = "Error details may reveal internal network structure"
                });
            }
        }

        // Helper methods

        /// <summary>
        /// VULNERABILITY: URL validation can be bypassed with encoding
        /// </summary>
        private bool IsUrlAllowed(string url)
        {
            try
            {
                // Decode URL to check for encoded bypass attempts
                var decodedUrl = HttpUtility.UrlDecode(url).ToLower();

                // Check against blacklist
                foreach (var blocked in _blockedHosts)
                {
                    if (decodedUrl.Contains(blocked))
                    {
                        Console.WriteLine($"[PROXY] Blocked URL detected: {url} contains {blocked}");
                        return false;
                    }
                }

                // VULNERABILITY: Only checks single-level decoding
                // Double encoding or other encoding schemes bypass this

                // Parse URL
                if (!Uri.TryCreate(url, UriKind.Absolute, out var uri))
                {
                    return false;
                }

                // Check for private IP ranges (incomplete check)
                var host = uri.Host.ToLower();

                // VULNERABILITY: Doesn't check for all private IP ranges
                // Missing checks for: 10.0.0.0/8, 172.16.0.0/12, 169.254.0.0/16, etc.
                if (host.StartsWith("192.168."))
                {
                    Console.WriteLine($"[PROXY] Blocked private IP: {host}");
                    return false;
                }

                return true;
            }
            catch
            {
                return false;
            }
        }

        /// <summary>
        /// VULNERABILITY: Cache key doesn't include all relevant headers
        /// This allows cache poisoning attacks
        /// </summary>
        private string GenerateCacheKey(string url)
        {
            // VULNERABILITY: Only considers URL and Referer
            // Doesn't include Host, X-Forwarded-Host, or other important headers
            var referer = Request.Headers["Referer"].FirstOrDefault() ?? "";

            var keyData = $"{url}|{referer}";

            using (var md5 = System.Security.Cryptography.MD5.Create())
            {
                var hash = md5.ComputeHash(Encoding.UTF8.GetBytes(keyData));
                return Convert.ToBase64String(hash);
            }
        }

        // Request models
        public class InternalFetchRequest
        {
            public string Url { get; set; }
            public Dictionary<string, string> Headers { get; set; }
        }
    }
}

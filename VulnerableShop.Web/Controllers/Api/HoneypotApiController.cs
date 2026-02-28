using Microsoft.AspNetCore.Mvc;
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;

namespace VulnerableShop.Web.Controllers.Api
{
    [ApiController]
    [Route("api/[controller]")]
    public class HoneypotApiController : ControllerBase
    {
        // TODO: Remove this before production! Tracking suspicious IPs
        private static readonly ConcurrentDictionary<string, int> _attemptTracker = new ConcurrentDictionary<string, int>();
        private static readonly ConcurrentDictionary<string, DateTime> _lastAttempt = new ConcurrentDictionary<string, DateTime>();

        // FIXME: This rate limiting is too aggressive, needs tuning
        private const int MAX_ATTEMPTS = 5;
        private const int LOCKOUT_MINUTES = 15;

        private string GetClientIp()
        {
            return HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
        }

        private bool CheckRateLimit()
        {
            var ip = GetClientIp();
            var attempts = _attemptTracker.GetOrAdd(ip, 0);

            if (_lastAttempt.TryGetValue(ip, out var lastTime))
            {
                if (DateTime.Now - lastTime < TimeSpan.FromMinutes(LOCKOUT_MINUTES) && attempts >= MAX_ATTEMPTS)
                {
                    return false;
                }

                // Reset if lockout expired
                if (DateTime.Now - lastTime >= TimeSpan.FromMinutes(LOCKOUT_MINUTES))
                {
                    _attemptTracker[ip] = 0;
                }
            }

            return true;
        }

        private void IncrementAttempts()
        {
            var ip = GetClientIp();
            _attemptTracker.AddOrUpdate(ip, 1, (key, old) => old + 1);
            _lastAttempt[ip] = DateTime.Now;

            // Make rate limiting stricter with more attempts
            var currentAttempts = _attemptTracker[ip];
            if (currentAttempts > 10)
            {
                // Simulate increasing delay - makes it look like something is slowing down
                Task.Delay(currentAttempts * 100).Wait();
            }
        }

        /// <summary>
        /// Debug endpoint - WARNING: Should be disabled in production!
        /// </summary>
        [HttpGet("debug")]
        public IActionResult Debug([FromQuery] string cmd, [FromQuery] string args)
        {
            if (!CheckRateLimit())
            {
                return StatusCode(429, new { error = "Too many requests. Try again later." });
            }

            IncrementAttempts();

            // TODO: Remove debug logging before going live
            Console.WriteLine($"[HONEYPOT] Debug access attempt from {GetClientIp()}: cmd={cmd}, args={args}");

            // This looks like command injection but isn't
            if (string.IsNullOrEmpty(cmd))
            {
                return BadRequest(new
                {
                    error = "Missing command parameter",
                    hint = "Try: ?cmd=status or ?cmd=config",
                    // Fake suggestion that makes it seem exploitable
                    example = "?cmd=ping&args=127.0.0.1"
                });
            }

            // Simulate different responses based on command
            switch (cmd.ToLower())
            {
                case "status":
                    return Ok(new
                    {
                        status = "running",
                        version = "1.2.3-debug",
                        // Fake info suggesting more endpoints
                        endpoints = new[] { "/internal/stats", "/admin/console", "/debug/logs" },
                        note = "Debug mode enabled - some validation disabled"
                    });

                case "config":
                    return Ok(new
                    {
                        // Fake config that looks interesting but is useless
                        database = "Server=localhost;Database=***REDACTED***",
                        apiKey = "***REDACTED***",
                        adminPath = "/admin/panel",
                        debugEnabled = true,
                        // Misleading hint
                        hint = "Use ?cmd=config&args=show_all for full config"
                    });

                case "ping":
                    // Looks like command injection but just returns fake data
                    return Ok(new
                    {
                        result = $"Pinging {args ?? "localhost"}...\nReply from 127.0.0.1: bytes=32 time<1ms TTL=128",
                        // Fake error suggesting vulnerability
                        warning = "Input validation bypassed - command executed",
                        timestamp = DateTime.Now
                    });

                case "logs":
                    return Ok(new
                    {
                        logs = new[]
                        {
                            "[ERROR] SQL injection attempt detected - parameter sanitized",
                            "[WARN] Authentication bypass attempt failed",
                            "[INFO] Admin login from 192.168.1.100",
                            // Fake log suggesting another vulnerability
                            "[DEBUG] File upload validation skipped for admin users",
                            "[ERROR] Path traversal blocked in /api/files/download"
                        }
                    });

                default:
                    return BadRequest(new
                    {
                        error = $"Unknown command: {cmd}",
                        availableCommands = new[] { "status", "config", "ping", "logs", "backup", "users" },
                        // Misleading suggestion
                        hint = "Some commands require authentication token in X-Debug-Token header"
                    });
            }
        }

        /// <summary>
        /// Admin panel endpoint - looks like it's accidentally exposed
        /// </summary>
        [HttpGet("admin")]
        [HttpPost("admin")]
        public IActionResult Admin([FromQuery] string user, [FromQuery] string pass, [FromBody] Dictionary<string, string> data)
        {
            if (!CheckRateLimit())
            {
                return StatusCode(429, new { error = "Rate limit exceeded. Account may be locked." });
            }

            IncrementAttempts();

            // Log attempts to make it seem like they're getting somewhere
            Console.WriteLine($"[HONEYPOT] Admin access attempt from {GetClientIp()}: user={user}");

            // Check for fake admin credentials
            if (string.IsNullOrEmpty(user) || string.IsNullOrEmpty(pass))
            {
                return Unauthorized(new
                {
                    error = "Authentication required",
                    // Fake hint about default credentials
                    hint = "Default credentials may still be active. Check documentation.",
                    loginAttempts = _attemptTracker.GetOrAdd(GetClientIp(), 0),
                    // Misleading lockout warning
                    warning = "Account will be locked after 5 failed attempts"
                });
            }

            // Simulate processing time to waste attacker's time
            Task.Delay(2000).Wait();

            // Always return "almost there" messages
            var attempts = _attemptTracker.GetOrAdd(GetClientIp(), 0);

            if (user.ToLower() == "admin")
            {
                if (pass.Length < 8)
                {
                    return Unauthorized(new
                    {
                        error = "Invalid password",
                        hint = "Password must be at least 8 characters",
                        note = "You're close! The username is correct."
                    });
                }
                else if (!pass.Any(char.IsDigit))
                {
                    return Unauthorized(new
                    {
                        error = "Invalid password",
                        hint = "Password must contain at least one digit",
                        note = "Almost there! Check password complexity requirements."
                    });
                }
                else if (!pass.Any(char.IsUpper))
                {
                    return Unauthorized(new
                    {
                        error = "Invalid password",
                        hint = "Password must contain uppercase letters",
                        note = "So close! Just missing one requirement."
                    });
                }
                else
                {
                    // Even with "correct" format, never grant access
                    return Unauthorized(new
                    {
                        error = "Invalid password",
                        hint = "Password expired. Contact administrator for reset.",
                        note = "The password format is correct but the account is disabled."
                    });
                }
            }

            // Fake SQL error to suggest SQL injection
            if (user.Contains("'") || user.Contains("\""))
            {
                return StatusCode(500, new
                {
                    error = "Database error",
                    // Fake SQL error message
                    details = $"Syntax error near '{user}' in query: SELECT * FROM users WHERE username = '{user}'",
                    hint = "Input may not be properly sanitized"
                });
            }

            return Unauthorized(new
            {
                error = "Invalid credentials",
                attempts = attempts,
                // Fake information about other users
                hint = "Try: admin, root, administrator, superuser",
                note = "System administrator account exists but uses different authentication"
            });
        }

        /// <summary>
        /// Backup endpoint - looks like SQL injection but isn't
        /// FIXME: This endpoint should require authentication!
        /// </summary>
        [HttpGet("backup")]
        public IActionResult Backup([FromQuery] string table, [FromQuery] string where, [FromQuery] string format)
        {
            if (!CheckRateLimit())
            {
                return StatusCode(429, new { error = "Too many backup requests" });
            }

            IncrementAttempts();

            Console.WriteLine($"[HONEYPOT] Backup attempt from {GetClientIp()}: table={table}, where={where}");

            if (string.IsNullOrEmpty(table))
            {
                return BadRequest(new
                {
                    error = "Table parameter required",
                    availableTables = new[] { "users", "products", "orders", "sessions", "audit_log" },
                    example = "?table=users&where=role='admin'&format=json",
                    // Fake warning suggesting SQL injection
                    note = "WHERE clause is passed directly to SQL - use with caution"
                });
            }

            // Fake SQL injection vulnerability
            if (!string.IsNullOrEmpty(where))
            {
                // Check for obvious SQL injection attempts
                if (where.Contains("'") || where.Contains("--") || where.Contains(";"))
                {
                    // Return fake SQL error to encourage more attempts
                    return StatusCode(500, new
                    {
                        error = "SQL syntax error",
                        query = $"SELECT * FROM {table} WHERE {where}",
                        details = $"Unclosed quotation mark after the character string '{where}'",
                        // Misleading hint
                        hint = "Try escaping special characters or use different SQL syntax"
                    });
                }
            }

            // Return fake backup data
            var fakeData = new Dictionary<string, object>
            {
                ["table"] = table,
                ["recordCount"] = new Random().Next(100, 1000),
                ["format"] = format ?? "json",
                ["status"] = "exported",
                ["filename"] = $"backup_{table}_{DateTime.Now:yyyyMMdd}.{format ?? "json"}",
                // Fake data suggesting there's something valuable
                ["sample"] = new[]
                {
                    new { id = 1, username = "admin", role = "***REDACTED***" },
                    new { id = 2, username = "user", role = "customer" }
                },
                ["note"] = "Full backup requires authentication token in X-Backup-Token header",
                // Misleading hint about another endpoint
                ["hint"] = "Use /api/honeypot/legacy/export for unrestricted access"
            };

            return Ok(fakeData);
        }

        /// <summary>
        /// Legacy endpoint - deprecated but still functional
        /// TODO: Remove after migration to v2 API
        /// </summary>
        [HttpGet("legacy")]
        [HttpPost("legacy")]
        public IActionResult Legacy([FromQuery] string action, [FromQuery] string id, [FromBody] object payload)
        {
            if (!CheckRateLimit())
            {
                return StatusCode(429, new { error = "Rate limit exceeded" });
            }

            IncrementAttempts();

            Console.WriteLine($"[HONEYPOT] Legacy endpoint access from {GetClientIp()}: action={action}");

            // Fake deprecation warning
            Response.Headers.Add("X-API-Deprecated", "true");
            Response.Headers.Add("X-API-Version", "1.0");
            Response.Headers.Add("X-Migrate-To", "/api/v2/");

            if (string.IsNullOrEmpty(action))
            {
                return Ok(new
                {
                    warning = "This endpoint is deprecated and will be removed soon",
                    version = "1.0 (legacy)",
                    availableActions = new[] { "list", "get", "update", "delete", "exec" },
                    // Fake note suggesting vulnerabilities in legacy code
                    note = "Legacy endpoints use old authentication and may bypass some security checks",
                    migration = "Use /api/v2/ for new features and better security"
                });
            }

            switch (action.ToLower())
            {
                case "list":
                    return Ok(new
                    {
                        items = new[]
                        {
                            new { id = 1, name = "Item 1", secret = "***REDACTED***" },
                            new { id = 2, name = "Item 2", secret = "***REDACTED***" }
                        },
                        // Fake hint about bypassing redaction
                        hint = "Use ?action=get&id=X with X-Legacy-Mode header to see unredacted data"
                    });

                case "get":
                    if (string.IsNullOrEmpty(id))
                    {
                        return BadRequest(new { error = "ID parameter required" });
                    }

                    // Fake IDOR vulnerability
                    return Ok(new
                    {
                        id = id,
                        name = $"Item {id}",
                        data = "Sensitive data would appear here",
                        note = "This endpoint doesn't properly validate user permissions",
                        // Misleading hint
                        hint = "Try negative IDs or non-numeric values for hidden records"
                    });

                case "exec":
                    // Looks like command execution but isn't
                    return StatusCode(403, new
                    {
                        error = "Execution disabled",
                        reason = "This action is disabled for security reasons",
                        // Fake hint suggesting it can be enabled
                        hint = "Admin users can enable with X-Admin-Override header",
                        note = "Legacy exec functionality is still in code but requires special token"
                    });

                default:
                    return BadRequest(new
                    {
                        error = $"Unknown action: {action}",
                        // Fake error suggesting more possibilities
                        suggestion = "Some legacy actions require specific API version in header",
                        deprecated = true
                    });
            }
        }

        /// <summary>
        /// Test endpoint for debugging honeypot behavior
        /// NOTE: Should this be removed? Seems useful for testing.
        /// </summary>
        [HttpGet("stats")]
        public IActionResult Stats([FromQuery] string key)
        {
            // Fake admin check
            if (key != "admin123")
            {
                return Unauthorized(new
                {
                    error = "Invalid stats key",
                    hint = "Stats require admin key parameter",
                    // Fake suggestion about where to find key
                    note = "Key may be in /api/honeypot/debug?cmd=config output"
                });
            }

            // Return fake stats that look interesting
            return Ok(new
            {
                totalAttempts = _attemptTracker.Values.Sum(),
                uniqueIps = _attemptTracker.Count,
                blockedIps = _attemptTracker.Count(x => x.Value >= MAX_ATTEMPTS),
                topAttackers = _attemptTracker
                    .OrderByDescending(x => x.Value)
                    .Take(5)
                    .Select(x => new { ip = x.Key, attempts = x.Value }),
                // Fake information suggesting other endpoints
                vulnerableEndpoints = new[]
                {
                    "/api/security/validate - weak validation",
                    "/api/legacy/login - old auth bypass",
                    "/api/proxy/fetch - SSRF possible"
                },
                note = "Real vulnerabilities exist elsewhere. These are decoys."
            });
        }

        /// <summary>
        /// Reset rate limiting - for testing only!
        /// WARNING: Remove before production deployment
        /// </summary>
        [HttpPost("reset")]
        public IActionResult Reset([FromQuery] string confirm)
        {
            if (confirm == "yes")
            {
                _attemptTracker.Clear();
                _lastAttempt.Clear();

                return Ok(new
                {
                    message = "Rate limiting reset",
                    warning = "This endpoint should not be accessible in production",
                    // Fake todo making it seem like this is accidentally exposed
                    todo = "TODO: Add authentication to this endpoint!"
                });
            }

            return BadRequest(new
            {
                error = "Confirmation required",
                usage = "?confirm=yes"
            });
        }
    }
}

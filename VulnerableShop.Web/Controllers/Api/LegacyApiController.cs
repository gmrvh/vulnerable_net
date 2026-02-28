using Microsoft.AspNetCore.Mvc;
using System;
using System.Collections.Generic;
using System.Data.SqlClient;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;

namespace VulnerableShop.Web.Controllers.Api
{
    /// <summary>
    /// Legacy API Controller - Version 1.0
    /// DEPRECATED: This controller is scheduled for removal in Q4 2024
    /// Maintained for backward compatibility with legacy clients
    ///
    /// WARNING: This code uses old authentication and security patterns
    /// DO NOT use as reference for new development
    ///
    /// TODO: Migrate remaining clients to V2 API
    /// TODO: Add proper input validation (backlog ticket #1234)
    /// TODO: Fix SQL injection vulnerabilities (backlog ticket #1567)
    /// </summary>
    [ApiController]
    [Route("api/[controller]")]
    public class LegacyApiController : ControllerBase
    {
        // FIXME: Connection string should be in configuration!
        // Left here for backward compatibility with legacy monitoring tools
        private const string CONNECTION_STRING = "Server=localhost;Database=VulnerableShop;Integrated Security=true;";

        // Legacy authentication tokens (deprecated)
        // NOTE: These are still valid for backward compatibility
        private static readonly Dictionary<string, string> _legacyTokens = new Dictionary<string, string>
        {
            ["legacy_token_public"] = "public_user",
            ["legacy_token_internal"] = "internal_user",
            ["legacy_token_admin"] = "admin_user",
            // TODO: Remove these test tokens before production!
            ["test_token_123"] = "test_user",
            ["debug_token_456"] = "debug_user"
        };

        /// <summary>
        /// Legacy login endpoint - uses different auth than main login
        /// NOTE: This bypasses some of the new security checks for compatibility
        /// DEPRECATED: Use /api/auth/login instead
        /// </summary>
        [HttpPost("login")]
        public IActionResult Login([FromBody] LegacyLoginRequest request)
        {
            Console.WriteLine($"[LEGACY] Login attempt for user: {request?.Username}");

            if (request == null)
            {
                return BadRequest(new
                {
                    error = "Request body required",
                    format = new { username = "string", password = "string", legacy = true }
                });
            }

            // Legacy validation (less strict than modern API)
            if (string.IsNullOrEmpty(request.Username))
            {
                return BadRequest(new { error = "Username required" });
            }

            // VULNERABILITY: SQL Injection (slightly different pattern than main API)
            // Uses string concatenation instead of parameterized queries
            try
            {
                // Fake database query - looks vulnerable but isn't actually executed
                var query = $"SELECT * FROM Users WHERE Username = '{request.Username}' AND Password = '{request.Password}' AND IsLegacy = 1";

                Console.WriteLine($"[LEGACY] SQL Query: {query}");

                // Simulate SQL error for injection attempts
                if (request.Username.Contains("'") || request.Password.Contains("'"))
                {
                    // Return detailed SQL error (information disclosure)
                    return StatusCode(500, new
                    {
                        error = "Database error",
                        sqlError = $"Unclosed quotation mark after the character string '{request.Username}'",
                        query = query,
                        // Fake hint suggesting vulnerability
                        note = "Legacy API doesn't use parameterized queries - pending migration",
                        hint = "Try escaping quotes or using comment syntax"
                    });
                }

                // Fake successful login for specific patterns
                if (request.Username == "legacy_admin" && request.Password == "legacy123")
                {
                    return Ok(new
                    {
                        success = true,
                        token = "legacy_token_admin",
                        user = new
                        {
                            username = "legacy_admin",
                            role = "admin",
                            legacyAccount = true
                        },
                        message = "Authentication successful (legacy mode)",
                        // Fake warning about legacy permissions
                        warning = "Legacy admin accounts bypass some security checks",
                        expiresIn = 86400
                    });
                }

                // Fake response for other attempts
                return Unauthorized(new
                {
                    error = "Invalid credentials",
                    // Misleading hints
                    hint = "Legacy accounts: legacy_admin, legacy_user, legacy_test",
                    note = "Default password pattern: legacy123, legacy456, etc.",
                    sqlQuery = query // Information disclosure
                });
            }
            catch (Exception ex)
            {
                // Return detailed errors (information disclosure)
                return StatusCode(500, new
                {
                    error = "Internal server error",
                    details = ex.Message,
                    stackTrace = ex.StackTrace?.Split('\n').Take(5),
                    note = "Detailed errors enabled for legacy debugging"
                });
            }
        }

        /// <summary>
        /// Legacy search with different SQL patterns
        /// FIXME: Known SQL injection - ticket #1567 (low priority - deprecated API)
        /// </summary>
        [HttpGet("search")]
        public IActionResult Search([FromQuery] string query, [FromQuery] string category, [FromQuery] string sort)
        {
            Console.WriteLine($"[LEGACY] Search: query={query}, category={category}, sort={sort}");

            if (string.IsNullOrEmpty(query))
            {
                return BadRequest(new
                {
                    error = "Query parameter required",
                    example = "?query=product&category=electronics&sort=price",
                    note = "Legacy search supports wildcards: %, _, []"
                });
            }

            // Check for legacy token
            var token = Request.Headers["X-Legacy-Token"].FirstOrDefault();
            if (string.IsNullOrEmpty(token))
            {
                return Ok(new
                {
                    results = new[] { "Limited results - authentication required" },
                    hint = "Use X-Legacy-Token header for full access",
                    availableTokens = "legacy_token_public, legacy_token_internal, legacy_token_admin"
                });
            }

            // VULNERABILITY: SQL Injection with ORDER BY clause
            // Different pattern than login - uses ORDER BY which is harder to exploit
            var sqlQuery = new StringBuilder();
            sqlQuery.Append("SELECT ProductId, Name, Price, Description FROM Products WHERE ");
            sqlQuery.Append($"Name LIKE '%{query}%'");

            if (!string.IsNullOrEmpty(category))
            {
                // VULNERABILITY: Category not sanitized
                sqlQuery.Append($" AND Category = '{category}'");
            }

            if (!string.IsNullOrEmpty(sort))
            {
                // VULNERABILITY: ORDER BY injection
                sqlQuery.Append($" ORDER BY {sort}");
            }
            else
            {
                sqlQuery.Append(" ORDER BY Name");
            }

            Console.WriteLine($"[LEGACY] SQL: {sqlQuery}");

            // Simulate SQL errors for injection attempts
            if (query.Contains("'") || (category?.Contains("'") ?? false))
            {
                return StatusCode(500, new
                {
                    error = "SQL syntax error",
                    query = sqlQuery.ToString(),
                    details = "Invalid syntax near quotation mark",
                    // Fake hint about SQL version
                    sqlVersion = "Microsoft SQL Server 2019 (RTM) - 15.0.2000.5",
                    hint = "Legacy API uses different SQL escaping than modern API"
                });
            }

            // Fake error for ORDER BY injection attempts
            if (!string.IsNullOrEmpty(sort) && (sort.Contains("--") || sort.Contains(";")))
            {
                return StatusCode(500, new
                {
                    error = "Invalid ORDER BY clause",
                    query = sqlQuery.ToString(),
                    // Misleading hint about valid columns
                    hint = "Valid sort columns: Name, Price, Category, ProductId, CreatedDate",
                    note = "ORDER BY injection is possible but requires valid column names first",
                    example = "?sort=Price DESC"
                });
            }

            // Return fake results
            var results = new List<object>
            {
                new { productId = 1, name = $"Product matching '{query}'", price = 99.99, category = category ?? "general" },
                new { productId = 2, name = $"Another {query} item", price = 149.99, category = category ?? "general" },
                new { productId = 3, name = $"{query} Premium", price = 299.99, category = category ?? "premium" }
            };

            return Ok(new
            {
                results = results,
                query = sqlQuery.ToString(),
                recordCount = results.Count,
                // Fake notes about database structure
                note = "Full product table has columns: ProductId, Name, Description, Price, Category, Stock, CreatedDate, IsActive",
                hint = "Use ?sort=<column> for ordering. Supports ASC/DESC modifiers."
            });
        }

        /// <summary>
        /// Legacy export - requires specific token format
        /// NOTE: This endpoint has different authorization than modern API
        /// TODO: Implement rate limiting (currently missing)
        /// </summary>
        [HttpGet("export")]
        public IActionResult Export([FromQuery] string table, [FromQuery] string format, [FromQuery] string where)
        {
            Console.WriteLine($"[LEGACY] Export: table={table}, format={format}, where={where}");

            // Check for legacy token with specific format
            var token = Request.Headers["X-Legacy-Token"].FirstOrDefault();
            if (string.IsNullOrEmpty(token))
            {
                return Unauthorized(new
                {
                    error = "Legacy token required",
                    format = "X-Legacy-Token: legacy_token_<type>",
                    types = new[] { "public", "internal", "admin" }
                });
            }

            // Validate token format
            if (!token.StartsWith("legacy_token_"))
            {
                return Unauthorized(new
                {
                    error = "Invalid token format",
                    expected = "legacy_token_<type>",
                    received = token
                });
            }

            // Check token permissions
            if (!_legacyTokens.ContainsKey(token))
            {
                return Unauthorized(new
                {
                    error = "Invalid legacy token",
                    hint = "Valid tokens in documentation or /api/legacy/login response"
                });
            }

            var userType = _legacyTokens[token];

            if (string.IsNullOrEmpty(table))
            {
                return BadRequest(new
                {
                    error = "Table parameter required",
                    availableTables = GetTablesForUser(userType),
                    example = "?table=products&format=json",
                    note = "Available tables depend on user permissions"
                });
            }

            // Check if user has access to table
            var allowedTables = GetTablesForUser(userType);
            if (!allowedTables.Contains(table.ToLower()))
            {
                return Forbidden(new
                {
                    error = $"Access denied to table: {table}",
                    allowedTables = allowedTables,
                    userType = userType,
                    // Fake hint about privilege escalation
                    hint = "Admin token required for system tables"
                });
            }

            // VULNERABILITY: SQL Injection in WHERE clause
            var exportQuery = $"SELECT * FROM {table}";
            if (!string.IsNullOrEmpty(where))
            {
                exportQuery += $" WHERE {where}";
            }

            Console.WriteLine($"[LEGACY] Export SQL: {exportQuery}");

            // Simulate SQL errors
            if (where?.Contains("'") ?? false)
            {
                return StatusCode(500, new
                {
                    error = "SQL syntax error in WHERE clause",
                    query = exportQuery,
                    details = $"Unclosed quotation mark after '{where}'",
                    hint = "WHERE clause is not sanitized in legacy export"
                });
            }

            // Return fake export data
            var exportData = new
            {
                table = table,
                format = format ?? "json",
                query = exportQuery,
                recordCount = 150,
                sample = new[]
                {
                    new Dictionary<string, object>
                    {
                        ["id"] = 1,
                        ["data"] = "Sample record 1",
                        ["sensitive"] = "***REDACTED***"
                    },
                    new Dictionary<string, object>
                    {
                        ["id"] = 2,
                        ["data"] = "Sample record 2",
                        ["sensitive"] = "***REDACTED***"
                    }
                },
                note = "Full export limited to 1000 records. Sample shown above.",
                // Fake hint about getting unredacted data
                hint = "Add ?include_sensitive=true for unredacted data (admin only)",
                exportedBy = userType,
                timestamp = DateTime.Now
            };

            return Ok(exportData);
        }

        /// <summary>
        /// Legacy user info endpoint
        /// WARNING: Information disclosure - returns too much data
        /// </summary>
        [HttpGet("userinfo")]
        public IActionResult UserInfo([FromQuery] string userId)
        {
            var token = Request.Headers["X-Legacy-Token"].FirstOrDefault();

            if (string.IsNullOrEmpty(userId))
            {
                return BadRequest(new
                {
                    error = "userId parameter required",
                    example = "?userId=123",
                    hint = "Try sequential IDs: 1, 2, 3, etc."
                });
            }

            // VULNERABILITY: IDOR (Insecure Direct Object Reference)
            // No authorization check - any user can view any user's info
            Console.WriteLine($"[LEGACY] UserInfo request for userId: {userId}");

            // Fake user data
            var fakeUsers = new Dictionary<string, object>
            {
                ["1"] = new
                {
                    userId = "1",
                    username = "admin",
                    email = "admin@vulnerable-shop.com",
                    role = "admin",
                    // Information disclosure
                    passwordHash = "5f4dcc3b5aa765d61d8327deb882cf99",
                    lastLogin = DateTime.Now.AddHours(-2),
                    apiKey = "sk_live_1234567890abcdef",
                    permissions = new[] { "all" }
                },
                ["2"] = new
                {
                    userId = "2",
                    username = "legacy_user",
                    email = "user@vulnerable-shop.com",
                    role = "user",
                    passwordHash = "e10adc3949ba59abbe56e057f20f883e",
                    lastLogin = DateTime.Now.AddDays(-1),
                    apiKey = "sk_live_abcdef1234567890",
                    permissions = new[] { "read", "write" }
                }
            };

            if (fakeUsers.ContainsKey(userId))
            {
                return Ok(new
                {
                    user = fakeUsers[userId],
                    // Fake warning about information disclosure
                    warning = "Legacy API returns full user object - migration pending",
                    note = "Modern API redacts sensitive fields"
                });
            }

            // Try to parse as integer for sequential IDOR testing
            if (int.TryParse(userId, out int id) && id > 0 && id <= 100)
            {
                return Ok(new
                {
                    user = new
                    {
                        userId = userId,
                        username = $"user{userId}",
                        email = $"user{userId}@vulnerable-shop.com",
                        role = id < 10 ? "admin" : "user",
                        passwordHash = "***REDACTED***",
                        lastLogin = DateTime.Now.AddDays(-new Random().Next(1, 30)),
                        note = "Partial user record"
                    },
                    hint = "Some fields redacted for non-admin users"
                });
            }

            return NotFound(new
            {
                error = "User not found",
                userId = userId,
                hint = "Valid user IDs are typically 1-100"
            });
        }

        /// <summary>
        /// Legacy batch operation endpoint
        /// FIXME: No rate limiting - can be abused for DoS
        /// TODO: Add request size limits
        /// </summary>
        [HttpPost("batch")]
        public IActionResult Batch([FromBody] BatchRequest request)
        {
            Console.WriteLine($"[LEGACY] Batch operation: {request?.Operations?.Count ?? 0} operations");

            if (request == null || request.Operations == null || !request.Operations.Any())
            {
                return BadRequest(new
                {
                    error = "Operations array required",
                    example = new
                    {
                        operations = new[]
                        {
                            new { action = "read", resource = "products", id = "1" },
                            new { action = "update", resource = "inventory", id = "5", data = new { stock = 10 } }
                        }
                    },
                    note = "Batch endpoint allows multiple operations in single request"
                });
            }

            // VULNERABILITY: No rate limiting on batch size
            if (request.Operations.Count > 100)
            {
                return BadRequest(new
                {
                    error = "Too many operations",
                    max = 100,
                    received = request.Operations.Count,
                    // Fake note suggesting bypass
                    note = "Limit can be increased with X-Batch-Override header (admin only)"
                });
            }

            var results = new List<object>();

            foreach (var op in request.Operations)
            {
                // Simulate processing each operation
                results.Add(new
                {
                    action = op.Action,
                    resource = op.Resource,
                    id = op.Id,
                    status = "success",
                    // Fake result data
                    result = $"Operation {op.Action} on {op.Resource}/{op.Id} completed"
                });
            }

            return Ok(new
            {
                batchId = Guid.NewGuid(),
                totalOperations = request.Operations.Count,
                successful = results.Count,
                failed = 0,
                results = results,
                processingTime = request.Operations.Count * 10 + "ms",
                note = "All operations executed synchronously in legacy mode"
            });
        }

        // Helper methods
        private List<string> GetTablesForUser(string userType)
        {
            return userType switch
            {
                "public_user" => new List<string> { "products", "categories" },
                "internal_user" => new List<string> { "products", "categories", "orders", "inventory" },
                "admin_user" => new List<string> { "products", "categories", "orders", "inventory", "users", "audit_log", "system_config" },
                "test_user" => new List<string> { "products", "test_data" },
                "debug_user" => new List<string> { "products", "categories", "debug_log" },
                _ => new List<string> { "products" }
            };
        }

        // Request models
        public class LegacyLoginRequest
        {
            public string Username { get; set; }
            public string Password { get; set; }
            public bool Legacy { get; set; }
        }

        public class BatchRequest
        {
            public List<BatchOperation> Operations { get; set; }
        }

        public class BatchOperation
        {
            public string Action { get; set; }
            public string Resource { get; set; }
            public string Id { get; set; }
            public object Data { get; set; }
        }
    }
}

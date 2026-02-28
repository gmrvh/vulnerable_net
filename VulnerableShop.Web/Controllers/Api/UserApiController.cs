using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using VulnerableShop.Core.Models;
using VulnerableShop.Data;
using System.Data.SqlClient;
using System.Data;
using System.Text;
using System.Security.Cryptography;
using Newtonsoft.Json;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;

namespace VulnerableShop.Web.Controllers.Api
{
    [ApiController]
    [Route("api/[controller]")]
    public class UserApiController : ControllerBase
    {
        private readonly ApplicationDbContext _context;
        private readonly IConfiguration _configuration;
        private readonly ILogger<UserApiController> _logger;

        public UserApiController(
            ApplicationDbContext context,
            IConfiguration configuration,
            ILogger<UserApiController> logger)
        {
            _context = context;
            _configuration = configuration;
            _logger = logger;
        }

        // VULNERABLE: Authentication bypass through SQL injection
        [HttpPost("login")]
        public IActionResult Login([FromBody] LoginRequest request)
        {
            try
            {
                _logger.LogInformation($"Login attempt for username: {request.Username}");

                // VULNERABLE: SQL injection in login
                var sql = $"SELECT * FROM Users WHERE Username = '{request.Username}' AND Password = '{request.Password}'";
                _logger.LogDebug($"Login SQL: {sql}");

                var user = _context.Users.FromSqlRaw(sql).FirstOrDefault();

                if (user != null)
                {
                    // Create session token
                    var session = new UserSession
                    {
                        UserId = user.Id,
                        SessionToken = Guid.NewGuid().ToString(),
                        IpAddress = HttpContext.Connection.RemoteIpAddress?.ToString() ?? "",
                        UserAgent = HttpContext.Request.Headers["User-Agent"].ToString()
                    };

                    _context.UserSessions.Add(session);
                    user.LastLogin = DateTime.UtcNow;
                    _context.SaveChanges();

                    _logger.LogInformation($"Login successful for user ID: {user.Id}");

                    // VULNERABLE: Returning sensitive information
                    return Ok(new
                    {
                        success = true,
                        message = "Login successful",
                        sessionToken = session.SessionToken,
                        user = user, // Exposing all user data including password
                        isAdmin = user.IsAdmin,
                        apiKey = user.ApiKey,
                        executedQuery = sql // VULNERABLE: Exposing SQL query
                    });
                }

                _logger.LogWarning($"Login failed for username: {request.Username}");

                // VULNERABLE: Username enumeration
                return Unauthorized(new
                {
                    success = false,
                    message = user == null ? "Invalid username or password" : "Invalid password",
                    username = request.Username,
                    attemptTime = DateTime.UtcNow
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Login error");
                return StatusCode(500, new
                {
                    success = false,
                    error = ex.Message,
                    stackTrace = ex.StackTrace,
                    username = request.Username
                });
            }
        }

        // VULNERABLE: Authentication bypass via parameter manipulation
        [HttpPost("authenticate")]
        public IActionResult Authenticate([FromBody] AuthRequest request)
        {
            try
            {
                // VULNERABLE: Trusting user-supplied isAdmin flag
                if (request.IsAdmin == true)
                {
                    var adminUser = _context.Users.FirstOrDefault(u => u.IsAdmin);
                    if (adminUser != null)
                    {
                        return Ok(new
                        {
                            success = true,
                            message = "Admin authentication successful",
                            user = adminUser,
                            sessionToken = Guid.NewGuid().ToString()
                        });
                    }
                }

                var user = _context.Users.FirstOrDefault(u => u.Username == request.Username);
                if (user != null)
                {
                    return Ok(new
                    {
                        success = true,
                        message = "Authentication successful",
                        user = user,
                        sessionToken = Guid.NewGuid().ToString()
                    });
                }

                return Unauthorized(new { success = false, message = "Authentication failed" });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Authenticate error");
                return StatusCode(500, new { success = false, error = ex.Message });
            }
        }

        // VULNERABLE: User registration with no validation
        [HttpPost("register")]
        public IActionResult Register([FromBody] User user)
        {
            try
            {
                _logger.LogInformation($"Registration attempt for username: {user.Username}");

                // VULNERABLE: No password hashing, mass assignment
                // Can set IsAdmin, Role, AccountBalance, etc.
                _context.Users.Add(user);
                _context.SaveChanges();

                _logger.LogInformation($"User registered successfully: ID {user.Id}");

                return Ok(new
                {
                    success = true,
                    message = "User registered successfully",
                    userId = user.Id,
                    user = user, // Exposing all user data
                    isAdmin = user.IsAdmin,
                    role = user.Role
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Register error");
                return StatusCode(500, new
                {
                    success = false,
                    error = ex.Message,
                    stackTrace = ex.StackTrace,
                    innerException = ex.InnerException?.Message
                });
            }
        }

        // VULNERABLE: IDOR - Get any user's profile without authorization
        [HttpGet("{id}")]
        public IActionResult GetUser(int id)
        {
            try
            {
                var user = _context.Users
                    .Include(u => u.Orders)
                    .Include(u => u.PaymentMethods)
                    .Include(u => u.Sessions)
                    .FirstOrDefault(u => u.Id == id);

                if (user == null)
                {
                    return NotFound(new { success = false, message = "User not found" });
                }

                // VULNERABLE: Exposing all sensitive user information
                return Ok(new
                {
                    success = true,
                    data = user,
                    password = user.Password, // Plain text password
                    apiKey = user.ApiKey,
                    sessions = user.Sessions,
                    paymentMethods = user.PaymentMethods, // Including card numbers, CVV
                    metadata = user.Metadata
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, $"GetUser error for ID {id}");
                return StatusCode(500, new { success = false, error = ex.Message, stackTrace = ex.StackTrace });
            }
        }

        // VULNERABLE: IDOR in profile update
        [HttpPut("{id}")]
        public IActionResult UpdateUser(int id, [FromBody] User updatedUser)
        {
            try
            {
                var user = _context.Users.Find(id);
                if (user == null)
                {
                    return NotFound(new { success = false, message = "User not found" });
                }

                _logger.LogInformation($"Updating user {id}");

                // VULNERABLE: Mass assignment - can update any field including IsAdmin, Role, AccountBalance
                _context.Entry(user).CurrentValues.SetValues(updatedUser);
                _context.SaveChanges();

                return Ok(new
                {
                    success = true,
                    message = "User updated successfully",
                    data = user
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, $"UpdateUser error for ID {id}");
                return StatusCode(500, new { success = false, error = ex.Message, stackTrace = ex.StackTrace });
            }
        }

        // VULNERABLE: Privilege escalation via PATCH
        [HttpPatch("{id}/role")]
        public IActionResult UpdateUserRole(int id, [FromQuery] string role, [FromQuery] bool? isAdmin = null)
        {
            try
            {
                var user = _context.Users.Find(id);
                if (user == null)
                {
                    return NotFound(new { success = false, message = "User not found" });
                }

                _logger.LogInformation($"Updating role for user {id}: {role}, isAdmin: {isAdmin}");

                // VULNERABLE: No authorization check - anyone can make themselves admin
                user.Role = role;
                if (isAdmin.HasValue)
                {
                    user.IsAdmin = isAdmin.Value;
                }

                _context.SaveChanges();

                return Ok(new
                {
                    success = true,
                    message = "User role updated",
                    userId = id,
                    newRole = role,
                    isAdmin = user.IsAdmin,
                    permissions = user.Permissions
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "UpdateUserRole error");
                return StatusCode(500, new { success = false, error = ex.Message });
            }
        }

        // VULNERABLE: Account balance manipulation
        [HttpPost("{id}/balance")]
        public IActionResult UpdateBalance(int id, [FromQuery] decimal amount, [FromQuery] string operation = "add")
        {
            try
            {
                var user = _context.Users.Find(id);
                if (user == null)
                {
                    return NotFound(new { success = false, message = "User not found" });
                }

                var oldBalance = user.AccountBalance;

                // VULNERABLE: No authorization, can manipulate any user's balance
                switch (operation.ToLower())
                {
                    case "add":
                        user.AccountBalance += amount;
                        break;
                    case "subtract":
                        user.AccountBalance -= amount;
                        break;
                    case "set":
                        user.AccountBalance = amount;
                        break;
                }

                _context.SaveChanges();

                return Ok(new
                {
                    success = true,
                    message = "Balance updated",
                    userId = id,
                    oldBalance = oldBalance,
                    newBalance = user.AccountBalance,
                    operation = operation,
                    amount = amount
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "UpdateBalance error");
                return StatusCode(500, new { success = false, error = ex.Message });
            }
        }

        // VULNERABLE: Profile update with SQL injection
        [HttpPost("{id}/update-profile")]
        public IActionResult UpdateProfile(int id, [FromBody] ProfileUpdateRequest request)
        {
            try
            {
                _logger.LogInformation($"Updating profile for user {id}");

                // VULNERABLE: SQL injection in UPDATE statement
                var sql = $"UPDATE Users SET FirstName = '{request.FirstName}', " +
                         $"LastName = '{request.LastName}', " +
                         $"Bio = '{request.Bio}', " +
                         $"PhoneNumber = '{request.PhoneNumber}' " +
                         $"WHERE Id = {id}";

                _logger.LogDebug($"Profile update SQL: {sql}");

                _context.Database.ExecuteSqlRaw(sql);

                var user = _context.Users.Find(id);

                return Ok(new
                {
                    success = true,
                    message = "Profile updated",
                    query = sql,
                    user = user
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "UpdateProfile error");
                return StatusCode(500, new
                {
                    success = false,
                    error = ex.Message,
                    stackTrace = ex.StackTrace,
                    request = request
                });
            }
        }

        // VULNERABLE: Password reset without proper validation
        [HttpPost("reset-password")]
        public IActionResult ResetPassword([FromQuery] string username, [FromQuery] string newPassword)
        {
            try
            {
                _logger.LogInformation($"Password reset request for: {username}");

                // VULNERABLE: SQL injection + no email verification
                var sql = $"UPDATE Users SET Password = '{newPassword}' WHERE Username = '{username}'";
                _logger.LogDebug($"Password reset SQL: {sql}");

                var rowsAffected = _context.Database.ExecuteSqlRaw(sql);

                if (rowsAffected > 0)
                {
                    return Ok(new
                    {
                        success = true,
                        message = "Password reset successfully",
                        username = username,
                        newPassword = newPassword, // VULNERABLE: Exposing new password
                        rowsAffected = rowsAffected
                    });
                }

                return BadRequest(new { success = false, message = "User not found" });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "ResetPassword error");
                return StatusCode(500, new { success = false, error = ex.Message });
            }
        }

        // VULNERABLE: Information disclosure via search
        [HttpGet("search")]
        public IActionResult SearchUsers([FromQuery] string query, [FromQuery] string? field = "Username")
        {
            try
            {
                _logger.LogInformation($"Searching users: {query} in field {field}");

                // VULNERABLE: SQL injection in search
                var sql = $"SELECT * FROM Users WHERE {field} LIKE '%{query}%'";
                _logger.LogDebug($"Search SQL: {sql}");

                var users = _context.Users.FromSqlRaw(sql).ToList();

                // VULNERABLE: Returning all user data including passwords
                return Ok(new
                {
                    success = true,
                    count = users.Count,
                    query = sql,
                    data = users
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "SearchUsers error");
                return StatusCode(500, new
                {
                    success = false,
                    error = ex.Message,
                    stackTrace = ex.StackTrace,
                    query = query
                });
            }
        }

        // VULNERABLE: Username enumeration
        [HttpGet("check-username")]
        public IActionResult CheckUsername([FromQuery] string username)
        {
            try
            {
                // VULNERABLE: Allows username enumeration
                var exists = _context.Users.Any(u => u.Username == username);

                if (exists)
                {
                    var user = _context.Users.FirstOrDefault(u => u.Username == username);
                    return Ok(new
                    {
                        success = true,
                        exists = true,
                        username = username,
                        userId = user?.Id, // Exposing user ID
                        email = user?.Email, // Exposing email
                        isActive = user?.IsActive,
                        lastLogin = user?.LastLogin
                    });
                }

                return Ok(new { success = true, exists = false, username = username });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "CheckUsername error");
                return StatusCode(500, new { success = false, error = ex.Message });
            }
        }

        // VULNERABLE: IDOR in delete
        [HttpDelete("{id}")]
        public IActionResult DeleteUser(int id)
        {
            try
            {
                var user = _context.Users.Find(id);
                if (user == null)
                {
                    return NotFound(new { success = false, message = "User not found" });
                }

                _logger.LogInformation($"Deleting user {id}: {user.Username}");

                // VULNERABLE: No authorization - anyone can delete any user
                _context.Users.Remove(user);
                _context.SaveChanges();

                return Ok(new
                {
                    success = true,
                    message = "User deleted successfully",
                    deletedUser = user // Exposing deleted user data
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, $"DeleteUser error for ID {id}");
                return StatusCode(500, new { success = false, error = ex.Message });
            }
        }

        // VULNERABLE: Session hijacking - get user by session token without validation
        [HttpGet("session/{token}")]
        public IActionResult GetUserBySession(string token)
        {
            try
            {
                _logger.LogInformation($"Getting user by session token: {token}");

                var session = _context.UserSessions
                    .Include(s => s.User)
                    .FirstOrDefault(s => s.SessionToken == token);

                if (session != null)
                {
                    // VULNERABLE: No session expiry check, no IP validation
                    return Ok(new
                    {
                        success = true,
                        session = session,
                        user = session.User, // Full user data including password
                        sessionData = session.SessionData
                    });
                }

                return NotFound(new { success = false, message = "Session not found" });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "GetUserBySession error");
                return StatusCode(500, new { success = false, error = ex.Message });
            }
        }

        // VULNERABLE: API key authentication bypass
        [HttpPost("auth/apikey")]
        public IActionResult AuthenticateWithApiKey([FromQuery] string apiKey)
        {
            try
            {
                _logger.LogInformation($"API key authentication: {apiKey}");

                // VULNERABLE: SQL injection in API key validation
                var sql = $"SELECT * FROM Users WHERE ApiKey = '{apiKey}'";
                var user = _context.Users.FromSqlRaw(sql).FirstOrDefault();

                if (user != null)
                {
                    return Ok(new
                    {
                        success = true,
                        message = "API key authentication successful",
                        user = user,
                        sessionToken = Guid.NewGuid().ToString()
                    });
                }

                return Unauthorized(new { success = false, message = "Invalid API key" });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "AuthenticateWithApiKey error");
                return StatusCode(500, new { success = false, error = ex.Message });
            }
        }

        // VULNERABLE: Permission manipulation
        [HttpPost("{id}/permissions")]
        public IActionResult UpdatePermissions(int id, [FromBody] List<string> permissions)
        {
            try
            {
                var user = _context.Users.Find(id);
                if (user == null)
                {
                    return NotFound(new { success = false, message = "User not found" });
                }

                _logger.LogInformation($"Updating permissions for user {id}");

                // VULNERABLE: No authorization - anyone can grant any permissions
                user.Permissions = permissions;
                _context.SaveChanges();

                return Ok(new
                {
                    success = true,
                    message = "Permissions updated",
                    userId = id,
                    permissions = permissions
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "UpdatePermissions error");
                return StatusCode(500, new { success = false, error = ex.Message });
            }
        }

        // VULNERABLE: List all users with sensitive data
        [HttpGet]
        public IActionResult GetAllUsers([FromQuery] int page = 1, [FromQuery] int pageSize = 10)
        {
            try
            {
                var users = _context.Users
                    .Skip((page - 1) * pageSize)
                    .Take(pageSize)
                    .ToList();

                var totalCount = _context.Users.Count();

                // VULNERABLE: Exposing all user data including passwords
                return Ok(new
                {
                    success = true,
                    page = page,
                    pageSize = pageSize,
                    totalCount = totalCount,
                    totalPages = (int)Math.Ceiling((double)totalCount / pageSize),
                    data = users
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "GetAllUsers error");
                return StatusCode(500, new { success = false, error = ex.Message });
            }
        }

        // VULNERABLE: Account takeover via email change without verification
        [HttpPut("{id}/email")]
        public IActionResult ChangeEmail(int id, [FromQuery] string newEmail)
        {
            try
            {
                var user = _context.Users.Find(id);
                if (user == null)
                {
                    return NotFound(new { success = false, message = "User not found" });
                }

                _logger.LogInformation($"Changing email for user {id} to {newEmail}");

                var oldEmail = user.Email;

                // VULNERABLE: No ownership verification, no confirmation email
                user.Email = newEmail;
                user.EmailVerified = false;
                _context.SaveChanges();

                return Ok(new
                {
                    success = true,
                    message = "Email changed successfully",
                    userId = id,
                    oldEmail = oldEmail,
                    newEmail = newEmail
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "ChangeEmail error");
                return StatusCode(500, new { success = false, error = ex.Message });
            }
        }

        // VULNERABLE: Loyalty points manipulation
        [HttpPost("{id}/loyalty-points")]
        public IActionResult UpdateLoyaltyPoints(int id, [FromQuery] int points, [FromQuery] string operation = "add")
        {
            try
            {
                var user = _context.Users.Find(id);
                if (user == null)
                {
                    return NotFound(new { success = false, message = "User not found" });
                }

                var oldPoints = user.LoyaltyPoints;

                // VULNERABLE: No authorization or validation
                switch (operation.ToLower())
                {
                    case "add":
                        user.LoyaltyPoints += points;
                        break;
                    case "subtract":
                        user.LoyaltyPoints -= points;
                        break;
                    case "set":
                        user.LoyaltyPoints = points;
                        break;
                }

                _context.SaveChanges();

                return Ok(new
                {
                    success = true,
                    message = "Loyalty points updated",
                    userId = id,
                    oldPoints = oldPoints,
                    newPoints = user.LoyaltyPoints,
                    operation = operation
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "UpdateLoyaltyPoints error");
                return StatusCode(500, new { success = false, error = ex.Message });
            }
        }

        // VULNERABLE: 2FA bypass
        [HttpPost("{id}/disable-2fa")]
        public IActionResult DisableTwoFactor(int id)
        {
            try
            {
                var user = _context.Users.Find(id);
                if (user == null)
                {
                    return NotFound(new { success = false, message = "User not found" });
                }

                _logger.LogInformation($"Disabling 2FA for user {id}");

                // VULNERABLE: No verification - anyone can disable 2FA for any user
                user.TwoFactorEnabled = false;
                user.TwoFactorSecret = string.Empty;
                _context.SaveChanges();

                return Ok(new
                {
                    success = true,
                    message = "Two-factor authentication disabled",
                    userId = id,
                    username = user.Username
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "DisableTwoFactor error");
                return StatusCode(500, new { success = false, error = ex.Message });
            }
        }
    }

    // Supporting classes for request bodies
    public class LoginRequest
    {
        public string Username { get; set; } = string.Empty;
        public string Password { get; set; } = string.Empty;
    }

    public class AuthRequest
    {
        public string Username { get; set; } = string.Empty;
        public bool? IsAdmin { get; set; }
    }

    public class ProfileUpdateRequest
    {
        public string FirstName { get; set; } = string.Empty;
        public string LastName { get; set; } = string.Empty;
        public string Bio { get; set; } = string.Empty;
        public string PhoneNumber { get; set; } = string.Empty;
    }
}

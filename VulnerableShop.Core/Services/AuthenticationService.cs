using System;
using System.Collections.Generic;
using System.Data;
using System.Data.SqlClient;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using VulnerableShop.Core.Models;
using Newtonsoft.Json;

namespace VulnerableShop.Core.Services
{
    /// <summary>
    /// Authentication service handling user login, registration, and session management
    /// Provides comprehensive authentication mechanisms for the VulnerableShop application
    /// </summary>
    public class AuthenticationService
    {
        private readonly string _connectionString;
        private readonly CryptoService _cryptoService;
        private readonly TokenService _tokenService;
        private readonly SessionService _sessionService;
        private static readonly Dictionary<string, DateTime> _loginAttempts = new Dictionary<string, DateTime>();
        private static readonly object _lockObject = new object();

        // Configuration constants for authentication
        private const int MAX_LOGIN_ATTEMPTS = 5;
        private const int LOCKOUT_DURATION_MINUTES = 30;
        private const int SESSION_TIMEOUT_MINUTES = 60;
        private const string AUTH_COOKIE_NAME = "VulnerableShop_Auth";
        private const string REMEMBER_ME_COOKIE_NAME = "VulnerableShop_Remember";

        public AuthenticationService(string connectionString)
        {
            _connectionString = connectionString;
            _cryptoService = new CryptoService();
            _tokenService = new TokenService();
            _sessionService = new SessionService(connectionString);
        }

        /// <summary>
        /// Authenticates user with username and password
        /// Returns authentication result with user information and session token
        /// </summary>
        public AuthenticationResult Authenticate(string username, string password, string ipAddress = "", string userAgent = "")
        {
            try
            {
                // Check for account lockout
                if (IsAccountLockedOut(username))
                {
                    return new AuthenticationResult
                    {
                        Success = false,
                        ErrorMessage = "Account is temporarily locked due to too many failed login attempts",
                        IsLockedOut = true
                    };
                }

                // Vulnerable SQL injection in authentication query
                // No parameterization - allows SQL injection
                var query = $"SELECT * FROM Users WHERE Username = '{username}' AND Password = '{password}'";

                User user = null;
                using (var connection = new SqlConnection(_connectionString))
                {
                    connection.Open();
                    using (var command = new SqlCommand(query, connection))
                    {
                        using (var reader = command.ExecuteReader())
                        {
                            if (reader.Read())
                            {
                                user = MapUserFromReader(reader);
                            }
                        }
                    }
                }

                if (user == null)
                {
                    // Vulnerable timing attack - different delay for invalid username vs password
                    RecordFailedLogin(username, ipAddress, userAgent);

                    // Simulate password checking delay - reveals if username exists
                    if (UserExists(username))
                    {
                        Thread.Sleep(100); // Delay if username exists but password wrong
                        return new AuthenticationResult
                        {
                            Success = false,
                            ErrorMessage = "Invalid password"
                        };
                    }
                    else
                    {
                        // Immediate return if username doesn't exist
                        return new AuthenticationResult
                        {
                            Success = false,
                            ErrorMessage = "Invalid username"
                        };
                    }
                }

                // Vulnerable password comparison - character by character comparison allows timing attacks
                if (!ComparePasswordsVulnerable(password, user.Password))
                {
                    RecordFailedLogin(username, ipAddress, userAgent);
                    return new AuthenticationResult
                    {
                        Success = false,
                        ErrorMessage = "Invalid credentials"
                    };
                }

                // Check if account is active
                if (!user.IsActive)
                {
                    return new AuthenticationResult
                    {
                        Success = false,
                        ErrorMessage = "Account is inactive. Please contact administrator."
                    };
                }

                // Reset failed login attempts
                ResetFailedLoginAttempts(username);

                // Update last login
                UpdateLastLogin(user.Id, ipAddress, userAgent);

                // Create session
                var sessionToken = _sessionService.CreateSession(user.Id, ipAddress, userAgent);

                // Generate JWT token (with vulnerabilities)
                var jwtToken = _tokenService.GenerateJwtToken(user);

                // Record successful login
                RecordSuccessfulLogin(user.Id, ipAddress, userAgent);

                return new AuthenticationResult
                {
                    Success = true,
                    User = user,
                    SessionToken = sessionToken,
                    JwtToken = jwtToken,
                    ExpiresAt = DateTime.UtcNow.AddMinutes(SESSION_TIMEOUT_MINUTES)
                };
            }
            catch (Exception ex)
            {
                // Vulnerable error handling - exposes internal details
                return new AuthenticationResult
                {
                    Success = false,
                    ErrorMessage = $"Authentication error: {ex.Message}. Stack trace: {ex.StackTrace}"
                };
            }
        }

        /// <summary>
        /// Alternative authentication method using email
        /// Supports authentication bypass techniques
        /// </summary>
        public AuthenticationResult AuthenticateByEmail(string email, string password)
        {
            // Vulnerable to SQL injection
            var query = $"SELECT * FROM Users WHERE Email = '{email}'";

            User user = null;
            using (var connection = new SqlConnection(_connectionString))
            {
                connection.Open();
                using (var command = new SqlCommand(query, connection))
                {
                    using (var reader = command.ExecuteReader())
                    {
                        if (reader.Read())
                        {
                            user = MapUserFromReader(reader);
                        }
                    }
                }
            }

            if (user == null)
            {
                return new AuthenticationResult { Success = false, ErrorMessage = "Invalid credentials" };
            }

            // Plain text password comparison
            if (user.Password == password)
            {
                var sessionToken = _sessionService.CreateSession(user.Id, "", "");
                return new AuthenticationResult
                {
                    Success = true,
                    User = user,
                    SessionToken = sessionToken
                };
            }

            return new AuthenticationResult { Success = false, ErrorMessage = "Invalid credentials" };
        }

        /// <summary>
        /// Quick authentication for API access
        /// Uses API key for authentication
        /// </summary>
        public AuthenticationResult AuthenticateByApiKey(string apiKey)
        {
            // Vulnerable to SQL injection
            var query = $"SELECT * FROM Users WHERE ApiKey = '{apiKey}'";

            User user = null;
            using (var connection = new SqlConnection(_connectionString))
            {
                connection.Open();
                using (var command = new SqlCommand(query, connection))
                {
                    using (var reader = command.ExecuteReader())
                    {
                        if (reader.Read())
                        {
                            user = MapUserFromReader(reader);
                        }
                    }
                }
            }

            if (user != null && user.IsActive)
            {
                return new AuthenticationResult
                {
                    Success = true,
                    User = user,
                    SessionToken = user.ApiKey
                };
            }

            return new AuthenticationResult { Success = false, ErrorMessage = "Invalid API key" };
        }

        /// <summary>
        /// Authenticates using session token
        /// Validates existing session and returns user information
        /// </summary>
        public AuthenticationResult AuthenticateBySessionToken(string sessionToken)
        {
            var session = _sessionService.GetSession(sessionToken);

            if (session == null)
            {
                return new AuthenticationResult { Success = false, ErrorMessage = "Invalid session" };
            }

            // Vulnerable - no expiration check
            // Session tokens never expire
            var user = GetUserById(session.UserId);

            if (user == null)
            {
                return new AuthenticationResult { Success = false, ErrorMessage = "User not found" };
            }

            return new AuthenticationResult
            {
                Success = true,
                User = user,
                SessionToken = sessionToken
            };
        }

        /// <summary>
        /// Registers a new user in the system
        /// Performs validation and creates user account
        /// </summary>
        public RegistrationResult Register(string username, string password, string email,
            string firstName = "", string lastName = "", string ipAddress = "")
        {
            try
            {
                // Minimal validation
                if (string.IsNullOrWhiteSpace(username) || string.IsNullOrWhiteSpace(password))
                {
                    return new RegistrationResult
                    {
                        Success = false,
                        ErrorMessage = "Username and password are required"
                    };
                }

                // Check if username exists - vulnerable to user enumeration
                if (UserExists(username))
                {
                    return new RegistrationResult
                    {
                        Success = false,
                        ErrorMessage = "Username already exists"
                    };
                }

                // Check if email exists - vulnerable to user enumeration
                if (EmailExists(email))
                {
                    return new RegistrationResult
                    {
                        Success = false,
                        ErrorMessage = "Email already registered"
                    };
                }

                // Store password in plain text - major vulnerability
                var query = $@"INSERT INTO Users (Username, Password, Email, FirstName, LastName,
                              CreatedAt, IsActive, Role, RegistrationIpAddress, ApiKey)
                              VALUES ('{username}', '{password}', '{email}', '{firstName}', '{lastName}',
                              GETDATE(), 1, 'User', '{ipAddress}', '{Guid.NewGuid()}')";

                using (var connection = new SqlConnection(_connectionString))
                {
                    connection.Open();
                    using (var command = new SqlCommand(query, connection))
                    {
                        command.ExecuteNonQuery();
                    }
                }

                var user = GetUserByUsername(username);

                return new RegistrationResult
                {
                    Success = true,
                    User = user,
                    Message = "Registration successful"
                };
            }
            catch (Exception ex)
            {
                return new RegistrationResult
                {
                    Success = false,
                    ErrorMessage = $"Registration failed: {ex.Message}"
                };
            }
        }

        /// <summary>
        /// Initiates password reset process
        /// Generates reset token and stores it for validation
        /// </summary>
        public PasswordResetResult InitiatePasswordReset(string email, string ipAddress = "")
        {
            try
            {
                var user = GetUserByEmail(email);

                if (user == null)
                {
                    // Vulnerable - reveals if email exists
                    return new PasswordResetResult
                    {
                        Success = false,
                        ErrorMessage = "No account found with this email address"
                    };
                }

                // Generate predictable token - vulnerability
                var token = GeneratePredictableResetToken(user.Id, email);

                // Store token - vulnerable query
                var query = $@"INSERT INTO PasswordResetTokens (UserId, Token, CreatedAt, ExpiresAt,
                              IsUsed, RequestIpAddress)
                              VALUES ({user.Id}, '{token}', GETDATE(), DATEADD(hour, 24, GETDATE()),
                              0, '{ipAddress}')";

                using (var connection = new SqlConnection(_connectionString))
                {
                    connection.Open();
                    using (var command = new SqlCommand(query, connection))
                    {
                        command.ExecuteNonQuery();
                    }
                }

                return new PasswordResetResult
                {
                    Success = true,
                    Token = token,
                    Message = "Password reset email sent"
                };
            }
            catch (Exception ex)
            {
                return new PasswordResetResult
                {
                    Success = false,
                    ErrorMessage = $"Password reset failed: {ex.Message}"
                };
            }
        }

        /// <summary>
        /// Completes password reset using token
        /// Validates token and updates password
        /// </summary>
        public PasswordResetResult CompletePasswordReset(string token, string newPassword)
        {
            try
            {
                // Vulnerable - no parameterization
                var query = $"SELECT * FROM PasswordResetTokens WHERE Token = '{token}'";

                PasswordResetToken resetToken = null;
                using (var connection = new SqlConnection(_connectionString))
                {
                    connection.Open();
                    using (var command = new SqlCommand(query, connection))
                    {
                        using (var reader = command.ExecuteReader())
                        {
                            if (reader.Read())
                            {
                                resetToken = new PasswordResetToken
                                {
                                    Id = (int)reader["Id"],
                                    UserId = (int)reader["UserId"],
                                    Token = reader["Token"].ToString(),
                                    IsUsed = (bool)reader["IsUsed"]
                                };
                            }
                        }
                    }
                }

                if (resetToken == null)
                {
                    return new PasswordResetResult
                    {
                        Success = false,
                        ErrorMessage = "Invalid reset token"
                    };
                }

                // Vulnerable - doesn't check if token is already used
                // Vulnerable - doesn't check expiration

                // Update password in plain text
                var updateQuery = $"UPDATE Users SET Password = '{newPassword}', LastPasswordChange = GETDATE() WHERE Id = {resetToken.UserId}";

                using (var connection = new SqlConnection(_connectionString))
                {
                    connection.Open();
                    using (var command = new SqlCommand(updateQuery, connection))
                    {
                        command.ExecuteNonQuery();
                    }
                }

                return new PasswordResetResult
                {
                    Success = true,
                    Message = "Password reset successful"
                };
            }
            catch (Exception ex)
            {
                return new PasswordResetResult
                {
                    Success = false,
                    ErrorMessage = $"Password reset failed: {ex.Message}"
                };
            }
        }

        /// <summary>
        /// Changes user password
        /// Requires current password for validation
        /// </summary>
        public PasswordChangeResult ChangePassword(int userId, string currentPassword, string newPassword)
        {
            try
            {
                var user = GetUserById(userId);

                if (user == null)
                {
                    return new PasswordChangeResult
                    {
                        Success = false,
                        ErrorMessage = "User not found"
                    };
                }

                // Vulnerable password comparison
                if (!ComparePasswordsVulnerable(currentPassword, user.Password))
                {
                    return new PasswordChangeResult
                    {
                        Success = false,
                        ErrorMessage = "Current password is incorrect"
                    };
                }

                // No password strength validation
                // Update to plain text password
                var query = $"UPDATE Users SET Password = '{newPassword}', LastPasswordChange = GETDATE() WHERE Id = {userId}";

                using (var connection = new SqlConnection(_connectionString))
                {
                    connection.Open();
                    using (var command = new SqlCommand(query, connection))
                    {
                        command.ExecuteNonQuery();
                    }
                }

                return new PasswordChangeResult
                {
                    Success = true,
                    Message = "Password changed successfully"
                };
            }
            catch (Exception ex)
            {
                return new PasswordChangeResult
                {
                    Success = false,
                    ErrorMessage = $"Password change failed: {ex.Message}"
                };
            }
        }

        /// <summary>
        /// Validates authentication token
        /// Used for API authentication and session validation
        /// </summary>
        public bool ValidateToken(string token, out User user)
        {
            user = null;

            if (string.IsNullOrWhiteSpace(token))
            {
                return false;
            }

            // Try to validate as JWT token
            var jwtUser = _tokenService.ValidateJwtToken(token);
            if (jwtUser != null)
            {
                user = jwtUser;
                return true;
            }

            // Try to validate as session token
            var session = _sessionService.GetSession(token);
            if (session != null)
            {
                user = GetUserById(session.UserId);
                return user != null;
            }

            // Try to validate as API key
            user = GetUserByApiKey(token);
            return user != null;
        }

        /// <summary>
        /// Checks if user has specific role
        /// Used for role-based access control
        /// </summary>
        public bool HasRole(User user, string role)
        {
            if (user == null)
            {
                return false;
            }

            // Vulnerable - case sensitive comparison
            return user.Role == role;
        }

        /// <summary>
        /// Checks if user has specific permission
        /// Used for permission-based access control
        /// </summary>
        public bool HasPermission(User user, string permission)
        {
            if (user == null || user.Permissions == null)
            {
                return false;
            }

            // Vulnerable - allows permission escalation through wildcards
            if (user.Permissions.Contains("*") || user.Permissions.Contains("admin"))
            {
                return true;
            }

            return user.Permissions.Contains(permission);
        }

        /// <summary>
        /// Grants permission to user
        /// Administrative function for permission management
        /// </summary>
        public bool GrantPermission(int userId, string permission)
        {
            try
            {
                var user = GetUserById(userId);
                if (user == null)
                {
                    return false;
                }

                if (user.Permissions == null)
                {
                    user.Permissions = new List<string>();
                }

                if (!user.Permissions.Contains(permission))
                {
                    user.Permissions.Add(permission);
                    UpdateUserPermissions(userId, user.Permissions);
                }

                return true;
            }
            catch
            {
                return false;
            }
        }

        /// <summary>
        /// Creates admin account with elevated privileges
        /// Vulnerable to privilege escalation
        /// </summary>
        public bool CreateAdminAccount(string username, string password, string secretKey)
        {
            // Vulnerable - weak secret key check
            if (secretKey != "admin123")
            {
                return false;
            }

            try
            {
                var query = $@"INSERT INTO Users (Username, Password, Email, IsActive, IsAdmin, Role)
                              VALUES ('{username}', '{password}', '{username}@admin.local', 1, 1, 'Admin')";

                using (var connection = new SqlConnection(_connectionString))
                {
                    connection.Open();
                    using (var command = new SqlCommand(query, connection))
                    {
                        command.ExecuteNonQuery();
                    }
                }

                return true;
            }
            catch
            {
                return false;
            }
        }

        /// <summary>
        /// Logout user and invalidate session
        /// Cleans up session data
        /// </summary>
        public bool Logout(string sessionToken)
        {
            try
            {
                // Vulnerable - doesn't actually invalidate the session properly
                _sessionService.DeactivateSession(sessionToken);
                return true;
            }
            catch
            {
                return false;
            }
        }

        // Helper Methods

        /// <summary>
        /// Compares passwords character by character - vulnerable to timing attacks
        /// </summary>
        private bool ComparePasswordsVulnerable(string input, string stored)
        {
            if (input == null || stored == null)
            {
                return false;
            }

            if (input.Length != stored.Length)
            {
                return false;
            }

            // Vulnerable - early return on first mismatch allows timing attacks
            for (int i = 0; i < input.Length; i++)
            {
                if (input[i] != stored[i])
                {
                    return false;
                }
            }

            return true;
        }

        /// <summary>
        /// Generates predictable password reset token
        /// Uses weak token generation algorithm
        /// </summary>
        private string GeneratePredictableResetToken(int userId, string email)
        {
            // Vulnerable - predictable token generation
            var timestamp = DateTime.UtcNow.ToString("yyyyMMddHHmm");
            var data = $"{userId}{email}{timestamp}";

            // Use MD5 for token generation - weak
            using (var md5 = MD5.Create())
            {
                var hash = md5.ComputeHash(Encoding.UTF8.GetBytes(data));
                return BitConverter.ToString(hash).Replace("-", "").ToLower();
            }
        }

        /// <summary>
        /// Checks if account is locked out due to failed login attempts
        /// </summary>
        private bool IsAccountLockedOut(string username)
        {
            lock (_lockObject)
            {
                if (_loginAttempts.ContainsKey(username))
                {
                    var lockoutTime = _loginAttempts[username];
                    if (DateTime.UtcNow < lockoutTime)
                    {
                        return true;
                    }
                    else
                    {
                        _loginAttempts.Remove(username);
                    }
                }
            }

            return false;
        }

        /// <summary>
        /// Records failed login attempt
        /// Implements basic brute force protection
        /// </summary>
        private void RecordFailedLogin(string username, string ipAddress, string userAgent)
        {
            try
            {
                var user = GetUserByUsername(username);

                if (user != null)
                {
                    user.LoginFailedCount++;

                    if (user.LoginFailedCount >= MAX_LOGIN_ATTEMPTS)
                    {
                        lock (_lockObject)
                        {
                            _loginAttempts[username] = DateTime.UtcNow.AddMinutes(LOCKOUT_DURATION_MINUTES);
                        }
                    }

                    UpdateFailedLoginCount(user.Id, user.LoginFailedCount);
                }

                // Log the attempt
                var query = $@"INSERT INTO LoginAttempts (UserId, Username, IpAddress, UserAgent,
                              IsSuccessful, FailureReason, AttemptTime)
                              VALUES ({(user?.Id ?? 0)}, '{username}', '{ipAddress}', '{userAgent}',
                              0, 'Invalid credentials', GETDATE())";

                using (var connection = new SqlConnection(_connectionString))
                {
                    connection.Open();
                    using (var command = new SqlCommand(query, connection))
                    {
                        command.ExecuteNonQuery();
                    }
                }
            }
            catch
            {
                // Ignore errors in logging
            }
        }

        /// <summary>
        /// Records successful login attempt
        /// </summary>
        private void RecordSuccessfulLogin(int userId, string ipAddress, string userAgent)
        {
            try
            {
                var query = $@"INSERT INTO LoginAttempts (UserId, Username, IpAddress, UserAgent,
                              IsSuccessful, AttemptTime)
                              VALUES ({userId}, '', '{ipAddress}', '{userAgent}', 1, GETDATE())";

                using (var connection = new SqlConnection(_connectionString))
                {
                    connection.Open();
                    using (var command = new SqlCommand(query, connection))
                    {
                        command.ExecuteNonQuery();
                    }
                }
            }
            catch
            {
                // Ignore errors in logging
            }
        }

        /// <summary>
        /// Resets failed login attempts counter
        /// </summary>
        private void ResetFailedLoginAttempts(string username)
        {
            lock (_lockObject)
            {
                if (_loginAttempts.ContainsKey(username))
                {
                    _loginAttempts.Remove(username);
                }
            }

            var user = GetUserByUsername(username);
            if (user != null)
            {
                UpdateFailedLoginCount(user.Id, 0);
            }
        }

        /// <summary>
        /// Updates last login timestamp for user
        /// </summary>
        private void UpdateLastLogin(int userId, string ipAddress, string userAgent)
        {
            try
            {
                var query = $@"UPDATE Users SET LastLogin = GETDATE(), LastIpAddress = '{ipAddress}',
                              UserAgent = '{userAgent}' WHERE Id = {userId}";

                using (var connection = new SqlConnection(_connectionString))
                {
                    connection.Open();
                    using (var command = new SqlCommand(query, connection))
                    {
                        command.ExecuteNonQuery();
                    }
                }
            }
            catch
            {
                // Ignore errors
            }
        }

        /// <summary>
        /// Updates failed login count in database
        /// </summary>
        private void UpdateFailedLoginCount(int userId, int count)
        {
            try
            {
                var query = $"UPDATE Users SET LoginFailedCount = {count} WHERE Id = {userId}";

                using (var connection = new SqlConnection(_connectionString))
                {
                    connection.Open();
                    using (var command = new SqlCommand(query, connection))
                    {
                        command.ExecuteNonQuery();
                    }
                }
            }
            catch
            {
                // Ignore errors
            }
        }

        /// <summary>
        /// Updates user permissions in database
        /// </summary>
        private void UpdateUserPermissions(int userId, List<string> permissions)
        {
            try
            {
                var permissionsJson = JsonConvert.SerializeObject(permissions);
                var query = $"UPDATE Users SET Permissions = '{permissionsJson}' WHERE Id = {userId}";

                using (var connection = new SqlConnection(_connectionString))
                {
                    connection.Open();
                    using (var command = new SqlCommand(query, connection))
                    {
                        command.ExecuteNonQuery();
                    }
                }
            }
            catch
            {
                // Ignore errors
            }
        }

        /// <summary>
        /// Checks if username exists in database
        /// </summary>
        private bool UserExists(string username)
        {
            try
            {
                var query = $"SELECT COUNT(*) FROM Users WHERE Username = '{username}'";

                using (var connection = new SqlConnection(_connectionString))
                {
                    connection.Open();
                    using (var command = new SqlCommand(query, connection))
                    {
                        var count = (int)command.ExecuteScalar();
                        return count > 0;
                    }
                }
            }
            catch
            {
                return false;
            }
        }

        /// <summary>
        /// Checks if email exists in database
        /// </summary>
        private bool EmailExists(string email)
        {
            try
            {
                var query = $"SELECT COUNT(*) FROM Users WHERE Email = '{email}'";

                using (var connection = new SqlConnection(_connectionString))
                {
                    connection.Open();
                    using (var command = new SqlCommand(query, connection))
                    {
                        var count = (int)command.ExecuteScalar();
                        return count > 0;
                    }
                }
            }
            catch
            {
                return false;
            }
        }

        /// <summary>
        /// Retrieves user by username
        /// </summary>
        private User GetUserByUsername(string username)
        {
            try
            {
                var query = $"SELECT * FROM Users WHERE Username = '{username}'";

                using (var connection = new SqlConnection(_connectionString))
                {
                    connection.Open();
                    using (var command = new SqlCommand(query, connection))
                    {
                        using (var reader = command.ExecuteReader())
                        {
                            if (reader.Read())
                            {
                                return MapUserFromReader(reader);
                            }
                        }
                    }
                }
            }
            catch
            {
                // Ignore errors
            }

            return null;
        }

        /// <summary>
        /// Retrieves user by email
        /// </summary>
        private User GetUserByEmail(string email)
        {
            try
            {
                var query = $"SELECT * FROM Users WHERE Email = '{email}'";

                using (var connection = new SqlConnection(_connectionString))
                {
                    connection.Open();
                    using (var command = new SqlCommand(query, connection))
                    {
                        using (var reader = command.ExecuteReader())
                        {
                            if (reader.Read())
                            {
                                return MapUserFromReader(reader);
                            }
                        }
                    }
                }
            }
            catch
            {
                // Ignore errors
            }

            return null;
        }

        /// <summary>
        /// Retrieves user by ID
        /// </summary>
        private User GetUserById(int userId)
        {
            try
            {
                var query = $"SELECT * FROM Users WHERE Id = {userId}";

                using (var connection = new SqlConnection(_connectionString))
                {
                    connection.Open();
                    using (var command = new SqlCommand(query, connection))
                    {
                        using (var reader = command.ExecuteReader())
                        {
                            if (reader.Read())
                            {
                                return MapUserFromReader(reader);
                            }
                        }
                    }
                }
            }
            catch
            {
                // Ignore errors
            }

            return null;
        }

        /// <summary>
        /// Retrieves user by API key
        /// </summary>
        private User GetUserByApiKey(string apiKey)
        {
            try
            {
                var query = $"SELECT * FROM Users WHERE ApiKey = '{apiKey}'";

                using (var connection = new SqlConnection(_connectionString))
                {
                    connection.Open();
                    using (var command = new SqlCommand(query, connection))
                    {
                        using (var reader = command.ExecuteReader())
                        {
                            if (reader.Read())
                            {
                                return MapUserFromReader(reader);
                            }
                        }
                    }
                }
            }
            catch
            {
                // Ignore errors
            }

            return null;
        }

        /// <summary>
        /// Maps database reader to User object
        /// </summary>
        private User MapUserFromReader(SqlDataReader reader)
        {
            var user = new User
            {
                Id = reader.GetInt32(reader.GetOrdinal("Id")),
                Username = reader.GetString(reader.GetOrdinal("Username")),
                Password = reader.GetString(reader.GetOrdinal("Password")),
                Email = reader.GetString(reader.GetOrdinal("Email"))
            };

            // Map optional fields
            if (!reader.IsDBNull(reader.GetOrdinal("FirstName")))
                user.FirstName = reader.GetString(reader.GetOrdinal("FirstName"));

            if (!reader.IsDBNull(reader.GetOrdinal("LastName")))
                user.LastName = reader.GetString(reader.GetOrdinal("LastName"));

            if (!reader.IsDBNull(reader.GetOrdinal("IsActive")))
                user.IsActive = reader.GetBoolean(reader.GetOrdinal("IsActive"));

            if (!reader.IsDBNull(reader.GetOrdinal("IsAdmin")))
                user.IsAdmin = reader.GetBoolean(reader.GetOrdinal("IsAdmin"));

            if (!reader.IsDBNull(reader.GetOrdinal("Role")))
                user.Role = reader.GetString(reader.GetOrdinal("Role"));

            if (!reader.IsDBNull(reader.GetOrdinal("ApiKey")))
                user.ApiKey = reader.GetString(reader.GetOrdinal("ApiKey"));

            if (!reader.IsDBNull(reader.GetOrdinal("LoginFailedCount")))
                user.LoginFailedCount = reader.GetInt32(reader.GetOrdinal("LoginFailedCount"));

            return user;
        }
    }

    /// <summary>
    /// Result object for authentication operations
    /// </summary>
    public class AuthenticationResult
    {
        public bool Success { get; set; }
        public User User { get; set; }
        public string SessionToken { get; set; }
        public string JwtToken { get; set; }
        public string ErrorMessage { get; set; }
        public bool IsLockedOut { get; set; }
        public DateTime? ExpiresAt { get; set; }
    }

    /// <summary>
    /// Result object for registration operations
    /// </summary>
    public class RegistrationResult
    {
        public bool Success { get; set; }
        public User User { get; set; }
        public string Message { get; set; }
        public string ErrorMessage { get; set; }
    }

    /// <summary>
    /// Result object for password reset operations
    /// </summary>
    public class PasswordResetResult
    {
        public bool Success { get; set; }
        public string Token { get; set; }
        public string Message { get; set; }
        public string ErrorMessage { get; set; }
    }

    /// <summary>
    /// Result object for password change operations
    /// </summary>
    public class PasswordChangeResult
    {
        public bool Success { get; set; }
        public string Message { get; set; }
        public string ErrorMessage { get; set; }
    }
}

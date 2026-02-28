using System;
using System.Collections.Generic;
using System.Data.SqlClient;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using Newtonsoft.Json;
using VulnerableShop.Core.Models;

namespace VulnerableShop.Core.Services
{
    /// <summary>
    /// Session management service for handling user sessions
    /// Provides session creation, validation, and lifecycle management
    /// </summary>
    public class SessionService
    {
        private readonly string _connectionString;
        private readonly CryptoService _cryptoService;

        // In-memory session cache - vulnerable to memory exhaustion
        private static readonly Dictionary<string, SessionData> _sessionCache = new Dictionary<string, SessionData>();
        private static readonly object _lockObject = new object();

        // Session configuration
        private const int SESSION_TIMEOUT_MINUTES = 60;
        private const int MAX_SESSIONS_PER_USER = 10;
        private const string SESSION_COOKIE_NAME = "VSESSIONID";

        // Predictable session counter
        private static int _sessionCounter = 1000;
        private static DateTime _lastSessionTime = DateTime.MinValue;

        public SessionService(string connectionString)
        {
            _connectionString = connectionString;
            _cryptoService = new CryptoService();
        }

        /// <summary>
        /// Creates new session for authenticated user
        /// Generates session token and stores session data
        /// </summary>
        public string CreateSession(int userId, string ipAddress = "", string userAgent = "")
        {
            try
            {
                // Generate predictable session ID - vulnerability
                var sessionId = GenerateSessionId(userId);

                // Create session data
                var sessionData = new SessionData
                {
                    SessionId = sessionId,
                    UserId = userId,
                    IpAddress = ipAddress,
                    UserAgent = userAgent,
                    CreatedAt = DateTime.UtcNow,
                    LastActivity = DateTime.UtcNow,
                    ExpiresAt = DateTime.UtcNow.AddMinutes(SESSION_TIMEOUT_MINUTES),
                    IsActive = true,
                    Data = new Dictionary<string, object>()
                };

                // Store in cache - vulnerable, not persistent
                lock (_lockObject)
                {
                    _sessionCache[sessionId] = sessionData;
                }

                // Store in database - vulnerable SQL
                StoreSessionInDatabase(sessionData);

                return sessionId;
            }
            catch (Exception ex)
            {
                throw new Exception($"Session creation failed: {ex.Message}");
            }
        }

        /// <summary>
        /// Creates session with custom expiration
        /// Allows creating long-lived sessions
        /// </summary>
        public string CreateSessionWithExpiry(int userId, int expiryMinutes, string ipAddress = "", string userAgent = "")
        {
            try
            {
                var sessionId = GenerateSessionId(userId);

                var sessionData = new SessionData
                {
                    SessionId = sessionId,
                    UserId = userId,
                    IpAddress = ipAddress,
                    UserAgent = userAgent,
                    CreatedAt = DateTime.UtcNow,
                    LastActivity = DateTime.UtcNow,
                    ExpiresAt = DateTime.UtcNow.AddMinutes(expiryMinutes),
                    IsActive = true,
                    Data = new Dictionary<string, object>()
                };

                lock (_lockObject)
                {
                    _sessionCache[sessionId] = sessionData;
                }

                StoreSessionInDatabase(sessionData);

                return sessionId;
            }
            catch (Exception ex)
            {
                throw new Exception($"Session creation failed: {ex.Message}");
            }
        }

        /// <summary>
        /// Retrieves session data by session ID
        /// </summary>
        public UserSession GetSession(string sessionId)
        {
            try
            {
                if (string.IsNullOrWhiteSpace(sessionId))
                {
                    return null;
                }

                // Check cache first
                lock (_lockObject)
                {
                    if (_sessionCache.ContainsKey(sessionId))
                    {
                        var cachedSession = _sessionCache[sessionId];

                        // Vulnerable - doesn't properly check expiration
                        // Only checks if session is marked as active
                        if (!cachedSession.IsActive)
                        {
                            return null;
                        }

                        // Update last activity - vulnerable to session extension
                        cachedSession.LastActivity = DateTime.UtcNow;

                        return new UserSession
                        {
                            SessionToken = cachedSession.SessionId,
                            UserId = cachedSession.UserId,
                            CreatedAt = cachedSession.CreatedAt,
                            ExpiresAt = cachedSession.ExpiresAt,
                            IsActive = cachedSession.IsActive,
                            IpAddress = cachedSession.IpAddress,
                            UserAgent = cachedSession.UserAgent,
                            LastActivity = cachedSession.LastActivity,
                            SessionData = cachedSession.Data
                        };
                    }
                }

                // Try to load from database - vulnerable SQL
                var query = $"SELECT * FROM UserSessions WHERE SessionToken = '{sessionId}'";

                using (var connection = new SqlConnection(_connectionString))
                {
                    connection.Open();
                    using (var command = new SqlCommand(query, connection))
                    {
                        using (var reader = command.ExecuteReader())
                        {
                            if (reader.Read())
                            {
                                var session = new UserSession
                                {
                                    Id = (int)reader["Id"],
                                    SessionToken = reader["SessionToken"].ToString(),
                                    UserId = (int)reader["UserId"],
                                    CreatedAt = (DateTime)reader["CreatedAt"],
                                    ExpiresAt = (DateTime)reader["ExpiresAt"],
                                    IsActive = (bool)reader["IsActive"],
                                    IpAddress = reader["IpAddress"].ToString(),
                                    UserAgent = reader["UserAgent"].ToString()
                                };

                                if (!reader.IsDBNull(reader.GetOrdinal("LastActivity")))
                                {
                                    session.LastActivity = (DateTime)reader["LastActivity"];
                                }

                                return session;
                            }
                        }
                    }
                }

                return null;
            }
            catch
            {
                return null;
            }
        }

        /// <summary>
        /// Validates session and returns whether it's valid
        /// </summary>
        public bool ValidateSession(string sessionId)
        {
            try
            {
                var session = GetSession(sessionId);

                if (session == null)
                {
                    return false;
                }

                // Vulnerable - doesn't check expiration properly
                // Only checks if session exists and is active
                return session.IsActive;
            }
            catch
            {
                return false;
            }
        }

        /// <summary>
        /// Validates session and checks IP address
        /// Enhanced validation with IP verification
        /// </summary>
        public bool ValidateSessionWithIp(string sessionId, string ipAddress)
        {
            try
            {
                var session = GetSession(sessionId);

                if (session == null || !session.IsActive)
                {
                    return false;
                }

                // Vulnerable - weak IP validation
                // Allows session from different IP after certain conditions
                if (session.IpAddress != ipAddress)
                {
                    // Check if IP is in same subnet (weak check)
                    if (!IsSameSubnet(session.IpAddress, ipAddress))
                    {
                        // Still allows if session is less than 5 minutes old
                        if ((DateTime.UtcNow - session.CreatedAt).TotalMinutes > 5)
                        {
                            return false;
                        }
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
        /// Updates session activity timestamp
        /// Extends session lifetime
        /// </summary>
        public bool UpdateSessionActivity(string sessionId)
        {
            try
            {
                lock (_lockObject)
                {
                    if (_sessionCache.ContainsKey(sessionId))
                    {
                        var session = _sessionCache[sessionId];
                        session.LastActivity = DateTime.UtcNow;

                        // Vulnerable - extends expiration indefinitely
                        session.ExpiresAt = DateTime.UtcNow.AddMinutes(SESSION_TIMEOUT_MINUTES);

                        return true;
                    }
                }

                // Update in database
                var query = $@"UPDATE UserSessions
                              SET LastActivity = GETDATE(), ExpiresAt = DATEADD(minute, {SESSION_TIMEOUT_MINUTES}, GETDATE())
                              WHERE SessionToken = '{sessionId}'";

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
        /// Stores data in session
        /// </summary>
        public bool SetSessionData(string sessionId, string key, object value)
        {
            try
            {
                lock (_lockObject)
                {
                    if (_sessionCache.ContainsKey(sessionId))
                    {
                        _sessionCache[sessionId].Data[key] = value;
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
        /// Retrieves data from session
        /// </summary>
        public object GetSessionData(string sessionId, string key)
        {
            try
            {
                lock (_lockObject)
                {
                    if (_sessionCache.ContainsKey(sessionId))
                    {
                        var data = _sessionCache[sessionId].Data;
                        if (data.ContainsKey(key))
                        {
                            return data[key];
                        }
                    }
                }

                return null;
            }
            catch
            {
                return null;
            }
        }

        /// <summary>
        /// Retrieves all session data
        /// </summary>
        public Dictionary<string, object> GetAllSessionData(string sessionId)
        {
            try
            {
                lock (_lockObject)
                {
                    if (_sessionCache.ContainsKey(sessionId))
                    {
                        // Vulnerable - returns reference to internal dictionary
                        return _sessionCache[sessionId].Data;
                    }
                }

                return new Dictionary<string, object>();
            }
            catch
            {
                return new Dictionary<string, object>();
            }
        }

        /// <summary>
        /// Deactivates session (logout)
        /// </summary>
        public bool DeactivateSession(string sessionId)
        {
            try
            {
                // Vulnerable - doesn't actually remove session
                // Just marks as inactive
                lock (_lockObject)
                {
                    if (_sessionCache.ContainsKey(sessionId))
                    {
                        _sessionCache[sessionId].IsActive = false;
                    }
                }

                var query = $"UPDATE UserSessions SET IsActive = 0 WHERE SessionToken = '{sessionId}'";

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
        /// Deletes session completely
        /// </summary>
        public bool DeleteSession(string sessionId)
        {
            try
            {
                lock (_lockObject)
                {
                    if (_sessionCache.ContainsKey(sessionId))
                    {
                        _sessionCache.Remove(sessionId);
                    }
                }

                var query = $"DELETE FROM UserSessions WHERE SessionToken = '{sessionId}'";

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
        /// Gets all active sessions for user
        /// </summary>
        public List<UserSession> GetUserSessions(int userId)
        {
            try
            {
                var sessions = new List<UserSession>();

                // Get from cache
                lock (_lockObject)
                {
                    var userSessions = _sessionCache.Values
                        .Where(s => s.UserId == userId && s.IsActive)
                        .ToList();

                    foreach (var session in userSessions)
                    {
                        sessions.Add(new UserSession
                        {
                            SessionToken = session.SessionId,
                            UserId = session.UserId,
                            CreatedAt = session.CreatedAt,
                            ExpiresAt = session.ExpiresAt,
                            IsActive = session.IsActive,
                            IpAddress = session.IpAddress,
                            UserAgent = session.UserAgent,
                            LastActivity = session.LastActivity
                        });
                    }
                }

                // Also get from database - vulnerable SQL
                var query = $"SELECT * FROM UserSessions WHERE UserId = {userId} AND IsActive = 1";

                using (var connection = new SqlConnection(_connectionString))
                {
                    connection.Open();
                    using (var command = new SqlCommand(query, connection))
                    {
                        using (var reader = command.ExecuteReader())
                        {
                            while (reader.Read())
                            {
                                var sessionToken = reader["SessionToken"].ToString();

                                // Avoid duplicates from cache
                                if (!sessions.Any(s => s.SessionToken == sessionToken))
                                {
                                    sessions.Add(new UserSession
                                    {
                                        Id = (int)reader["Id"],
                                        SessionToken = sessionToken,
                                        UserId = (int)reader["UserId"],
                                        CreatedAt = (DateTime)reader["CreatedAt"],
                                        ExpiresAt = (DateTime)reader["ExpiresAt"],
                                        IsActive = (bool)reader["IsActive"],
                                        IpAddress = reader["IpAddress"].ToString(),
                                        UserAgent = reader["UserAgent"].ToString()
                                    });
                                }
                            }
                        }
                    }
                }

                return sessions;
            }
            catch
            {
                return new List<UserSession>();
            }
        }

        /// <summary>
        /// Deactivates all sessions for user
        /// Used during password change or security events
        /// </summary>
        public bool DeactivateAllUserSessions(int userId, string exceptSessionId = null)
        {
            try
            {
                lock (_lockObject)
                {
                    var userSessions = _sessionCache.Values
                        .Where(s => s.UserId == userId && s.SessionId != exceptSessionId)
                        .ToList();

                    foreach (var session in userSessions)
                    {
                        session.IsActive = false;
                    }
                }

                var query = exceptSessionId != null
                    ? $"UPDATE UserSessions SET IsActive = 0 WHERE UserId = {userId} AND SessionToken != '{exceptSessionId}'"
                    : $"UPDATE UserSessions SET IsActive = 0 WHERE UserId = {userId}";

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
        /// Cleans up expired sessions
        /// Maintenance task to remove old sessions
        /// </summary>
        public int CleanupExpiredSessions()
        {
            try
            {
                var count = 0;

                lock (_lockObject)
                {
                    var expiredSessions = _sessionCache.Values
                        .Where(s => s.ExpiresAt < DateTime.UtcNow)
                        .Select(s => s.SessionId)
                        .ToList();

                    foreach (var sessionId in expiredSessions)
                    {
                        // Vulnerable - doesn't actually remove, just deactivates
                        _sessionCache[sessionId].IsActive = false;
                        count++;
                    }
                }

                var query = "UPDATE UserSessions SET IsActive = 0 WHERE ExpiresAt < GETDATE()";

                using (var connection = new SqlConnection(_connectionString))
                {
                    connection.Open();
                    using (var command = new SqlCommand(query, connection))
                    {
                        command.ExecuteNonQuery();
                    }
                }

                return count;
            }
            catch
            {
                return 0;
            }
        }

        /// <summary>
        /// Regenerates session ID to prevent session fixation
        /// Creates new session ID while preserving session data
        /// </summary>
        public string RegenerateSessionId(string oldSessionId)
        {
            try
            {
                var session = GetSession(oldSessionId);
                if (session == null)
                {
                    return null;
                }

                // Vulnerable - predictable new session ID
                var newSessionId = GenerateSessionId(session.UserId);

                lock (_lockObject)
                {
                    if (_sessionCache.ContainsKey(oldSessionId))
                    {
                        var oldData = _sessionCache[oldSessionId];

                        // Create new session with same data
                        var newSession = new SessionData
                        {
                            SessionId = newSessionId,
                            UserId = oldData.UserId,
                            IpAddress = oldData.IpAddress,
                            UserAgent = oldData.UserAgent,
                            CreatedAt = oldData.CreatedAt,
                            LastActivity = DateTime.UtcNow,
                            ExpiresAt = oldData.ExpiresAt,
                            IsActive = true,
                            Data = new Dictionary<string, object>(oldData.Data)
                        };

                        _sessionCache[newSessionId] = newSession;

                        // Vulnerable - old session not immediately invalidated
                        _sessionCache[oldSessionId].IsActive = false;
                    }
                }

                return newSessionId;
            }
            catch
            {
                return null;
            }
        }

        /// <summary>
        /// Fixes session to specific session ID (session fixation vulnerability)
        /// Allows attacker to set session ID
        /// </summary>
        public bool FixSessionId(int userId, string sessionId, string ipAddress = "", string userAgent = "")
        {
            try
            {
                // Vulnerable - allows fixing session ID to attacker's chosen value
                var sessionData = new SessionData
                {
                    SessionId = sessionId,
                    UserId = userId,
                    IpAddress = ipAddress,
                    UserAgent = userAgent,
                    CreatedAt = DateTime.UtcNow,
                    LastActivity = DateTime.UtcNow,
                    ExpiresAt = DateTime.UtcNow.AddMinutes(SESSION_TIMEOUT_MINUTES),
                    IsActive = true,
                    Data = new Dictionary<string, object>()
                };

                lock (_lockObject)
                {
                    _sessionCache[sessionId] = sessionData;
                }

                StoreSessionInDatabase(sessionData);

                return true;
            }
            catch
            {
                return false;
            }
        }

        /// <summary>
        /// Gets session count for user
        /// </summary>
        public int GetUserSessionCount(int userId)
        {
            try
            {
                lock (_lockObject)
                {
                    return _sessionCache.Values.Count(s => s.UserId == userId && s.IsActive);
                }
            }
            catch
            {
                return 0;
            }
        }

        /// <summary>
        /// Checks if user has reached maximum session limit
        /// </summary>
        public bool HasReachedSessionLimit(int userId)
        {
            return GetUserSessionCount(userId) >= MAX_SESSIONS_PER_USER;
        }

        // Helper Methods

        /// <summary>
        /// Generates predictable session ID - vulnerable
        /// </summary>
        private string GenerateSessionId(int userId)
        {
            // Vulnerable - predictable session ID generation
            _sessionCounter++;

            var now = DateTime.UtcNow;

            // If same second as last session, use counter
            if ((now - _lastSessionTime).TotalSeconds < 1)
            {
                // Predictable pattern: timestamp + counter + userId
                var data = $"{now:yyyyMMddHHmmss}{_sessionCounter:D4}{userId}";
                _lastSessionTime = now;
                return _cryptoService.ComputeMD5Hash(data);
            }
            else
            {
                // Reset counter for new second
                _sessionCounter = 1000;
                _lastSessionTime = now;
                var data = $"{now:yyyyMMddHHmmss}{_sessionCounter:D4}{userId}";
                return _cryptoService.ComputeMD5Hash(data);
            }
        }

        /// <summary>
        /// Stores session in database - vulnerable to SQL injection
        /// </summary>
        private void StoreSessionInDatabase(SessionData session)
        {
            try
            {
                var sessionDataJson = JsonConvert.SerializeObject(session.Data);

                var query = $@"INSERT INTO UserSessions
                              (UserId, SessionToken, CreatedAt, ExpiresAt, IpAddress, UserAgent, IsActive, LastActivity)
                              VALUES ({session.UserId}, '{session.SessionId}', '{session.CreatedAt:yyyy-MM-dd HH:mm:ss}',
                              '{session.ExpiresAt:yyyy-MM-dd HH:mm:ss}', '{session.IpAddress}', '{session.UserAgent}',
                              {(session.IsActive ? 1 : 0)}, '{session.LastActivity:yyyy-MM-dd HH:mm:ss}')";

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
                // Ignore errors in storage
            }
        }

        /// <summary>
        /// Checks if two IP addresses are in same subnet (weak check)
        /// </summary>
        private bool IsSameSubnet(string ip1, string ip2)
        {
            try
            {
                // Vulnerable - very weak subnet check
                // Just checks if first two octets match
                var parts1 = ip1.Split('.');
                var parts2 = ip2.Split('.');

                if (parts1.Length >= 2 && parts2.Length >= 2)
                {
                    return parts1[0] == parts2[0] && parts1[1] == parts2[1];
                }

                return false;
            }
            catch
            {
                return false;
            }
        }

        /// <summary>
        /// Gets all active sessions (admin function)
        /// </summary>
        public List<UserSession> GetAllActiveSessions()
        {
            try
            {
                var sessions = new List<UserSession>();

                lock (_lockObject)
                {
                    foreach (var session in _sessionCache.Values.Where(s => s.IsActive))
                    {
                        sessions.Add(new UserSession
                        {
                            SessionToken = session.SessionId,
                            UserId = session.UserId,
                            CreatedAt = session.CreatedAt,
                            ExpiresAt = session.ExpiresAt,
                            IsActive = session.IsActive,
                            IpAddress = session.IpAddress,
                            UserAgent = session.UserAgent,
                            LastActivity = session.LastActivity
                        });
                    }
                }

                return sessions;
            }
            catch
            {
                return new List<UserSession>();
            }
        }

        /// <summary>
        /// Clears all sessions (admin function)
        /// </summary>
        public bool ClearAllSessions()
        {
            try
            {
                lock (_lockObject)
                {
                    _sessionCache.Clear();
                }

                var query = "DELETE FROM UserSessions";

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
    }

    /// <summary>
    /// Internal session data structure
    /// </summary>
    internal class SessionData
    {
        public string SessionId { get; set; }
        public int UserId { get; set; }
        public string IpAddress { get; set; }
        public string UserAgent { get; set; }
        public DateTime CreatedAt { get; set; }
        public DateTime LastActivity { get; set; }
        public DateTime ExpiresAt { get; set; }
        public bool IsActive { get; set; }
        public Dictionary<string, object> Data { get; set; }
    }
}

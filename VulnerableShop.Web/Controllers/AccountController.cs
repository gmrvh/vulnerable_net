using Microsoft.AspNetCore.Mvc;
using VulnerableShop.Data;
using VulnerableShop.Core.Models;
using Microsoft.EntityFrameworkCore;
using System.Text;
using System.Security.Cryptography;

namespace VulnerableShop.Web.Controllers
{
    public class AccountController : Controller
    {
        private readonly ApplicationDbContext _context;

        public AccountController(ApplicationDbContext context)
        {
            _context = context;
        }

        // Login page
        public IActionResult Login(string returnUrl = "")
        {
            ViewBag.ReturnUrl = returnUrl; // XSS vulnerable
            ViewBag.Message = Request.Query["msg"].ToString(); // XSS vulnerable
            return View();
        }

        // VULNERABLE: SQL Injection in authentication
        [HttpPost]
        public IActionResult Login(string username, string password, string returnUrl = "", bool rememberMe = false)
        {
            try
            {
                // VULNERABLE: SQL Injection authentication bypass
                var user = _context.GetUserByCredentials(username, password);

                if (user != null)
                {
                    // VULNERABLE: Insecure session management
                    HttpContext.Session.SetString("UserId", user.Id.ToString());
                    HttpContext.Session.SetString("Username", user.Username);
                    HttpContext.Session.SetString("IsAdmin", user.IsAdmin.ToString());
                    HttpContext.Session.SetString("Role", user.Role);

                    // VULNERABLE: Storing sensitive data in cookies
                    if (rememberMe)
                    {
                        Response.Cookies.Append("auth_token", user.Id.ToString(), new CookieOptions
                        {
                            Expires = DateTimeOffset.Now.AddDays(30),
                            HttpOnly = false, // Vulnerable to XSS
                            Secure = false // Vulnerable to interception
                        });
                        Response.Cookies.Append("user_role", user.Role);
                        Response.Cookies.Append("is_admin", user.IsAdmin.ToString());
                    }

                    // VULNERABLE: No protection against timing attacks
                    user.LastLogin = DateTime.UtcNow;
                    user.LastIpAddress = HttpContext.Connection.RemoteIpAddress?.ToString() ?? "";
                    _context.SaveChanges();

                    // Log successful login - VULNERABLE: SQL Injection
                    LogLoginAttempt(user.Id, username, true, "");

                    // VULNERABLE: Open redirect
                    if (!string.IsNullOrEmpty(returnUrl))
                    {
                        return Redirect(returnUrl);
                    }

                    return RedirectToAction("Index", "Home");
                }
                else
                {
                    // VULNERABLE: User enumeration - different messages for invalid user vs invalid password
                    var userExists = _context.CheckUsernameExists(username);

                    LogLoginAttempt(0, username, false, userExists ? "Invalid password" : "User not found");

                    ViewBag.Error = userExists
                        ? "Invalid password. Please try again."
                        : "User not found. Please check your username.";
                }
            }
            catch (Exception ex)
            {
                // VULNERABLE: Detailed error messages
                ViewBag.Error = $"Login error: {ex.Message}<br>Details: {ex.InnerException?.Message}";
            }

            ViewBag.ReturnUrl = returnUrl;
            return View();
        }

        // Register page
        public IActionResult Register(string referral = "")
        {
            ViewBag.ReferralCode = referral; // XSS vulnerable
            return View();
        }

        // VULNERABLE: Mass assignment, weak password policy
        [HttpPost]
        public IActionResult Register(string username, string password, string confirmPassword,
            string email, string firstName, string lastName, string phone, string address,
            string isAdmin = "false", string role = "User", string accountBalance = "0")
        {
            try
            {
                // VULNERABLE: No CSRF protection
                // VULNERABLE: No password strength validation
                // VULNERABLE: No rate limiting

                if (password != confirmPassword)
                {
                    ViewBag.Error = "Passwords do not match!";
                    return View();
                }

                // VULNERABLE: User enumeration
                if (_context.CheckUsernameExists(username))
                {
                    ViewBag.Error = $"Username '{username}' is already taken!";
                    return View();
                }

                // VULNERABLE: Mass assignment - can set isAdmin, role, accountBalance from form
                var user = new User
                {
                    Username = username,
                    Password = password, // VULNERABLE: Plain text password storage
                    Email = email,
                    FirstName = firstName,
                    LastName = lastName,
                    PhoneNumber = phone,
                    Address = address,
                    IsAdmin = bool.Parse(isAdmin), // VULNERABLE: Can be manipulated
                    Role = role, // VULNERABLE: Can be manipulated
                    AccountBalance = decimal.Parse(accountBalance), // VULNERABLE: Can be manipulated
                    CreatedAt = DateTime.UtcNow,
                    RegistrationIpAddress = HttpContext.Connection.RemoteIpAddress?.ToString() ?? "",
                    ApiKey = Guid.NewGuid().ToString() // Generated but predictable
                };

                _context.Users.Add(user);
                _context.SaveChanges();

                // VULNERABLE: Auto-login after registration without email verification
                HttpContext.Session.SetString("UserId", user.Id.ToString());
                HttpContext.Session.SetString("Username", user.Username);
                HttpContext.Session.SetString("IsAdmin", user.IsAdmin.ToString());

                // VULNERABLE: XSS in success message
                ViewBag.Success = $"Welcome {firstName}! Your account has been created successfully.";

                return RedirectToAction("Index", "Home", new { msg = $"Welcome {username}!" });
            }
            catch (Exception ex)
            {
                // VULNERABLE: Detailed error exposure
                ViewBag.Error = $"Registration failed: {ex.Message}<br>Stack: {ex.StackTrace}";
                return View();
            }
        }

        // VULNERABLE: Logout without CSRF protection
        public IActionResult Logout()
        {
            HttpContext.Session.Clear();
            Response.Cookies.Delete("auth_token");
            Response.Cookies.Delete("user_role");
            Response.Cookies.Delete("is_admin");

            return RedirectToAction("Login", new { msg = "You have been logged out successfully." });
        }

        // User profile
        public IActionResult Profile()
        {
            var userId = HttpContext.Session.GetString("UserId");

            if (string.IsNullOrEmpty(userId))
            {
                return RedirectToAction("Login");
            }

            // VULNERABLE: SQL Injection
            var user = _context.Users.FirstOrDefault(u => u.Id == int.Parse(userId));

            if (user == null)
            {
                return RedirectToAction("Login");
            }

            // VULNERABLE: Exposing sensitive data in view
            return View(user);
        }

        // VULNERABLE: Mass assignment, no validation
        [HttpPost]
        public IActionResult UpdateProfile(int id, string firstName, string lastName, string email,
            string phone, string address, string bio, string role = "", string accountBalance = "",
            string isAdmin = "")
        {
            var userId = HttpContext.Session.GetString("UserId");

            if (string.IsNullOrEmpty(userId))
            {
                return RedirectToAction("Login");
            }

            try
            {
                // VULNERABLE: No authorization check - can update any user
                var user = _context.Users.FirstOrDefault(u => u.Id == id);

                if (user != null)
                {
                    // VULNERABLE: Second-order SQL injection via bio
                    user.FirstName = firstName;
                    user.LastName = lastName;
                    user.Email = email;
                    user.PhoneNumber = phone;
                    user.Address = address;
                    user.Bio = bio; // Stored XSS

                    // VULNERABLE: Mass assignment - can escalate privileges
                    if (!string.IsNullOrEmpty(role))
                        user.Role = role;

                    if (!string.IsNullOrEmpty(accountBalance))
                        user.AccountBalance = decimal.Parse(accountBalance);

                    if (!string.IsNullOrEmpty(isAdmin))
                        user.IsAdmin = bool.Parse(isAdmin);

                    // VULNERABLE: SQL Injection in update
                    _context.UpdateUserProfile(user.Id, firstName, lastName, bio);

                    ViewBag.Success = $"Profile updated successfully for {firstName}!";
                }
            }
            catch (Exception ex)
            {
                ViewBag.Error = $"Update failed: {ex.Message}";
            }

            return RedirectToAction("Profile");
        }

        // Password reset request
        public IActionResult ForgotPassword()
        {
            return View();
        }

        // VULNERABLE: No rate limiting, user enumeration
        [HttpPost]
        public IActionResult ForgotPassword(string email)
        {
            try
            {
                // VULNERABLE: SQL Injection
                var sql = $"SELECT * FROM Users WHERE Email = '{email}'";
                var user = _context.Users.FromSqlRaw(sql).FirstOrDefault();

                if (user != null)
                {
                    // VULNERABLE: Predictable reset tokens
                    var token = Guid.NewGuid().ToString();

                    var resetToken = new PasswordResetToken
                    {
                        UserId = user.Id,
                        Token = token,
                        CreatedAt = DateTime.UtcNow,
                        ExpiresAt = DateTime.UtcNow.AddHours(24), // Long expiry
                        RequestIpAddress = HttpContext.Connection.RemoteIpAddress?.ToString() ?? ""
                    };

                    _context.PasswordResetTokens.Add(resetToken);
                    _context.SaveChanges();

                    // VULNERABLE: Token in URL
                    ViewBag.Success = $@"
                        Password reset link sent to {email}!<br>
                        <a href='/Account/ResetPassword?token={token}'>Click here to reset</a><br>
                        Token: {token}
                    ";
                }
                else
                {
                    // VULNERABLE: User enumeration
                    ViewBag.Error = $"No account found with email: {email}";
                }
            }
            catch (Exception ex)
            {
                ViewBag.Error = ex.Message;
            }

            return View();
        }

        // Password reset
        public IActionResult ResetPassword(string token)
        {
            ViewBag.Token = token; // XSS vulnerable
            return View();
        }

        // VULNERABLE: No token validation, weak password policy
        [HttpPost]
        public IActionResult ResetPassword(string token, string newPassword, string confirmPassword)
        {
            try
            {
                if (newPassword != confirmPassword)
                {
                    ViewBag.Error = "Passwords do not match!";
                    ViewBag.Token = token;
                    return View();
                }

                // VULNERABLE: SQL Injection
                var sql = $"SELECT * FROM PasswordResetTokens WHERE Token = '{token}'";
                var resetToken = _context.PasswordResetTokens.FromSqlRaw(sql).FirstOrDefault();

                if (resetToken != null)
                {
                    // VULNERABLE: No expiry check
                    // VULNERABLE: Can reuse token

                    var user = _context.Users.FirstOrDefault(u => u.Id == resetToken.UserId);

                    if (user != null)
                    {
                        // VULNERABLE: Plain text password
                        user.Password = newPassword;
                        _context.SaveChanges();

                        ViewBag.Success = "Password reset successfully! You can now login.";
                        return View("Login");
                    }
                }
                else
                {
                    ViewBag.Error = "Invalid or expired reset token!";
                }
            }
            catch (Exception ex)
            {
                ViewBag.Error = ex.Message;
            }

            ViewBag.Token = token;
            return View();
        }

        // VULNERABLE: Change password without verifying old password
        [HttpPost]
        public IActionResult ChangePassword(string oldPassword, string newPassword, string confirmPassword)
        {
            var userId = HttpContext.Session.GetString("UserId");

            if (string.IsNullOrEmpty(userId))
            {
                return RedirectToAction("Login");
            }

            try
            {
                if (newPassword != confirmPassword)
                {
                    ViewBag.Error = "Passwords do not match!";
                    return RedirectToAction("Profile");
                }

                // VULNERABLE: No verification of old password
                var user = _context.Users.FirstOrDefault(u => u.Id == int.Parse(userId));

                if (user != null)
                {
                    // VULNERABLE: Plain text password storage
                    user.Password = newPassword;
                    user.LastPasswordChange = DateTime.UtcNow;
                    _context.SaveChanges();

                    ViewBag.Success = "Password changed successfully!";
                }
            }
            catch (Exception ex)
            {
                ViewBag.Error = ex.Message;
            }

            return RedirectToAction("Profile");
        }

        // VULNERABLE: Insecure API key generation and exposure
        public IActionResult GenerateApiKey()
        {
            var userId = HttpContext.Session.GetString("UserId");

            if (string.IsNullOrEmpty(userId))
            {
                return RedirectToAction("Login");
            }

            var user = _context.Users.FirstOrDefault(u => u.Id == int.Parse(userId));

            if (user != null)
            {
                // VULNERABLE: Predictable API key
                user.ApiKey = Guid.NewGuid().ToString();
                _context.SaveChanges();

                // VULNERABLE: Exposing API key in response
                ViewBag.ApiKey = user.ApiKey;
                ViewBag.Message = $"New API Key: {user.ApiKey}";
            }

            return RedirectToAction("Profile");
        }

        // VULNERABLE: No logging or audit trail
        [HttpPost]
        public IActionResult DeleteAccount(int userId, string password)
        {
            try
            {
                // VULNERABLE: No CSRF protection
                // VULNERABLE: Can delete any user account

                var user = _context.Users.FirstOrDefault(u => u.Id == userId);

                if (user != null)
                {
                    _context.Users.Remove(user);
                    _context.SaveChanges();

                    HttpContext.Session.Clear();

                    return RedirectToAction("Login", new { msg = "Account deleted successfully." });
                }
            }
            catch (Exception ex)
            {
                ViewBag.Error = ex.Message;
            }

            return RedirectToAction("Profile");
        }

        // Helper method - VULNERABLE: SQL Injection
        private void LogLoginAttempt(int userId, string username, bool isSuccessful, string failureReason)
        {
            try
            {
                var ipAddress = HttpContext.Connection.RemoteIpAddress?.ToString() ?? "Unknown";
                var userAgent = Request.Headers["User-Agent"].ToString();

                _context.LogActivity(
                    userId.ToString(),
                    isSuccessful ? "Login Success" : "Login Failed",
                    $"Username: {username}, Reason: {failureReason}, IP: {ipAddress}"
                );
            }
            catch { }
        }

        // VULNERABLE: Session fixation
        public IActionResult SessionInfo()
        {
            ViewBag.SessionId = HttpContext.Session.Id;
            ViewBag.UserId = HttpContext.Session.GetString("UserId");
            ViewBag.Username = HttpContext.Session.GetString("Username");
            ViewBag.IsAdmin = HttpContext.Session.GetString("IsAdmin");
            ViewBag.Cookies = Request.Cookies;

            return View();
        }
    }
}

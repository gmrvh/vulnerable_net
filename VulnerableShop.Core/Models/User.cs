using System;
using System.Collections.Generic;
using System.ComponentModel.DataAnnotations;

namespace VulnerableShop.Core.Models
{
    [Serializable] // Intentionally vulnerable for deserialization attacks
    public class User
    {
        public int Id { get; set; }

        [Required]
        public string Username { get; set; } = string.Empty;

        [Required]
        public string Password { get; set; } = string.Empty; // Storing plain text intentionally

        [Required]
        [EmailAddress]
        public string Email { get; set; } = string.Empty;

        public string FirstName { get; set; } = string.Empty;
        public string LastName { get; set; } = string.Empty;
        public string PhoneNumber { get; set; } = string.Empty;
        public string Address { get; set; } = string.Empty;
        public string City { get; set; } = string.Empty;
        public string State { get; set; } = string.Empty;
        public string ZipCode { get; set; } = string.Empty;
        public string Country { get; set; } = "USA";

        public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
        public DateTime LastLogin { get; set; }
        public bool IsActive { get; set; } = true;
        public bool IsAdmin { get; set; } = false;
        public string Role { get; set; } = "User";
        public decimal AccountBalance { get; set; } = 0;

        // Navigation properties
        public virtual ICollection<Order> Orders { get; set; } = new HashSet<Order>();
        public virtual ICollection<CartItem> CartItems { get; set; } = new HashSet<CartItem>();
        public virtual ICollection<Review> Reviews { get; set; } = new HashSet<Review>();
        public virtual ICollection<PaymentMethod> PaymentMethods { get; set; } = new HashSet<PaymentMethod>();
        public virtual ICollection<UserSession> Sessions { get; set; } = new HashSet<UserSession>();
        public virtual ICollection<LoginAttempt> LoginAttempts { get; set; } = new HashSet<LoginAttempt>();
        public virtual ICollection<PasswordResetToken> PasswordResetTokens { get; set; } = new HashSet<PasswordResetToken>();

        // Additional properties for complexity
        public string ProfilePicture { get; set; } = string.Empty;
        public string Bio { get; set; } = string.Empty;
        public DateTime? DateOfBirth { get; set; }
        public string Gender { get; set; } = string.Empty;
        public string PreferredLanguage { get; set; } = "en-US";
        public string TimeZone { get; set; } = "UTC";
        public bool EmailVerified { get; set; } = false;
        public bool TwoFactorEnabled { get; set; } = false;
        public string TwoFactorSecret { get; set; } = string.Empty;
        public int LoginFailedCount { get; set; } = 0;
        public DateTime? LockoutEnd { get; set; }
        public string SecurityQuestion { get; set; } = string.Empty;
        public string SecurityAnswer { get; set; } = string.Empty;
        public string ApiKey { get; set; } = Guid.NewGuid().ToString();
        public string RefreshToken { get; set; } = string.Empty;
        public DateTime? RefreshTokenExpiryTime { get; set; }

        // Metadata
        public string UserAgent { get; set; } = string.Empty;
        public string LastIpAddress { get; set; } = string.Empty;
        public string RegistrationIpAddress { get; set; } = string.Empty;
        public int TotalOrders { get; set; } = 0;
        public decimal TotalSpent { get; set; } = 0;
        public int LoyaltyPoints { get; set; } = 0;
        public string CustomerTier { get; set; } = "Bronze";
        public DateTime? LastPasswordChange { get; set; }
        public List<string> Permissions { get; set; } = new List<string>();
        public Dictionary<string, object> Metadata { get; set; } = new Dictionary<string, object>();
    }

    [Serializable]
    public class LoginAttempt
    {
        public int Id { get; set; }
        public int UserId { get; set; }
        public string Username { get; set; } = string.Empty;
        public string IpAddress { get; set; } = string.Empty;
        public string UserAgent { get; set; } = string.Empty;
        public bool IsSuccessful { get; set; }
        public string FailureReason { get; set; } = string.Empty;
        public DateTime AttemptTime { get; set; } = DateTime.UtcNow;
        public string Location { get; set; } = string.Empty;
        public string DeviceType { get; set; } = string.Empty;
        public string Browser { get; set; } = string.Empty;
        public string OperatingSystem { get; set; } = string.Empty;
        public virtual User User { get; set; } = null!;
    }

    [Serializable]
    public class UserSession
    {
        public int Id { get; set; }
        public int UserId { get; set; }
        public string SessionToken { get; set; } = Guid.NewGuid().ToString();
        public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
        public DateTime ExpiresAt { get; set; } = DateTime.UtcNow.AddHours(24);
        public string IpAddress { get; set; } = string.Empty;
        public string UserAgent { get; set; } = string.Empty;
        public bool IsActive { get; set; } = true;
        public DateTime? LastActivity { get; set; }
        public Dictionary<string, object> SessionData { get; set; } = new Dictionary<string, object>();
        public virtual User User { get; set; } = null!;
    }

    [Serializable]
    public class PasswordResetToken
    {
        public int Id { get; set; }
        public int UserId { get; set; }
        public string Token { get; set; } = Guid.NewGuid().ToString();
        public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
        public DateTime ExpiresAt { get; set; } = DateTime.UtcNow.AddHours(1);
        public bool IsUsed { get; set; } = false;
        public DateTime? UsedAt { get; set; }
        public string RequestIpAddress { get; set; } = string.Empty;
        public string UseIpAddress { get; set; } = string.Empty;
        public virtual User User { get; set; } = null!;
    }
}
using System;
using System.Collections.Generic;

namespace VulnerableShop.Core.Models
{
    [Serializable]
    public class Category
    {
        public int Id { get; set; }
        public string Name { get; set; } = string.Empty;
        public string Description { get; set; } = string.Empty;
        public string Slug { get; set; } = string.Empty;
        public int? ParentCategoryId { get; set; }
        public virtual Category? ParentCategory { get; set; }
        public string ImageUrl { get; set; } = string.Empty;
        public string BannerImageUrl { get; set; } = string.Empty;
        public string IconClass { get; set; } = string.Empty;
        public int DisplayOrder { get; set; } = 0;
        public bool IsActive { get; set; } = true;
        public bool IsFeatured { get; set; } = false;
        public bool ShowOnHomePage { get; set; } = false;
        public bool IncludeInTopMenu { get; set; } = true;
        public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
        public DateTime UpdatedAt { get; set; } = DateTime.UtcNow;

        // SEO fields
        public string MetaTitle { get; set; } = string.Empty;
        public string MetaDescription { get; set; } = string.Empty;
        public string MetaKeywords { get; set; } = string.Empty;
        public string CanonicalUrl { get; set; } = string.Empty;

        // Navigation properties
        public virtual ICollection<Product> Products { get; set; } = new HashSet<Product>();
        public virtual ICollection<Category> SubCategories { get; set; } = new HashSet<Category>();

        // Additional fields
        public int ProductCount { get; set; } = 0;
        public string Path { get; set; } = string.Empty;
        public int Level { get; set; } = 0;
        public Dictionary<string, object> CustomAttributes { get; set; } = new Dictionary<string, object>();
        public List<string> AlternativeNames { get; set; } = new List<string>();
        public string Color { get; set; } = string.Empty;
        public bool RequiresAuth { get; set; } = false;
        public decimal? MinimumPrice { get; set; }
        public decimal? MaximumPrice { get; set; }
        public string TaxClass { get; set; } = "standard";
        public bool AllowGuestCheckout { get; set; } = true;
        public string ShippingClass { get; set; } = "standard";
        public string DefaultSortOrder { get; set; } = "name";
        public bool EnableCompare { get; set; } = true;
        public bool EnableWishlist { get; set; } = true;
        public int MaxItemsPerPage { get; set; } = 20;
        public string LayoutTemplate { get; set; } = "default";
        public string InternalNotes { get; set; } = string.Empty;
    }

    [Serializable]
    public class CartItem
    {
        public int Id { get; set; }
        public int UserId { get; set; }
        public int ProductId { get; set; }
        public int Quantity { get; set; }
        public decimal Price { get; set; }
        public decimal DiscountAmount { get; set; } = 0;
        public string CouponCode { get; set; } = string.Empty;
        public DateTime AddedAt { get; set; } = DateTime.UtcNow;
        public DateTime UpdatedAt { get; set; } = DateTime.UtcNow;
        public bool IsWishlistItem { get; set; } = false;
        public bool IsSavedForLater { get; set; } = false;
        public int? VariantId { get; set; }
        public Dictionary<string, string> CustomOptions { get; set; } = new Dictionary<string, string>();
        public string Notes { get; set; } = string.Empty;
        public bool IsGift { get; set; } = false;
        public string GiftMessage { get; set; } = string.Empty;
        public string GiftWrapStyle { get; set; } = string.Empty;
        public decimal GiftWrapPrice { get; set; } = 0;
        public virtual User User { get; set; } = null!;
        public virtual Product Product { get; set; } = null!;
    }

    [Serializable]
    public class Review
    {
        public int Id { get; set; }
        public int ProductId { get; set; }
        public int UserId { get; set; }
        public int Rating { get; set; }
        public string Title { get; set; } = string.Empty;
        public string Comment { get; set; } = string.Empty;
        public string Pros { get; set; } = string.Empty;
        public string Cons { get; set; } = string.Empty;
        public bool IsVerifiedPurchase { get; set; } = false;
        public bool IsApproved { get; set; } = false;
        public bool IsFeatured { get; set; } = false;
        public int HelpfulVotes { get; set; } = 0;
        public int UnhelpfulVotes { get; set; } = 0;
        public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
        public DateTime? ApprovedAt { get; set; }
        public string ApprovedBy { get; set; } = string.Empty;
        public string ReviewerName { get; set; } = string.Empty;
        public string ReviewerEmail { get; set; } = string.Empty;
        public string ReviewerLocation { get; set; } = string.Empty;
        public List<string> Images { get; set; } = new List<string>();
        public string VideoUrl { get; set; } = string.Empty;
        public int? OrderId { get; set; }
        public string Response { get; set; } = string.Empty;
        public DateTime? ResponseDate { get; set; }
        public string RespondedBy { get; set; } = string.Empty;
        public Dictionary<string, int> RatingBreakdown { get; set; } = new Dictionary<string, int>();
        public bool WouldRecommend { get; set; } = true;
        public string PurchaseDate { get; set; } = string.Empty;
        public string UsageTime { get; set; } = string.Empty;
        public virtual Product Product { get; set; } = null!;
        public virtual User User { get; set; } = null!;
    }

    [Serializable]
    public class PaymentMethod
    {
        public int Id { get; set; }
        public int UserId { get; set; }
        public string Type { get; set; } = string.Empty; // Credit Card, PayPal, etc.
        public string CardNumber { get; set; } = string.Empty; // Storing full number intentionally vulnerable
        public string CardholderName { get; set; } = string.Empty;
        public string ExpiryMonth { get; set; } = string.Empty;
        public string ExpiryYear { get; set; } = string.Empty;
        public string CVV { get; set; } = string.Empty; // Storing CVV intentionally vulnerable
        public string BillingAddress { get; set; } = string.Empty;
        public string BillingCity { get; set; } = string.Empty;
        public string BillingState { get; set; } = string.Empty;
        public string BillingZipCode { get; set; } = string.Empty;
        public string BillingCountry { get; set; } = string.Empty;
        public bool IsDefault { get; set; } = false;
        public bool IsActive { get; set; } = true;
        public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
        public DateTime? LastUsedAt { get; set; }
        public string PayPalEmail { get; set; } = string.Empty;
        public string BankAccountNumber { get; set; } = string.Empty;
        public string RoutingNumber { get; set; } = string.Empty;
        public string AccountType { get; set; } = string.Empty;
        public string Token { get; set; } = string.Empty;
        public string GatewayCustomerId { get; set; } = string.Empty;
        public Dictionary<string, string> AdditionalData { get; set; } = new Dictionary<string, string>();
        public virtual User User { get; set; } = null!;
    }

    [Serializable]
    public class Coupon
    {
        public int Id { get; set; }
        public string Code { get; set; } = string.Empty;
        public string Description { get; set; } = string.Empty;
        public string Type { get; set; } = "Percentage"; // Percentage or Fixed
        public decimal Value { get; set; }
        public decimal MinimumOrderAmount { get; set; } = 0;
        public decimal MaximumDiscountAmount { get; set; } = decimal.MaxValue;
        public DateTime ValidFrom { get; set; } = DateTime.UtcNow;
        public DateTime ValidTo { get; set; } = DateTime.UtcNow.AddDays(30);
        public int UsageLimit { get; set; } = 100;
        public int UsageCount { get; set; } = 0;
        public int UsageLimitPerUser { get; set; } = 1;
        public bool IsActive { get; set; } = true;
        public bool RequiresLogin { get; set; } = false;
        public List<int> ApplicableCategories { get; set; } = new List<int>();
        public List<int> ApplicableProducts { get; set; } = new List<int>();
        public List<int> ExcludedProducts { get; set; } = new List<int>();
        public string CustomerGroups { get; set; } = string.Empty;
        public bool FreeShipping { get; set; } = false;
        public bool ExcludeSaleItems { get; set; } = false;
        public string Notes { get; set; } = string.Empty;
        public Dictionary<string, object> Metadata { get; set; } = new Dictionary<string, object>();
    }
}
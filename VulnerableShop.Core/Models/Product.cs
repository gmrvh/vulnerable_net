using System;
using System.Collections.Generic;
using System.ComponentModel.DataAnnotations;

namespace VulnerableShop.Core.Models
{
    [Serializable]
    public class Product
    {
        public int Id { get; set; }

        [Required]
        public string Name { get; set; } = string.Empty;

        public string Description { get; set; } = string.Empty;
        public string ShortDescription { get; set; } = string.Empty;
        public string LongDescription { get; set; } = string.Empty;

        [Range(0, double.MaxValue)]
        public decimal Price { get; set; }

        public decimal OriginalPrice { get; set; }
        public decimal DiscountPercentage { get; set; }
        public decimal CostPrice { get; set; }
        public decimal WholesalePrice { get; set; }

        public int StockQuantity { get; set; }
        public int MinimumStockLevel { get; set; } = 5;
        public int MaximumStockLevel { get; set; } = 1000;
        public int ReorderLevel { get; set; } = 10;
        public int ReorderQuantity { get; set; } = 50;

        public string SKU { get; set; } = string.Empty;
        public string Barcode { get; set; } = string.Empty;
        public string UPC { get; set; } = string.Empty;
        public string ISBN { get; set; } = string.Empty;
        public string ManufacturerPartNumber { get; set; } = string.Empty;

        public int CategoryId { get; set; }
        public virtual Category Category { get; set; } = null!;

        public string ImageUrl { get; set; } = string.Empty;
        public List<string> AdditionalImages { get; set; } = new List<string>();
        public string ThumbnailUrl { get; set; } = string.Empty;
        public string VideoUrl { get; set; } = string.Empty;

        public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
        public DateTime UpdatedAt { get; set; } = DateTime.UtcNow;
        public DateTime? PublishedAt { get; set; }
        public DateTime? DiscontinuedAt { get; set; }

        public bool IsActive { get; set; } = true;
        public bool IsFeatured { get; set; } = false;
        public bool IsDigital { get; set; } = false;
        public bool IsDownloadable { get; set; } = false;
        public bool RequiresShipping { get; set; } = true;
        public bool TrackInventory { get; set; } = true;
        public bool AllowBackorders { get; set; } = false;

        // Product details
        public string Brand { get; set; } = string.Empty;
        public string Manufacturer { get; set; } = string.Empty;
        public string Model { get; set; } = string.Empty;
        public string Color { get; set; } = string.Empty;
        public string Size { get; set; } = string.Empty;
        public string Material { get; set; } = string.Empty;
        public decimal Weight { get; set; }
        public decimal Length { get; set; }
        public decimal Width { get; set; }
        public decimal Height { get; set; }
        public string WeightUnit { get; set; } = "kg";
        public string DimensionUnit { get; set; } = "cm";

        // SEO
        public string MetaTitle { get; set; } = string.Empty;
        public string MetaDescription { get; set; } = string.Empty;
        public string MetaKeywords { get; set; } = string.Empty;
        public string Slug { get; set; } = string.Empty;
        public string CanonicalUrl { get; set; } = string.Empty;

        // Ratings and Reviews
        public decimal AverageRating { get; set; } = 0;
        public int TotalReviews { get; set; } = 0;
        public int TotalSales { get; set; } = 0;
        public int ViewCount { get; set; } = 0;

        // Navigation properties
        public virtual ICollection<OrderItem> OrderItems { get; set; } = new HashSet<OrderItem>();
        public virtual ICollection<CartItem> CartItems { get; set; } = new HashSet<CartItem>();
        public virtual ICollection<Review> Reviews { get; set; } = new HashSet<Review>();
        public virtual ICollection<ProductAttribute> Attributes { get; set; } = new HashSet<ProductAttribute>();
        public virtual ICollection<ProductTag> Tags { get; set; } = new HashSet<ProductTag>();
        public virtual ICollection<RelatedProduct> RelatedProducts { get; set; } = new HashSet<RelatedProduct>();
        public virtual ICollection<ProductVariant> Variants { get; set; } = new HashSet<ProductVariant>();

        // Additional fields for complexity
        public string Condition { get; set; } = "New";
        public string WarrantyInfo { get; set; } = string.Empty;
        public string ShippingInfo { get; set; } = string.Empty;
        public string ReturnPolicy { get; set; } = string.Empty;
        public int WarrantyPeriodMonths { get; set; } = 12;
        public decimal ShippingCost { get; set; } = 0;
        public string CountryOfOrigin { get; set; } = string.Empty;
        public string ImportedFrom { get; set; } = string.Empty;
        public string CustomsCode { get; set; } = string.Empty;
        public decimal TaxRate { get; set; } = 0;
        public string TaxClass { get; set; } = "standard";
        public Dictionary<string, object> CustomFields { get; set; } = new Dictionary<string, object>();
        public List<string> SearchKeywords { get; set; } = new List<string>();
        public string InternalNotes { get; set; } = string.Empty;
        public string SupplierInfo { get; set; } = string.Empty;
        public int MinimumOrderQuantity { get; set; } = 1;
        public int MaximumOrderQuantity { get; set; } = 100;
    }

    [Serializable]
    public class ProductAttribute
    {
        public int Id { get; set; }
        public int ProductId { get; set; }
        public string Name { get; set; } = string.Empty;
        public string Value { get; set; } = string.Empty;
        public string Type { get; set; } = string.Empty;
        public int DisplayOrder { get; set; }
        public bool IsVisible { get; set; } = true;
        public virtual Product Product { get; set; } = null!;
    }

    [Serializable]
    public class ProductVariant
    {
        public int Id { get; set; }
        public int ProductId { get; set; }
        public string Name { get; set; } = string.Empty;
        public string SKU { get; set; } = string.Empty;
        public decimal Price { get; set; }
        public decimal? CompareAtPrice { get; set; }
        public int StockQuantity { get; set; }
        public string Color { get; set; } = string.Empty;
        public string Size { get; set; } = string.Empty;
        public string Material { get; set; } = string.Empty;
        public string ImageUrl { get; set; } = string.Empty;
        public decimal Weight { get; set; }
        public bool IsDefault { get; set; } = false;
        public bool IsActive { get; set; } = true;
        public int DisplayOrder { get; set; }
        public Dictionary<string, string> Options { get; set; } = new Dictionary<string, string>();
        public virtual Product Product { get; set; } = null!;
    }

    [Serializable]
    public class ProductTag
    {
        public int Id { get; set; }
        public int ProductId { get; set; }
        public string Tag { get; set; } = string.Empty;
        public virtual Product Product { get; set; } = null!;
    }

    [Serializable]
    public class RelatedProduct
    {
        public int Id { get; set; }
        public int ProductId { get; set; }
        public int RelatedProductId { get; set; }
        public string RelationType { get; set; } = "similar";
        public virtual Product Product { get; set; } = null!;
        public virtual Product Related { get; set; } = null!;
    }
}
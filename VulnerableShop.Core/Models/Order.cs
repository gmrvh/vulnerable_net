using System;
using System.Collections.Generic;
using System.ComponentModel.DataAnnotations;

namespace VulnerableShop.Core.Models
{
    [Serializable]
    public class Order
    {
        public int Id { get; set; }
        public string OrderNumber { get; set; } = Guid.NewGuid().ToString("N").Substring(0, 10).ToUpper();
        public int UserId { get; set; }
        public virtual User User { get; set; } = null!;

        public decimal SubTotal { get; set; }
        public decimal TaxAmount { get; set; }
        public decimal ShippingCost { get; set; }
        public decimal DiscountAmount { get; set; }
        public decimal TotalAmount { get; set; }

        public string Status { get; set; } = "Pending";
        public string PaymentStatus { get; set; } = "Unpaid";
        public string ShippingStatus { get; set; } = "NotShipped";
        public string PaymentMethod { get; set; } = string.Empty;
        public string TransactionId { get; set; } = string.Empty;

        public DateTime OrderDate { get; set; } = DateTime.UtcNow;
        public DateTime? PaymentDate { get; set; }
        public DateTime? ShippedDate { get; set; }
        public DateTime? DeliveredDate { get; set; }
        public DateTime? CancelledDate { get; set; }
        public DateTime? RefundedDate { get; set; }

        // Shipping Information
        public string ShippingFirstName { get; set; } = string.Empty;
        public string ShippingLastName { get; set; } = string.Empty;
        public string ShippingEmail { get; set; } = string.Empty;
        public string ShippingPhone { get; set; } = string.Empty;
        public string ShippingAddress { get; set; } = string.Empty;
        public string ShippingAddress2 { get; set; } = string.Empty;
        public string ShippingCity { get; set; } = string.Empty;
        public string ShippingState { get; set; } = string.Empty;
        public string ShippingZipCode { get; set; } = string.Empty;
        public string ShippingCountry { get; set; } = string.Empty;
        public string ShippingMethod { get; set; } = string.Empty;
        public string TrackingNumber { get; set; } = string.Empty;
        public string Carrier { get; set; } = string.Empty;

        // Billing Information
        public string BillingFirstName { get; set; } = string.Empty;
        public string BillingLastName { get; set; } = string.Empty;
        public string BillingEmail { get; set; } = string.Empty;
        public string BillingPhone { get; set; } = string.Empty;
        public string BillingAddress { get; set; } = string.Empty;
        public string BillingAddress2 { get; set; } = string.Empty;
        public string BillingCity { get; set; } = string.Empty;
        public string BillingState { get; set; } = string.Empty;
        public string BillingZipCode { get; set; } = string.Empty;
        public string BillingCountry { get; set; } = string.Empty;

        // Additional Information
        public string Notes { get; set; } = string.Empty;
        public string InternalNotes { get; set; } = string.Empty;
        public string CustomerNotes { get; set; } = string.Empty;
        public string GiftMessage { get; set; } = string.Empty;
        public bool IsGift { get; set; } = false;
        public string CouponCode { get; set; } = string.Empty;
        public string Currency { get; set; } = "USD";
        public decimal ExchangeRate { get; set; } = 1;
        public string IpAddress { get; set; } = string.Empty;
        public string UserAgent { get; set; } = string.Empty;
        public string ReferrerUrl { get; set; } = string.Empty;
        public string Source { get; set; } = "Website";
        public int? AffiliateId { get; set; }
        public string CancelReason { get; set; } = string.Empty;
        public string RefundReason { get; set; } = string.Empty;
        public decimal RefundAmount { get; set; } = 0;

        // Navigation properties
        public virtual ICollection<OrderItem> OrderItems { get; set; } = new HashSet<OrderItem>();
        public virtual ICollection<OrderStatusHistory> StatusHistory { get; set; } = new HashSet<OrderStatusHistory>();
        public virtual ICollection<OrderPayment> Payments { get; set; } = new HashSet<OrderPayment>();
        public virtual ICollection<OrderRefund> Refunds { get; set; } = new HashSet<OrderRefund>();

        // Metadata
        public Dictionary<string, object> Metadata { get; set; } = new Dictionary<string, object>();
        public List<string> Tags { get; set; } = new List<string>();
        public bool RequiresProcessing { get; set; } = false;
        public int ProcessingPriority { get; set; } = 0;
        public string FulfillmentStatus { get; set; } = "Unfulfilled";
        public DateTime? EstimatedDeliveryDate { get; set; }
        public bool IsSubscriptionOrder { get; set; } = false;
        public int? SubscriptionId { get; set; }
        public bool HasDigitalProducts { get; set; } = false;
        public bool HasPhysicalProducts { get; set; } = true;
        public string RiskLevel { get; set; } = "Low";
        public decimal RiskScore { get; set; } = 0;
        public bool RequiresVerification { get; set; } = false;
        public bool IsVerified { get; set; } = false;
        public DateTime? VerifiedAt { get; set; }
        public string VerifiedBy { get; set; } = string.Empty;
    }

    [Serializable]
    public class OrderItem
    {
        public int Id { get; set; }
        public int OrderId { get; set; }
        public int ProductId { get; set; }
        public string ProductName { get; set; } = string.Empty;
        public string ProductSKU { get; set; } = string.Empty;
        public int Quantity { get; set; }
        public decimal UnitPrice { get; set; }
        public decimal DiscountAmount { get; set; }
        public decimal TaxAmount { get; set; }
        public decimal TotalPrice { get; set; }
        public string Notes { get; set; } = string.Empty;
        public bool IsGift { get; set; } = false;
        public string GiftMessage { get; set; } = string.Empty;
        public string CustomizationDetails { get; set; } = string.Empty;
        public Dictionary<string, string> ProductOptions { get; set; } = new Dictionary<string, string>();
        public string FulfillmentStatus { get; set; } = "Unfulfilled";
        public int? VariantId { get; set; }
        public string VariantTitle { get; set; } = string.Empty;
        public bool RequiresShipping { get; set; } = true;
        public decimal Weight { get; set; } = 0;
        public string WeightUnit { get; set; } = "kg";
        public virtual Order Order { get; set; } = null!;
        public virtual Product Product { get; set; } = null!;
    }

    [Serializable]
    public class OrderStatusHistory
    {
        public int Id { get; set; }
        public int OrderId { get; set; }
        public string Status { get; set; } = string.Empty;
        public string Comment { get; set; } = string.Empty;
        public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
        public string CreatedBy { get; set; } = string.Empty;
        public virtual Order Order { get; set; } = null!;
    }

    [Serializable]
    public class OrderPayment
    {
        public int Id { get; set; }
        public int OrderId { get; set; }
        public string PaymentMethod { get; set; } = string.Empty;
        public decimal Amount { get; set; }
        public string Currency { get; set; } = "USD";
        public string TransactionId { get; set; } = string.Empty;
        public string Status { get; set; } = string.Empty;
        public DateTime PaymentDate { get; set; } = DateTime.UtcNow;
        public string GatewayResponse { get; set; } = string.Empty;
        public Dictionary<string, object> PaymentData { get; set; } = new Dictionary<string, object>();
        public virtual Order Order { get; set; } = null!;
    }

    [Serializable]
    public class OrderRefund
    {
        public int Id { get; set; }
        public int OrderId { get; set; }
        public decimal Amount { get; set; }
        public string Reason { get; set; } = string.Empty;
        public string Status { get; set; } = "Pending";
        public DateTime RequestedAt { get; set; } = DateTime.UtcNow;
        public DateTime? ProcessedAt { get; set; }
        public string ProcessedBy { get; set; } = string.Empty;
        public string RefundMethod { get; set; } = string.Empty;
        public string TransactionId { get; set; } = string.Empty;
        public string Notes { get; set; } = string.Empty;
        public virtual Order Order { get; set; } = null!;
    }
}
using Microsoft.AspNetCore.Mvc;
using VulnerableShop.Data;
using VulnerableShop.Core.Models;
using Microsoft.EntityFrameworkCore;
using Newtonsoft.Json;

namespace VulnerableShop.Web.Controllers
{
    public class CheckoutController : Controller
    {
        private readonly ApplicationDbContext _context;

        public CheckoutController(ApplicationDbContext context)
        {
            _context = context;
        }

        // Checkout page
        public IActionResult Index(string userId = "")
        {
            var sessionUserId = HttpContext.Session.GetString("UserId");
            var targetUserId = !string.IsNullOrEmpty(userId) ? userId : sessionUserId;

            if (string.IsNullOrEmpty(targetUserId))
            {
                return RedirectToAction("Login", "Account");
            }

            try
            {
                var userIdInt = int.Parse(targetUserId);

                // VULNERABLE: Can checkout with anyone's cart
                var cartItems = _context.CartItems
                    .Include(c => c.Product)
                    .Where(c => c.UserId == userIdInt && !c.IsWishlistItem && !c.IsSavedForLater)
                    .ToList();

                if (!cartItems.Any())
                {
                    return RedirectToAction("Index", "Cart");
                }

                var user = _context.Users.FirstOrDefault(u => u.Id == userIdInt);

                ViewBag.User = user;
                ViewBag.CartItems = cartItems;

                // Calculate totals - VULNERABLE: Client-side manipulation
                decimal subtotal = cartItems.Sum(c => c.Price * c.Quantity - c.DiscountAmount);
                ViewBag.Subtotal = subtotal;
                ViewBag.Tax = subtotal * 0.08m;
                ViewBag.Shipping = subtotal > 50 ? 0 : 9.99m;
                ViewBag.Total = subtotal + ViewBag.Tax + ViewBag.Shipping;

                // Get saved payment methods - VULNERABLE: Exposing credit card data
                var paymentMethods = _context.PaymentMethods
                    .Where(p => p.UserId == userIdInt && p.IsActive)
                    .ToList();

                ViewBag.PaymentMethods = paymentMethods;

                return View();
            }
            catch (Exception ex)
            {
                ViewBag.Error = ex.Message;
                return RedirectToAction("Index", "Cart");
            }
        }

        // VULNERABLE: Price manipulation, business logic flaws
        [HttpPost]
        public IActionResult ProcessOrder(
            int userId,
            string shippingFirstName,
            string shippingLastName,
            string shippingEmail,
            string shippingPhone,
            string shippingAddress,
            string shippingCity,
            string shippingState,
            string shippingZipCode,
            string shippingCountry,
            bool sameAsBilling,
            string billingFirstName,
            string billingLastName,
            string billingAddress,
            string billingCity,
            string billingState,
            string billingZipCode,
            string billingCountry,
            string paymentMethod,
            string cardNumber,
            string cardholderName,
            string expiryMonth,
            string expiryYear,
            string cvv,
            string couponCode = "",
            string subtotal = "",
            string tax = "",
            string shipping = "",
            string discount = "",
            string total = ""
        )
        {
            try
            {
                // VULNERABLE: No CSRF protection
                // VULNERABLE: Client provides all pricing - can manipulate total
                var cartItems = _context.CartItems
                    .Include(c => c.Product)
                    .Where(c => c.UserId == userId && !c.IsWishlistItem && !c.IsSavedForLater)
                    .ToList();

                if (!cartItems.Any())
                {
                    ViewBag.Error = "Your cart is empty!";
                    return RedirectToAction("Index", "Cart");
                }

                // VULNERABLE: Using client-provided totals instead of server calculation
                var orderSubtotal = !string.IsNullOrEmpty(subtotal) ?
                    decimal.Parse(subtotal) :
                    cartItems.Sum(c => c.Price * c.Quantity - c.DiscountAmount);

                var orderTax = !string.IsNullOrEmpty(tax) ?
                    decimal.Parse(tax) :
                    orderSubtotal * 0.08m;

                var orderShipping = !string.IsNullOrEmpty(shipping) ?
                    decimal.Parse(shipping) :
                    (orderSubtotal > 50 ? 0 : 9.99m);

                var orderDiscount = !string.IsNullOrEmpty(discount) ?
                    decimal.Parse(discount) : 0;

                var orderTotal = !string.IsNullOrEmpty(total) ?
                    decimal.Parse(total) :
                    orderSubtotal + orderTax + orderShipping - orderDiscount;

                // Create order
                var order = new Order
                {
                    UserId = userId,
                    OrderNumber = GenerateOrderNumber(),
                    SubTotal = orderSubtotal,
                    TaxAmount = orderTax,
                    ShippingCost = orderShipping,
                    DiscountAmount = orderDiscount,
                    TotalAmount = orderTotal, // VULNERABLE: Client-controlled
                    Status = "Pending",
                    PaymentStatus = "Paid", // VULNERABLE: Auto-marking as paid
                    ShippingStatus = "NotShipped",
                    PaymentMethod = paymentMethod,
                    OrderDate = DateTime.UtcNow,
                    ShippingFirstName = shippingFirstName,
                    ShippingLastName = shippingLastName,
                    ShippingEmail = shippingEmail,
                    ShippingPhone = shippingPhone,
                    ShippingAddress = shippingAddress,
                    ShippingCity = shippingCity,
                    ShippingState = shippingState,
                    ShippingZipCode = shippingZipCode,
                    ShippingCountry = shippingCountry,
                    BillingFirstName = sameAsBilling ? shippingFirstName : billingFirstName,
                    BillingLastName = sameAsBilling ? shippingLastName : billingLastName,
                    BillingAddress = sameAsBilling ? shippingAddress : billingAddress,
                    BillingCity = sameAsBilling ? shippingCity : billingCity,
                    BillingState = sameAsBilling ? shippingState : billingState,
                    BillingZipCode = sameAsBilling ? shippingZipCode : billingZipCode,
                    BillingCountry = sameAsBilling ? shippingCountry : billingCountry,
                    CouponCode = couponCode,
                    IpAddress = HttpContext.Connection.RemoteIpAddress?.ToString() ?? ""
                };

                _context.Orders.Add(order);
                _context.SaveChanges();

                // Create order items - VULNERABLE: Race condition, no stock check
                foreach (var cartItem in cartItems)
                {
                    var orderItem = new OrderItem
                    {
                        OrderId = order.Id,
                        ProductId = cartItem.ProductId,
                        ProductName = cartItem.Product.Name,
                        ProductSKU = cartItem.Product.SKU,
                        Quantity = cartItem.Quantity,
                        UnitPrice = cartItem.Price, // VULNERABLE: Using cart price
                        DiscountAmount = cartItem.DiscountAmount,
                        TaxAmount = (cartItem.Price * cartItem.Quantity) * 0.08m,
                        TotalPrice = (cartItem.Price * cartItem.Quantity) - cartItem.DiscountAmount
                    };

                    _context.OrderItems.Add(orderItem);

                    // VULNERABLE: No stock verification or decrement
                    // In a real vulnerable app, this could allow overselling
                }

                // VULNERABLE: Storing full credit card details in plain text
                if (paymentMethod == "CreditCard")
                {
                    var payment = new PaymentMethod
                    {
                        UserId = userId,
                        Type = "Credit Card",
                        CardNumber = cardNumber, // VULNERABLE: Plain text storage
                        CardholderName = cardholderName,
                        ExpiryMonth = expiryMonth,
                        ExpiryYear = expiryYear,
                        CVV = cvv, // VULNERABLE: Storing CVV
                        BillingAddress = order.BillingAddress,
                        BillingCity = order.BillingCity,
                        BillingState = order.BillingState,
                        BillingZipCode = order.BillingZipCode,
                        BillingCountry = order.BillingCountry,
                        IsDefault = false
                    };

                    _context.PaymentMethods.Add(payment);
                }

                // Clear cart
                _context.CartItems.RemoveRange(cartItems);
                _context.SaveChanges();

                // VULNERABLE: Order ID in URL parameter
                return RedirectToAction("Confirmation", new { orderId = order.Id });
            }
            catch (Exception ex)
            {
                ViewBag.Error = $"Order processing failed: {ex.Message}<br>Details: {ex.StackTrace}";
                return View("Index");
            }
        }

        // VULNERABLE: IDOR - can view anyone's order
        public IActionResult Confirmation(int orderId)
        {
            try
            {
                // VULNERABLE: No authorization check
                var order = _context.Orders
                    .Include(o => o.OrderItems)
                    .ThenInclude(oi => oi.Product)
                    .Include(o => o.User)
                    .FirstOrDefault(o => o.Id == orderId);

                if (order == null)
                {
                    ViewBag.Error = "Order not found!";
                    return View("Error");
                }

                // VULNERABLE: Exposing sensitive information
                return View(order);
            }
            catch (Exception ex)
            {
                ViewBag.Error = ex.Message;
                return View("Error");
            }
        }

        // VULNERABLE: Sequential and predictable order numbers
        private string GenerateOrderNumber()
        {
            // VULNERABLE: Predictable order numbers
            var lastOrder = _context.Orders.OrderByDescending(o => o.Id).FirstOrDefault();
            var nextNumber = lastOrder != null ? lastOrder.Id + 1 : 1;

            return $"ORD-{DateTime.Now:yyyyMMdd}-{nextNumber:D6}";
        }

        // VULNERABLE: Apply discount after order creation
        [HttpPost]
        public IActionResult ApplyDiscount(int orderId, string couponCode, decimal discountAmount)
        {
            try
            {
                // VULNERABLE: Can apply discount to any order
                // VULNERABLE: Client controls discount amount
                var order = _context.Orders.FirstOrDefault(o => o.Id == orderId);

                if (order != null)
                {
                    order.CouponCode = couponCode;
                    order.DiscountAmount = discountAmount; // VULNERABLE: Client-controlled
                    order.TotalAmount = order.SubTotal + order.TaxAmount + order.ShippingCost - discountAmount;

                    _context.SaveChanges();

                    return Json(new
                    {
                        success = true,
                        newTotal = order.TotalAmount,
                        message = "Discount applied successfully"
                    });
                }

                return Json(new { success = false, error = "Order not found" });
            }
            catch (Exception ex)
            {
                return Json(new { success = false, error = ex.Message });
            }
        }

        // VULNERABLE: Price recalculation manipulation
        [HttpPost]
        public IActionResult RecalculateOrder(int orderId, string subtotal, string tax,
            string shipping, string discount)
        {
            try
            {
                // VULNERABLE: No authorization
                // VULNERABLE: Client provides all values
                var order = _context.Orders.FirstOrDefault(o => o.Id == orderId);

                if (order != null)
                {
                    order.SubTotal = decimal.Parse(subtotal);
                    order.TaxAmount = decimal.Parse(tax);
                    order.ShippingCost = decimal.Parse(shipping);
                    order.DiscountAmount = decimal.Parse(discount);
                    order.TotalAmount = order.SubTotal + order.TaxAmount + order.ShippingCost - order.DiscountAmount;

                    _context.SaveChanges();

                    return Json(new
                    {
                        success = true,
                        newTotal = order.TotalAmount,
                        message = "Order recalculated"
                    });
                }

                return Json(new { success = false, error = "Order not found" });
            }
            catch (Exception ex)
            {
                return Json(new { success = false, error = ex.Message });
            }
        }

        // VULNERABLE: Cancel order without validation
        [HttpPost]
        public IActionResult CancelOrder(int orderId, string reason = "")
        {
            try
            {
                // VULNERABLE: Can cancel anyone's order
                var order = _context.Orders.FirstOrDefault(o => o.Id == orderId);

                if (order != null)
                {
                    order.Status = "Cancelled";
                    order.CancelledDate = DateTime.UtcNow;
                    order.CancelReason = reason;

                    _context.SaveChanges();

                    return Json(new { success = true, message = "Order cancelled" });
                }

                return Json(new { success = false, error = "Order not found" });
            }
            catch (Exception ex)
            {
                return Json(new { success = false, error = ex.Message });
            }
        }

        // VULNERABLE: Refund without validation
        [HttpPost]
        public IActionResult RequestRefund(int orderId, decimal refundAmount, string reason)
        {
            try
            {
                // VULNERABLE: Client controls refund amount
                var order = _context.Orders.FirstOrDefault(o => o.Id == orderId);

                if (order != null)
                {
                    var refund = new OrderRefund
                    {
                        OrderId = orderId,
                        Amount = refundAmount, // VULNERABLE: Client-controlled
                        Reason = reason,
                        Status = "Approved", // VULNERABLE: Auto-approved
                        RequestedAt = DateTime.UtcNow,
                        ProcessedAt = DateTime.UtcNow
                    };

                    _context.OrderRefunds.Add(refund);

                    order.RefundAmount += refundAmount;
                    order.RefundedDate = DateTime.UtcNow;
                    order.RefundReason = reason;

                    _context.SaveChanges();

                    return Json(new
                    {
                        success = true,
                        refundAmount = refundAmount,
                        message = "Refund processed successfully"
                    });
                }

                return Json(new { success = false, error = "Order not found" });
            }
            catch (Exception ex)
            {
                return Json(new { success = false, error = ex.Message });
            }
        }

        // VULNERABLE: Update order status without authorization
        [HttpPost]
        public IActionResult UpdateOrderStatus(int orderId, string status, string paymentStatus,
            string shippingStatus)
        {
            try
            {
                var order = _context.Orders.FirstOrDefault(o => o.Id == orderId);

                if (order != null)
                {
                    if (!string.IsNullOrEmpty(status))
                        order.Status = status;

                    if (!string.IsNullOrEmpty(paymentStatus))
                        order.PaymentStatus = paymentStatus;

                    if (!string.IsNullOrEmpty(shippingStatus))
                    {
                        order.ShippingStatus = shippingStatus;

                        if (shippingStatus == "Shipped")
                            order.ShippedDate = DateTime.UtcNow;

                        if (shippingStatus == "Delivered")
                            order.DeliveredDate = DateTime.UtcNow;
                    }

                    _context.SaveChanges();

                    return Json(new { success = true, message = "Order status updated" });
                }

                return Json(new { success = false, error = "Order not found" });
            }
            catch (Exception ex)
            {
                return Json(new { success = false, error = ex.Message });
            }
        }

        // VULNERABLE: Export order data without authorization
        public IActionResult ExportOrder(int orderId, string format = "json")
        {
            try
            {
                var order = _context.Orders
                    .Include(o => o.OrderItems)
                    .Include(o => o.User)
                    .FirstOrDefault(o => o.Id == orderId);

                if (order == null)
                {
                    return Json(new { success = false, error = "Order not found" });
                }

                if (format.ToLower() == "json")
                {
                    // VULNERABLE: Exposing all sensitive data
                    var json = JsonConvert.SerializeObject(order, Formatting.Indented,
                        new JsonSerializerSettings
                        {
                            ReferenceLoopHandling = ReferenceLoopHandling.Ignore
                        });

                    return Content(json, "application/json");
                }

                return Json(new { success = false, error = "Unsupported format" });
            }
            catch (Exception ex)
            {
                return Json(new { success = false, error = ex.Message });
            }
        }

        // VULNERABLE: Validate payment without actual payment gateway
        [HttpPost]
        public IActionResult ValidatePayment(string cardNumber, string cvv, string expiryMonth,
            string expiryYear, decimal amount)
        {
            try
            {
                // VULNERABLE: Weak validation
                // VULNERABLE: Logging sensitive payment data
                var isValid = cardNumber.Length >= 13 && cvv.Length >= 3;

                if (isValid)
                {
                    // VULNERABLE: Storing payment data in logs
                    _context.LogActivity("0", "Payment Validation",
                        $"Card: {cardNumber}, CVV: {cvv}, Amount: {amount}");

                    return Json(new
                    {
                        success = true,
                        transactionId = Guid.NewGuid().ToString(),
                        message = "Payment validated successfully"
                    });
                }

                return Json(new { success = false, error = "Invalid payment details" });
            }
            catch (Exception ex)
            {
                return Json(new { success = false, error = ex.Message });
            }
        }

        // VULNERABLE: Invoice generation with IDOR
        public IActionResult Invoice(int orderId)
        {
            try
            {
                // VULNERABLE: No authorization check
                var order = _context.Orders
                    .Include(o => o.OrderItems)
                    .ThenInclude(oi => oi.Product)
                    .Include(o => o.User)
                    .FirstOrDefault(o => o.Id == orderId);

                if (order == null)
                {
                    return NotFound();
                }

                return View(order);
            }
            catch (Exception ex)
            {
                ViewBag.Error = ex.Message;
                return View("Error");
            }
        }

        // VULNERABLE: Gift card balance manipulation
        [HttpPost]
        public IActionResult ApplyGiftCard(int orderId, string giftCardCode, decimal balance)
        {
            try
            {
                // VULNERABLE: Client provides balance
                var order = _context.Orders.FirstOrDefault(o => o.Id == orderId);

                if (order != null)
                {
                    var discountFromGiftCard = Math.Min(balance, order.TotalAmount);

                    order.DiscountAmount += discountFromGiftCard;
                    order.TotalAmount -= discountFromGiftCard;

                    _context.SaveChanges();

                    return Json(new
                    {
                        success = true,
                        appliedAmount = discountFromGiftCard,
                        newTotal = order.TotalAmount,
                        message = $"Gift card applied: ${discountFromGiftCard}"
                    });
                }

                return Json(new { success = false, error = "Order not found" });
            }
            catch (Exception ex)
            {
                return Json(new { success = false, error = ex.Message });
            }
        }
    }
}

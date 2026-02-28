using Microsoft.AspNetCore.Mvc;
using VulnerableShop.Data;
using VulnerableShop.Core.Models;
using Microsoft.EntityFrameworkCore;
using Newtonsoft.Json;

namespace VulnerableShop.Web.Controllers
{
    public class CartController : Controller
    {
        private readonly ApplicationDbContext _context;

        public CartController(ApplicationDbContext context)
        {
            _context = context;
        }

        // VULNERABLE: IDOR - can view anyone's cart
        public IActionResult Index(string userId = "")
        {
            // Get user ID from session or parameter
            var sessionUserId = HttpContext.Session.GetString("UserId");
            var targetUserId = !string.IsNullOrEmpty(userId) ? userId : sessionUserId;

            if (string.IsNullOrEmpty(targetUserId))
            {
                return RedirectToAction("Login", "Account");
            }

            try
            {
                // VULNERABLE: No authorization check - can view any user's cart
                var userIdInt = int.Parse(targetUserId);
                var cartItems = _context.CartItems
                    .Include(c => c.Product)
                    .Where(c => c.UserId == userIdInt && !c.IsWishlistItem && !c.IsSavedForLater)
                    .ToList();

                // Calculate totals - VULNERABLE: Client-side price manipulation possible
                decimal subtotal = 0;
                foreach (var item in cartItems)
                {
                    // VULNERABLE: Using price from cart item instead of current product price
                    subtotal += item.Price * item.Quantity;
                }

                ViewBag.Subtotal = subtotal;
                ViewBag.Tax = subtotal * 0.08m; // Fixed 8% tax
                ViewBag.Shipping = subtotal > 50 ? 0 : 9.99m;
                ViewBag.Total = subtotal + ViewBag.Tax + ViewBag.Shipping;
                ViewBag.UserId = targetUserId;

                // VULNERABLE: Exposing user information
                var user = _context.Users.FirstOrDefault(u => u.Id == userIdInt);
                ViewBag.User = user;

                return View(cartItems);
            }
            catch (Exception ex)
            {
                ViewBag.Error = $"Error loading cart: {ex.Message}";
                return View(new List<CartItem>());
            }
        }

        // VULNERABLE: Price manipulation via client input
        [HttpPost]
        public IActionResult AddToCart(int productId, int quantity = 1, string price = "",
            string discount = "", string couponCode = "", int userId = 0)
        {
            try
            {
                var sessionUserId = HttpContext.Session.GetString("UserId");

                // VULNERABLE: Can add items to anyone's cart
                var targetUserId = userId > 0 ? userId :
                    !string.IsNullOrEmpty(sessionUserId) ? int.Parse(sessionUserId) : 0;

                if (targetUserId == 0)
                {
                    return Json(new { success = false, error = "Please login first" });
                }

                var product = _context.Products.FirstOrDefault(p => p.Id == productId);

                if (product == null)
                {
                    return Json(new { success = false, error = "Product not found" });
                }

                // VULNERABLE: Price manipulation - using client-provided price
                decimal itemPrice = !string.IsNullOrEmpty(price) ?
                    decimal.Parse(price) : product.Price;

                // VULNERABLE: Client-controlled discount
                decimal itemDiscount = !string.IsNullOrEmpty(discount) ?
                    decimal.Parse(discount) : 0;

                // Check if item already in cart
                var existingItem = _context.CartItems
                    .FirstOrDefault(c => c.UserId == targetUserId && c.ProductId == productId && !c.IsWishlistItem);

                if (existingItem != null)
                {
                    // VULNERABLE: Race condition - no locking
                    existingItem.Quantity += quantity;
                    existingItem.Price = itemPrice; // Update to new price
                    existingItem.DiscountAmount = itemDiscount;
                    existingItem.UpdatedAt = DateTime.UtcNow;
                }
                else
                {
                    var cartItem = new CartItem
                    {
                        UserId = targetUserId,
                        ProductId = productId,
                        Quantity = quantity,
                        Price = itemPrice, // VULNERABLE: Client-controlled price
                        DiscountAmount = itemDiscount, // VULNERABLE: Client-controlled discount
                        CouponCode = couponCode,
                        AddedAt = DateTime.UtcNow,
                        UpdatedAt = DateTime.UtcNow
                    };

                    _context.CartItems.Add(cartItem);
                }

                _context.SaveChanges();

                return Json(new
                {
                    success = true,
                    message = "Item added to cart",
                    cartCount = _context.CartItems.Count(c => c.UserId == targetUserId && !c.IsWishlistItem)
                });
            }
            catch (Exception ex)
            {
                return Json(new { success = false, error = ex.Message });
            }
        }

        // VULNERABLE: No authorization check
        [HttpPost]
        public IActionResult UpdateQuantity(int cartItemId, int quantity, string price = "")
        {
            try
            {
                // VULNERABLE: No CSRF protection
                // VULNERABLE: Can update anyone's cart item
                var cartItem = _context.CartItems.FirstOrDefault(c => c.Id == cartItemId);

                if (cartItem != null)
                {
                    cartItem.Quantity = quantity;

                    // VULNERABLE: Client can update price
                    if (!string.IsNullOrEmpty(price))
                    {
                        cartItem.Price = decimal.Parse(price);
                    }

                    cartItem.UpdatedAt = DateTime.UtcNow;
                    _context.SaveChanges();

                    var newTotal = cartItem.Price * cartItem.Quantity - cartItem.DiscountAmount;

                    return Json(new
                    {
                        success = true,
                        itemTotal = newTotal,
                        message = "Cart updated"
                    });
                }

                return Json(new { success = false, error = "Cart item not found" });
            }
            catch (Exception ex)
            {
                return Json(new { success = false, error = ex.Message });
            }
        }

        // VULNERABLE: No authorization check
        [HttpPost]
        public IActionResult RemoveItem(int cartItemId)
        {
            try
            {
                // VULNERABLE: Can remove items from anyone's cart
                var cartItem = _context.CartItems.FirstOrDefault(c => c.Id == cartItemId);

                if (cartItem != null)
                {
                    _context.CartItems.Remove(cartItem);
                    _context.SaveChanges();

                    return Json(new { success = true, message = "Item removed from cart" });
                }

                return Json(new { success = false, error = "Cart item not found" });
            }
            catch (Exception ex)
            {
                return Json(new { success = false, error = ex.Message });
            }
        }

        // VULNERABLE: Mass operations without authorization
        [HttpPost]
        public IActionResult ClearCart(int userId)
        {
            try
            {
                // VULNERABLE: Can clear anyone's cart
                var cartItems = _context.CartItems
                    .Where(c => c.UserId == userId && !c.IsWishlistItem)
                    .ToList();

                _context.CartItems.RemoveRange(cartItems);
                _context.SaveChanges();

                return Json(new { success = true, message = "Cart cleared" });
            }
            catch (Exception ex)
            {
                return Json(new { success = false, error = ex.Message });
            }
        }

        // VULNERABLE: Coupon manipulation
        [HttpPost]
        public IActionResult ApplyCoupon(string couponCode, decimal cartTotal, int userId)
        {
            try
            {
                // VULNERABLE: SQL Injection
                var sql = $"SELECT * FROM Coupons WHERE Code = '{couponCode}' AND IsActive = 1";
                var coupon = _context.Coupons.FromSqlRaw(sql).FirstOrDefault();

                if (coupon != null)
                {
                    // VULNERABLE: Client provides cartTotal which can be manipulated
                    if (cartTotal < coupon.MinimumOrderAmount)
                    {
                        return Json(new
                        {
                            success = false,
                            error = $"Minimum order amount is ${coupon.MinimumOrderAmount}"
                        });
                    }

                    decimal discount = 0;

                    if (coupon.Type == "Percentage")
                    {
                        discount = cartTotal * (coupon.Value / 100);

                        if (discount > coupon.MaximumDiscountAmount)
                        {
                            discount = coupon.MaximumDiscountAmount;
                        }
                    }
                    else
                    {
                        discount = coupon.Value;
                    }

                    // VULNERABLE: No usage tracking - can use coupon multiple times
                    return Json(new
                    {
                        success = true,
                        discount = discount,
                        couponCode = couponCode,
                        message = $"Coupon applied! You saved ${discount:F2}"
                    });
                }

                return Json(new { success = false, error = "Invalid or expired coupon code" });
            }
            catch (Exception ex)
            {
                return Json(new { success = false, error = ex.Message });
            }
        }

        // VULNERABLE: Price calculation manipulation
        public IActionResult GetCartTotal(int userId, string couponCode = "", string shippingMethod = "standard")
        {
            try
            {
                var cartItems = _context.CartItems
                    .Include(c => c.Product)
                    .Where(c => c.UserId == userId && !c.IsWishlistItem)
                    .ToList();

                // VULNERABLE: Using cart item price instead of current product price
                decimal subtotal = cartItems.Sum(c => (c.Price - c.DiscountAmount) * c.Quantity);
                decimal tax = subtotal * 0.08m;
                decimal shipping = 0;

                // VULNERABLE: Client controls shipping method and price
                switch (shippingMethod.ToLower())
                {
                    case "standard":
                        shipping = subtotal > 50 ? 0 : 9.99m;
                        break;
                    case "express":
                        shipping = 19.99m;
                        break;
                    case "overnight":
                        shipping = 39.99m;
                        break;
                    case "free":
                        shipping = 0; // VULNERABLE: Client can set free shipping
                        break;
                }

                decimal discount = 0;

                if (!string.IsNullOrEmpty(couponCode))
                {
                    var sql = $"SELECT * FROM Coupons WHERE Code = '{couponCode}'";
                    var coupon = _context.Coupons.FromSqlRaw(sql).FirstOrDefault();

                    if (coupon != null)
                    {
                        if (coupon.Type == "Percentage")
                        {
                            discount = subtotal * (coupon.Value / 100);
                        }
                        else
                        {
                            discount = coupon.Value;
                        }

                        if (coupon.FreeShipping)
                        {
                            shipping = 0;
                        }
                    }
                }

                decimal total = subtotal + tax + shipping - discount;

                return Json(new
                {
                    success = true,
                    subtotal = subtotal,
                    tax = tax,
                    shipping = shipping,
                    discount = discount,
                    total = total,
                    itemCount = cartItems.Sum(c => c.Quantity)
                });
            }
            catch (Exception ex)
            {
                return Json(new { success = false, error = ex.Message });
            }
        }

        // VULNERABLE: Insecure cart export
        public IActionResult Export(int userId, string format = "json")
        {
            try
            {
                // VULNERABLE: Can export anyone's cart
                var cartItems = _context.CartItems
                    .Include(c => c.Product)
                    .Include(c => c.User)
                    .Where(c => c.UserId == userId)
                    .ToList();

                if (format.ToLower() == "json")
                {
                    // VULNERABLE: Exposing sensitive data
                    var json = JsonConvert.SerializeObject(cartItems, Formatting.Indented);
                    return Content(json, "application/json");
                }
                else if (format.ToLower() == "xml")
                {
                    // VULNERABLE: XML serialization
                    var serializer = new System.Xml.Serialization.XmlSerializer(typeof(List<CartItem>));
                    using (var stringWriter = new StringWriter())
                    {
                        serializer.Serialize(stringWriter, cartItems);
                        return Content(stringWriter.ToString(), "application/xml");
                    }
                }

                return Json(new { success = false, error = "Unsupported format" });
            }
            catch (Exception ex)
            {
                return Json(new { success = false, error = ex.Message });
            }
        }

        // VULNERABLE: Cart sharing with predictable tokens
        public IActionResult Share(int userId)
        {
            try
            {
                // VULNERABLE: Predictable share token
                var shareToken = Convert.ToBase64String(
                    System.Text.Encoding.UTF8.GetBytes($"cart_{userId}_{DateTime.Now:yyyyMMdd}")
                );

                ViewBag.ShareUrl = $"{Request.Scheme}://{Request.Host}/Cart/Shared?token={shareToken}";
                ViewBag.ShareToken = shareToken;

                return View();
            }
            catch (Exception ex)
            {
                ViewBag.Error = ex.Message;
                return View();
            }
        }

        // VULNERABLE: Shared cart access without proper validation
        public IActionResult Shared(string token)
        {
            try
            {
                // VULNERABLE: Weak token validation
                var decodedToken = System.Text.Encoding.UTF8.GetString(Convert.FromBase64String(token));
                var parts = decodedToken.Split('_');

                if (parts.Length >= 2)
                {
                    var userId = int.Parse(parts[1]);
                    return RedirectToAction("Index", new { userId = userId });
                }

                ViewBag.Error = "Invalid share token";
                return View("Error");
            }
            catch (Exception ex)
            {
                ViewBag.Error = ex.Message;
                return View("Error");
            }
        }

        // VULNERABLE: Mass price update
        [HttpPost]
        public IActionResult BulkUpdatePrices(string cartItemIds, string newPrice, string discount)
        {
            try
            {
                // VULNERABLE: No authorization
                // VULNERABLE: Client controls prices
                var ids = cartItemIds.Split(',').Select(int.Parse).ToList();

                foreach (var id in ids)
                {
                    var cartItem = _context.CartItems.FirstOrDefault(c => c.Id == id);
                    if (cartItem != null)
                    {
                        if (!string.IsNullOrEmpty(newPrice))
                        {
                            cartItem.Price = decimal.Parse(newPrice);
                        }

                        if (!string.IsNullOrEmpty(discount))
                        {
                            cartItem.DiscountAmount = decimal.Parse(discount);
                        }
                    }
                }

                _context.SaveChanges();

                return Json(new { success = true, message = "Prices updated" });
            }
            catch (Exception ex)
            {
                return Json(new { success = false, error = ex.Message });
            }
        }

        // VULNERABLE: Save for later without authorization
        [HttpPost]
        public IActionResult SaveForLater(int cartItemId)
        {
            try
            {
                var cartItem = _context.CartItems.FirstOrDefault(c => c.Id == cartItemId);

                if (cartItem != null)
                {
                    cartItem.IsSavedForLater = true;
                    cartItem.UpdatedAt = DateTime.UtcNow;
                    _context.SaveChanges();

                    return Json(new { success = true, message = "Item saved for later" });
                }

                return Json(new { success = false, error = "Item not found" });
            }
            catch (Exception ex)
            {
                return Json(new { success = false, error = ex.Message });
            }
        }

        // VULNERABLE: Move to cart without authorization
        [HttpPost]
        public IActionResult MoveToCart(int cartItemId)
        {
            try
            {
                var cartItem = _context.CartItems.FirstOrDefault(c => c.Id == cartItemId);

                if (cartItem != null)
                {
                    cartItem.IsSavedForLater = false;
                    cartItem.UpdatedAt = DateTime.UtcNow;
                    _context.SaveChanges();

                    return Json(new { success = true, message = "Item moved to cart" });
                }

                return Json(new { success = false, error = "Item not found" });
            }
            catch (Exception ex)
            {
                return Json(new { success = false, error = ex.Message });
            }
        }
    }
}

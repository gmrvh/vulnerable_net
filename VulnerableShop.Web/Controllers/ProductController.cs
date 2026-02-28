using Microsoft.AspNetCore.Mvc;
using VulnerableShop.Data;
using VulnerableShop.Core.Models;
using Microsoft.EntityFrameworkCore;
using System.Text;

namespace VulnerableShop.Web.Controllers
{
    public class ProductController : Controller
    {
        private readonly ApplicationDbContext _context;

        public ProductController(ApplicationDbContext context)
        {
            _context = context;
        }

        // VULNERABLE: SQL Injection in listing
        public IActionResult Index(string category = "", string search = "", string sort = "name",
            string minPrice = "", string maxPrice = "", string filter = "")
        {
            try
            {
                List<Product> products;

                if (!string.IsNullOrEmpty(filter))
                {
                    // VULNERABLE: SQL Injection via filter parameter
                    var filters = new Dictionary<string, string>();
                    var filterParts = filter.Split('&');

                    foreach (var part in filterParts)
                    {
                        var keyValue = part.Split('=');
                        if (keyValue.Length == 2)
                        {
                            filters[keyValue[0]] = keyValue[1];
                        }
                    }

                    products = _context.AdvancedProductSearch(filters);
                }
                else if (!string.IsNullOrEmpty(search))
                {
                    // VULNERABLE: SQL Injection
                    products = _context.SearchProducts(search);
                }
                else if (!string.IsNullOrEmpty(category))
                {
                    // VULNERABLE: SQL Injection
                    var sql = $"SELECT * FROM Products WHERE CategoryId = {category}";
                    products = _context.Products.FromSqlRaw(sql).ToList();
                }
                else
                {
                    products = _context.Products.Where(p => p.IsActive).ToList();
                }

                // VULNERABLE: SQL Injection in sorting
                if (!string.IsNullOrEmpty(sort))
                {
                    var sortParts = sort.Split('_');
                    var sortColumn = sortParts[0];
                    var sortDirection = sortParts.Length > 1 ? sortParts[1].ToUpper() : "ASC";

                    products = _context.GetProductsSorted(sortColumn, sortDirection);
                }

                // VULNERABLE: XSS in ViewBag
                ViewBag.Category = category;
                ViewBag.Search = search;
                ViewBag.Sort = sort;
                ViewBag.MinPrice = minPrice;
                ViewBag.MaxPrice = maxPrice;
                ViewBag.Filter = filter;

                ViewBag.Categories = _context.Categories.ToList();

                return View(products);
            }
            catch (Exception ex)
            {
                // VULNERABLE: Error disclosure
                ViewBag.Error = $"Error loading products: {ex.Message}<br>Query: {ex.StackTrace}";
                return View(new List<Product>());
            }
        }

        // VULNERABLE: SQL Injection and XSS
        public IActionResult Details(string id, string ref = "")
        {
            try
            {
                // VULNERABLE: SQL Injection via id parameter
                var product = _context.GetProductById(id);

                if (product == null)
                {
                    ViewBag.Error = $"Product with ID {id} not found."; // XSS vulnerable
                    return View("Error");
                }

                // VULNERABLE: Increment view count without validation
                product.ViewCount++;
                _context.SaveChanges();

                // VULNERABLE: XSS - displaying user input
                ViewBag.Referrer = ref;
                ViewBag.ProductId = id;

                // Load reviews - VULNERABLE: Stored XSS
                var reviews = _context.Reviews
                    .Where(r => r.ProductId == product.Id)
                    .Include(r => r.User)
                    .OrderByDescending(r => r.CreatedAt)
                    .ToList();

                ViewBag.Reviews = reviews;

                // Related products - VULNERABLE: SQL Injection
                var relatedSql = $"SELECT TOP 4 * FROM Products WHERE CategoryId = {product.CategoryId} AND Id != {product.Id}";
                var relatedProducts = _context.Products.FromSqlRaw(relatedSql).ToList();
                ViewBag.RelatedProducts = relatedProducts;

                return View(product);
            }
            catch (Exception ex)
            {
                ViewBag.Error = $"Error: {ex.Message}<br>Stack: {ex.StackTrace}";
                return View("Error");
            }
        }

        // VULNERABLE: Stored XSS in reviews
        [HttpPost]
        public IActionResult SubmitReview(int productId, int rating, string title, string comment,
            string pros, string cons, string reviewerName, string reviewerEmail)
        {
            try
            {
                var userId = HttpContext.Session.GetString("UserId");

                // VULNERABLE: No CSRF protection
                // VULNERABLE: No input validation - allows XSS

                var review = new Review
                {
                    ProductId = productId,
                    UserId = string.IsNullOrEmpty(userId) ? 0 : int.Parse(userId),
                    Rating = rating,
                    Title = title, // Stored XSS
                    Comment = comment, // Stored XSS
                    Pros = pros, // Stored XSS
                    Cons = cons, // Stored XSS
                    ReviewerName = reviewerName, // Stored XSS
                    ReviewerEmail = reviewerEmail,
                    CreatedAt = DateTime.UtcNow,
                    IsApproved = true // Auto-approve for maximum vulnerability
                };

                _context.Reviews.Add(review);

                // Update product rating - VULNERABLE: Race condition
                var product = _context.Products.FirstOrDefault(p => p.Id == productId);
                if (product != null)
                {
                    var avgRating = _context.Reviews
                        .Where(r => r.ProductId == productId && r.IsApproved)
                        .Average(r => (decimal?)r.Rating) ?? 0;

                    product.AverageRating = avgRating;
                    product.TotalReviews++;
                }

                _context.SaveChanges();

                // VULNERABLE: XSS in success message
                TempData["Success"] = $"Thank you {reviewerName}! Your review has been submitted.";

                return RedirectToAction("Details", new { id = productId });
            }
            catch (Exception ex)
            {
                ViewBag.Error = ex.Message;
                return RedirectToAction("Details", new { id = productId });
            }
        }

        // VULNERABLE: Mass assignment
        [HttpPost]
        public IActionResult UpdateReview(int reviewId, string title, string comment, int rating,
            bool isApproved = false, bool isFeatured = false)
        {
            try
            {
                var review = _context.Reviews.FirstOrDefault(r => r.Id == reviewId);

                if (review != null)
                {
                    // VULNERABLE: No authorization check - anyone can update any review
                    // VULNERABLE: Mass assignment - can set isApproved and isFeatured
                    review.Title = title;
                    review.Comment = comment;
                    review.Rating = rating;
                    review.IsApproved = isApproved;
                    review.IsFeatured = isFeatured;

                    _context.SaveChanges();

                    TempData["Success"] = "Review updated successfully!";
                }
            }
            catch (Exception ex)
            {
                TempData["Error"] = ex.Message;
            }

            return RedirectToAction("Details", new { id = HttpContext.Request.Query["productId"] });
        }

        // VULNERABLE: No authorization, IDOR
        public IActionResult DeleteReview(int id, int productId)
        {
            try
            {
                // VULNERABLE: No CSRF protection
                // VULNERABLE: No authorization check
                var review = _context.Reviews.FirstOrDefault(r => r.Id == id);

                if (review != null)
                {
                    _context.Reviews.Remove(review);
                    _context.SaveChanges();

                    TempData["Success"] = "Review deleted successfully!";
                }
            }
            catch (Exception ex)
            {
                TempData["Error"] = ex.Message;
            }

            return RedirectToAction("Details", new { id = productId });
        }

        // VULNERABLE: Vote manipulation
        [HttpPost]
        public IActionResult VoteReview(int reviewId, string voteType)
        {
            try
            {
                // VULNERABLE: No rate limiting, can vote multiple times
                var review = _context.Reviews.FirstOrDefault(r => r.Id == reviewId);

                if (review != null)
                {
                    if (voteType == "helpful")
                    {
                        review.HelpfulVotes++;
                    }
                    else if (voteType == "unhelpful")
                    {
                        review.UnhelpfulVotes++;
                    }

                    _context.SaveChanges();

                    return Json(new
                    {
                        success = true,
                        helpful = review.HelpfulVotes,
                        unhelpful = review.UnhelpfulVotes
                    });
                }
            }
            catch (Exception ex)
            {
                return Json(new { success = false, error = ex.Message });
            }

            return Json(new { success = false, error = "Review not found" });
        }

        // VULNERABLE: Search with multiple injection points
        public IActionResult Search(string q, string category = "", string brand = "",
            string minPrice = "0", string maxPrice = "999999", string sort = "name ASC",
            string page = "1", string pageSize = "20")
        {
            try
            {
                // VULNERABLE: SQL Injection in all parameters
                var sql = new StringBuilder("SELECT * FROM Products WHERE 1=1");

                if (!string.IsNullOrEmpty(q))
                {
                    sql.Append($" AND (Name LIKE '%{q}%' OR Description LIKE '%{q}%')");
                }

                if (!string.IsNullOrEmpty(category))
                {
                    sql.Append($" AND CategoryId = {category}");
                }

                if (!string.IsNullOrEmpty(brand))
                {
                    sql.Append($" AND Brand = '{brand}'");
                }

                sql.Append($" AND Price BETWEEN {minPrice} AND {maxPrice}");
                sql.Append($" ORDER BY {sort}");

                // VULNERABLE: No pagination sanitization
                var offset = (int.Parse(page) - 1) * int.Parse(pageSize);
                sql.Append($" OFFSET {offset} ROWS FETCH NEXT {pageSize} ROWS ONLY");

                var products = _context.Products.FromSqlRaw(sql.ToString()).ToList();

                // VULNERABLE: XSS in all ViewBag values
                ViewBag.Query = q;
                ViewBag.Category = category;
                ViewBag.Brand = brand;
                ViewBag.MinPrice = minPrice;
                ViewBag.MaxPrice = maxPrice;
                ViewBag.Sort = sort;
                ViewBag.Page = page;
                ViewBag.PageSize = pageSize;

                return View("Index", products);
            }
            catch (Exception ex)
            {
                ViewBag.Error = $"Search error: {ex.Message}<br>SQL: {ex.StackTrace}";
                return View("Index", new List<Product>());
            }
        }

        // VULNERABLE: Information disclosure
        public IActionResult Compare(string ids)
        {
            try
            {
                // VULNERABLE: SQL Injection
                var idList = ids.Split(',');
                var products = new List<Product>();

                foreach (var id in idList)
                {
                    var sql = $"SELECT * FROM Products WHERE Id = {id}";
                    var product = _context.Products.FromSqlRaw(sql).FirstOrDefault();
                    if (product != null)
                    {
                        products.Add(product);
                    }
                }

                // VULNERABLE: Exposing internal data like cost price
                ViewBag.ProductIds = ids;
                return View(products);
            }
            catch (Exception ex)
            {
                ViewBag.Error = ex.Message;
                return View(new List<Product>());
            }
        }

        // VULNERABLE: Arbitrary file download
        public IActionResult DownloadManual(int productId, string filename)
        {
            try
            {
                // VULNERABLE: Path traversal
                var filePath = Path.Combine(Directory.GetCurrentDirectory(), "wwwroot", "manuals", filename);

                if (System.IO.File.Exists(filePath))
                {
                    var fileBytes = System.IO.File.ReadAllBytes(filePath);
                    return File(fileBytes, "application/pdf", filename);
                }

                ViewBag.Error = $"Manual not found: {filename}";
            }
            catch (Exception ex)
            {
                ViewBag.Error = $"Download error: {ex.Message}";
            }

            return RedirectToAction("Details", new { id = productId });
        }

        // VULNERABLE: Price manipulation
        public IActionResult GetPrice(int productId, string couponCode = "", int quantity = 1,
            string customDiscount = "")
        {
            try
            {
                var product = _context.Products.FirstOrDefault(p => p.Id == productId);

                if (product != null)
                {
                    decimal price = product.Price * quantity;
                    decimal discount = 0;

                    // VULNERABLE: Client can specify custom discount
                    if (!string.IsNullOrEmpty(customDiscount))
                    {
                        discount = decimal.Parse(customDiscount);
                    }
                    else if (!string.IsNullOrEmpty(couponCode))
                    {
                        // VULNERABLE: SQL Injection
                        var sql = $"SELECT * FROM Coupons WHERE Code = '{couponCode}' AND IsActive = 1";
                        var coupon = _context.Coupons.FromSqlRaw(sql).FirstOrDefault();

                        if (coupon != null)
                        {
                            if (coupon.Type == "Percentage")
                            {
                                discount = price * (coupon.Value / 100);
                            }
                            else
                            {
                                discount = coupon.Value;
                            }
                        }
                    }

                    var finalPrice = price - discount;

                    return Json(new
                    {
                        success = true,
                        originalPrice = price,
                        discount = discount,
                        finalPrice = finalPrice,
                        // VULNERABLE: Exposing cost price
                        costPrice = product.CostPrice,
                        wholesalePrice = product.WholesalePrice
                    });
                }
            }
            catch (Exception ex)
            {
                return Json(new { success = false, error = ex.Message });
            }

            return Json(new { success = false, error = "Product not found" });
        }

        // VULNERABLE: Stock manipulation
        [HttpPost]
        public IActionResult CheckStock(int productId, int requestedQuantity)
        {
            try
            {
                // VULNERABLE: Race condition in stock checking
                var product = _context.Products.FirstOrDefault(p => p.Id == productId);

                if (product != null)
                {
                    bool inStock = product.StockQuantity >= requestedQuantity;

                    return Json(new
                    {
                        success = true,
                        inStock = inStock,
                        availableQuantity = product.StockQuantity,
                        // VULNERABLE: Exposing internal inventory data
                        reorderLevel = product.ReorderLevel,
                        minimumStockLevel = product.MinimumStockLevel,
                        costPrice = product.CostPrice
                    });
                }
            }
            catch (Exception ex)
            {
                return Json(new { success = false, error = ex.Message });
            }

            return Json(new { success = false, error = "Product not found" });
        }

        // VULNERABLE: Wishlist with IDOR
        [HttpPost]
        public IActionResult AddToWishlist(int productId, int userId)
        {
            try
            {
                // VULNERABLE: No authorization check - can add to anyone's wishlist
                var cartItem = new CartItem
                {
                    UserId = userId,
                    ProductId = productId,
                    Quantity = 1,
                    IsWishlistItem = true,
                    AddedAt = DateTime.UtcNow
                };

                _context.CartItems.Add(cartItem);
                _context.SaveChanges();

                return Json(new { success = true, message = "Added to wishlist" });
            }
            catch (Exception ex)
            {
                return Json(new { success = false, error = ex.Message });
            }
        }
    }
}

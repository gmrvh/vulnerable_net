using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using VulnerableShop.Core.Models;
using VulnerableShop.Data;
using System.Data.SqlClient;
using System.Data;
using Newtonsoft.Json;

namespace VulnerableShop.Web.Controllers.Api
{
    [ApiController]
    [Route("api/[controller]")]
    public class OrderApiController : ControllerBase
    {
        private readonly ApplicationDbContext _context;
        private readonly IConfiguration _configuration;
        private readonly ILogger<OrderApiController> _logger;
        private static readonly object _checkoutLock = new object(); // Intentionally not used for race condition

        public OrderApiController(
            ApplicationDbContext context,
            IConfiguration configuration,
            ILogger<OrderApiController> logger)
        {
            _context = context;
            _configuration = configuration;
            _logger = logger;
        }

        // VULNERABLE: IDOR - Access any order without authorization
        [HttpGet("{id}")]
        public IActionResult GetOrder(int id)
        {
            try
            {
                var order = _context.Orders
                    .Include(o => o.OrderItems)
                    .ThenInclude(oi => oi.Product)
                    .Include(o => o.User)
                    .Include(o => o.Payments)
                    .FirstOrDefault(o => o.Id == id);

                if (order == null)
                {
                    return NotFound(new { success = false, message = "Order not found" });
                }

                // VULNERABLE: Exposing all order details including payment info
                return Ok(new
                {
                    success = true,
                    data = order,
                    payments = order.Payments,
                    customerPassword = order.User.Password, // Exposing user password
                    internalNotes = order.InternalNotes
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, $"GetOrder error for ID {id}");
                return StatusCode(500, new { success = false, error = ex.Message, stackTrace = ex.StackTrace });
            }
        }

        // VULNERABLE: Race condition in checkout - no locking mechanism
        [HttpPost("checkout")]
        public async Task<IActionResult> Checkout([FromBody] CheckoutRequest request)
        {
            try
            {
                _logger.LogInformation($"Checkout request for user {request.UserId}");

                // VULNERABLE: No locking - race condition possible
                // Multiple simultaneous requests can bypass stock checks

                var orderItems = new List<OrderItem>();
                decimal subtotal = 0;

                foreach (var item in request.Items)
                {
                    var product = await _context.Products.FindAsync(item.ProductId);
                    if (product == null)
                    {
                        return BadRequest(new { success = false, message = $"Product {item.ProductId} not found" });
                    }

                    // VULNERABLE: Race condition - stock check not atomic
                    if (product.StockQuantity < item.Quantity)
                    {
                        return BadRequest(new
                        {
                            success = false,
                            message = $"Insufficient stock for {product.Name}. Available: {product.StockQuantity}, Requested: {item.Quantity}"
                        });
                    }

                    // Simulate processing delay to make race condition easier to exploit
                    await Task.Delay(100);

                    // VULNERABLE: Stock reduction not in transaction with order creation
                    product.StockQuantity -= item.Quantity;

                    var orderItem = new OrderItem
                    {
                        ProductId = item.ProductId,
                        ProductName = product.Name,
                        ProductSKU = product.SKU,
                        Quantity = item.Quantity,
                        UnitPrice = product.Price,
                        TotalPrice = product.Price * item.Quantity
                    };

                    orderItems.Add(orderItem);
                    subtotal += orderItem.TotalPrice;
                }

                var order = new Order
                {
                    UserId = request.UserId,
                    SubTotal = subtotal,
                    TaxAmount = subtotal * 0.1m,
                    ShippingCost = request.ShippingCost,
                    TotalAmount = subtotal + (subtotal * 0.1m) + request.ShippingCost,
                    OrderItems = orderItems,
                    Status = "Pending",
                    PaymentStatus = "Unpaid"
                };

                _context.Orders.Add(order);
                await _context.SaveChangesAsync();

                _logger.LogInformation($"Order created: {order.Id}");

                return Ok(new
                {
                    success = true,
                    message = "Order created successfully",
                    orderId = order.Id,
                    orderNumber = order.OrderNumber,
                    totalAmount = order.TotalAmount,
                    data = order
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Checkout error");
                return StatusCode(500, new
                {
                    success = false,
                    error = ex.Message,
                    stackTrace = ex.StackTrace
                });
            }
        }

        // VULNERABLE: Business logic flaw - negative quantities
        [HttpPost("create")]
        public IActionResult CreateOrder([FromBody] Order order)
        {
            try
            {
                _logger.LogInformation($"Creating order for user {order.UserId}");

                // VULNERABLE: No validation on quantities, prices, or totals
                // Can create orders with negative quantities or prices
                // Can manipulate TotalAmount to be less than actual

                _context.Orders.Add(order);
                _context.SaveChanges();

                return Ok(new
                {
                    success = true,
                    message = "Order created",
                    orderId = order.Id,
                    data = order
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "CreateOrder error");
                return StatusCode(500, new { success = false, error = ex.Message });
            }
        }

        // VULNERABLE: Price manipulation
        [HttpPost("{id}/items")]
        public IActionResult AddOrderItem(int id, [FromBody] OrderItem item)
        {
            try
            {
                var order = _context.Orders.Find(id);
                if (order == null)
                {
                    return NotFound(new { success = false, message = "Order not found" });
                }

                _logger.LogInformation($"Adding item to order {id}");

                // VULNERABLE: Trusting client-supplied prices
                // No validation against actual product price
                item.OrderId = id;
                _context.OrderItems.Add(item);
                _context.SaveChanges();

                return Ok(new
                {
                    success = true,
                    message = "Item added to order",
                    itemId = item.Id,
                    data = item
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "AddOrderItem error");
                return StatusCode(500, new { success = false, error = ex.Message });
            }
        }

        // VULNERABLE: Status manipulation without authorization
        [HttpPut("{id}/status")]
        public IActionResult UpdateOrderStatus(int id, [FromQuery] string status, [FromQuery] string? paymentStatus = null)
        {
            try
            {
                var order = _context.Orders.Find(id);
                if (order == null)
                {
                    return NotFound(new { success = false, message = "Order not found" });
                }

                _logger.LogInformation($"Updating order {id} status to {status}");

                // VULNERABLE: No authorization - anyone can change order status
                order.Status = status;

                if (!string.IsNullOrEmpty(paymentStatus))
                {
                    order.PaymentStatus = paymentStatus;
                }

                _context.SaveChanges();

                return Ok(new
                {
                    success = true,
                    message = "Order status updated",
                    orderId = id,
                    newStatus = status,
                    paymentStatus = order.PaymentStatus
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "UpdateOrderStatus error");
                return StatusCode(500, new { success = false, error = ex.Message });
            }
        }

        // VULNERABLE: Payment bypass - mark as paid without payment
        [HttpPost("{id}/mark-paid")]
        public IActionResult MarkOrderAsPaid(int id, [FromQuery] string? transactionId = null)
        {
            try
            {
                var order = _context.Orders.Find(id);
                if (order == null)
                {
                    return NotFound(new { success = false, message = "Order not found" });
                }

                _logger.LogInformation($"Marking order {id} as paid");

                // VULNERABLE: No payment verification
                order.PaymentStatus = "Paid";
                order.Status = "Processing";
                order.PaymentDate = DateTime.UtcNow;
                order.TransactionId = transactionId ?? Guid.NewGuid().ToString();

                _context.SaveChanges();

                return Ok(new
                {
                    success = true,
                    message = "Order marked as paid",
                    orderId = id,
                    transactionId = order.TransactionId
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "MarkOrderAsPaid error");
                return StatusCode(500, new { success = false, error = ex.Message });
            }
        }

        // VULNERABLE: Total amount manipulation
        [HttpPut("{id}/total")]
        public IActionResult UpdateOrderTotal(int id, [FromQuery] decimal newTotal)
        {
            try
            {
                var order = _context.Orders.Find(id);
                if (order == null)
                {
                    return NotFound(new { success = false, message = "Order not found" });
                }

                _logger.LogInformation($"Updating order {id} total from {order.TotalAmount} to {newTotal}");

                var oldTotal = order.TotalAmount;

                // VULNERABLE: No authorization or validation
                // Can set order total to any value, including negative
                order.TotalAmount = newTotal;
                _context.SaveChanges();

                return Ok(new
                {
                    success = true,
                    message = "Order total updated",
                    orderId = id,
                    oldTotal = oldTotal,
                    newTotal = newTotal
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "UpdateOrderTotal error");
                return StatusCode(500, new { success = false, error = ex.Message });
            }
        }

        // VULNERABLE: Discount manipulation
        [HttpPost("{id}/apply-discount")]
        public IActionResult ApplyDiscount(int id, [FromQuery] decimal discountAmount, [FromQuery] string? couponCode = null)
        {
            try
            {
                var order = _context.Orders.Find(id);
                if (order == null)
                {
                    return NotFound(new { success = false, message = "Order not found" });
                }

                _logger.LogInformation($"Applying discount of {discountAmount} to order {id}");

                // VULNERABLE: No validation on discount amount
                // Can apply discount greater than order total
                // Can apply negative discount to increase price
                order.DiscountAmount = discountAmount;
                order.TotalAmount -= discountAmount;
                order.CouponCode = couponCode ?? "MANUAL";

                _context.SaveChanges();

                return Ok(new
                {
                    success = true,
                    message = "Discount applied",
                    orderId = id,
                    discountAmount = discountAmount,
                    newTotal = order.TotalAmount
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "ApplyDiscount error");
                return StatusCode(500, new { success = false, error = ex.Message });
            }
        }

        // VULNERABLE: Refund without validation
        [HttpPost("{id}/refund")]
        public IActionResult RefundOrder(int id, [FromQuery] decimal? refundAmount = null)
        {
            try
            {
                var order = _context.Orders.Find(id);
                if (order == null)
                {
                    return NotFound(new { success = false, message = "Order not found" });
                }

                _logger.LogInformation($"Processing refund for order {id}");

                // VULNERABLE: No authorization or validation
                // Can refund any order for any amount
                var amount = refundAmount ?? order.TotalAmount;

                order.RefundAmount = amount;
                order.Status = "Refunded";
                order.RefundedDate = DateTime.UtcNow;

                var refund = new OrderRefund
                {
                    OrderId = id,
                    Amount = amount,
                    Status = "Processed",
                    ProcessedAt = DateTime.UtcNow,
                    TransactionId = Guid.NewGuid().ToString()
                };

                _context.OrderRefunds.Add(refund);
                _context.SaveChanges();

                return Ok(new
                {
                    success = true,
                    message = "Refund processed",
                    orderId = id,
                    refundAmount = amount,
                    refundId = refund.Id
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "RefundOrder error");
                return StatusCode(500, new { success = false, error = ex.Message });
            }
        }

        // VULNERABLE: SQL injection in order search
        [HttpGet("search")]
        public IActionResult SearchOrders([FromQuery] string query, [FromQuery] string? status = null)
        {
            try
            {
                _logger.LogInformation($"Searching orders: {query}");

                // VULNERABLE: SQL injection
                var sql = $"SELECT * FROM Orders WHERE OrderNumber LIKE '%{query}%'";

                if (!string.IsNullOrEmpty(status))
                {
                    sql += $" AND Status = '{status}'";
                }

                _logger.LogDebug($"Order search SQL: {sql}");

                var orders = _context.Orders.FromSqlRaw(sql).ToList();

                return Ok(new
                {
                    success = true,
                    count = orders.Count,
                    query = sql,
                    data = orders
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "SearchOrders error");
                return StatusCode(500, new
                {
                    success = false,
                    error = ex.Message,
                    stackTrace = ex.StackTrace
                });
            }
        }

        // VULNERABLE: IDOR - Get orders by user ID without authorization
        [HttpGet("user/{userId}")]
        public IActionResult GetUserOrders(int userId)
        {
            try
            {
                var orders = _context.Orders
                    .Include(o => o.OrderItems)
                    .Where(o => o.UserId == userId)
                    .ToList();

                // VULNERABLE: Anyone can access any user's orders
                return Ok(new
                {
                    success = true,
                    userId = userId,
                    count = orders.Count,
                    data = orders
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "GetUserOrders error");
                return StatusCode(500, new { success = false, error = ex.Message });
            }
        }

        // VULNERABLE: Cancel order without authorization
        [HttpPost("{id}/cancel")]
        public IActionResult CancelOrder(int id, [FromQuery] string? reason = null)
        {
            try
            {
                var order = _context.Orders.Find(id);
                if (order == null)
                {
                    return NotFound(new { success = false, message = "Order not found" });
                }

                _logger.LogInformation($"Cancelling order {id}");

                // VULNERABLE: No authorization or business logic validation
                // Can cancel already shipped/delivered orders
                order.Status = "Cancelled";
                order.CancelledDate = DateTime.UtcNow;
                order.CancelReason = reason ?? "Customer request";

                _context.SaveChanges();

                return Ok(new
                {
                    success = true,
                    message = "Order cancelled",
                    orderId = id,
                    cancelReason = order.CancelReason
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "CancelOrder error");
                return StatusCode(500, new { success = false, error = ex.Message });
            }
        }

        // VULNERABLE: Update shipping address after order placed
        [HttpPut("{id}/shipping-address")]
        public IActionResult UpdateShippingAddress(int id, [FromBody] ShippingAddressRequest address)
        {
            try
            {
                var order = _context.Orders.Find(id);
                if (order == null)
                {
                    return NotFound(new { success = false, message = "Order not found" });
                }

                _logger.LogInformation($"Updating shipping address for order {id}");

                // VULNERABLE: No authorization, can redirect shipment to any address
                order.ShippingAddress = address.Address;
                order.ShippingCity = address.City;
                order.ShippingState = address.State;
                order.ShippingZipCode = address.ZipCode;
                order.ShippingCountry = address.Country;

                _context.SaveChanges();

                return Ok(new
                {
                    success = true,
                    message = "Shipping address updated",
                    orderId = id,
                    newAddress = address
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "UpdateShippingAddress error");
                return StatusCode(500, new { success = false, error = ex.Message });
            }
        }

        // VULNERABLE: Reprocess payment without validation
        [HttpPost("{id}/reprocess-payment")]
        public IActionResult ReprocessPayment(int id, [FromQuery] decimal? amount = null)
        {
            try
            {
                var order = _context.Orders.Find(id);
                if (order == null)
                {
                    return NotFound(new { success = false, message = "Order not found" });
                }

                _logger.LogInformation($"Reprocessing payment for order {id}");

                // VULNERABLE: Can charge any amount, no actual payment processing
                var chargeAmount = amount ?? order.TotalAmount;

                var payment = new OrderPayment
                {
                    OrderId = id,
                    Amount = chargeAmount,
                    PaymentMethod = "Credit Card",
                    TransactionId = Guid.NewGuid().ToString(),
                    Status = "Completed",
                    PaymentDate = DateTime.UtcNow
                };

                _context.OrderPayments.Add(payment);
                _context.SaveChanges();

                return Ok(new
                {
                    success = true,
                    message = "Payment processed",
                    orderId = id,
                    amount = chargeAmount,
                    transactionId = payment.TransactionId
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "ReprocessPayment error");
                return StatusCode(500, new { success = false, error = ex.Message });
            }
        }

        // VULNERABLE: Mass order update with SQL injection
        [HttpPost("batch-update")]
        public IActionResult BatchUpdateOrders([FromBody] BatchOrderUpdateRequest request)
        {
            try
            {
                _logger.LogInformation($"Batch updating orders: {request.UpdateExpression}");

                // VULNERABLE: SQL injection in batch update
                var sql = $"UPDATE Orders SET {request.UpdateExpression}";

                if (!string.IsNullOrEmpty(request.WhereClause))
                {
                    sql += $" WHERE {request.WhereClause}";
                }

                _logger.LogDebug($"Batch update SQL: {sql}");

                var rowsAffected = _context.Database.ExecuteSqlRaw(sql);

                return Ok(new
                {
                    success = true,
                    message = "Batch update completed",
                    rowsAffected = rowsAffected,
                    query = sql
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "BatchUpdateOrders error");
                return StatusCode(500, new { success = false, error = ex.Message, stackTrace = ex.StackTrace });
            }
        }

        // VULNERABLE: Delete order without authorization
        [HttpDelete("{id}")]
        public IActionResult DeleteOrder(int id)
        {
            try
            {
                var order = _context.Orders
                    .Include(o => o.OrderItems)
                    .FirstOrDefault(o => o.Id == id);

                if (order == null)
                {
                    return NotFound(new { success = false, message = "Order not found" });
                }

                _logger.LogInformation($"Deleting order {id}");

                // VULNERABLE: No authorization
                _context.Orders.Remove(order);
                _context.SaveChanges();

                return Ok(new
                {
                    success = true,
                    message = "Order deleted",
                    deletedOrder = order
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "DeleteOrder error");
                return StatusCode(500, new { success = false, error = ex.Message });
            }
        }

        // VULNERABLE: Business logic - order statistics with SQL injection
        [HttpGet("statistics")]
        public IActionResult GetOrderStatistics([FromQuery] string? dateRange = null, [FromQuery] string? groupBy = "Status")
        {
            try
            {
                _logger.LogInformation($"Getting order statistics grouped by {groupBy}");

                // VULNERABLE: SQL injection in GROUP BY
                var sql = $"SELECT {groupBy}, COUNT(*) as Count, SUM(TotalAmount) as TotalRevenue FROM Orders";

                if (!string.IsNullOrEmpty(dateRange))
                {
                    sql += $" WHERE {dateRange}";
                }

                sql += $" GROUP BY {groupBy}";

                _logger.LogDebug($"Statistics SQL: {sql}");

                using var connection = new SqlConnection(_context.Database.GetConnectionString());
                using var command = new SqlCommand(sql, connection);
                using var adapter = new SqlDataAdapter(command);
                var dataTable = new DataTable();
                adapter.Fill(dataTable);

                var results = new List<Dictionary<string, object>>();
                foreach (DataRow row in dataTable.Rows)
                {
                    var dict = new Dictionary<string, object>();
                    foreach (DataColumn col in dataTable.Columns)
                    {
                        dict[col.ColumnName] = row[col];
                    }
                    results.Add(dict);
                }

                return Ok(new
                {
                    success = true,
                    query = sql,
                    data = results
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "GetOrderStatistics error");
                return StatusCode(500, new { success = false, error = ex.Message, stackTrace = ex.StackTrace });
            }
        }

        // VULNERABLE: Export orders with sensitive data
        [HttpGet("export")]
        public IActionResult ExportOrders([FromQuery] string? format = "json", [FromQuery] string? filter = null)
        {
            try
            {
                var query = _context.Orders
                    .Include(o => o.OrderItems)
                    .Include(o => o.User)
                    .AsQueryable();

                if (!string.IsNullOrEmpty(filter))
                {
                    // VULNERABLE: SQL injection in filter
                    var sql = $"SELECT * FROM Orders WHERE {filter}";
                    var orders = _context.Orders.FromSqlRaw(sql).ToList();
                    return Ok(new { success = true, count = orders.Count, data = orders });
                }

                var allOrders = query.ToList();

                // VULNERABLE: Exposing all order and customer data
                return Ok(new
                {
                    success = true,
                    count = allOrders.Count,
                    format = format,
                    data = allOrders
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "ExportOrders error");
                return StatusCode(500, new { success = false, error = ex.Message });
            }
        }
    }

    // Supporting classes for request bodies
    public class CheckoutRequest
    {
        public int UserId { get; set; }
        public List<CheckoutItem> Items { get; set; } = new List<CheckoutItem>();
        public decimal ShippingCost { get; set; }
    }

    public class CheckoutItem
    {
        public int ProductId { get; set; }
        public int Quantity { get; set; }
    }

    public class ShippingAddressRequest
    {
        public string Address { get; set; } = string.Empty;
        public string City { get; set; } = string.Empty;
        public string State { get; set; } = string.Empty;
        public string ZipCode { get; set; } = string.Empty;
        public string Country { get; set; } = string.Empty;
    }

    public class BatchOrderUpdateRequest
    {
        public string UpdateExpression { get; set; } = string.Empty;
        public string? WhereClause { get; set; }
    }
}

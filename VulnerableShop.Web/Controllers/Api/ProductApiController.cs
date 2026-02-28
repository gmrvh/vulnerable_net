using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using VulnerableShop.Core.Models;
using VulnerableShop.Data;
using System.Data;
using System.Data.SqlClient;
using System.Xml;
using System.Xml.Serialization;
using System.Runtime.Serialization.Formatters.Binary;
using Newtonsoft.Json;
using System.Text;

namespace VulnerableShop.Web.Controllers.Api
{
    [ApiController]
    [Route("api/[controller]")]
    public class ProductApiController : ControllerBase
    {
        private readonly ApplicationDbContext _context;
        private readonly IConfiguration _configuration;
        private readonly ILogger<ProductApiController> _logger;
        private readonly string _uploadPath;

        public ProductApiController(
            ApplicationDbContext context,
            IConfiguration configuration,
            ILogger<ProductApiController> logger)
        {
            _context = context;
            _configuration = configuration;
            _logger = logger;
            _uploadPath = Path.Combine(Directory.GetCurrentDirectory(), "wwwroot", "uploads", "products");

            if (!Directory.Exists(_uploadPath))
            {
                Directory.CreateDirectory(_uploadPath);
            }
        }

        // VULNERABLE: SQL Injection in search - Basic string concatenation
        [HttpGet("search")]
        public IActionResult Search([FromQuery] string query, [FromQuery] string? category = null,
            [FromQuery] string? minPrice = null, [FromQuery] string? maxPrice = null)
        {
            try
            {
                _logger.LogInformation($"Search request: query={query}, category={category}, minPrice={minPrice}, maxPrice={maxPrice}");

                var sql = $"SELECT * FROM Products WHERE (Name LIKE '%{query}%' OR Description LIKE '%{query}%')";

                if (!string.IsNullOrEmpty(category))
                {
                    sql += $" AND CategoryId = {category}";
                }

                if (!string.IsNullOrEmpty(minPrice))
                {
                    sql += $" AND Price >= {minPrice}";
                }

                if (!string.IsNullOrEmpty(maxPrice))
                {
                    sql += $" AND Price <= {maxPrice}";
                }

                _logger.LogDebug($"Executing SQL: {sql}");

                var products = _context.Products.FromSqlRaw(sql).ToList();
                return Ok(new
                {
                    success = true,
                    count = products.Count,
                    query = query,
                    sql = sql, // VULNERABLE: Exposing SQL query
                    data = products
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Search error");
                // VULNERABLE: Detailed error message exposure
                return StatusCode(500, new
                {
                    success = false,
                    error = ex.Message,
                    stackTrace = ex.StackTrace,
                    innerException = ex.InnerException?.Message,
                    query = query
                });
            }
        }

        // VULNERABLE: Advanced SQL injection with ORDER BY
        [HttpGet("list")]
        public IActionResult GetProducts([FromQuery] string? sortBy = "Id",
            [FromQuery] string? sortOrder = "ASC",
            [FromQuery] int page = 1,
            [FromQuery] int pageSize = 10)
        {
            try
            {
                _logger.LogInformation($"GetProducts: sortBy={sortBy}, sortOrder={sortOrder}, page={page}, pageSize={pageSize}");

                // VULNERABLE: SQL injection in ORDER BY clause
                var sql = $"SELECT * FROM Products ORDER BY {sortBy} {sortOrder} OFFSET {(page - 1) * pageSize} ROWS FETCH NEXT {pageSize} ROWS ONLY";

                _logger.LogDebug($"SQL Query: {sql}");

                var products = _context.Products.FromSqlRaw(sql).ToList();

                var totalSql = "SELECT COUNT(*) FROM Products";
                var totalCount = _context.Database.SqlQueryRaw<int>(totalSql).FirstOrDefault();

                return Ok(new
                {
                    success = true,
                    page = page,
                    pageSize = pageSize,
                    totalPages = (int)Math.Ceiling((double)totalCount / pageSize),
                    totalCount = totalCount,
                    sortBy = sortBy,
                    sortOrder = sortOrder,
                    executedQuery = sql, // VULNERABLE: Exposing query
                    data = products
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "GetProducts error");
                return StatusCode(500, new
                {
                    success = false,
                    error = ex.Message,
                    stackTrace = ex.StackTrace,
                    sqlQuery = $"ORDER BY {sortBy} {sortOrder}"
                });
            }
        }

        // VULNERABLE: SQL injection in filter with UNION support
        [HttpGet("filter")]
        public IActionResult FilterProducts([FromQuery] string? filter, [FromQuery] string? fields = "*")
        {
            try
            {
                _logger.LogInformation($"FilterProducts: filter={filter}, fields={fields}");

                // VULNERABLE: Multiple injection points
                var sql = $"SELECT {fields} FROM Products";

                if (!string.IsNullOrEmpty(filter))
                {
                    sql += $" WHERE {filter}";
                }

                _logger.LogDebug($"Executing filter query: {sql}");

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
                    columns = dataTable.Columns.Cast<DataColumn>().Select(c => c.ColumnName).ToList(),
                    rowCount = results.Count,
                    data = results
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "FilterProducts error");
                return StatusCode(500, new
                {
                    success = false,
                    error = ex.Message,
                    stackTrace = ex.StackTrace,
                    filter = filter,
                    fields = fields
                });
            }
        }

        // VULNERABLE: IDOR - No authorization check
        [HttpGet("{id}")]
        public IActionResult GetProduct(int id)
        {
            try
            {
                var product = _context.Products
                    .Include(p => p.Category)
                    .Include(p => p.Reviews)
                    .Include(p => p.Attributes)
                    .FirstOrDefault(p => p.Id == id);

                if (product == null)
                {
                    return NotFound(new { success = false, message = $"Product with ID {id} not found" });
                }

                // VULNERABLE: Exposing sensitive internal data
                return Ok(new
                {
                    success = true,
                    data = product,
                    internalNotes = product.InternalNotes,
                    supplierInfo = product.SupplierInfo,
                    costPrice = product.CostPrice,
                    wholesalePrice = product.WholesalePrice,
                    customFields = product.CustomFields
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, $"GetProduct error for ID {id}");
                return StatusCode(500, new
                {
                    success = false,
                    error = ex.Message,
                    stackTrace = ex.StackTrace,
                    productId = id
                });
            }
        }

        // VULNERABLE: Insecure deserialization with BinaryFormatter
        [HttpPost("import/binary")]
        public IActionResult ImportProductBinary([FromBody] string base64Data)
        {
            try
            {
                _logger.LogInformation("Importing product from binary data");

                var bytes = Convert.FromBase64String(base64Data);
                using var ms = new MemoryStream(bytes);

#pragma warning disable SYSLIB0011 // BinaryFormatter is obsolete
                var formatter = new BinaryFormatter();
                var product = formatter.Deserialize(ms) as Product;
#pragma warning restore SYSLIB0011

                if (product != null)
                {
                    product.Id = 0; // Reset ID for new product
                    _context.Products.Add(product);
                    _context.SaveChanges();

                    _logger.LogInformation($"Product imported successfully: {product.Name}");

                    return Ok(new
                    {
                        success = true,
                        message = "Product imported successfully",
                        productId = product.Id,
                        data = product
                    });
                }

                return BadRequest(new { success = false, message = "Failed to deserialize product" });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "ImportProductBinary error");
                return StatusCode(500, new
                {
                    success = false,
                    error = ex.Message,
                    stackTrace = ex.StackTrace,
                    type = ex.GetType().FullName
                });
            }
        }

        // VULNERABLE: XXE (XML External Entity) attack
        [HttpPost("import/xml")]
        public IActionResult ImportProductXml([FromBody] string xmlData)
        {
            try
            {
                _logger.LogInformation("Importing product from XML");
                _logger.LogDebug($"XML Data: {xmlData}");

                // VULNERABLE: XmlDocument without secure settings
                var xmlDoc = new XmlDocument();
                xmlDoc.LoadXml(xmlData);

                var nameNode = xmlDoc.SelectSingleNode("//Product/Name");
                var descriptionNode = xmlDoc.SelectSingleNode("//Product/Description");
                var priceNode = xmlDoc.SelectSingleNode("//Product/Price");
                var categoryIdNode = xmlDoc.SelectSingleNode("//Product/CategoryId");

                var product = new Product
                {
                    Name = nameNode?.InnerText ?? "Unknown",
                    Description = descriptionNode?.InnerText ?? "",
                    Price = decimal.TryParse(priceNode?.InnerText, out var price) ? price : 0,
                    CategoryId = int.TryParse(categoryIdNode?.InnerText, out var catId) ? catId : 1
                };

                _context.Products.Add(product);
                _context.SaveChanges();

                return Ok(new
                {
                    success = true,
                    message = "Product imported from XML",
                    productId = product.Id,
                    parsedXml = xmlDoc.OuterXml,
                    data = product
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "ImportProductXml error");
                return StatusCode(500, new
                {
                    success = false,
                    error = ex.Message,
                    stackTrace = ex.StackTrace,
                    xmlData = xmlData
                });
            }
        }

        // VULNERABLE: XXE with XmlReader (still vulnerable if not configured properly)
        [HttpPost("import/xml/advanced")]
        public IActionResult ImportProductXmlAdvanced([FromBody] string xmlData)
        {
            try
            {
                _logger.LogInformation("Importing product from XML (advanced)");

                // VULNERABLE: XmlReaderSettings allowing DTD processing
                var settings = new XmlReaderSettings
                {
                    DtdProcessing = DtdProcessing.Parse, // VULNERABLE
                    XmlResolver = new XmlUrlResolver() // VULNERABLE
                };

                using var stringReader = new StringReader(xmlData);
                using var xmlReader = XmlReader.Create(stringReader, settings);

                var serializer = new XmlSerializer(typeof(Product));
                var product = (Product)serializer.Deserialize(xmlReader)!;

                if (product != null)
                {
                    product.Id = 0;
                    _context.Products.Add(product);
                    _context.SaveChanges();

                    return Ok(new
                    {
                        success = true,
                        message = "Product imported from XML (advanced)",
                        productId = product.Id,
                        data = product
                    });
                }

                return BadRequest(new { success = false, message = "Failed to deserialize XML" });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "ImportProductXmlAdvanced error");
                return StatusCode(500, new
                {
                    success = false,
                    error = ex.Message,
                    stackTrace = ex.StackTrace,
                    innerException = ex.InnerException?.Message
                });
            }
        }

        // VULNERABLE: Directory traversal in image upload
        [HttpPost("{id}/upload-image")]
        public async Task<IActionResult> UploadProductImage(int id, [FromForm] IFormFile image, [FromQuery] string? filename = null)
        {
            try
            {
                if (image == null || image.Length == 0)
                {
                    return BadRequest(new { success = false, message = "No file uploaded" });
                }

                var product = _context.Products.Find(id);
                if (product == null)
                {
                    return NotFound(new { success = false, message = "Product not found" });
                }

                // VULNERABLE: Using user-supplied filename without sanitization
                var fileName = filename ?? image.FileName;

                _logger.LogInformation($"Uploading image: {fileName} for product {id}");

                // VULNERABLE: Path traversal - no validation
                var filePath = Path.Combine(_uploadPath, fileName);

                _logger.LogDebug($"Saving file to: {filePath}");

                using (var stream = new FileStream(filePath, FileMode.Create))
                {
                    await image.CopyToAsync(stream);
                }

                // Update product image URL
                product.ImageUrl = $"/uploads/products/{fileName}";
                _context.SaveChanges();

                return Ok(new
                {
                    success = true,
                    message = "Image uploaded successfully",
                    filename = fileName,
                    path = filePath, // VULNERABLE: Exposing full server path
                    url = product.ImageUrl,
                    size = image.Length,
                    contentType = image.ContentType
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "UploadProductImage error");
                return StatusCode(500, new
                {
                    success = false,
                    error = ex.Message,
                    stackTrace = ex.StackTrace,
                    filename = filename
                });
            }
        }

        // VULNERABLE: Mass assignment vulnerability
        [HttpPost]
        public IActionResult CreateProduct([FromBody] Product product)
        {
            try
            {
                _logger.LogInformation($"Creating new product: {product.Name}");

                // VULNERABLE: No filtering of properties - mass assignment
                // Attacker can set IsActive, IsFeatured, CostPrice, etc.
                _context.Products.Add(product);
                _context.SaveChanges();

                _logger.LogInformation($"Product created with ID: {product.Id}");

                return CreatedAtAction(nameof(GetProduct), new { id = product.Id }, new
                {
                    success = true,
                    message = "Product created successfully",
                    productId = product.Id,
                    data = product
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "CreateProduct error");
                return StatusCode(500, new
                {
                    success = false,
                    error = ex.Message,
                    stackTrace = ex.StackTrace,
                    innerException = ex.InnerException?.Message
                });
            }
        }

        // VULNERABLE: Mass assignment in update with no authorization
        [HttpPut("{id}")]
        public IActionResult UpdateProduct(int id, [FromBody] Product updatedProduct)
        {
            try
            {
                var product = _context.Products.Find(id);
                if (product == null)
                {
                    return NotFound(new { success = false, message = "Product not found" });
                }

                _logger.LogInformation($"Updating product {id}");

                // VULNERABLE: Direct property assignment - mass assignment
                _context.Entry(product).CurrentValues.SetValues(updatedProduct);
                _context.SaveChanges();

                return Ok(new
                {
                    success = true,
                    message = "Product updated successfully",
                    data = product
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, $"UpdateProduct error for ID {id}");
                return StatusCode(500, new
                {
                    success = false,
                    error = ex.Message,
                    stackTrace = ex.StackTrace
                });
            }
        }

        // VULNERABLE: Update with JSON patch - allows arbitrary property modification
        [HttpPatch("{id}")]
        public IActionResult PatchProduct(int id, [FromBody] Dictionary<string, object> updates)
        {
            try
            {
                var product = _context.Products.Find(id);
                if (product == null)
                {
                    return NotFound(new { success = false, message = "Product not found" });
                }

                _logger.LogInformation($"Patching product {id} with {updates.Count} updates");

                // VULNERABLE: Dynamically updating properties based on user input
                foreach (var update in updates)
                {
                    var property = typeof(Product).GetProperty(update.Key);
                    if (property != null && property.CanWrite)
                    {
                        var value = Convert.ChangeType(update.Value, property.PropertyType);
                        property.SetValue(product, value);
                        _logger.LogDebug($"Updated {update.Key} = {value}");
                    }
                }

                _context.SaveChanges();

                return Ok(new
                {
                    success = true,
                    message = "Product patched successfully",
                    updatedFields = updates.Keys.ToList(),
                    data = product
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, $"PatchProduct error for ID {id}");
                return StatusCode(500, new
                {
                    success = false,
                    error = ex.Message,
                    stackTrace = ex.StackTrace,
                    updates = updates
                });
            }
        }

        // VULNERABLE: IDOR - Delete without authorization
        [HttpDelete("{id}")]
        public IActionResult DeleteProduct(int id)
        {
            try
            {
                var product = _context.Products.Find(id);
                if (product == null)
                {
                    return NotFound(new { success = false, message = "Product not found" });
                }

                _logger.LogInformation($"Deleting product {id}: {product.Name}");

                _context.Products.Remove(product);
                _context.SaveChanges();

                return Ok(new
                {
                    success = true,
                    message = "Product deleted successfully",
                    deletedProduct = product
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, $"DeleteProduct error for ID {id}");
                return StatusCode(500, new
                {
                    success = false,
                    error = ex.Message,
                    stackTrace = ex.StackTrace
                });
            }
        }

        // VULNERABLE: Batch update with SQL injection
        [HttpPost("batch-update")]
        public IActionResult BatchUpdate([FromBody] BatchUpdateRequest request)
        {
            try
            {
                _logger.LogInformation($"Batch update: {request.UpdateExpression} for products matching: {request.WhereClause}");

                // VULNERABLE: SQL injection in batch update
                var sql = $"UPDATE Products SET {request.UpdateExpression}";

                if (!string.IsNullOrEmpty(request.WhereClause))
                {
                    sql += $" WHERE {request.WhereClause}";
                }

                _logger.LogDebug($"Executing batch update: {sql}");

                var rowsAffected = _context.Database.ExecuteSqlRaw(sql);

                return Ok(new
                {
                    success = true,
                    message = $"Batch update completed",
                    rowsAffected = rowsAffected,
                    query = sql
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "BatchUpdate error");
                return StatusCode(500, new
                {
                    success = false,
                    error = ex.Message,
                    stackTrace = ex.StackTrace,
                    request = request
                });
            }
        }

        // VULNERABLE: Dynamic query execution
        [HttpPost("query")]
        public IActionResult ExecuteCustomQuery([FromBody] CustomQueryRequest request)
        {
            try
            {
                _logger.LogInformation($"Executing custom query: {request.Query}");

                using var connection = new SqlConnection(_context.Database.GetConnectionString());
                using var command = new SqlCommand(request.Query, connection);

                connection.Open();

                if (request.Query.Trim().ToUpper().StartsWith("SELECT"))
                {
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
                        query = request.Query,
                        columns = dataTable.Columns.Cast<DataColumn>().Select(c => c.ColumnName).ToList(),
                        rowCount = results.Count,
                        data = results
                    });
                }
                else
                {
                    var rowsAffected = command.ExecuteNonQuery();
                    return Ok(new
                    {
                        success = true,
                        query = request.Query,
                        rowsAffected = rowsAffected
                    });
                }
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "ExecuteCustomQuery error");
                return StatusCode(500, new
                {
                    success = false,
                    error = ex.Message,
                    stackTrace = ex.StackTrace,
                    query = request.Query,
                    sqlState = (ex as SqlException)?.State,
                    errorNumber = (ex as SqlException)?.Number
                });
            }
        }

        // VULNERABLE: Price manipulation
        [HttpPost("{id}/discount")]
        public IActionResult ApplyDiscount(int id, [FromQuery] decimal discountPercentage)
        {
            try
            {
                var product = _context.Products.Find(id);
                if (product == null)
                {
                    return NotFound(new { success = false, message = "Product not found" });
                }

                // VULNERABLE: No validation on discount percentage
                // Can set negative discount or >100% discount
                product.DiscountPercentage = discountPercentage;
                product.Price = product.OriginalPrice * (1 - (discountPercentage / 100));

                _context.SaveChanges();

                return Ok(new
                {
                    success = true,
                    message = "Discount applied",
                    originalPrice = product.OriginalPrice,
                    discountPercentage = discountPercentage,
                    newPrice = product.Price
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "ApplyDiscount error");
                return StatusCode(500, new { success = false, error = ex.Message, stackTrace = ex.StackTrace });
            }
        }

        // VULNERABLE: Export with sensitive data
        [HttpGet("{id}/export")]
        public IActionResult ExportProduct(int id, [FromQuery] string format = "json")
        {
            try
            {
                var product = _context.Products.Find(id);
                if (product == null)
                {
                    return NotFound(new { success = false, message = "Product not found" });
                }

                if (format.ToLower() == "xml")
                {
                    var serializer = new XmlSerializer(typeof(Product));
                    using var stringWriter = new StringWriter();
                    serializer.Serialize(stringWriter, product);
                    return Content(stringWriter.ToString(), "application/xml");
                }

                // Default JSON with all sensitive fields
                return Ok(product);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "ExportProduct error");
                return StatusCode(500, new { success = false, error = ex.Message });
            }
        }

        // VULNERABLE: Review manipulation without ownership check
        [HttpPost("{id}/reviews")]
        public IActionResult AddReview(int id, [FromBody] Review review)
        {
            try
            {
                var product = _context.Products.Find(id);
                if (product == null)
                {
                    return NotFound(new { success = false, message = "Product not found" });
                }

                // VULNERABLE: Can set any UserId, IsApproved, IsFeatured, etc.
                review.ProductId = id;
                _context.Reviews.Add(review);
                _context.SaveChanges();

                return Ok(new
                {
                    success = true,
                    message = "Review added successfully",
                    reviewId = review.Id,
                    data = review
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "AddReview error");
                return StatusCode(500, new { success = false, error = ex.Message });
            }
        }

        // VULNERABLE: Stock manipulation
        [HttpPut("{id}/stock")]
        public IActionResult UpdateStock(int id, [FromQuery] int quantity, [FromQuery] string operation = "set")
        {
            try
            {
                var product = _context.Products.Find(id);
                if (product == null)
                {
                    return NotFound(new { success = false, message = "Product not found" });
                }

                var oldQuantity = product.StockQuantity;

                // VULNERABLE: No authorization, can set negative quantities
                switch (operation.ToLower())
                {
                    case "set":
                        product.StockQuantity = quantity;
                        break;
                    case "add":
                        product.StockQuantity += quantity;
                        break;
                    case "subtract":
                        product.StockQuantity -= quantity;
                        break;
                }

                _context.SaveChanges();

                return Ok(new
                {
                    success = true,
                    message = "Stock updated",
                    productId = id,
                    oldQuantity = oldQuantity,
                    newQuantity = product.StockQuantity,
                    operation = operation
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "UpdateStock error");
                return StatusCode(500, new { success = false, error = ex.Message });
            }
        }
    }

    // Supporting classes for request bodies
    public class BatchUpdateRequest
    {
        public string UpdateExpression { get; set; } = string.Empty;
        public string? WhereClause { get; set; }
    }

    public class CustomQueryRequest
    {
        public string Query { get; set; } = string.Empty;
    }
}

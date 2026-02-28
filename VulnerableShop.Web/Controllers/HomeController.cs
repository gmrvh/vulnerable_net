using Microsoft.AspNetCore.Mvc;
using VulnerableShop.Data;
using VulnerableShop.Core.Models;
using Microsoft.EntityFrameworkCore;
using System.Text;

namespace VulnerableShop.Web.Controllers
{
    public class HomeController : Controller
    {
        private readonly ApplicationDbContext _context;

        public HomeController(ApplicationDbContext context)
        {
            _context = context;
        }

        // VULNERABLE: XSS in search results
        public IActionResult Index(string search = "")
        {
            ViewBag.SearchTerm = search; // Vulnerable to XSS - directly outputting user input

            var featuredProducts = _context.Products
                .Where(p => p.IsFeatured && p.IsActive)
                .Take(8)
                .ToList();

            var categories = _context.Categories
                .Where(c => c.IsFeatured && c.IsActive)
                .ToList();

            if (!string.IsNullOrEmpty(search))
            {
                // VULNERABLE: SQL Injection
                var searchResults = _context.SearchProducts(search);
                ViewBag.SearchResults = searchResults;
                ViewBag.SearchMessage = $"Found {searchResults.Count} results for: {search}"; // XSS vulnerable
            }

            ViewBag.FeaturedProducts = featuredProducts;
            ViewBag.Categories = categories;
            ViewBag.WelcomeMessage = Request.Query["msg"].ToString(); // XSS vulnerable

            return View();
        }

        // VULNERABLE: Reflected XSS
        public IActionResult Search(string q, string category = "", string sort = "")
        {
            ViewBag.Query = q; // XSS vulnerable
            ViewBag.Category = category; // XSS vulnerable
            ViewBag.Sort = sort; // XSS vulnerable

            List<Product> products = new List<Product>();

            if (!string.IsNullOrEmpty(q))
            {
                // VULNERABLE: SQL Injection
                products = _context.SearchProducts(q);
            }

            // VULNERABLE: SQL Injection in sorting
            if (!string.IsNullOrEmpty(sort))
            {
                try
                {
                    var sortDirection = sort.Contains("desc") ? "DESC" : "ASC";
                    var sortColumn = sort.Replace("_desc", "").Replace("_asc", "");
                    products = _context.GetProductsSorted(sortColumn, sortDirection);
                }
                catch { }
            }

            return View(products);
        }

        // VULNERABLE: DOM-based XSS via URL fragment
        public IActionResult Offers(string promo = "")
        {
            ViewBag.PromoCode = promo; // XSS vulnerable

            var products = _context.Products
                .Where(p => p.DiscountPercentage > 0 && p.IsActive)
                .OrderByDescending(p => p.DiscountPercentage)
                .Take(20)
                .ToList();

            return View(products);
        }

        // VULNERABLE: Information disclosure
        public IActionResult About()
        {
            // Leak server information
            ViewBag.ServerInfo = new
            {
                Environment = Environment.GetEnvironmentVariables(),
                MachineName = Environment.MachineName,
                UserName = Environment.UserName,
                OSVersion = Environment.OSVersion,
                ProcessorCount = Environment.ProcessorCount,
                WorkingDirectory = Directory.GetCurrentDirectory(),
                AspNetCoreEnvironment = Environment.GetEnvironmentVariable("ASPNETCORE_ENVIRONMENT")
            };

            return View();
        }

        // VULNERABLE: Path traversal
        public IActionResult Download(string file)
        {
            try
            {
                // VULNERABLE: No path validation
                var filePath = Path.Combine(Directory.GetCurrentDirectory(), "wwwroot", "downloads", file);

                if (System.IO.File.Exists(filePath))
                {
                    var fileBytes = System.IO.File.ReadAllBytes(filePath);
                    return File(fileBytes, "application/octet-stream", file);
                }

                ViewBag.Error = $"File not found: {file}";
            }
            catch (Exception ex)
            {
                // VULNERABLE: Information leakage in error messages
                ViewBag.Error = $"Error: {ex.Message}<br>Stack: {ex.StackTrace}";
            }

            return View("Error");
        }

        // VULNERABLE: Open redirect
        public IActionResult Redirect(string url)
        {
            // VULNERABLE: No validation of redirect URL
            if (!string.IsNullOrEmpty(url))
            {
                return Redirect(url);
            }

            return RedirectToAction("Index");
        }

        // VULNERABLE: SSRF
        public async Task<IActionResult> Preview(string imageUrl)
        {
            try
            {
                // VULNERABLE: Server-Side Request Forgery
                using (var httpClient = new HttpClient())
                {
                    var imageBytes = await httpClient.GetByteArrayAsync(imageUrl);
                    return File(imageBytes, "image/jpeg");
                }
            }
            catch (Exception ex)
            {
                ViewBag.Error = ex.Message;
                return View("Error");
            }
        }

        // VULNERABLE: XXE (if processing XML)
        [HttpPost]
        public IActionResult ProcessXml(string xmlData)
        {
            try
            {
                // VULNERABLE: XML External Entity processing
                var xmlDoc = new System.Xml.XmlDocument();
                xmlDoc.LoadXml(xmlData); // Vulnerable to XXE

                ViewBag.XmlResult = xmlDoc.InnerXml;
            }
            catch (Exception ex)
            {
                ViewBag.Error = ex.Message;
            }

            return View("XmlResult");
        }

        // VULNERABLE: Mass assignment
        [HttpPost]
        public IActionResult Subscribe(string email, string name, string preferences)
        {
            // VULNERABLE: No CSRF protection, XSS in response
            ViewBag.Message = $"Thank you {name}! We've subscribed {email} with preferences: {preferences}";
            return View("SubscribeConfirm");
        }

        // VULNERABLE: Information disclosure through comments
        public IActionResult Contact()
        {
            // Database connection string exposed in view comments
            ViewBag.ContactEmail = "support@vulnerableshop.com";
            ViewBag.Phone = "1-800-VULN-SHOP";

            return View();
        }

        // VULNERABLE: Insecure direct object reference
        public IActionResult ViewFile(int id)
        {
            try
            {
                // VULNERABLE: No authorization check
                var sql = $"SELECT * FROM Files WHERE Id = {id}";
                var fileData = _context.Database.ExecuteSqlRaw(sql);

                ViewBag.FileId = id;
                ViewBag.FileData = fileData;
            }
            catch (Exception ex)
            {
                ViewBag.Error = ex.Message;
            }

            return View();
        }

        // VULNERABLE: Client-side validation only
        [HttpPost]
        public IActionResult ContactForm(string name, string email, string message, string rating)
        {
            // VULNERABLE: No server-side validation, XSS in response
            ViewBag.Response = $@"
                <div class='alert alert-success'>
                    <h4>Thank you for contacting us, {name}!</h4>
                    <p>We received your message: {message}</p>
                    <p>Your rating: {rating} stars</p>
                    <p>We'll respond to {email} soon!</p>
                </div>
            ";

            return View("Contact");
        }

        // VULNERABLE: Error handling exposes sensitive data
        public IActionResult Error(string errorCode = "")
        {
            ViewBag.ErrorCode = errorCode;

            // VULNERABLE: Exposing stack traces and internal paths
            if (!string.IsNullOrEmpty(errorCode))
            {
                try
                {
                    // Trigger different errors for testing
                    if (errorCode == "db")
                    {
                        var user = _context.Users.First(u => u.Id == -1);
                    }
                    else if (errorCode == "file")
                    {
                        System.IO.File.ReadAllText("C:\\NonExistent\\file.txt");
                    }
                }
                catch (Exception ex)
                {
                    ViewBag.ErrorMessage = ex.Message;
                    ViewBag.StackTrace = ex.StackTrace;
                    ViewBag.InnerException = ex.InnerException?.Message;
                }
            }

            return View();
        }

        // VULNERABLE: Cookie manipulation
        public IActionResult SetPreferences(string theme, string language, string currency, string discount)
        {
            // VULNERABLE: Storing sensitive data in cookies without encryption
            Response.Cookies.Append("theme", theme ?? "light");
            Response.Cookies.Append("language", language ?? "en");
            Response.Cookies.Append("currency", currency ?? "USD");
            Response.Cookies.Append("discount", discount ?? "0"); // Vulnerable to manipulation
            Response.Cookies.Append("isAdmin", "false"); // Can be manipulated

            ViewBag.Message = "Preferences saved!";
            return RedirectToAction("Index");
        }

        // VULNERABLE: Template injection
        public IActionResult RenderTemplate(string template)
        {
            // VULNERABLE: Server-Side Template Injection
            ViewBag.RenderedTemplate = template; // Directly rendering user input
            return View("Template");
        }

        // VULNERABLE: Insecure deserialization
        public IActionResult DeserializeData(string data)
        {
            try
            {
                // VULNERABLE: Insecure deserialization
                var bytes = Convert.FromBase64String(data);
                var formatter = new System.Runtime.Serialization.Formatters.Binary.BinaryFormatter();
#pragma warning disable SYSLIB0011
                using (var ms = new MemoryStream(bytes))
                {
                    var obj = formatter.Deserialize(ms);
                    ViewBag.Result = obj.ToString();
                }
#pragma warning restore SYSLIB0011
            }
            catch (Exception ex)
            {
                ViewBag.Error = ex.Message;
            }

            return View("DeserializeResult");
        }
    }
}

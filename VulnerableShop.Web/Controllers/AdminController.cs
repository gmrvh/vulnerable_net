using Microsoft.AspNetCore.Mvc;
using VulnerableShop.Data;
using VulnerableShop.Core.Models;
using Microsoft.EntityFrameworkCore;
using System.Diagnostics;
using System.Text;
using Newtonsoft.Json;

namespace VulnerableShop.Web.Controllers
{
    public class AdminController : Controller
    {
        private readonly ApplicationDbContext _context;

        public AdminController(ApplicationDbContext context)
        {
            _context = context;
        }

        // VULNERABLE: No authentication/authorization check
        public IActionResult Index()
        {
            // VULNERABLE: Anyone can access admin panel
            var stats = new
            {
                TotalUsers = _context.Users.Count(),
                TotalProducts = _context.Products.Count(),
                TotalOrders = _context.Orders.Count(),
                TotalRevenue = _context.Orders.Sum(o => (decimal?)o.TotalAmount) ?? 0,
                PendingOrders = _context.Orders.Count(o => o.Status == "Pending"),
                LowStock = _context.Products.Count(p => p.StockQuantity < p.MinimumStockLevel)
            };

            ViewBag.Stats = stats;

            // VULNERABLE: Exposing all users including passwords
            var recentUsers = _context.Users.OrderByDescending(u => u.CreatedAt).Take(10).ToList();
            ViewBag.RecentUsers = recentUsers;

            var recentOrders = _context.Orders.OrderByDescending(o => o.OrderDate).Take(10).ToList();
            ViewBag.RecentOrders = recentOrders;

            return View();
        }

        // VULNERABLE: Command Injection
        [HttpPost]
        public IActionResult ExecuteCommand(string command, string args = "")
        {
            try
            {
                // VULNERABLE: Direct OS command execution
                var processInfo = new ProcessStartInfo("cmd.exe", $"/c {command} {args}")
                {
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                    CreateNoWindow = true
                };

                using (var process = Process.Start(processInfo))
                {
                    var output = process.StandardOutput.ReadToEnd();
                    var error = process.StandardError.ReadToEnd();

                    process.WaitForExit();

                    ViewBag.CommandOutput = !string.IsNullOrEmpty(output) ? output : error;
                    ViewBag.Command = $"{command} {args}";
                }
            }
            catch (Exception ex)
            {
                ViewBag.CommandOutput = $"Error: {ex.Message}\n{ex.StackTrace}";
            }

            return View("CommandResult");
        }

        // VULNERABLE: System diagnostics with command injection
        public IActionResult SystemInfo(string checkType = "basic")
        {
            try
            {
                var commands = new Dictionary<string, string>
                {
                    { "basic", "systeminfo" },
                    { "network", "ipconfig /all" },
                    { "disk", "wmic logicaldisk get caption,description,size,freespace" },
                    { "processes", "tasklist" },
                    { "services", "net start" },
                    { "users", "net user" },
                    { "custom", checkType } // VULNERABLE: Custom command injection
                };

                var command = commands.ContainsKey(checkType) ? commands[checkType] : checkType;

                var processInfo = new ProcessStartInfo("cmd.exe", $"/c {command}")
                {
                    RedirectStandardOutput = true,
                    UseShellExecute = false,
                    CreateNoWindow = true
                };

                using (var process = Process.Start(processInfo))
                {
                    ViewBag.SystemInfo = process.StandardOutput.ReadToEnd();
                    process.WaitForExit();
                }

                ViewBag.CheckType = checkType;
            }
            catch (Exception ex)
            {
                ViewBag.SystemInfo = $"Error: {ex.Message}";
            }

            return View();
        }

        // VULNERABLE: File upload without validation
        [HttpPost]
        public async Task<IActionResult> UploadFile(IFormFile file, string uploadPath = "")
        {
            try
            {
                if (file == null || file.Length == 0)
                {
                    return Json(new { success = false, error = "No file selected" });
                }

                // VULNERABLE: No file type validation
                // VULNERABLE: No size limit
                // VULNERABLE: Client controls upload path
                var uploadsFolder = string.IsNullOrEmpty(uploadPath)
                    ? Path.Combine(Directory.GetCurrentDirectory(), "wwwroot", "uploads")
                    : uploadPath;

                Directory.CreateDirectory(uploadsFolder);

                // VULNERABLE: No filename sanitization
                var filePath = Path.Combine(uploadsFolder, file.FileName);

                using (var stream = new FileStream(filePath, FileMode.Create))
                {
                    await file.CopyToAsync(stream);
                }

                return Json(new
                {
                    success = true,
                    filename = file.FileName,
                    path = filePath,
                    size = file.Length,
                    message = "File uploaded successfully"
                });
            }
            catch (Exception ex)
            {
                return Json(new { success = false, error = ex.Message });
            }
        }

        // VULNERABLE: Arbitrary file read
        public IActionResult ReadFile(string filePath)
        {
            try
            {
                // VULNERABLE: Path traversal - can read any file
                if (System.IO.File.Exists(filePath))
                {
                    var content = System.IO.File.ReadAllText(filePath);
                    ViewBag.FileContent = content;
                    ViewBag.FilePath = filePath;
                }
                else
                {
                    ViewBag.Error = $"File not found: {filePath}";
                }
            }
            catch (Exception ex)
            {
                ViewBag.Error = $"Error reading file: {ex.Message}\n{ex.StackTrace}";
            }

            return View();
        }

        // VULNERABLE: Arbitrary file write
        [HttpPost]
        public IActionResult WriteFile(string filePath, string content)
        {
            try
            {
                // VULNERABLE: Can write to any path
                var directory = Path.GetDirectoryName(filePath);
                if (!string.IsNullOrEmpty(directory))
                {
                    Directory.CreateDirectory(directory);
                }

                System.IO.File.WriteAllText(filePath, content);

                return Json(new
                {
                    success = true,
                    message = "File written successfully",
                    path = filePath
                });
            }
            catch (Exception ex)
            {
                return Json(new { success = false, error = ex.Message });
            }
        }

        // VULNERABLE: Directory listing
        public IActionResult ListFiles(string directory = "")
        {
            try
            {
                // VULNERABLE: Can list any directory
                var targetDir = string.IsNullOrEmpty(directory)
                    ? Directory.GetCurrentDirectory()
                    : directory;

                var files = Directory.GetFiles(targetDir);
                var directories = Directory.GetDirectories(targetDir);

                ViewBag.CurrentDirectory = targetDir;
                ViewBag.Files = files.Select(f => new FileInfo(f)).ToList();
                ViewBag.Directories = directories;
                ViewBag.ParentDirectory = Directory.GetParent(targetDir)?.FullName;
            }
            catch (Exception ex)
            {
                ViewBag.Error = $"Error listing files: {ex.Message}";
            }

            return View();
        }

        // VULNERABLE: File deletion
        [HttpPost]
        public IActionResult DeleteFile(string filePath)
        {
            try
            {
                // VULNERABLE: Can delete any file
                if (System.IO.File.Exists(filePath))
                {
                    System.IO.File.Delete(filePath);
                    return Json(new { success = true, message = "File deleted successfully" });
                }

                return Json(new { success = false, error = "File not found" });
            }
            catch (Exception ex)
            {
                return Json(new { success = false, error = ex.Message });
            }
        }

        // VULNERABLE: SQL query execution
        [HttpPost]
        public IActionResult ExecuteQuery(string query)
        {
            try
            {
                // VULNERABLE: Direct SQL execution
                var result = _context.ExecuteRawQuery(query);

                var json = JsonConvert.SerializeObject(result, Formatting.Indented);

                ViewBag.Query = query;
                ViewBag.Result = json;
                ViewBag.RowCount = result.Rows.Count;
            }
            catch (Exception ex)
            {
                ViewBag.Error = $"Query error: {ex.Message}\n{ex.StackTrace}";
                ViewBag.Query = query;
            }

            return View();
        }

        // VULNERABLE: Backup database with command injection
        [HttpPost]
        public IActionResult BackupDatabase(string backupPath = "", string options = "")
        {
            try
            {
                // VULNERABLE: Command injection in backup path
                var defaultPath = Path.Combine(Directory.GetCurrentDirectory(), "Backups",
                    $"backup_{DateTime.Now:yyyyMMddHHmmss}.bak");

                var targetPath = string.IsNullOrEmpty(backupPath) ? defaultPath : backupPath;

                // VULNERABLE: OS command execution
                var command = $"sqlcmd -Q \"BACKUP DATABASE VulnerableShop TO DISK = '{targetPath}' {options}\"";

                var processInfo = new ProcessStartInfo("cmd.exe", $"/c {command}")
                {
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                    CreateNoWindow = true
                };

                using (var process = Process.Start(processInfo))
                {
                    var output = process.StandardOutput.ReadToEnd();
                    var error = process.StandardError.ReadToEnd();
                    process.WaitForExit();

                    return Json(new
                    {
                        success = true,
                        path = targetPath,
                        output = output,
                        error = error
                    });
                }
            }
            catch (Exception ex)
            {
                return Json(new { success = false, error = ex.Message });
            }
        }

        // VULNERABLE: User management without authorization
        public IActionResult Users(string search = "", string role = "")
        {
            try
            {
                List<User> users;

                if (!string.IsNullOrEmpty(search))
                {
                    // VULNERABLE: SQL Injection
                    users = _context.SearchUsers($"%{search}%");
                }
                else if (!string.IsNullOrEmpty(role))
                {
                    // VULNERABLE: SQL Injection
                    users = _context.GetUsersByRole(role);
                }
                else
                {
                    users = _context.Users.ToList();
                }

                // VULNERABLE: Exposing passwords
                ViewBag.Search = search;
                ViewBag.Role = role;

                return View(users);
            }
            catch (Exception ex)
            {
                ViewBag.Error = ex.Message;
                return View(new List<User>());
            }
        }

        // VULNERABLE: Delete user without confirmation
        [HttpPost]
        public IActionResult DeleteUser(int userId)
        {
            try
            {
                // VULNERABLE: No CSRF protection
                // VULNERABLE: No authorization
                var user = _context.Users.FirstOrDefault(u => u.Id == userId);

                if (user != null)
                {
                    _context.Users.Remove(user);
                    _context.SaveChanges();

                    return Json(new { success = true, message = "User deleted" });
                }

                return Json(new { success = false, error = "User not found" });
            }
            catch (Exception ex)
            {
                return Json(new { success = false, error = ex.Message });
            }
        }

        // VULNERABLE: Mass user update
        [HttpPost]
        public IActionResult UpdateUsers(string userIds, string role = "", string isAdmin = "",
            string accountBalance = "")
        {
            try
            {
                var ids = userIds.Split(',').Select(int.Parse).ToList();

                foreach (var id in ids)
                {
                    var user = _context.Users.FirstOrDefault(u => u.Id == id);
                    if (user != null)
                    {
                        if (!string.IsNullOrEmpty(role))
                            user.Role = role;

                        if (!string.IsNullOrEmpty(isAdmin))
                            user.IsAdmin = bool.Parse(isAdmin);

                        if (!string.IsNullOrEmpty(accountBalance))
                            user.AccountBalance = decimal.Parse(accountBalance);
                    }
                }

                _context.SaveChanges();

                return Json(new { success = true, message = $"Updated {ids.Count} users" });
            }
            catch (Exception ex)
            {
                return Json(new { success = false, error = ex.Message });
            }
        }

        // VULNERABLE: Product management
        public IActionResult Products(string action = "list", int id = 0)
        {
            try
            {
                if (action == "edit" && id > 0)
                {
                    var product = _context.Products.FirstOrDefault(p => p.Id == id);
                    ViewBag.Product = product;
                    ViewBag.Action = "edit";
                }
                else
                {
                    var products = _context.Products.ToList();
                    ViewBag.Products = products;
                    ViewBag.Action = "list";
                }

                ViewBag.Categories = _context.Categories.ToList();

                return View();
            }
            catch (Exception ex)
            {
                ViewBag.Error = ex.Message;
                return View();
            }
        }

        // VULNERABLE: Mass price update
        [HttpPost]
        public IActionResult UpdatePrices(string productIds, string newPrice = "",
            string discountPercentage = "", string costPrice = "")
        {
            try
            {
                var ids = productIds.Split(',').Select(int.Parse).ToList();

                foreach (var id in ids)
                {
                    var product = _context.Products.FirstOrDefault(p => p.Id == id);
                    if (product != null)
                    {
                        if (!string.IsNullOrEmpty(newPrice))
                            product.Price = decimal.Parse(newPrice);

                        if (!string.IsNullOrEmpty(discountPercentage))
                            product.DiscountPercentage = decimal.Parse(discountPercentage);

                        if (!string.IsNullOrEmpty(costPrice))
                            product.CostPrice = decimal.Parse(costPrice);
                    }
                }

                _context.SaveChanges();

                return Json(new { success = true, message = $"Updated {ids.Count} products" });
            }
            catch (Exception ex)
            {
                return Json(new { success = false, error = ex.Message });
            }
        }

        // VULNERABLE: Export data without sanitization
        public IActionResult ExportData(string table, string format = "csv", string where = "")
        {
            try
            {
                // VULNERABLE: SQL Injection
                var sql = $"SELECT * FROM {table}";

                if (!string.IsNullOrEmpty(where))
                {
                    sql += $" WHERE {where}";
                }

                var result = _context.ExecuteRawQuery(sql);

                if (format.ToLower() == "csv")
                {
                    var csv = new StringBuilder();

                    // Headers
                    var headers = string.Join(",", result.Columns.Cast<System.Data.DataColumn>()
                        .Select(c => c.ColumnName));
                    csv.AppendLine(headers);

                    // Rows
                    foreach (System.Data.DataRow row in result.Rows)
                    {
                        var values = string.Join(",", row.ItemArray.Select(v => $"\"{v}\""));
                        csv.AppendLine(values);
                    }

                    return File(Encoding.UTF8.GetBytes(csv.ToString()), "text/csv",
                        $"{table}_{DateTime.Now:yyyyMMddHHmmss}.csv");
                }
                else if (format.ToLower() == "json")
                {
                    var json = JsonConvert.SerializeObject(result, Formatting.Indented);
                    return File(Encoding.UTF8.GetBytes(json), "application/json",
                        $"{table}_{DateTime.Now:yyyyMMddHHmmss}.json");
                }

                return Json(new { success = false, error = "Unsupported format" });
            }
            catch (Exception ex)
            {
                return Json(new { success = false, error = ex.Message });
            }
        }

        // VULNERABLE: Log viewer with command injection
        public IActionResult Logs(string logType = "application", string grep = "", string tail = "100")
        {
            try
            {
                var logFiles = new Dictionary<string, string>
                {
                    { "application", Path.Combine(Directory.GetCurrentDirectory(), "Logs", "app.log") },
                    { "error", Path.Combine(Directory.GetCurrentDirectory(), "Logs", "error.log") },
                    { "access", Path.Combine(Directory.GetCurrentDirectory(), "Logs", "access.log") }
                };

                var logFile = logFiles.ContainsKey(logType)
                    ? logFiles[logType]
                    : logType; // VULNERABLE: Custom path

                string command;

                if (!string.IsNullOrEmpty(grep))
                {
                    // VULNERABLE: Command injection via grep
                    command = $"type \"{logFile}\" | findstr \"{grep}\"";
                }
                else
                {
                    // VULNERABLE: Command injection via tail
                    command = $"powershell Get-Content \"{logFile}\" -Tail {tail}";
                }

                var processInfo = new ProcessStartInfo("cmd.exe", $"/c {command}")
                {
                    RedirectStandardOutput = true,
                    UseShellExecute = false,
                    CreateNoWindow = true
                };

                using (var process = Process.Start(processInfo))
                {
                    ViewBag.LogContent = process.StandardOutput.ReadToEnd();
                    process.WaitForExit();
                }

                ViewBag.LogType = logType;
                ViewBag.Grep = grep;
                ViewBag.Tail = tail;
            }
            catch (Exception ex)
            {
                ViewBag.LogContent = $"Error: {ex.Message}";
            }

            return View();
        }

        // VULNERABLE: Settings management with insecure deserialization
        [HttpPost]
        public IActionResult UpdateSettings(string settingsJson)
        {
            try
            {
                // VULNERABLE: Insecure deserialization
                var settings = JsonConvert.DeserializeObject<Dictionary<string, object>>(
                    settingsJson,
                    new JsonSerializerSettings
                    {
                        TypeNameHandling = TypeNameHandling.All // VULNERABLE!
                    });

                ViewBag.Message = "Settings updated successfully";
                ViewBag.Settings = settings;
            }
            catch (Exception ex)
            {
                ViewBag.Error = ex.Message;
            }

            return View("Settings");
        }

        // VULNERABLE: Code execution via eval
        [HttpPost]
        public IActionResult EvaluateExpression(string expression)
        {
            try
            {
                // VULNERABLE: Dynamic code execution
                var script = $"return {expression};";

                // Using Roslyn for code execution (vulnerable)
                ViewBag.Expression = expression;
                ViewBag.Result = "Dynamic evaluation disabled in this demo";
                // In real vulnerable app: var result = CSharpScript.EvaluateAsync(expression).Result;
            }
            catch (Exception ex)
            {
                ViewBag.Error = ex.Message;
            }

            return View("EvaluateResult");
        }

        // VULNERABLE: Server-side request forgery
        public async Task<IActionResult> FetchUrl(string url)
        {
            try
            {
                // VULNERABLE: SSRF - can access internal services
                using (var httpClient = new HttpClient())
                {
                    httpClient.Timeout = TimeSpan.FromSeconds(10);
                    var response = await httpClient.GetStringAsync(url);

                    ViewBag.Url = url;
                    ViewBag.Response = response;
                }
            }
            catch (Exception ex)
            {
                ViewBag.Error = ex.Message;
                ViewBag.Url = url;
            }

            return View();
        }

        // VULNERABLE: Restart server
        [HttpPost]
        public IActionResult RestartServer(string command = "iisreset")
        {
            try
            {
                // VULNERABLE: OS command execution
                var processInfo = new ProcessStartInfo("cmd.exe", $"/c {command}")
                {
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                    CreateNoWindow = true
                };

                using (var process = Process.Start(processInfo))
                {
                    var output = process.StandardOutput.ReadToEnd();
                    process.WaitForExit();

                    return Json(new { success = true, output = output });
                }
            }
            catch (Exception ex)
            {
                return Json(new { success = false, error = ex.Message });
            }
        }
    }
}

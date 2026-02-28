using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using VulnerableShop.Core.Models;
using VulnerableShop.Data;
using System.Data.SqlClient;
using System.Data;
using System.Diagnostics;
using System.Text;
using System.IO.Compression;
using Newtonsoft.Json;

namespace VulnerableShop.Web.Controllers.Api
{
    [ApiController]
    [Route("api/[controller]")]
    public class AdminApiController : ControllerBase
    {
        private readonly ApplicationDbContext _context;
        private readonly IConfiguration _configuration;
        private readonly ILogger<AdminApiController> _logger;
        private readonly string _backupPath;
        private readonly string _logsPath;
        private readonly string _uploadPath;

        public AdminApiController(
            ApplicationDbContext context,
            IConfiguration configuration,
            ILogger<AdminApiController> logger)
        {
            _context = context;
            _configuration = configuration;
            _logger = logger;

            var basePath = Directory.GetCurrentDirectory();
            _backupPath = Path.Combine(basePath, "Backups");
            _logsPath = Path.Combine(basePath, "Logs");
            _uploadPath = Path.Combine(basePath, "wwwroot", "uploads");

            Directory.CreateDirectory(_backupPath);
            Directory.CreateDirectory(_logsPath);
            Directory.CreateDirectory(_uploadPath);
        }

        // VULNERABLE: Command injection in system diagnostics
        [HttpGet("diagnostics")]
        public IActionResult RunDiagnostics([FromQuery] string? command = "systeminfo")
        {
            try
            {
                _logger.LogInformation($"Running diagnostics command: {command}");

                // VULNERABLE: Direct command execution without validation
                var processStartInfo = new ProcessStartInfo
                {
                    FileName = "cmd.exe",
                    Arguments = $"/c {command}", // VULNERABLE: Command injection
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                    CreateNoWindow = true
                };

                using var process = Process.Start(processStartInfo);
                var output = process!.StandardOutput.ReadToEnd();
                var error = process.StandardError.ReadToEnd();
                process.WaitForExit();

                return Ok(new
                {
                    success = true,
                    command = command,
                    exitCode = process.ExitCode,
                    output = output,
                    error = error
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "RunDiagnostics error");
                return StatusCode(500, new
                {
                    success = false,
                    error = ex.Message,
                    stackTrace = ex.StackTrace,
                    command = command
                });
            }
        }

        // VULNERABLE: Command injection in ping utility
        [HttpGet("ping")]
        public IActionResult PingHost([FromQuery] string host)
        {
            try
            {
                _logger.LogInformation($"Pinging host: {host}");

                // VULNERABLE: Command injection via host parameter
                var startInfo = new ProcessStartInfo
                {
                    FileName = "cmd.exe",
                    Arguments = $"/c ping {host}",
                    RedirectStandardOutput = true,
                    UseShellExecute = false,
                    CreateNoWindow = true
                };

                using var process = Process.Start(startInfo);
                var output = process!.StandardOutput.ReadToEnd();
                process.WaitForExit();

                return Ok(new
                {
                    success = true,
                    host = host,
                    result = output
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "PingHost error");
                return StatusCode(500, new { success = false, error = ex.Message });
            }
        }

        // VULNERABLE: Arbitrary file upload without validation
        [HttpPost("upload")]
        public async Task<IActionResult> UploadFile([FromForm] IFormFile file, [FromQuery] string? directory = null)
        {
            try
            {
                if (file == null || file.Length == 0)
                {
                    return BadRequest(new { success = false, message = "No file uploaded" });
                }

                _logger.LogInformation($"Uploading file: {file.FileName}");

                // VULNERABLE: No file type validation, no size limits
                // Using user-supplied directory path
                var targetDirectory = string.IsNullOrEmpty(directory) ? _uploadPath : directory;

                // VULNERABLE: Path traversal possible
                var filePath = Path.Combine(targetDirectory, file.FileName);

                _logger.LogDebug($"Saving file to: {filePath}");

                // Create directory if it doesn't exist
                var dir = Path.GetDirectoryName(filePath);
                if (!Directory.Exists(dir))
                {
                    Directory.CreateDirectory(dir!);
                }

                using (var stream = new FileStream(filePath, FileMode.Create))
                {
                    await file.CopyToAsync(stream);
                }

                return Ok(new
                {
                    success = true,
                    message = "File uploaded successfully",
                    fileName = file.FileName,
                    filePath = filePath, // VULNERABLE: Exposing full path
                    size = file.Length,
                    contentType = file.ContentType,
                    directory = targetDirectory
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "UploadFile error");
                return StatusCode(500, new
                {
                    success = false,
                    error = ex.Message,
                    stackTrace = ex.StackTrace
                });
            }
        }

        // VULNERABLE: Arbitrary file read
        [HttpGet("read-file")]
        public IActionResult ReadFile([FromQuery] string path)
        {
            try
            {
                _logger.LogInformation($"Reading file: {path}");

                // VULNERABLE: No path validation - can read any file
                if (!System.IO.File.Exists(path))
                {
                    return NotFound(new { success = false, message = "File not found", path = path });
                }

                var content = System.IO.File.ReadAllText(path);
                var fileInfo = new FileInfo(path);

                return Ok(new
                {
                    success = true,
                    path = path,
                    size = fileInfo.Length,
                    lastModified = fileInfo.LastWriteTime,
                    content = content
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "ReadFile error");
                return StatusCode(500, new
                {
                    success = false,
                    error = ex.Message,
                    stackTrace = ex.StackTrace,
                    path = path
                });
            }
        }

        // VULNERABLE: Arbitrary file write
        [HttpPost("write-file")]
        public IActionResult WriteFile([FromQuery] string path, [FromBody] string content)
        {
            try
            {
                _logger.LogInformation($"Writing to file: {path}");

                // VULNERABLE: Can write to any path
                var directory = Path.GetDirectoryName(path);
                if (!Directory.Exists(directory))
                {
                    Directory.CreateDirectory(directory!);
                }

                System.IO.File.WriteAllText(path, content);

                var fileInfo = new FileInfo(path);

                return Ok(new
                {
                    success = true,
                    message = "File written successfully",
                    path = path,
                    size = fileInfo.Length,
                    contentLength = content.Length
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "WriteFile error");
                return StatusCode(500, new
                {
                    success = false,
                    error = ex.Message,
                    stackTrace = ex.StackTrace
                });
            }
        }

        // VULNERABLE: Arbitrary file delete
        [HttpDelete("delete-file")]
        public IActionResult DeleteFile([FromQuery] string path)
        {
            try
            {
                _logger.LogInformation($"Deleting file: {path}");

                // VULNERABLE: No validation - can delete any file
                if (!System.IO.File.Exists(path))
                {
                    return NotFound(new { success = false, message = "File not found" });
                }

                var fileInfo = new FileInfo(path);
                var fileName = fileInfo.Name;
                var size = fileInfo.Length;

                System.IO.File.Delete(path);

                return Ok(new
                {
                    success = true,
                    message = "File deleted successfully",
                    path = path,
                    fileName = fileName,
                    size = size
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "DeleteFile error");
                return StatusCode(500, new { success = false, error = ex.Message });
            }
        }

        // VULNERABLE: Directory listing
        [HttpGet("list-directory")]
        public IActionResult ListDirectory([FromQuery] string? path = null)
        {
            try
            {
                var targetPath = path ?? Directory.GetCurrentDirectory();
                _logger.LogInformation($"Listing directory: {targetPath}");

                // VULNERABLE: Can list any directory
                if (!Directory.Exists(targetPath))
                {
                    return NotFound(new { success = false, message = "Directory not found" });
                }

                var files = Directory.GetFiles(targetPath).Select(f => new FileInfo(f)).Select(fi => new
                {
                    name = fi.Name,
                    fullPath = fi.FullName,
                    size = fi.Length,
                    lastModified = fi.LastWriteTime,
                    extension = fi.Extension
                }).ToList();

                var directories = Directory.GetDirectories(targetPath).Select(d => new DirectoryInfo(d)).Select(di => new
                {
                    name = di.Name,
                    fullPath = di.FullName,
                    lastModified = di.LastWriteTime
                }).ToList();

                return Ok(new
                {
                    success = true,
                    path = targetPath,
                    fileCount = files.Count,
                    directoryCount = directories.Count,
                    files = files,
                    directories = directories
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "ListDirectory error");
                return StatusCode(500, new { success = false, error = ex.Message });
            }
        }

        // VULNERABLE: Configuration manipulation
        [HttpGet("config")]
        public IActionResult GetConfiguration([FromQuery] string? key = null)
        {
            try
            {
                _logger.LogInformation($"Getting configuration: {key}");

                if (!string.IsNullOrEmpty(key))
                {
                    var value = _configuration[key];
                    return Ok(new
                    {
                        success = true,
                        key = key,
                        value = value
                    });
                }

                // VULNERABLE: Exposing entire configuration including connection strings
                var allConfig = new Dictionary<string, string>();
                foreach (var item in _configuration.AsEnumerable())
                {
                    allConfig[item.Key] = item.Value ?? "";
                }

                return Ok(new
                {
                    success = true,
                    configuration = allConfig,
                    connectionString = _configuration.GetConnectionString("DefaultConnection")
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "GetConfiguration error");
                return StatusCode(500, new { success = false, error = ex.Message });
            }
        }

        // VULNERABLE: Update configuration without validation
        [HttpPost("config")]
        public IActionResult UpdateConfiguration([FromQuery] string key, [FromQuery] string value)
        {
            try
            {
                _logger.LogInformation($"Updating configuration: {key} = {value}");

                // VULNERABLE: Can modify any configuration value
                _configuration[key] = value;

                return Ok(new
                {
                    success = true,
                    message = "Configuration updated",
                    key = key,
                    value = value
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "UpdateConfiguration error");
                return StatusCode(500, new { success = false, error = ex.Message });
            }
        }

        // VULNERABLE: Log injection
        [HttpPost("log")]
        public IActionResult WriteLog([FromQuery] string level, [FromBody] string message)
        {
            try
            {
                // VULNERABLE: Log injection - user input written directly to logs
                var logEntry = $"[{DateTime.UtcNow:yyyy-MM-dd HH:mm:ss}] [{level}] {message}";
                var logFile = Path.Combine(_logsPath, $"app_{DateTime.UtcNow:yyyyMMdd}.log");

                System.IO.File.AppendAllText(logFile, logEntry + Environment.NewLine);

                _logger.LogInformation($"Log entry written: {level}");

                return Ok(new
                {
                    success = true,
                    message = "Log entry written",
                    level = level,
                    logFile = logFile,
                    entry = logEntry
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "WriteLog error");
                return StatusCode(500, new { success = false, error = ex.Message });
            }
        }

        // VULNERABLE: Read logs with path traversal
        [HttpGet("logs")]
        public IActionResult GetLogs([FromQuery] string? filename = null)
        {
            try
            {
                string logPath;

                if (!string.IsNullOrEmpty(filename))
                {
                    // VULNERABLE: Path traversal
                    logPath = Path.Combine(_logsPath, filename);
                }
                else
                {
                    logPath = Path.Combine(_logsPath, $"app_{DateTime.UtcNow:yyyyMMdd}.log");
                }

                _logger.LogInformation($"Reading log file: {logPath}");

                if (!System.IO.File.Exists(logPath))
                {
                    return NotFound(new { success = false, message = "Log file not found" });
                }

                var content = System.IO.File.ReadAllText(logPath);

                return Ok(new
                {
                    success = true,
                    filename = filename,
                    path = logPath,
                    content = content
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "GetLogs error");
                return StatusCode(500, new { success = false, error = ex.Message });
            }
        }

        // VULNERABLE: Database backup with command injection
        [HttpPost("backup")]
        public IActionResult CreateBackup([FromQuery] string? name = null)
        {
            try
            {
                var backupName = name ?? $"backup_{DateTime.UtcNow:yyyyMMddHHmmss}.bak";
                var backupFile = Path.Combine(_backupPath, backupName);

                _logger.LogInformation($"Creating backup: {backupName}");

                // VULNERABLE: SQL injection in backup command
                var connectionString = _configuration.GetConnectionString("DefaultConnection");
                var sqlBuilder = new SqlConnectionStringBuilder(connectionString);
                var databaseName = sqlBuilder.InitialCatalog;

                var sql = $"BACKUP DATABASE [{databaseName}] TO DISK = '{backupFile}'";

                _logger.LogDebug($"Backup SQL: {sql}");

                _context.Database.ExecuteSqlRaw(sql);

                var fileInfo = new FileInfo(backupFile);

                return Ok(new
                {
                    success = true,
                    message = "Backup created successfully",
                    backupName = backupName,
                    path = backupFile,
                    size = fileInfo.Length,
                    sql = sql
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "CreateBackup error");
                return StatusCode(500, new
                {
                    success = false,
                    error = ex.Message,
                    stackTrace = ex.StackTrace
                });
            }
        }

        // VULNERABLE: Database restore with path traversal
        [HttpPost("restore")]
        public IActionResult RestoreBackup([FromQuery] string filename)
        {
            try
            {
                _logger.LogInformation($"Restoring backup: {filename}");

                // VULNERABLE: Path traversal - can restore from any path
                var backupFile = Path.Combine(_backupPath, filename);

                if (!System.IO.File.Exists(backupFile))
                {
                    // Try as absolute path
                    backupFile = filename;
                    if (!System.IO.File.Exists(backupFile))
                    {
                        return NotFound(new { success = false, message = "Backup file not found" });
                    }
                }

                var connectionString = _configuration.GetConnectionString("DefaultConnection");
                var sqlBuilder = new SqlConnectionStringBuilder(connectionString);
                var databaseName = sqlBuilder.InitialCatalog;

                // VULNERABLE: SQL injection in restore command
                var sql = $"RESTORE DATABASE [{databaseName}] FROM DISK = '{backupFile}' WITH REPLACE";

                _logger.LogDebug($"Restore SQL: {sql}");

                _context.Database.ExecuteSqlRaw(sql);

                return Ok(new
                {
                    success = true,
                    message = "Database restored successfully",
                    backupFile = backupFile,
                    sql = sql
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "RestoreBackup error");
                return StatusCode(500, new
                {
                    success = false,
                    error = ex.Message,
                    stackTrace = ex.StackTrace
                });
            }
        }

        // VULNERABLE: Execute raw SQL queries
        [HttpPost("execute-sql")]
        public IActionResult ExecuteSql([FromBody] string sql)
        {
            try
            {
                _logger.LogInformation("Executing raw SQL");
                _logger.LogDebug($"SQL: {sql}");

                using var connection = new SqlConnection(_context.Database.GetConnectionString());
                using var command = new SqlCommand(sql, connection);

                connection.Open();

                if (sql.Trim().ToUpper().StartsWith("SELECT"))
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
                        sql = sql,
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
                        sql = sql,
                        rowsAffected = rowsAffected
                    });
                }
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "ExecuteSql error");
                return StatusCode(500, new
                {
                    success = false,
                    error = ex.Message,
                    stackTrace = ex.StackTrace,
                    sql = sql
                });
            }
        }

        // VULNERABLE: System information disclosure
        [HttpGet("system-info")]
        public IActionResult GetSystemInfo()
        {
            try
            {
                var systemInfo = new
                {
                    machineName = Environment.MachineName,
                    osVersion = Environment.OSVersion.ToString(),
                    processorCount = Environment.ProcessorCount,
                    is64Bit = Environment.Is64BitOperatingSystem,
                    dotNetVersion = Environment.Version.ToString(),
                    workingDirectory = Directory.GetCurrentDirectory(),
                    userName = Environment.UserName,
                    userDomainName = Environment.UserDomainName,
                    systemDirectory = Environment.SystemDirectory,
                    environmentVariables = Environment.GetEnvironmentVariables()
                        .Cast<System.Collections.DictionaryEntry>()
                        .ToDictionary(e => e.Key.ToString()!, e => e.Value?.ToString() ?? "")
                };

                return Ok(new
                {
                    success = true,
                    data = systemInfo
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "GetSystemInfo error");
                return StatusCode(500, new { success = false, error = ex.Message });
            }
        }

        // VULNERABLE: Process execution
        [HttpPost("execute")]
        public IActionResult ExecuteProcess([FromQuery] string filename, [FromQuery] string? arguments = null)
        {
            try
            {
                _logger.LogInformation($"Executing process: {filename} {arguments}");

                // VULNERABLE: Arbitrary process execution
                var startInfo = new ProcessStartInfo
                {
                    FileName = filename,
                    Arguments = arguments ?? "",
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                    CreateNoWindow = true
                };

                using var process = Process.Start(startInfo);
                var output = process!.StandardOutput.ReadToEnd();
                var error = process.StandardError.ReadToEnd();
                process.WaitForExit();

                return Ok(new
                {
                    success = true,
                    filename = filename,
                    arguments = arguments,
                    exitCode = process.ExitCode,
                    output = output,
                    error = error
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "ExecuteProcess error");
                return StatusCode(500, new { success = false, error = ex.Message, stackTrace = ex.StackTrace });
            }
        }

        // VULNERABLE: Clear all data without authorization
        [HttpPost("clear-database")]
        public IActionResult ClearDatabase([FromQuery] string? table = null)
        {
            try
            {
                _logger.LogWarning("Database clear requested");

                if (!string.IsNullOrEmpty(table))
                {
                    // VULNERABLE: SQL injection
                    var sql = $"DELETE FROM {table}";
                    _logger.LogDebug($"Clearing table: {sql}");
                    var rows = _context.Database.ExecuteSqlRaw(sql);

                    return Ok(new
                    {
                        success = true,
                        message = $"Table {table} cleared",
                        rowsDeleted = rows
                    });
                }

                // Clear all tables
                _context.Database.ExecuteSqlRaw("DELETE FROM OrderRefunds");
                _context.Database.ExecuteSqlRaw("DELETE FROM OrderPayments");
                _context.Database.ExecuteSqlRaw("DELETE FROM OrderStatusHistories");
                _context.Database.ExecuteSqlRaw("DELETE FROM OrderItems");
                _context.Database.ExecuteSqlRaw("DELETE FROM Orders");
                _context.Database.ExecuteSqlRaw("DELETE FROM CartItems");
                _context.Database.ExecuteSqlRaw("DELETE FROM Reviews");
                _context.Database.ExecuteSqlRaw("DELETE FROM PaymentMethods");
                _context.Database.ExecuteSqlRaw("DELETE FROM UserSessions");
                _context.Database.ExecuteSqlRaw("DELETE FROM LoginAttempts");
                _context.Database.ExecuteSqlRaw("DELETE FROM PasswordResetTokens");
                _context.Database.ExecuteSqlRaw("DELETE FROM ProductAttributes");
                _context.Database.ExecuteSqlRaw("DELETE FROM ProductVariants");
                _context.Database.ExecuteSqlRaw("DELETE FROM ProductTags");
                _context.Database.ExecuteSqlRaw("DELETE FROM Products");
                _context.Database.ExecuteSqlRaw("DELETE FROM Users");
                _context.Database.ExecuteSqlRaw("DELETE FROM Categories");

                return Ok(new
                {
                    success = true,
                    message = "All database tables cleared"
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "ClearDatabase error");
                return StatusCode(500, new { success = false, error = ex.Message });
            }
        }

        // VULNERABLE: Download arbitrary files
        [HttpGet("download")]
        public IActionResult DownloadFile([FromQuery] string path)
        {
            try
            {
                _logger.LogInformation($"Downloading file: {path}");

                // VULNERABLE: Can download any file from the server
                if (!System.IO.File.Exists(path))
                {
                    return NotFound(new { success = false, message = "File not found" });
                }

                var bytes = System.IO.File.ReadAllBytes(path);
                var fileName = Path.GetFileName(path);
                var mimeType = "application/octet-stream";

                return File(bytes, mimeType, fileName);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "DownloadFile error");
                return StatusCode(500, new { success = false, error = ex.Message });
            }
        }

        // VULNERABLE: Create archive with path traversal
        [HttpPost("create-archive")]
        public IActionResult CreateArchive([FromQuery] string sourcePath, [FromQuery] string? archiveName = null)
        {
            try
            {
                var archive = archiveName ?? $"archive_{DateTime.UtcNow:yyyyMMddHHmmss}.zip";
                var archivePath = Path.Combine(_backupPath, archive);

                _logger.LogInformation($"Creating archive from: {sourcePath}");

                // VULNERABLE: Can archive any directory
                if (!Directory.Exists(sourcePath))
                {
                    return NotFound(new { success = false, message = "Source directory not found" });
                }

                ZipFile.CreateFromDirectory(sourcePath, archivePath);

                var fileInfo = new FileInfo(archivePath);

                return Ok(new
                {
                    success = true,
                    message = "Archive created",
                    sourcePath = sourcePath,
                    archivePath = archivePath,
                    size = fileInfo.Length
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "CreateArchive error");
                return StatusCode(500, new { success = false, error = ex.Message });
            }
        }

        // VULNERABLE: Extract archive to arbitrary location
        [HttpPost("extract-archive")]
        public IActionResult ExtractArchive([FromQuery] string archivePath, [FromQuery] string? destinationPath = null)
        {
            try
            {
                var destination = destinationPath ?? Path.Combine(_uploadPath, "extracted");

                _logger.LogInformation($"Extracting archive: {archivePath} to {destination}");

                // VULNERABLE: Can extract to any location, zip slip vulnerability
                if (!System.IO.File.Exists(archivePath))
                {
                    return NotFound(new { success = false, message = "Archive not found" });
                }

                ZipFile.ExtractToDirectory(archivePath, destination, overwriteFiles: true);

                return Ok(new
                {
                    success = true,
                    message = "Archive extracted",
                    archivePath = archivePath,
                    destinationPath = destination
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "ExtractArchive error");
                return StatusCode(500, new { success = false, error = ex.Message });
            }
        }
    }
}

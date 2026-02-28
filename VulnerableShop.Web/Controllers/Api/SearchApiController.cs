using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using VulnerableShop.Core.Models;
using VulnerableShop.Data;
using System.Data.SqlClient;
using System.Data;
using System.DirectoryServices;
using System.Text;
using System.Text.RegularExpressions;
using Newtonsoft.Json;
using Newtonsoft.Json.Linq;

namespace VulnerableShop.Web.Controllers.Api
{
    [ApiController]
    [Route("api/[controller]")]
    public class SearchApiController : ControllerBase
    {
        private readonly ApplicationDbContext _context;
        private readonly IConfiguration _configuration;
        private readonly ILogger<SearchApiController> _logger;

        public SearchApiController(
            ApplicationDbContext context,
            IConfiguration configuration,
            ILogger<SearchApiController> logger)
        {
            _context = context;
            _configuration = configuration;
            _logger = logger;
        }

        // VULNERABLE: ElasticSearch-like query injection
        [HttpPost("elasticsearch")]
        public IActionResult ElasticSearch([FromBody] ElasticSearchRequest request)
        {
            try
            {
                _logger.LogInformation($"ElasticSearch query: {request.Query}");

                // Simulating ElasticSearch query - VULNERABLE to injection
                var query = request.Query;
                var index = request.Index ?? "products";

                // VULNERABLE: Building query from user input without validation
                var searchQuery = $@"
                {{
                    ""query"": {{
                        ""query_string"": {{
                            ""query"": ""{query}"",
                            ""default_field"": ""*""
                        }}
                    }}
                }}";

                _logger.LogDebug($"ElasticSearch query: {searchQuery}");

                // Simulating search by converting to SQL (still vulnerable)
                var sql = $"SELECT * FROM Products WHERE Name LIKE '%{query}%' OR Description LIKE '%{query}%'";

                var results = _context.Products.FromSqlRaw(sql).ToList();

                return Ok(new
                {
                    success = true,
                    index = index,
                    query = searchQuery,
                    sqlQuery = sql, // VULNERABLE: Exposing SQL
                    hits = results.Count,
                    data = results
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "ElasticSearch error");
                return StatusCode(500, new
                {
                    success = false,
                    error = ex.Message,
                    stackTrace = ex.StackTrace,
                    query = request.Query
                });
            }
        }

        // VULNERABLE: LDAP injection
        [HttpGet("ldap")]
        public IActionResult LdapSearch([FromQuery] string username, [FromQuery] string? domain = null)
        {
            try
            {
                _logger.LogInformation($"LDAP search for username: {username}");

                var ldapDomain = domain ?? "DC=vulnerable,DC=local";

                // VULNERABLE: LDAP injection
                var filter = $"(&(objectClass=user)(sAMAccountName={username}))";

                _logger.LogDebug($"LDAP filter: {filter}");

                try
                {
                    // Note: This may fail if LDAP is not configured, but demonstrates the vulnerability
                    using var entry = new DirectoryEntry($"LDAP://{ldapDomain}");
                    using var searcher = new DirectorySearcher(entry)
                    {
                        Filter = filter // VULNERABLE: User input in filter
                    };

                    searcher.PropertiesToLoad.Add("cn");
                    searcher.PropertiesToLoad.Add("mail");
                    searcher.PropertiesToLoad.Add("displayName");

                    var result = searcher.FindOne();

                    if (result != null)
                    {
                        var properties = new Dictionary<string, object>();
                        foreach (string propName in result.Properties.PropertyNames)
                        {
                            properties[propName] = result.Properties[propName][0];
                        }

                        return Ok(new
                        {
                            success = true,
                            filter = filter,
                            domain = ldapDomain,
                            found = true,
                            data = properties
                        });
                    }

                    return Ok(new
                    {
                        success = true,
                        filter = filter,
                        domain = ldapDomain,
                        found = false
                    });
                }
                catch (Exception ldapEx)
                {
                    // LDAP not available, simulate response
                    _logger.LogWarning($"LDAP not available: {ldapEx.Message}");

                    return Ok(new
                    {
                        success = true,
                        filter = filter,
                        domain = ldapDomain,
                        note = "LDAP simulation - actual LDAP server not available",
                        vulnerableFilter = filter,
                        simulatedResult = new
                        {
                            cn = username,
                            mail = $"{username}@vulnerable.local",
                            displayName = username
                        }
                    });
                }
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "LDAP search error");
                return StatusCode(500, new
                {
                    success = false,
                    error = ex.Message,
                    stackTrace = ex.StackTrace
                });
            }
        }

        // VULNERABLE: NoSQL-like injection (simulated with JSON)
        [HttpPost("nosql")]
        public IActionResult NoSqlSearch([FromBody] NoSqlQueryRequest request)
        {
            try
            {
                _logger.LogInformation("NoSQL query");
                _logger.LogDebug($"Query: {JsonConvert.SerializeObject(request.Query)}");

                // VULNERABLE: Direct use of user-supplied query object
                var queryJson = JsonConvert.SerializeObject(request.Query);

                // Simulating NoSQL query construction - VULNERABLE
                var collection = request.Collection ?? "users";

                // Convert to SQL for demonstration (still vulnerable)
                var conditions = new List<string>();

                foreach (var kvp in request.Query)
                {
                    // VULNERABLE: Building SQL from user-controlled dictionary
                    if (kvp.Value is string strValue)
                    {
                        conditions.Add($"{kvp.Key} = '{strValue}'");
                    }
                    else if (kvp.Value is JObject jobj)
                    {
                        // VULNERABLE: Handling operators like $ne, $gt, etc.
                        foreach (var prop in jobj.Properties())
                        {
                            var op = prop.Name;
                            var val = prop.Value.ToString();

                            switch (op)
                            {
                                case "$ne":
                                    conditions.Add($"{kvp.Key} != '{val}'");
                                    break;
                                case "$gt":
                                    conditions.Add($"{kvp.Key} > '{val}'");
                                    break;
                                case "$lt":
                                    conditions.Add($"{kvp.Key} < '{val}'");
                                    break;
                                case "$regex":
                                    conditions.Add($"{kvp.Key} LIKE '{val}'");
                                    break;
                                default:
                                    conditions.Add($"{kvp.Key} {op} '{val}'");
                                    break;
                            }
                        }
                    }
                    else
                    {
                        conditions.Add($"{kvp.Key} = {kvp.Value}");
                    }
                }

                var whereClause = conditions.Any() ? "WHERE " + string.Join(" AND ", conditions) : "";
                var sql = $"SELECT * FROM {collection} {whereClause}";

                _logger.LogDebug($"Converted SQL: {sql}");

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
                    collection = collection,
                    query = queryJson,
                    sqlQuery = sql,
                    count = results.Count,
                    data = results
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "NoSQL search error");
                return StatusCode(500, new
                {
                    success = false,
                    error = ex.Message,
                    stackTrace = ex.StackTrace,
                    query = request.Query
                });
            }
        }

        // VULNERABLE: MongoDB-like injection
        [HttpPost("mongodb")]
        public IActionResult MongoDbSearch([FromBody] MongoQueryRequest request)
        {
            try
            {
                _logger.LogInformation($"MongoDB query on collection: {request.Collection}");

                var queryJson = JsonConvert.SerializeObject(request.Filter);
                _logger.LogDebug($"Filter: {queryJson}");

                // VULNERABLE: Direct evaluation of user input
                // Simulating MongoDB query with SQL

                var sql = $"SELECT * FROM {request.Collection}";
                var conditions = new List<string>();

                // VULNERABLE: Processing user-supplied filter
                foreach (var kvp in request.Filter)
                {
                    if (kvp.Value is string strValue)
                    {
                        conditions.Add($"{kvp.Key} = '{strValue}'");
                    }
                    else
                    {
                        conditions.Add($"{kvp.Key} = {kvp.Value}");
                    }
                }

                if (conditions.Any())
                {
                    sql += " WHERE " + string.Join(" AND ", conditions);
                }

                _logger.LogDebug($"Generated SQL: {sql}");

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
                    collection = request.Collection,
                    filter = queryJson,
                    sqlQuery = sql,
                    count = results.Count,
                    data = results
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "MongoDB search error");
                return StatusCode(500, new
                {
                    success = false,
                    error = ex.Message,
                    stackTrace = ex.StackTrace
                });
            }
        }

        // VULNERABLE: ReDoS (Regular Expression Denial of Service)
        [HttpGet("regex")]
        public IActionResult RegexSearch([FromQuery] string pattern, [FromQuery] string? text = null)
        {
            try
            {
                _logger.LogInformation($"Regex search with pattern: {pattern}");

                var searchText = text ?? GetDefaultSearchText();

                var stopwatch = System.Diagnostics.Stopwatch.StartNew();

                // VULNERABLE: User-supplied regex pattern without timeout
                // Patterns like "^(a+)+$" with input "aaaaaaaaaaaaaaaaaaaaX" cause catastrophic backtracking
                var regex = new Regex(pattern, RegexOptions.None);
                var matches = regex.Matches(searchText);

                stopwatch.Stop();

                var results = new List<object>();
                foreach (Match match in matches)
                {
                    results.Add(new
                    {
                        value = match.Value,
                        index = match.Index,
                        length = match.Length,
                        groups = match.Groups.Cast<Group>().Select(g => new
                        {
                            value = g.Value,
                            index = g.Index
                        }).ToList()
                    });
                }

                return Ok(new
                {
                    success = true,
                    pattern = pattern,
                    textLength = searchText.Length,
                    matchCount = matches.Count,
                    executionTimeMs = stopwatch.ElapsedMilliseconds,
                    matches = results,
                    warning = stopwatch.ElapsedMilliseconds > 1000 ? "Slow regex pattern detected" : null
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Regex search error");
                return StatusCode(500, new
                {
                    success = false,
                    error = ex.Message,
                    stackTrace = ex.StackTrace,
                    pattern = pattern
                });
            }
        }

        // VULNERABLE: XPath injection
        [HttpGet("xpath")]
        public IActionResult XPathSearch([FromQuery] string username, [FromQuery] string? password = null)
        {
            try
            {
                _logger.LogInformation($"XPath search for username: {username}");

                // Simulating XML user database
                var xmlData = @"
                <users>
                    <user>
                        <username>admin</username>
                        <password>admin123</password>
                        <role>Administrator</role>
                    </user>
                    <user>
                        <username>testuser</username>
                        <password>password123</password>
                        <role>User</role>
                    </user>
                    <user>
                        <username>guest</username>
                        <password>guest</password>
                        <role>Guest</role>
                    </user>
                </users>";

                var xmlDoc = new System.Xml.XmlDocument();
                xmlDoc.LoadXml(xmlData);

                // VULNERABLE: XPath injection
                var xpath = string.IsNullOrEmpty(password)
                    ? $"//user[username='{username}']"
                    : $"//user[username='{username}' and password='{password}']";

                _logger.LogDebug($"XPath query: {xpath}");

                var nodes = xmlDoc.SelectNodes(xpath);

                var results = new List<Dictionary<string, string>>();
                if (nodes != null)
                {
                    foreach (System.Xml.XmlNode node in nodes)
                    {
                        var user = new Dictionary<string, string>();
                        foreach (System.Xml.XmlNode child in node.ChildNodes)
                        {
                            user[child.Name] = child.InnerText;
                        }
                        results.Add(user);
                    }
                }

                return Ok(new
                {
                    success = true,
                    xpath = xpath,
                    found = results.Count > 0,
                    count = results.Count,
                    data = results
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "XPath search error");
                return StatusCode(500, new
                {
                    success = false,
                    error = ex.Message,
                    stackTrace = ex.StackTrace,
                    username = username
                });
            }
        }

        // VULNERABLE: Full-text search with injection
        [HttpGet("fulltext")]
        public IActionResult FullTextSearch([FromQuery] string query, [FromQuery] string? table = "Products")
        {
            try
            {
                _logger.LogInformation($"Full-text search: {query} in table: {table}");

                // VULNERABLE: SQL injection in full-text search
                var sql = $"SELECT * FROM {table} WHERE CONTAINS(*, '{query}')";

                _logger.LogDebug($"Full-text SQL: {sql}");

                try
                {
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
                        table = table,
                        query = query,
                        sql = sql,
                        count = results.Count,
                        data = results
                    });
                }
                catch (Exception sqlEx)
                {
                    // Fallback to LIKE if full-text search not configured
                    var fallbackSql = $"SELECT * FROM {table} WHERE Name LIKE '%{query}%' OR Description LIKE '%{query}%'";
                    var results = _context.Products.FromSqlRaw(fallbackSql).ToList();

                    return Ok(new
                    {
                        success = true,
                        table = table,
                        query = query,
                        note = "Full-text search not available, using LIKE",
                        sql = fallbackSql,
                        count = results.Count,
                        data = results
                    });
                }
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Full-text search error");
                return StatusCode(500, new
                {
                    success = false,
                    error = ex.Message,
                    stackTrace = ex.StackTrace
                });
            }
        }

        // VULNERABLE: JSON path query injection
        [HttpPost("jsonpath")]
        public IActionResult JsonPathQuery([FromBody] JsonPathRequest request)
        {
            try
            {
                _logger.LogInformation($"JSONPath query: {request.Path}");

                // Get products with CustomFields
                var products = _context.Products
                    .Where(p => p.CustomFields != null && p.CustomFields.Count > 0)
                    .ToList();

                var results = new List<object>();

                // VULNERABLE: Evaluating user-supplied JSONPath
                foreach (var product in products)
                {
                    try
                    {
                        var json = JsonConvert.SerializeObject(product);
                        var jObject = JObject.Parse(json);

                        // VULNERABLE: Direct use of user path
                        var tokens = jObject.SelectTokens(request.Path);

                        foreach (var token in tokens)
                        {
                            results.Add(new
                            {
                                productId = product.Id,
                                productName = product.Name,
                                path = request.Path,
                                value = token
                            });
                        }
                    }
                    catch
                    {
                        // Skip invalid paths for this product
                    }
                }

                return Ok(new
                {
                    success = true,
                    path = request.Path,
                    productsSearched = products.Count,
                    resultsFound = results.Count,
                    data = results
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "JSONPath query error");
                return StatusCode(500, new
                {
                    success = false,
                    error = ex.Message,
                    stackTrace = ex.StackTrace,
                    path = request.Path
                });
            }
        }

        // VULNERABLE: Advanced search with multiple injection points
        [HttpPost("advanced")]
        public IActionResult AdvancedSearch([FromBody] AdvancedSearchRequest request)
        {
            try
            {
                _logger.LogInformation("Advanced search");

                var sql = new StringBuilder("SELECT * FROM Products WHERE 1=1");

                // VULNERABLE: Multiple SQL injection points
                if (!string.IsNullOrEmpty(request.Name))
                {
                    sql.Append($" AND Name LIKE '%{request.Name}%'");
                }

                if (!string.IsNullOrEmpty(request.Category))
                {
                    sql.Append($" AND CategoryId = {request.Category}");
                }

                if (!string.IsNullOrEmpty(request.PriceRange))
                {
                    sql.Append($" AND {request.PriceRange}");
                }

                if (!string.IsNullOrEmpty(request.CustomFilter))
                {
                    sql.Append($" AND {request.CustomFilter}");
                }

                if (!string.IsNullOrEmpty(request.OrderBy))
                {
                    sql.Append($" ORDER BY {request.OrderBy}");
                }

                if (request.Limit.HasValue)
                {
                    sql.Append($" OFFSET 0 ROWS FETCH NEXT {request.Limit} ROWS ONLY");
                }

                var query = sql.ToString();
                _logger.LogDebug($"Advanced search SQL: {query}");

                var products = _context.Products.FromSqlRaw(query).ToList();

                return Ok(new
                {
                    success = true,
                    query = query,
                    count = products.Count,
                    data = products
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Advanced search error");
                return StatusCode(500, new
                {
                    success = false,
                    error = ex.Message,
                    stackTrace = ex.StackTrace,
                    request = request
                });
            }
        }

        // VULNERABLE: Lucene-like query injection
        [HttpGet("lucene")]
        public IActionResult LuceneSearch([FromQuery] string q, [FromQuery] string? fq = null)
        {
            try
            {
                _logger.LogInformation($"Lucene query: {q}");

                // VULNERABLE: Building SQL from Lucene-like syntax
                var sql = "SELECT * FROM Products WHERE ";

                // Convert Lucene query to SQL (simplified, still vulnerable)
                var sqlQuery = q
                    .Replace(":", " = ")
                    .Replace("AND", "AND")
                    .Replace("OR", "OR");

                sql += sqlQuery;

                if (!string.IsNullOrEmpty(fq))
                {
                    // VULNERABLE: Filter query injection
                    sql += $" AND {fq}";
                }

                _logger.LogDebug($"Lucene to SQL: {sql}");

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
                    luceneQuery = q,
                    filterQuery = fq,
                    sqlQuery = sql,
                    count = results.Count,
                    data = results
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Lucene search error");
                return StatusCode(500, new
                {
                    success = false,
                    error = ex.Message,
                    stackTrace = ex.StackTrace,
                    query = q
                });
            }
        }

        private string GetDefaultSearchText()
        {
            return @"Lorem ipsum dolor sit amet, consectetur adipiscing elit.
                    Sed do eiusmod tempor incididunt ut labore et dolore magna aliqua.
                    Email: admin@example.com, test@example.com
                    Phone: 555-1234, 555-5678
                    Dates: 2024-01-01, 2024-12-31
                    This is a test string for regex pattern matching with various formats.";
        }
    }

    // Supporting classes for request bodies
    public class ElasticSearchRequest
    {
        public string Query { get; set; } = string.Empty;
        public string? Index { get; set; }
        public int? Size { get; set; }
        public int? From { get; set; }
    }

    public class NoSqlQueryRequest
    {
        public string Collection { get; set; } = "users";
        public Dictionary<string, object> Query { get; set; } = new Dictionary<string, object>();
    }

    public class MongoQueryRequest
    {
        public string Collection { get; set; } = "Products";
        public Dictionary<string, object> Filter { get; set; } = new Dictionary<string, object>();
    }

    public class JsonPathRequest
    {
        public string Path { get; set; } = string.Empty;
    }

    public class AdvancedSearchRequest
    {
        public string? Name { get; set; }
        public string? Category { get; set; }
        public string? PriceRange { get; set; }
        public string? CustomFilter { get; set; }
        public string? OrderBy { get; set; }
        public int? Limit { get; set; }
    }
}

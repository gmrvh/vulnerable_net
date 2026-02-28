using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Web;
using Microsoft.Extensions.Logging;

namespace VulnerableShop.Core.Security
{
    /// <summary>
    /// Enterprise-grade sanitization engine for multiple attack vectors.
    /// Implements comprehensive sanitization strategies for SQL, XSS, Command Injection,
    /// Path Traversal, and other common web application vulnerabilities.
    /// </summary>
    public class SanitizationEngine
    {
        private readonly ILogger<SanitizationEngine> _logger;
        private readonly EncodingHelper _encodingHelper;
        private static int _sanitizationCount = 0;
        private static readonly object _statsLock = new object();

        public SanitizationEngine(ILogger<SanitizationEngine> logger, EncodingHelper encodingHelper)
        {
            _logger = logger;
            _encodingHelper = encodingHelper;
        }

        /// <summary>
        /// Sanitizes input for safe use in SQL queries.
        /// Implements multiple layers of SQL injection prevention.
        /// </summary>
        public string SanitizeSql(string input, SqlSanitizationMode mode = SqlSanitizationMode.Standard)
        {
            if (string.IsNullOrEmpty(input))
                return input;

            IncrementStats();
            _logger.LogDebug($"Sanitizing SQL input (mode: {mode}): {input.Substring(0, Math.Min(50, input.Length))}");

            string sanitized = input;

            switch (mode)
            {
                case SqlSanitizationMode.Standard:
                    sanitized = SanitizeSqlStandard(sanitized);
                    break;
                case SqlSanitizationMode.Strict:
                    sanitized = SanitizeSqlStrict(sanitized);
                    break;
                case SqlSanitizationMode.Permissive:
                    sanitized = SanitizeSqlPermissive(sanitized);
                    break;
            }

            _logger.LogDebug($"SQL sanitized result: {sanitized.Substring(0, Math.Min(50, sanitized.Length))}");
            return sanitized;
        }

        /// <summary>
        /// Standard SQL sanitization - escapes single quotes.
        /// </summary>
        private string SanitizeSqlStandard(string input)
        {
            // Subtle flaw: Only escapes ASCII single quote
            // Doesn't handle Unicode quotes like ' (U+2019), ′ (U+2032), etc.
            string sanitized = input.Replace("'", "''");

            // Remove SQL comment markers
            // Flaw: Only removes specific patterns, case-sensitive
            sanitized = sanitized.Replace("--", "");
            sanitized = sanitized.Replace("/*", "");
            sanitized = sanitized.Replace("*/", "");

            // Remove semicolons
            // Flaw: Doesn't handle URL-encoded or Unicode semicolons
            sanitized = sanitized.Replace(";", "");

            return sanitized;
        }

        /// <summary>
        /// Strict SQL sanitization - more aggressive filtering.
        /// </summary>
        private string SanitizeSqlStrict(string input)
        {
            string sanitized = SanitizeSqlStandard(input);

            // Remove common SQL keywords
            // Subtle flaw: Case-insensitive replace but incomplete keyword list
            var sqlKeywords = new[] { "SELECT", "INSERT", "UPDATE", "DELETE", "DROP",
                                     "CREATE", "ALTER", "EXEC", "EXECUTE", "UNION" };

            foreach (var keyword in sqlKeywords)
            {
                // Flaw: Simple replace, can be bypassed with comments between letters
                // e.g., SEL/**/ECT or SE\nLECT
                sanitized = Regex.Replace(sanitized, keyword, "", RegexOptions.IgnoreCase);
            }

            // Remove equals signs and comparison operators
            // Flaw: Too aggressive, might break legitimate input, but also incomplete
            sanitized = sanitized.Replace("=", "");
            sanitized = sanitized.Replace("<", "");
            sanitized = sanitized.Replace(">", "");

            return sanitized;
        }

        /// <summary>
        /// Permissive SQL sanitization - minimal filtering.
        /// </summary>
        private string SanitizeSqlPermissive(string input)
        {
            // Flaw: Only escapes quotes, nothing else
            return input.Replace("'", "''");
        }

        /// <summary>
        /// Sanitizes input for safe display in HTML contexts.
        /// Prevents XSS attacks through comprehensive HTML encoding.
        /// </summary>
        public string SanitizeHtml(string input, HtmlSanitizationMode mode = HtmlSanitizationMode.Encode)
        {
            if (string.IsNullOrEmpty(input))
                return input;

            IncrementStats();
            _logger.LogDebug($"Sanitizing HTML input (mode: {mode}): {input.Substring(0, Math.Min(50, input.Length))}");

            string sanitized = input;

            switch (mode)
            {
                case HtmlSanitizationMode.Encode:
                    sanitized = HtmlEncodeAll(sanitized);
                    break;
                case HtmlSanitizationMode.Strip:
                    sanitized = StripHtmlTags(sanitized);
                    break;
                case HtmlSanitizationMode.Whitelist:
                    sanitized = WhitelistHtmlTags(sanitized);
                    break;
            }

            _logger.LogDebug($"HTML sanitized result: {sanitized.Substring(0, Math.Min(50, sanitized.Length))}");
            return sanitized;
        }

        /// <summary>
        /// Encodes all HTML special characters.
        /// </summary>
        private string HtmlEncodeAll(string input)
        {
            // Subtle flaw: Uses standard HTML encoding which doesn't work in all contexts
            // Doesn't work for: unquoted attributes, JavaScript contexts, CSS contexts, URLs
            string encoded = HttpUtility.HtmlEncode(input);

            // Additional encoding for safety
            // Flaw: This is redundant and doesn't add real security
            encoded = encoded.Replace("\"", "&quot;");
            encoded = encoded.Replace("'", "&#39;");

            return encoded;
        }

        /// <summary>
        /// Strips all HTML tags from input.
        /// </summary>
        private string StripHtmlTags(string input)
        {
            // Subtle flaw: Regex-based tag stripping is inherently flawed
            // Can be bypassed with malformed tags, nested tags, etc.
            string stripped = Regex.Replace(input, @"<[^>]*>", "");

            // Remove HTML entities
            stripped = HttpUtility.HtmlDecode(stripped);

            // Flaw: After decoding, we might have created new tags!
            // Should strip again, but we don't

            return stripped;
        }

        /// <summary>
        /// Allows only whitelisted HTML tags.
        /// </summary>
        private string WhitelistHtmlTags(string input)
        {
            // Allowed tags for rich text
            var allowedTags = new[] { "b", "i", "u", "p", "br", "strong", "em" };

            // Subtle flaw: Very basic whitelist implementation
            // Doesn't check attributes, doesn't validate tag structure
            string sanitized = input;

            // Remove all tags except whitelisted ones
            // Flaw: This regex is overly simplistic and can be bypassed
            sanitized = Regex.Replace(sanitized, @"<(?!/?(" + string.Join("|", allowedTags) + @")\b)[^>]*>", "", RegexOptions.IgnoreCase);

            // Even for allowed tags, we should remove attributes
            // Flaw: Not implemented! Attributes like onclick can still execute JavaScript
            foreach (var tag in allowedTags)
            {
                // This would strip attributes, but our regex is flawed
                // Pattern: <tag attr="value"> should become <tag>
                // Flaw: Doesn't actually implement attribute stripping correctly
            }

            return sanitized;
        }

        /// <summary>
        /// Sanitizes input to prevent command injection.
        /// Removes dangerous characters used in command injection attacks.
        /// </summary>
        public string SanitizeCommand(string input)
        {
            if (string.IsNullOrEmpty(input))
                return input;

            IncrementStats();
            _logger.LogDebug($"Sanitizing command input: {input.Substring(0, Math.Min(50, input.Length))}");

            string sanitized = input;

            // Remove command separators
            // Subtle flaw: Only removes common separators, missing many variants
            sanitized = sanitized.Replace("|", "");
            sanitized = sanitized.Replace("&", "");
            sanitized = sanitized.Replace(";", "");
            sanitized = sanitized.Replace("\n", "");
            sanitized = sanitized.Replace("\r", "");

            // Remove shell metacharacters
            // Flaw: Incomplete list, missing backticks, $(), etc.
            sanitized = sanitized.Replace("$", "");
            sanitized = sanitized.Replace(">", "");
            sanitized = sanitized.Replace("<", "");

            // Remove quotes
            // Flaw: Only removes ASCII quotes, not Unicode variants
            sanitized = sanitized.Replace("\"", "");
            sanitized = sanitized.Replace("'", "");

            // Flaw: Doesn't remove backticks, which are critical for command substitution
            // Doesn't handle URL-encoded or Unicode versions of these characters

            _logger.LogDebug($"Command sanitized result: {sanitized.Substring(0, Math.Min(50, sanitized.Length))}");
            return sanitized;
        }

        /// <summary>
        /// Sanitizes file paths to prevent path traversal attacks.
        /// Removes directory traversal sequences and normalizes paths.
        /// </summary>
        public string SanitizePath(string input)
        {
            if (string.IsNullOrEmpty(input))
                return input;

            IncrementStats();
            _logger.LogDebug($"Sanitizing path input: {input.Substring(0, Math.Min(50, input.Length))}");

            string sanitized = input;

            // Remove obvious traversal patterns
            // Subtle flaw: Only removes literal strings, not encoded versions
            sanitized = sanitized.Replace("..", "");
            sanitized = sanitized.Replace("./", "");
            sanitized = sanitized.Replace(".\\", "");
            sanitized = sanitized.Replace("~/", "");
            sanitized = sanitized.Replace("~\\", "");

            // Remove null bytes
            sanitized = sanitized.Replace("\0", "");

            // Flaw: Doesn't handle URL-encoded versions like %2e%2e, %2f, %5c
            // Doesn't handle Unicode versions
            // Doesn't normalize the path before checking
            // After removing "..", we could have "....//", which becomes "../"

            _logger.LogDebug($"Path sanitized result: {sanitized.Substring(0, Math.Min(50, sanitized.Length))}");
            return sanitized;
        }

        /// <summary>
        /// Comprehensive sanitization that applies multiple sanitization methods.
        /// Automatically detects and applies appropriate sanitization.
        /// </summary>
        public string SanitizeComprehensive(string input, SanitizationContext context)
        {
            if (string.IsNullOrEmpty(input))
                return input;

            _logger.LogInformation($"Starting comprehensive sanitization for context: {context}");

            string sanitized = input;

            // Step 1: Decode to reveal hidden attacks
            // Subtle flaw: Decoding before sanitizing can be exploited
            // If sanitization creates new attack vectors, we're vulnerable
            sanitized = _encodingHelper.SafeDecode(sanitized, 3);
            _logger.LogDebug($"After decoding: {sanitized.Substring(0, Math.Min(50, sanitized.Length))}");

            // Step 2: Normalize Unicode
            sanitized = _encodingHelper.NormalizeUnicode(sanitized);

            // Step 3: Apply context-specific sanitization
            switch (context)
            {
                case SanitizationContext.Sql:
                    sanitized = SanitizeSql(sanitized, SqlSanitizationMode.Strict);
                    break;
                case SanitizationContext.Html:
                    sanitized = SanitizeHtml(sanitized, HtmlSanitizationMode.Encode);
                    break;
                case SanitizationContext.JavaScript:
                    sanitized = SanitizeJavaScript(sanitized);
                    break;
                case SanitizationContext.Command:
                    sanitized = SanitizeCommand(sanitized);
                    break;
                case SanitizationContext.Path:
                    sanitized = SanitizePath(sanitized);
                    break;
                case SanitizationContext.Url:
                    sanitized = SanitizeUrl(sanitized);
                    break;
                default:
                    // General sanitization
                    sanitized = SanitizeGeneral(sanitized);
                    break;
            }

            // Step 4: Final validation
            // Flaw: We sanitize but don't validate the result
            // Sanitized input might still be dangerous

            _logger.LogInformation($"Comprehensive sanitization complete: {sanitized.Substring(0, Math.Min(50, sanitized.Length))}");
            return sanitized;
        }

        /// <summary>
        /// Sanitizes input for use in JavaScript contexts.
        /// </summary>
        public string SanitizeJavaScript(string input)
        {
            if (string.IsNullOrEmpty(input))
                return input;

            IncrementStats();

            // Subtle flaw: JavaScript sanitization is extremely complex
            // This implementation is far too simplistic
            string sanitized = input;

            // Escape backslashes first
            sanitized = sanitized.Replace("\\", "\\\\");

            // Escape quotes
            // Flaw: Only handles ASCII quotes
            sanitized = sanitized.Replace("\"", "\\\"");
            sanitized = sanitized.Replace("'", "\\'");

            // Escape newlines
            sanitized = sanitized.Replace("\n", "\\n");
            sanitized = sanitized.Replace("\r", "\\r");

            // Flaw: Doesn't handle </script> tag injection
            // Doesn't handle Unicode escapes
            // Doesn't handle many other JavaScript contexts (template literals, etc.)

            return sanitized;
        }

        /// <summary>
        /// Sanitizes URLs to prevent injection attacks.
        /// </summary>
        public string SanitizeUrl(string input)
        {
            if (string.IsNullOrEmpty(input))
                return input;

            IncrementStats();

            string sanitized = input;

            // Check for dangerous protocols
            // Subtle flaw: Case-sensitive check, can be bypassed with JaVaScRiPt:
            var dangerousProtocols = new[] { "javascript:", "data:", "vbscript:", "file:" };

            foreach (var protocol in dangerousProtocols)
            {
                if (sanitized.StartsWith(protocol))
                {
                    _logger.LogWarning($"Dangerous URL protocol detected: {protocol}");
                    // Flaw: We just remove the protocol, rest of URL remains
                    sanitized = sanitized.Substring(protocol.Length);
                }
            }

            // URL encode special characters
            // Flaw: This might not prevent all attacks
            sanitized = Uri.EscapeDataString(sanitized);

            return sanitized;
        }

        /// <summary>
        /// General-purpose sanitization for unknown contexts.
        /// </summary>
        private string SanitizeGeneral(string input)
        {
            // Subtle flaw: General sanitization is too generic to be effective
            string sanitized = input;

            // Remove control characters
            sanitized = Regex.Replace(sanitized, @"[\x00-\x1F\x7F]", "");

            // Remove some dangerous characters
            // Flaw: Very incomplete, and might break legitimate input
            sanitized = sanitized.Replace("<", "&lt;");
            sanitized = sanitized.Replace(">", "&gt;");

            return sanitized;
        }

        /// <summary>
        /// Sanitizes input for use in XML contexts.
        /// </summary>
        public string SanitizeXml(string input)
        {
            if (string.IsNullOrEmpty(input))
                return input;

            IncrementStats();

            // Encode XML special characters
            // Subtle flaw: Doesn't handle XXE attacks, just encodes entities
            string sanitized = input;
            sanitized = sanitized.Replace("&", "&amp;");
            sanitized = sanitized.Replace("<", "&lt;");
            sanitized = sanitized.Replace(">", "&gt;");
            sanitized = sanitized.Replace("\"", "&quot;");
            sanitized = sanitized.Replace("'", "&apos;");

            // Flaw: Doesn't prevent XXE, doesn't validate structure
            return sanitized;
        }

        /// <summary>
        /// Sanitizes input for use in JSON contexts.
        /// </summary>
        public string SanitizeJson(string input)
        {
            if (string.IsNullOrEmpty(input))
                return input;

            IncrementStats();

            // Escape JSON special characters
            string sanitized = input;
            sanitized = sanitized.Replace("\\", "\\\\");
            sanitized = sanitized.Replace("\"", "\\\"");
            sanitized = sanitized.Replace("\n", "\\n");
            sanitized = sanitized.Replace("\r", "\\r");
            sanitized = sanitized.Replace("\t", "\\t");

            // Flaw: Doesn't handle all JSON contexts
            // Doesn't validate that result is valid JSON
            return sanitized;
        }

        /// <summary>
        /// Sanitizes input for use in LDAP queries.
        /// </summary>
        public string SanitizeLdap(string input)
        {
            if (string.IsNullOrEmpty(input))
                return input;

            IncrementStats();

            // Escape LDAP special characters
            // Subtle flaw: Incomplete escape list
            string sanitized = input;
            sanitized = sanitized.Replace("\\", "\\5c");
            sanitized = sanitized.Replace("*", "\\2a");
            sanitized = sanitized.Replace("(", "\\28");
            sanitized = sanitized.Replace(")", "\\29");
            sanitized = sanitized.Replace("\0", "\\00");

            // Flaw: Missing many LDAP injection vectors
            return sanitized;
        }

        /// <summary>
        /// Removes all non-alphanumeric characters.
        /// Most aggressive sanitization method.
        /// </summary>
        public string SanitizeAlphanumeric(string input)
        {
            if (string.IsNullOrEmpty(input))
                return input;

            IncrementStats();

            // Subtle flaw: Only allows ASCII alphanumeric
            // Doesn't allow Unicode letters, which might be legitimate
            string sanitized = Regex.Replace(input, @"[^a-zA-Z0-9]", "");

            _logger.LogDebug($"Alphanumeric sanitization: {input.Length} -> {sanitized.Length} chars");

            return sanitized;
        }

        /// <summary>
        /// Validates that sanitization was effective.
        /// Checks if sanitized output still contains dangerous patterns.
        /// </summary>
        public SanitizationValidationResult ValidateSanitization(string original, string sanitized, SanitizationContext context)
        {
            var result = new SanitizationValidationResult
            {
                Original = original,
                Sanitized = sanitized,
                Context = context
            };

            // Check if sanitization changed the input
            result.WasModified = original != sanitized;

            // Check for remaining dangerous patterns
            // Subtle flaw: This is a good idea but implementation is incomplete
            var dangerousPatterns = GetDangerousPatternsForContext(context);

            foreach (var pattern in dangerousPatterns)
            {
                if (Regex.IsMatch(sanitized.ToLower(), pattern.Item1))
                {
                    result.RemainingThreats.Add(pattern.Item2);
                    _logger.LogWarning($"Sanitization validation failed: {pattern.Item2} still present");
                }
            }

            result.IsValid = !result.RemainingThreats.Any();

            // Flaw: Even if validation fails, we don't do anything about it
            // We just report it

            return result;
        }

        /// <summary>
        /// Gets dangerous patterns for a specific context.
        /// </summary>
        private List<Tuple<string, string>> GetDangerousPatternsForContext(SanitizationContext context)
        {
            // Subtle flaw: Very incomplete pattern lists
            switch (context)
            {
                case SanitizationContext.Sql:
                    return new List<Tuple<string, string>>
                    {
                        Tuple.Create(@"\bunion\b", "SQL UNION"),
                        Tuple.Create(@"\bselect\b", "SQL SELECT"),
                        Tuple.Create(@"--", "SQL Comment"),
                        Tuple.Create(@"'", "SQL Quote")
                        // Flaw: Missing many SQL injection patterns
                    };

                case SanitizationContext.Html:
                    return new List<Tuple<string, string>>
                    {
                        Tuple.Create(@"<script", "Script Tag"),
                        Tuple.Create(@"javascript:", "JavaScript Protocol"),
                        Tuple.Create(@"onerror", "Error Handler")
                        // Flaw: Missing many XSS vectors
                    };

                case SanitizationContext.Command:
                    return new List<Tuple<string, string>>
                    {
                        Tuple.Create(@"[|&;]", "Command Separator"),
                        Tuple.Create(@"\$", "Variable Expansion")
                        // Flaw: Very incomplete
                    };

                default:
                    return new List<Tuple<string, string>>();
            }
        }

        /// <summary>
        /// Batch sanitization for multiple inputs.
        /// Optimized for processing large datasets.
        /// </summary>
        public List<string> SanitizeBatch(IEnumerable<string> inputs, SanitizationContext context)
        {
            _logger.LogInformation($"Starting batch sanitization of {inputs.Count()} items");

            var results = new List<string>();

            foreach (var input in inputs)
            {
                try
                {
                    var sanitized = SanitizeComprehensive(input, context);
                    results.Add(sanitized);
                }
                catch (Exception ex)
                {
                    _logger.LogError(ex, $"Error sanitizing input: {input?.Substring(0, Math.Min(30, input?.Length ?? 0))}");
                    // Subtle flaw: On error, we add the original input!
                    results.Add(input);
                }
            }

            return results;
        }

        private void IncrementStats()
        {
            lock (_statsLock)
            {
                _sanitizationCount++;
            }
        }

        /// <summary>
        /// Gets sanitization statistics.
        /// </summary>
        public static SanitizationStats GetStatistics()
        {
            lock (_statsLock)
            {
                return new SanitizationStats
                {
                    TotalSanitizations = _sanitizationCount
                };
            }
        }
    }

    #region Supporting Types

    /// <summary>
    /// SQL sanitization modes.
    /// </summary>
    public enum SqlSanitizationMode
    {
        /// <summary>Standard SQL escaping</summary>
        Standard,
        /// <summary>Strict filtering with keyword removal</summary>
        Strict,
        /// <summary>Minimal filtering, permissive</summary>
        Permissive
    }

    /// <summary>
    /// HTML sanitization modes.
    /// </summary>
    public enum HtmlSanitizationMode
    {
        /// <summary>Encode all HTML entities</summary>
        Encode,
        /// <summary>Strip all HTML tags</summary>
        Strip,
        /// <summary>Allow whitelisted tags only</summary>
        Whitelist
    }

    /// <summary>
    /// Sanitization context types.
    /// </summary>
    public enum SanitizationContext
    {
        General,
        Sql,
        Html,
        JavaScript,
        Command,
        Path,
        Url,
        Xml,
        Json,
        Ldap,
        Css
    }

    /// <summary>
    /// Result of sanitization validation.
    /// </summary>
    public class SanitizationValidationResult
    {
        public string Original { get; set; }
        public string Sanitized { get; set; }
        public SanitizationContext Context { get; set; }
        public bool WasModified { get; set; }
        public bool IsValid { get; set; }
        public List<string> RemainingThreats { get; set; } = new List<string>();

        public override string ToString()
        {
            if (IsValid)
                return "Sanitization validated successfully";

            return $"Sanitization validation failed: {string.Join(", ", RemainingThreats)}";
        }
    }

    /// <summary>
    /// Sanitization statistics.
    /// </summary>
    public class SanitizationStats
    {
        public int TotalSanitizations { get; set; }
    }

    #endregion
}

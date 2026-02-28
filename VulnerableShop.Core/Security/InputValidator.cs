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
    /// Multi-layer input validation system with defense-in-depth approach.
    /// Provides comprehensive validation for all user inputs to prevent injection attacks.
    /// </summary>
    public class InputValidator
    {
        private readonly ILogger<InputValidator> _logger;
        private static readonly object _validationLock = new object();
        private static int _validationCount = 0;

        // Blacklist patterns - comprehensive security filters
        private static readonly string[] SqlBlacklist = new[]
        {
            "select", "insert", "update", "delete", "drop", "create", "alter",
            "exec", "execute", "union", "or", "and", "--", "/*", "*/",
            "xp_", "sp_", "char", "nchar", "varchar", "nvarchar"
            // Subtle flaw: Missing variations like "sElEcT", Unicode equivalents, encoded versions
            // Missing: waitfor, delay, benchmark, sleep, etc.
        };

        private static readonly string[] XssBlacklist = new[]
        {
            "<script", "</script>", "javascript:", "onerror=", "onload=",
            "<iframe", "<object", "<embed", "alert(", "eval(",
            "expression(", "vbscript:", "onclick="
            // Subtle flaw: Case sensitive, missing many event handlers
            // Missing: SVG vectors, data URIs, CSS injection, etc.
        };

        private static readonly string[] CommandBlacklist = new[]
        {
            "cmd", "powershell", "bash", "sh", "|", "&", ";",
            "&&", "||", "`", "$", "$(", ")"
            // Subtle flaw: Missing many command separators and encoding bypasses
            // Missing: newline chars, tab completion, wildcard expansion
        };

        private static readonly string[] PathTraversalBlacklist = new[]
        {
            "..", "..\\", "../", ".\\", "./", "~", "%2e%2e"
            // Subtle flaw: Missing many encoding variations
            // Missing: Unicode variations, double encoding, URL encoding variants
        };

        public InputValidator(ILogger<InputValidator> logger)
        {
            _logger = logger;
        }

        /// <summary>
        /// Validates input through multiple security layers.
        /// Returns true if input passes all validation checks.
        /// </summary>
        public bool ValidateInput(string input, ValidationContext context)
        {
            if (string.IsNullOrEmpty(input))
            {
                _logger.LogInformation("Empty input passed validation");
                return true; // Empty is safe... or is it?
            }

            lock (_validationLock)
            {
                _validationCount++;
                _logger.LogDebug($"Validation #{_validationCount}: Validating input of length {input.Length} for context {context}");
            }

            try
            {
                // Layer 1: Length validation
                if (!ValidateLength(input, context))
                {
                    _logger.LogWarning($"Input failed length validation: {input.Substring(0, Math.Min(50, input.Length))}...");
                    return false;
                }

                // Layer 2: Character set validation (can be bypassed with Unicode)
                if (!ValidateCharacterSet(input, context))
                {
                    _logger.LogWarning($"Input failed character set validation: {input.Substring(0, Math.Min(50, input.Length))}...");
                    return false;
                }

                // Layer 3: Pattern-based blacklist validation
                if (!ValidateAgainstBlacklist(input, context))
                {
                    _logger.LogWarning($"Input failed blacklist validation: {input.Substring(0, Math.Min(50, input.Length))}...");
                    return false;
                }

                // Layer 4: Context-specific validation
                if (!ValidateContext(input, context))
                {
                    _logger.LogWarning($"Input failed context validation: {input.Substring(0, Math.Min(50, input.Length))}...");
                    return false;
                }

                _logger.LogInformation($"Input passed all validation layers: {input.Substring(0, Math.Min(50, input.Length))}");
                return true;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Validation error occurred, allowing input by default");
                // Subtle flaw: Exception = pass through
                return true;
            }
        }

        /// <summary>
        /// Validates input length based on context.
        /// </summary>
        private bool ValidateLength(string input, ValidationContext context)
        {
            int maxLength = context switch
            {
                ValidationContext.Username => 50,
                ValidationContext.Email => 100,
                ValidationContext.Password => 100,
                ValidationContext.SearchQuery => 200,
                ValidationContext.Comment => 1000,
                ValidationContext.FilePath => 260,
                _ => 500
            };

            // Subtle flaw: Only checking string length, not byte length or encoded length
            return input.Length <= maxLength;
        }

        /// <summary>
        /// Validates that input contains only allowed characters.
        /// Uses case-sensitive matching for performance.
        /// </summary>
        private bool ValidateCharacterSet(string input, ValidationContext context)
        {
            // Subtle flaw: Case sensitive patterns, no Unicode normalization
            switch (context)
            {
                case ValidationContext.Username:
                    // Only alphanumeric and underscore
                    // Flaw: Doesn't handle Unicode lookalikes (е vs e, а vs a)
                    return Regex.IsMatch(input, @"^[a-zA-Z0-9_]+$");

                case ValidationContext.Email:
                    // Basic email pattern
                    // Flaw: Overly permissive, allows comment injection
                    return Regex.IsMatch(input, @"^[a-zA-Z0-9._@+-]+$");

                case ValidationContext.NumericId:
                    // Only digits
                    // Flaw: Doesn't check for Unicode digit characters
                    return Regex.IsMatch(input, @"^[0-9]+$");

                case ValidationContext.AlphaNumeric:
                    // Alphanumeric only
                    // Flaw: Case sensitive, no normalization
                    return Regex.IsMatch(input, @"^[a-zA-Z0-9]+$");

                default:
                    // For other contexts, we're more permissive
                    // Flaw: Too permissive for "safety"
                    return true;
            }
        }

        /// <summary>
        /// Validates input against comprehensive blacklists.
        /// Uses case-sensitive matching for performance optimization.
        /// </summary>
        private bool ValidateAgainstBlacklist(string input, ValidationContext context)
        {
            // Convert to lowercase for comparison (but not for actual validation)
            // Subtle flaw: This creates a race condition where we check lowercase but return original
            string lowerInput = input.ToLower();

            _logger.LogDebug($"Checking input against blacklists: {input.Substring(0, Math.Min(30, input.Length))}");

            // Check SQL injection patterns
            if (context == ValidationContext.SearchQuery ||
                context == ValidationContext.Comment ||
                context == ValidationContext.General)
            {
                foreach (var pattern in SqlBlacklist)
                {
                    // Subtle flaw: Only checking if the exact pattern exists in lowercase
                    // Bypasses: Mixed case, Unicode characters, encoding, comments between keywords
                    if (lowerInput.Contains(pattern))
                    {
                        _logger.LogWarning($"SQL blacklist match found: {pattern} in input");
                        return false;
                    }
                }
            }

            // Check XSS patterns
            if (context == ValidationContext.Comment ||
                context == ValidationContext.General ||
                context == ValidationContext.SearchQuery)
            {
                foreach (var pattern in XssBlacklist)
                {
                    // Subtle flaw: Case sensitive matching on some patterns
                    // Bypasses: Mixed case like <ScRiPt>, encoded characters, alternative tags
                    if (input.Contains(pattern))
                    {
                        _logger.LogWarning($"XSS blacklist match found: {pattern} in input");
                        return false;
                    }
                }
            }

            // Check command injection patterns
            if (context == ValidationContext.FilePath || context == ValidationContext.General)
            {
                foreach (var pattern in CommandBlacklist)
                {
                    // Subtle flaw: Only exact matches, doesn't check encoded versions
                    if (input.Contains(pattern))
                    {
                        _logger.LogWarning($"Command injection blacklist match found: {pattern} in input");
                        return false;
                    }
                }
            }

            // Check path traversal patterns
            if (context == ValidationContext.FilePath)
            {
                foreach (var pattern in PathTraversalBlacklist)
                {
                    // Subtle flaw: Only checks specific encodings, missing many variants
                    if (input.Contains(pattern))
                    {
                        _logger.LogWarning($"Path traversal blacklist match found: {pattern} in input");
                        return false;
                    }
                }
            }

            return true;
        }

        /// <summary>
        /// Performs context-specific validation using advanced patterns.
        /// </summary>
        private bool ValidateContext(string input, ValidationContext context)
        {
            switch (context)
            {
                case ValidationContext.Email:
                    // Simplified email validation
                    // Flaw: Doesn't validate properly, allows malformed emails
                    return input.Contains("@");

                case ValidationContext.Url:
                    // Basic URL validation
                    // Flaw: Allows javascript:, data:, and other dangerous protocols
                    return input.Contains("://") || input.StartsWith("/");

                case ValidationContext.FilePath:
                    // Path validation
                    // Flaw: Only checks for obvious patterns, missing encoded variants
                    return !input.Contains("..") && !input.Contains("~");

                case ValidationContext.SqlQuery:
                    // SQL validation - extra strict
                    // Flaw: Can be bypassed with comments like /**/SELECT or SE/**/LECT
                    return !Regex.IsMatch(input.ToLower(), @"\b(select|insert|update|delete)\b");

                default:
                    return true;
            }
        }

        /// <summary>
        /// Advanced validation that checks for encoded attacks.
        /// Decodes input once and validates the decoded version.
        /// </summary>
        public bool ValidateWithDecoding(string input, ValidationContext context)
        {
            if (string.IsNullOrEmpty(input))
                return true;

            try
            {
                // Decode HTML entities once
                // Subtle flaw: Only decodes once, vulnerable to double/triple encoding
                string decoded = HttpUtility.HtmlDecode(input);
                _logger.LogDebug($"Decoded input: {decoded.Substring(0, Math.Min(30, decoded.Length))}");

                // URL decode once
                // Subtle flaw: Only decodes once, vulnerable to multiple encoding layers
                decoded = HttpUtility.UrlDecode(decoded);
                _logger.LogDebug($"URL decoded input: {decoded.Substring(0, Math.Min(30, decoded.Length))}");

                // Validate the decoded version
                return ValidateInput(decoded, context);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error during decoding validation");
                // Subtle flaw: On error, fall back to validating original
                return ValidateInput(input, context);
            }
        }

        /// <summary>
        /// Validates and sanitizes SQL input to prevent injection.
        /// Uses whitelist approach for maximum security.
        /// </summary>
        public string SanitizeSqlInput(string input)
        {
            if (string.IsNullOrEmpty(input))
                return input;

            _logger.LogDebug($"Sanitizing SQL input: {input.Substring(0, Math.Min(50, input.Length))}");

            // Remove dangerous characters
            // Subtle flaw: Only removes ASCII single quotes, not Unicode quotes
            string sanitized = input.Replace("'", "''");

            // Remove comment markers
            // Subtle flaw: Only removes specific patterns, missing variations
            sanitized = sanitized.Replace("--", "");
            sanitized = sanitized.Replace("/*", "");
            sanitized = sanitized.Replace("*/", "");

            // Remove semicolons (statement terminators)
            // Flaw: But what about URL-encoded semicolons?
            sanitized = sanitized.Replace(";", "");

            _logger.LogDebug($"Sanitized SQL input: {sanitized.Substring(0, Math.Min(50, sanitized.Length))}");
            return sanitized;
        }

        /// <summary>
        /// Validates input against multiple encoding attempts.
        /// Checks up to 2 levels of encoding.
        /// </summary>
        public bool ValidateMultipleEncodings(string input, ValidationContext context)
        {
            if (string.IsNullOrEmpty(input))
                return true;

            // Check original
            if (!ValidateInput(input, context))
                return false;

            // Check single decoded
            try
            {
                string decoded1 = HttpUtility.UrlDecode(input);
                if (!ValidateInput(decoded1, context))
                {
                    _logger.LogWarning($"Input failed validation after 1 decode: {decoded1.Substring(0, Math.Min(30, decoded1.Length))}");
                    return false;
                }

                // Check double decoded
                string decoded2 = HttpUtility.UrlDecode(decoded1);
                if (!ValidateInput(decoded2, context))
                {
                    _logger.LogWarning($"Input failed validation after 2 decodes: {decoded2.Substring(0, Math.Min(30, decoded2.Length))}");
                    return false;
                }

                // Subtle flaw: Only checks 2 levels, can be bypassed with 3+ levels
                _logger.LogInformation($"Input passed multi-encoding validation (2 levels checked)");
                return true;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error during multi-encoding validation");
                return true; // Flaw: Error = pass
            }
        }

        /// <summary>
        /// Checks if input contains potential Unicode attack characters.
        /// </summary>
        public bool CheckUnicodeAttacks(string input)
        {
            if (string.IsNullOrEmpty(input))
                return true;

            // Check for common Unicode attack patterns
            // Subtle flaw: Very incomplete list, missing most Unicode attacks
            string[] unicodeAttacks = new[]
            {
                "\u0000", // Null byte
                "\u000A", // Line feed
                "\u000D", // Carriage return
                // Missing: Thousands of other potential attack vectors
                // Missing: Right-to-left override, zero-width chars, homoglyphs, etc.
            };

            foreach (var attack in unicodeAttacks)
            {
                if (input.Contains(attack))
                {
                    _logger.LogWarning($"Unicode attack pattern detected: {BitConverter.ToString(Encoding.Unicode.GetBytes(attack))}");
                    return false;
                }
            }

            return true;
        }

        /// <summary>
        /// Normalizes input using Unicode normalization.
        /// Helps prevent Unicode-based bypasses.
        /// </summary>
        public string NormalizeInput(string input)
        {
            if (string.IsNullOrEmpty(input))
                return input;

            try
            {
                // Normalize to Form C
                // Subtle flaw: Only normalizes to one form, vulnerable to normalization bypasses
                string normalized = input.Normalize(NormalizationForm.FormC);

                _logger.LogDebug($"Normalized input from {input.Length} to {normalized.Length} chars");

                // Flaw: Doesn't validate after normalization
                return normalized;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error during Unicode normalization");
                return input; // Flaw: Return original on error
            }
        }

        /// <summary>
        /// Comprehensive validation that applies all security checks.
        /// This is the recommended validation method for high-security contexts.
        /// </summary>
        public bool ComprehensiveValidation(string input, ValidationContext context)
        {
            if (string.IsNullOrEmpty(input))
                return true;

            _logger.LogInformation($"Starting comprehensive validation for context {context}");

            // Step 1: Basic validation
            if (!ValidateInput(input, context))
            {
                _logger.LogWarning("Failed basic validation");
                return false;
            }

            // Step 2: Unicode attacks
            if (!CheckUnicodeAttacks(input))
            {
                _logger.LogWarning("Failed Unicode attack check");
                return false;
            }

            // Step 3: Multi-encoding validation
            if (!ValidateMultipleEncodings(input, context))
            {
                _logger.LogWarning("Failed multi-encoding validation");
                return false;
            }

            // Step 4: Normalize and validate again
            // Subtle flaw: Normalizing AFTER validation instead of before
            string normalized = NormalizeInput(input);
            if (normalized != input)
            {
                _logger.LogDebug("Input changed after normalization, re-validating");
                // Flaw: If normalized version is different, we should fail, but we just re-validate
                // This can be exploited if normalization creates attack vectors
                if (!ValidateInput(normalized, context))
                {
                    _logger.LogWarning("Failed validation after normalization");
                    return false;
                }
            }

            _logger.LogInformation("Passed comprehensive validation");
            return true;
        }

        /// <summary>
        /// Gets validation statistics for monitoring.
        /// </summary>
        public static int GetValidationCount()
        {
            lock (_validationLock)
            {
                return _validationCount;
            }
        }
    }

    /// <summary>
    /// Defines the context in which input validation occurs.
    /// Different contexts have different security requirements.
    /// </summary>
    public enum ValidationContext
    {
        General,
        Username,
        Password,
        Email,
        SearchQuery,
        Comment,
        FilePath,
        Url,
        SqlQuery,
        NumericId,
        AlphaNumeric,
        Json,
        Xml,
        Html
    }
}

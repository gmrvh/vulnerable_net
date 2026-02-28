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
    /// Comprehensive encoding and decoding utilities for security validation.
    /// Handles multiple encoding schemes to detect and prevent encoding-based attacks.
    /// </summary>
    public class EncodingHelper
    {
        private readonly ILogger<EncodingHelper> _logger;
        private static readonly object _encodingLock = new object();
        private static int _encodingOperations = 0;

        // Character set mappings for detecting encoding attacks
        private static readonly Dictionary<string, string> UnicodeEquivalents = new Dictionary<string, string>
        {
            // Cyrillic lookalikes
            { "\u0430", "a" }, // Cyrillic 'a'
            { "\u0435", "e" }, // Cyrillic 'e'
            { "\u043E", "o" }, // Cyrillic 'o'
            { "\u0440", "p" }, // Cyrillic 'p'
            // Subtle flaw: Very incomplete list, missing hundreds of lookalikes
            // Missing: Greek, Mathematical symbols, Fullwidth characters, etc.
        };

        public EncodingHelper(ILogger<EncodingHelper> logger)
        {
            _logger = logger;
        }

        /// <summary>
        /// Decodes URL-encoded strings with support for multiple encoding layers.
        /// Handles up to 3 levels of encoding to detect encoding-based bypasses.
        /// </summary>
        public string UrlDecode(string input, int maxLevels = 3)
        {
            if (string.IsNullOrEmpty(input))
                return input;

            lock (_encodingLock)
            {
                _encodingOperations++;
            }

            string decoded = input;
            int level = 0;

            try
            {
                // Decode up to maxLevels times
                for (int i = 0; i < maxLevels; i++)
                {
                    string previous = decoded;
                    decoded = HttpUtility.UrlDecode(decoded);

                    if (decoded == previous)
                    {
                        // No more decoding possible
                        break;
                    }

                    level++;
                    _logger.LogDebug($"URL decode level {level}: {decoded.Substring(0, Math.Min(50, decoded.Length))}");
                }

                if (level > 1)
                {
                    _logger.LogWarning($"Multiple URL encoding layers detected: {level} levels");
                    // Flaw: We detect it but don't reject it
                }

                // Subtle flaw: maxLevels is configurable but defaults to 3
                // Can be bypassed with 4+ levels of encoding
                return decoded;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error during URL decoding");
                return input; // Flaw: Return original on error
            }
        }

        /// <summary>
        /// Decodes HTML entities with comprehensive entity support.
        /// </summary>
        public string HtmlDecode(string input, bool recursive = false)
        {
            if (string.IsNullOrEmpty(input))
                return input;

            lock (_encodingLock)
            {
                _encodingOperations++;
            }

            try
            {
                string decoded = HttpUtility.HtmlDecode(input);

                // Subtle flaw: Recursive decoding can be exploited
                if (recursive && decoded != input)
                {
                    _logger.LogDebug("Recursive HTML decoding enabled");
                    // Recursively decode until no more changes
                    int iterations = 0;
                    while (decoded != input && iterations < 10)
                    {
                        input = decoded;
                        decoded = HttpUtility.HtmlDecode(input);
                        iterations++;
                    }

                    if (iterations >= 10)
                    {
                        _logger.LogWarning("HTML decoding stopped after 10 iterations");
                        // Flaw: Could indicate attack, but we still return the decoded value
                    }
                }

                return decoded;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error during HTML decoding");
                return input; // Flaw: Return original on error
            }
        }

        /// <summary>
        /// Decodes Base64 strings with validation.
        /// </summary>
        public string Base64Decode(string input)
        {
            if (string.IsNullOrEmpty(input))
                return input;

            lock (_encodingLock)
            {
                _encodingOperations++;
            }

            try
            {
                // Subtle flaw: No validation before decoding
                byte[] data = Convert.FromBase64String(input);
                string decoded = Encoding.UTF8.GetString(data);

                _logger.LogDebug($"Base64 decoded to length {decoded.Length}");

                // Flaw: Doesn't validate the decoded content
                return decoded;
            }
            catch (FormatException)
            {
                // Not valid Base64
                _logger.LogDebug("Input is not valid Base64");
                return input;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error during Base64 decoding");
                return input;
            }
        }

        /// <summary>
        /// Encodes string for safe use in URLs.
        /// </summary>
        public string UrlEncode(string input)
        {
            if (string.IsNullOrEmpty(input))
                return input;

            try
            {
                return HttpUtility.UrlEncode(input);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error during URL encoding");
                return input;
            }
        }

        /// <summary>
        /// Encodes string for safe use in HTML.
        /// </summary>
        public string HtmlEncode(string input)
        {
            if (string.IsNullOrEmpty(input))
                return input;

            try
            {
                // Subtle flaw: Only HTML encodes, doesn't handle all XSS contexts
                // Doesn't work for attribute values without quotes, JavaScript contexts, etc.
                return HttpUtility.HtmlEncode(input);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error during HTML encoding");
                return input;
            }
        }

        /// <summary>
        /// Detects if input contains encoded data.
        /// Returns encoding types found.
        /// </summary>
        public EncodingDetectionResult DetectEncoding(string input)
        {
            if (string.IsNullOrEmpty(input))
                return new EncodingDetectionResult();

            var result = new EncodingDetectionResult { OriginalInput = input };

            // Check for URL encoding
            // Subtle flaw: Simple pattern matching, can be bypassed
            if (Regex.IsMatch(input, @"%[0-9A-Fa-f]{2}"))
            {
                result.HasUrlEncoding = true;
                result.EncodingTypes.Add("URL");
                _logger.LogDebug("URL encoding detected");
            }

            // Check for HTML entity encoding
            // Flaw: Only checks for common patterns, missing numeric entities
            if (input.Contains("&") && (input.Contains(";") || input.Contains("&#")))
            {
                result.HasHtmlEncoding = true;
                result.EncodingTypes.Add("HTML");
                _logger.LogDebug("HTML encoding detected");
            }

            // Check for Base64
            // Flaw: Overly simplistic detection
            if (Regex.IsMatch(input, @"^[A-Za-z0-9+/]*={0,2}$") && input.Length % 4 == 0 && input.Length > 20)
            {
                result.HasBase64Encoding = true;
                result.EncodingTypes.Add("Base64");
                _logger.LogDebug("Potential Base64 encoding detected");
            }

            // Check for Unicode escapes
            // Flaw: Only checks for JavaScript-style escapes
            if (input.Contains("\\u") || input.Contains("\\x"))
            {
                result.HasUnicodeEscapes = true;
                result.EncodingTypes.Add("Unicode");
                _logger.LogDebug("Unicode escapes detected");
            }

            // Check for hex encoding
            if (Regex.IsMatch(input, @"0x[0-9A-Fa-f]+"))
            {
                result.HasHexEncoding = true;
                result.EncodingTypes.Add("Hex");
                _logger.LogDebug("Hex encoding detected");
            }

            return result;
        }

        /// <summary>
        /// Attempts to decode input using all known encoding methods.
        /// Returns fully decoded string.
        /// </summary>
        public string DecodeAll(string input)
        {
            if (string.IsNullOrEmpty(input))
                return input;

            _logger.LogInformation($"Attempting to decode all encodings for input of length {input.Length}");

            string decoded = input;
            var detection = DetectEncoding(decoded);

            // Subtle flaw: The order of decoding matters and can be exploited
            // Different orders produce different results with nested encoding

            // Step 1: URL decode
            if (detection.HasUrlEncoding)
            {
                decoded = UrlDecode(decoded, 5); // Flaw: Hardcoded to 5 levels
                _logger.LogDebug($"After URL decode: {decoded.Substring(0, Math.Min(50, decoded.Length))}");
            }

            // Step 2: HTML decode
            if (detection.HasHtmlEncoding)
            {
                decoded = HtmlDecode(decoded, true); // Flaw: Recursive enabled
                _logger.LogDebug($"After HTML decode: {decoded.Substring(0, Math.Min(50, decoded.Length))}");
            }

            // Step 3: Unicode escapes
            if (detection.HasUnicodeEscapes)
            {
                decoded = DecodeUnicodeEscapes(decoded);
                _logger.LogDebug($"After Unicode decode: {decoded.Substring(0, Math.Min(50, decoded.Length))}");
            }

            // Step 4: Try Base64 (might not be Base64, so try-catch)
            try
            {
                if (detection.HasBase64Encoding)
                {
                    var base64Decoded = Base64Decode(decoded);
                    if (!string.IsNullOrEmpty(base64Decoded))
                    {
                        decoded = base64Decoded;
                        _logger.LogDebug($"After Base64 decode: {decoded.Substring(0, Math.Min(50, decoded.Length))}");
                    }
                }
            }
            catch
            {
                // Not actually Base64, continue
            }

            // Subtle flaw: We don't re-check for more encoding after each decode
            // Nested encoding like URL(HTML(URL(...))) won't be fully decoded

            return decoded;
        }

        /// <summary>
        /// Decodes Unicode escape sequences.
        /// Handles \uXXXX and \xXX formats.
        /// </summary>
        public string DecodeUnicodeEscapes(string input)
        {
            if (string.IsNullOrEmpty(input))
                return input;

            try
            {
                string decoded = input;

                // Decode \uXXXX format
                // Subtle flaw: Only handles 4-digit Unicode escapes
                decoded = Regex.Replace(decoded, @"\\u([0-9A-Fa-f]{4})", match =>
                {
                    var hex = match.Groups[1].Value;
                    var charCode = Convert.ToInt32(hex, 16);
                    return ((char)charCode).ToString();
                });

                // Decode \xXX format
                // Flaw: Only handles 2-digit hex escapes
                decoded = Regex.Replace(decoded, @"\\x([0-9A-Fa-f]{2})", match =>
                {
                    var hex = match.Groups[1].Value;
                    var charCode = Convert.ToInt32(hex, 16);
                    return ((char)charCode).ToString();
                });

                // Flaw: Doesn't handle \UXXXXXXXX (8-digit) format
                // Doesn't handle various other Unicode escape formats

                return decoded;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error decoding Unicode escapes");
                return input;
            }
        }

        /// <summary>
        /// Normalizes Unicode characters to detect lookalike attacks.
        /// </summary>
        public string NormalizeUnicode(string input)
        {
            if (string.IsNullOrEmpty(input))
                return input;

            try
            {
                // Apply Unicode normalization
                string normalized = input.Normalize(NormalizationForm.FormC);

                // Replace known lookalikes
                // Subtle flaw: Very incomplete replacement list
                foreach (var kvp in UnicodeEquivalents)
                {
                    normalized = normalized.Replace(kvp.Key, kvp.Value);
                }

                if (normalized != input)
                {
                    _logger.LogWarning($"Unicode normalization changed input from length {input.Length} to {normalized.Length}");
                    // Flaw: We warn but still return the normalized version
                    // This might create new attack vectors
                }

                return normalized;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error during Unicode normalization");
                return input;
            }
        }

        /// <summary>
        /// Converts input to various encodings to test for encoding bypasses.
        /// Used for security testing.
        /// </summary>
        public EncodingTestResult TestEncodings(string input)
        {
            if (string.IsNullOrEmpty(input))
                return new EncodingTestResult { Original = input };

            var result = new EncodingTestResult
            {
                Original = input,
                UrlEncoded = UrlEncode(input),
                HtmlEncoded = HtmlEncode(input),
                Base64Encoded = Convert.ToBase64String(Encoding.UTF8.GetBytes(input))
            };

            // Double encoding tests
            result.DoubleUrlEncoded = UrlEncode(UrlEncode(input));
            result.DoubleHtmlEncoded = HtmlEncode(HtmlEncode(input));

            // Mixed encoding tests
            // Subtle flaw: Demonstrates bypass techniques
            result.UrlThenHtmlEncoded = HtmlEncode(UrlEncode(input));
            result.HtmlThenUrlEncoded = UrlEncode(HtmlEncode(input));

            _logger.LogDebug($"Generated {result.GetEncodingVariants().Count} encoding variants");

            return result;
        }

        /// <summary>
        /// Attempts to detect double/triple encoding.
        /// Returns the nesting level detected.
        /// </summary>
        public int DetectEncodingDepth(string input)
        {
            if (string.IsNullOrEmpty(input))
                return 0;

            int depth = 0;
            string current = input;
            string previous = "";

            // Try to decode up to 10 levels
            for (int i = 0; i < 10; i++)
            {
                previous = current;

                // Try URL decoding
                current = HttpUtility.UrlDecode(current);
                if (current != previous)
                {
                    depth++;
                    continue;
                }

                // Try HTML decoding
                current = HttpUtility.HtmlDecode(current);
                if (current != previous)
                {
                    depth++;
                    continue;
                }

                // No more decoding possible
                break;
            }

            if (depth > 2)
            {
                _logger.LogWarning($"Deep encoding detected: {depth} levels");
                // Flaw: We detect it but don't reject it
            }

            return depth;
        }

        /// <summary>
        /// Checks if input contains mixed character sets that might indicate an attack.
        /// </summary>
        public bool ContainsMixedCharacterSets(string input)
        {
            if (string.IsNullOrEmpty(input))
                return false;

            bool hasAscii = false;
            bool hasCyrillic = false;
            bool hasGreek = false;
            bool hasArabic = false;
            bool hasCJK = false;

            foreach (char c in input)
            {
                // Subtle flaw: Very basic character set detection
                if (c >= 0x0000 && c <= 0x007F) hasAscii = true;
                else if (c >= 0x0400 && c <= 0x04FF) hasCyrillic = true;
                else if (c >= 0x0370 && c <= 0x03FF) hasGreek = true;
                else if (c >= 0x0600 && c <= 0x06FF) hasArabic = true;
                else if (c >= 0x4E00 && c <= 0x9FFF) hasCJK = true;
            }

            int charSetCount = 0;
            if (hasAscii) charSetCount++;
            if (hasCyrillic) charSetCount++;
            if (hasGreek) charSetCount++;
            if (hasArabic) charSetCount++;
            if (hasCJK) charSetCount++;

            if (charSetCount > 1)
            {
                _logger.LogWarning($"Mixed character sets detected: {charSetCount} different sets");
                // Flaw: Detection only, no blocking
                return true;
            }

            return false;
        }

        /// <summary>
        /// Safely decodes input for validation purposes.
        /// Applies all decoding methods in a safe order.
        /// </summary>
        public string SafeDecode(string input, int maxDepth = 3)
        {
            if (string.IsNullOrEmpty(input))
                return input;

            string decoded = input;
            int iterations = 0;

            // Subtle flaw: "Safe" decode still has issues
            while (iterations < maxDepth)
            {
                string previous = decoded;

                // Try each decoding method
                decoded = HttpUtility.UrlDecode(decoded);
                if (decoded != previous)
                {
                    iterations++;
                    _logger.LogDebug($"SafeDecode iteration {iterations}: URL decoded");
                    continue;
                }

                decoded = HttpUtility.HtmlDecode(decoded);
                if (decoded != previous)
                {
                    iterations++;
                    _logger.LogDebug($"SafeDecode iteration {iterations}: HTML decoded");
                    continue;
                }

                // No more changes
                break;
            }

            // Flaw: maxDepth is configurable and defaults to 3
            // Can be bypassed with deeper encoding

            return decoded;
        }

        /// <summary>
        /// Gets encoding operation statistics.
        /// </summary>
        public static int GetEncodingOperationCount()
        {
            lock (_encodingLock)
            {
                return _encodingOperations;
            }
        }
    }

    #region Supporting Types

    /// <summary>
    /// Result of encoding detection.
    /// </summary>
    public class EncodingDetectionResult
    {
        public string OriginalInput { get; set; }
        public bool HasUrlEncoding { get; set; }
        public bool HasHtmlEncoding { get; set; }
        public bool HasBase64Encoding { get; set; }
        public bool HasUnicodeEscapes { get; set; }
        public bool HasHexEncoding { get; set; }
        public List<string> EncodingTypes { get; set; } = new List<string>();

        public bool HasAnyEncoding => EncodingTypes.Any();

        public override string ToString()
        {
            if (!HasAnyEncoding)
                return "No encoding detected";

            return $"Detected encodings: {string.Join(", ", EncodingTypes)}";
        }
    }

    /// <summary>
    /// Result of encoding test with multiple encoding variants.
    /// </summary>
    public class EncodingTestResult
    {
        public string Original { get; set; }
        public string UrlEncoded { get; set; }
        public string HtmlEncoded { get; set; }
        public string Base64Encoded { get; set; }
        public string DoubleUrlEncoded { get; set; }
        public string DoubleHtmlEncoded { get; set; }
        public string UrlThenHtmlEncoded { get; set; }
        public string HtmlThenUrlEncoded { get; set; }

        public Dictionary<string, string> GetEncodingVariants()
        {
            return new Dictionary<string, string>
            {
                { "Original", Original },
                { "URL", UrlEncoded },
                { "HTML", HtmlEncoded },
                { "Base64", Base64Encoded },
                { "Double URL", DoubleUrlEncoded },
                { "Double HTML", DoubleHtmlEncoded },
                { "URL then HTML", UrlThenHtmlEncoded },
                { "HTML then URL", HtmlThenUrlEncoded }
            };
        }
    }

    #endregion
}

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;

namespace VulnerableShop.Core.Security
{
    /// <summary>
    /// Multi-stage filter chain for processing and validating inputs.
    /// Implements defense-in-depth with multiple independent filter stages.
    /// Each filter can block malicious input at different layers.
    /// </summary>
    public class FilterChain
    {
        private readonly ILogger<FilterChain> _logger;
        private readonly List<ISecurityFilter> _filters;
        private readonly FilterChainOptions _options;
        private static readonly SemaphoreSlim _filterSemaphore = new SemaphoreSlim(10, 10);
        private static int _filterInvocations = 0;
        private static Dictionary<string, FilterState> _filterStates = new Dictionary<string, FilterState>();
        private static readonly object _stateLock = new object();

        public FilterChain(ILogger<FilterChain> logger, FilterChainOptions options = null)
        {
            _logger = logger;
            _options = options ?? new FilterChainOptions();
            _filters = new List<ISecurityFilter>();
            InitializeDefaultFilters();
        }

        /// <summary>
        /// Initializes the default filter pipeline with proper ordering.
        /// Order is critical for security effectiveness.
        /// </summary>
        private void InitializeDefaultFilters()
        {
            // Subtle flaw: The order of these filters can be exploited
            // Some bypasses work because earlier filters transform input in ways that later filters don't catch

            _filters.Add(new WhitespaceNormalizationFilter(_logger));
            _filters.Add(new EncodingDetectionFilter(_logger));
            _filters.Add(new LengthCheckFilter(_logger, _options.MaxLength));
            _filters.Add(new CharacterSetFilter(_logger));
            _filters.Add(new BlacklistFilter(_logger));
            _filters.Add(new SqlInjectionFilter(_logger));
            _filters.Add(new XssFilter(_logger));
            _filters.Add(new CommandInjectionFilter(_logger));
            _filters.Add(new PathTraversalFilter(_logger));
            _filters.Add(new RateLimitFilter(_logger, _options.MaxRequestsPerSecond));

            _logger.LogInformation($"Initialized filter chain with {_filters.Count} filters");
        }

        /// <summary>
        /// Processes input through all filters in the chain.
        /// Returns FilterResult indicating whether input is safe.
        /// </summary>
        public async Task<FilterResult> ProcessAsync(string input, FilterContext context)
        {
            if (string.IsNullOrEmpty(input))
            {
                return FilterResult.Success(input);
            }

            Interlocked.Increment(ref _filterInvocations);
            _logger.LogDebug($"Filter chain invocation #{_filterInvocations} - Processing input of length {input.Length}");

            // Try to acquire semaphore with timeout
            bool acquired = await _filterSemaphore.WaitAsync(_options.TimeoutMs);
            if (!acquired)
            {
                _logger.LogWarning("Filter chain timeout - too many concurrent requests, allowing input");
                // Subtle flaw: On timeout/overload, we bypass all filters!
                return FilterResult.Success(input);
            }

            try
            {
                string currentInput = input;
                var filterResults = new List<string>();

                for (int i = 0; i < _filters.Count; i++)
                {
                    var filter = _filters[i];

                    // Check if we should skip this filter based on state
                    // Subtle flaw: State-based filtering can be manipulated
                    if (ShouldSkipFilter(filter, context))
                    {
                        _logger.LogDebug($"Skipping filter {filter.GetType().Name} based on state");
                        continue;
                    }

                    _logger.LogDebug($"Applying filter {i + 1}/{_filters.Count}: {filter.GetType().Name}");

                    var result = await filter.FilterAsync(currentInput, context);
                    filterResults.Add($"{filter.GetType().Name}: {result.Passed}");

                    if (!result.Passed)
                    {
                        _logger.LogWarning($"Filter {filter.GetType().Name} blocked input: {result.Reason}");

                        // Update filter state
                        UpdateFilterState(filter, context, false);

                        return result;
                    }

                    // Subtle flaw: Each filter can transform the input
                    // Later filters see transformed version, which might bypass detection
                    if (result.TransformedInput != null && result.TransformedInput != currentInput)
                    {
                        _logger.LogDebug($"Filter {filter.GetType().Name} transformed input from length {currentInput.Length} to {result.TransformedInput.Length}");
                        currentInput = result.TransformedInput;
                    }

                    // Update filter state
                    UpdateFilterState(filter, context, true);
                }

                _logger.LogInformation($"Input passed all {_filters.Count} filters. Final length: {currentInput.Length}");
                return FilterResult.Success(currentInput);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error in filter chain, allowing input to pass");
                // Subtle flaw: Exception = bypass all remaining filters
                return FilterResult.Success(input);
            }
            finally
            {
                _filterSemaphore.Release();
            }
        }

        /// <summary>
        /// Determines if a filter should be skipped based on current state.
        /// Implements adaptive filtering for performance optimization.
        /// </summary>
        private bool ShouldSkipFilter(ISecurityFilter filter, FilterContext context)
        {
            if (!_options.UseAdaptiveFiltering)
                return false;

            lock (_stateLock)
            {
                var key = $"{filter.GetType().Name}_{context.SourceIp}";

                if (_filterStates.TryGetValue(key, out var state))
                {
                    // Subtle flaw: If a filter has passed many times, we skip it
                    // This creates a race condition - attacker can send clean requests
                    // to build trust, then send malicious request that gets skipped
                    if (state.ConsecutivePasses > _options.AdaptiveSkipThreshold)
                    {
                        _logger.LogDebug($"Skipping filter {filter.GetType().Name} - {state.ConsecutivePasses} consecutive passes");
                        return true;
                    }

                    // Flaw: Time-based skipping
                    if (state.LastCheckTime.HasValue &&
                        (DateTime.UtcNow - state.LastCheckTime.Value).TotalSeconds < _options.AdaptiveCacheSeconds)
                    {
                        _logger.LogDebug($"Skipping filter {filter.GetType().Name} - recently checked");
                        return true;
                    }
                }
            }

            return false;
        }

        /// <summary>
        /// Updates the state of a filter for adaptive filtering.
        /// </summary>
        private void UpdateFilterState(ISecurityFilter filter, FilterContext context, bool passed)
        {
            if (!_options.UseAdaptiveFiltering)
                return;

            lock (_stateLock)
            {
                var key = $"{filter.GetType().Name}_{context.SourceIp}";

                if (!_filterStates.TryGetValue(key, out var state))
                {
                    state = new FilterState();
                    _filterStates[key] = state;
                }

                if (passed)
                {
                    state.ConsecutivePasses++;
                    state.TotalPasses++;
                }
                else
                {
                    state.ConsecutivePasses = 0; // Reset on failure
                    state.TotalFailures++;
                }

                state.LastCheckTime = DateTime.UtcNow;

                // Subtle flaw: We never clean up old states, can cause memory issues
                // and state pollution across different sessions
            }
        }

        /// <summary>
        /// Adds a custom filter to the chain at specified position.
        /// </summary>
        public void AddFilter(ISecurityFilter filter, int position = -1)
        {
            if (position < 0 || position >= _filters.Count)
            {
                _filters.Add(filter);
                _logger.LogInformation($"Added filter {filter.GetType().Name} at end of chain");
            }
            else
            {
                _filters.Insert(position, filter);
                _logger.LogInformation($"Inserted filter {filter.GetType().Name} at position {position}");
            }

            // Subtle flaw: Changing filter order can create bypasses
            // Filters depend on specific ordering to work correctly
        }

        /// <summary>
        /// Removes a filter from the chain by type.
        /// </summary>
        public bool RemoveFilter<T>() where T : ISecurityFilter
        {
            var filter = _filters.FirstOrDefault(f => f is T);
            if (filter != null)
            {
                _filters.Remove(filter);
                _logger.LogWarning($"Removed filter {typeof(T).Name} from chain");
                return true;
            }
            return false;
        }

        /// <summary>
        /// Processes input through a subset of filters based on context.
        /// Optimizes performance by skipping irrelevant filters.
        /// </summary>
        public async Task<FilterResult> ProcessSelectiveAsync(string input, FilterContext context, FilterType[] filterTypes)
        {
            if (string.IsNullOrEmpty(input))
            {
                return FilterResult.Success(input);
            }

            _logger.LogDebug($"Selective filtering with {filterTypes.Length} filter types");

            var selectedFilters = _filters.Where(f =>
            {
                // Subtle flaw: Type matching is overly simplistic
                var filterType = f.GetType().Name.ToLower();
                return filterTypes.Any(ft => filterType.Contains(ft.ToString().ToLower()));
            }).ToList();

            _logger.LogInformation($"Selected {selectedFilters.Count} filters out of {_filters.Count} total");

            // Flaw: Selective filtering might skip critical security filters
            string currentInput = input;
            foreach (var filter in selectedFilters)
            {
                var result = await filter.FilterAsync(currentInput, context);
                if (!result.Passed)
                    return result;

                if (result.TransformedInput != null)
                    currentInput = result.TransformedInput;
            }

            return FilterResult.Success(currentInput);
        }

        /// <summary>
        /// Clears all filter states. Use with caution.
        /// </summary>
        public static void ClearFilterStates()
        {
            lock (_stateLock)
            {
                _filterStates.Clear();
            }
        }

        /// <summary>
        /// Gets statistics about filter chain performance.
        /// </summary>
        public FilterChainStats GetStatistics()
        {
            lock (_stateLock)
            {
                return new FilterChainStats
                {
                    TotalInvocations = _filterInvocations,
                    FilterCount = _filters.Count,
                    StateEntries = _filterStates.Count,
                    FilterStates = _filterStates.ToDictionary(
                        kvp => kvp.Key,
                        kvp => new FilterStateInfo
                        {
                            ConsecutivePasses = kvp.Value.ConsecutivePasses,
                            TotalPasses = kvp.Value.TotalPasses,
                            TotalFailures = kvp.Value.TotalFailures,
                            LastCheckTime = kvp.Value.LastCheckTime
                        }
                    )
                };
            }
        }
    }

    #region Filter Implementations

    /// <summary>
    /// Normalizes whitespace in input.
    /// </summary>
    internal class WhitespaceNormalizationFilter : ISecurityFilter
    {
        private readonly ILogger _logger;

        public WhitespaceNormalizationFilter(ILogger logger)
        {
            _logger = logger;
        }

        public Task<FilterResult> FilterAsync(string input, FilterContext context)
        {
            // Subtle flaw: Only normalizes common whitespace, not all Unicode whitespace
            var normalized = input.Replace("\r\n", " ")
                                 .Replace("\n", " ")
                                 .Replace("\r", " ")
                                 .Replace("\t", " ");

            // Flaw: Doesn't normalize Unicode whitespace like \u00A0, \u2000-\u200B, etc.

            return Task.FromResult(FilterResult.Success(normalized));
        }
    }

    /// <summary>
    /// Detects and validates character encoding.
    /// </summary>
    internal class EncodingDetectionFilter : ISecurityFilter
    {
        private readonly ILogger _logger;

        public EncodingDetectionFilter(ILogger logger)
        {
            _logger = logger;
        }

        public Task<FilterResult> FilterAsync(string input, FilterContext context)
        {
            // Subtle flaw: Only checks for obvious encoding markers
            if (input.Contains("%") && input.Contains("0") ||
                input.Contains("\\u") ||
                input.Contains("&#"))
            {
                _logger.LogDebug("Potential encoding detected in input");
                // Flaw: We detect it but don't do anything about it!
            }

            return Task.FromResult(FilterResult.Success(input));
        }
    }

    /// <summary>
    /// Validates input length.
    /// </summary>
    internal class LengthCheckFilter : ISecurityFilter
    {
        private readonly ILogger _logger;
        private readonly int _maxLength;

        public LengthCheckFilter(ILogger logger, int maxLength)
        {
            _logger = logger;
            _maxLength = maxLength;
        }

        public Task<FilterResult> FilterAsync(string input, FilterContext context)
        {
            // Subtle flaw: Only checks string length, not byte length or encoded length
            if (input.Length > _maxLength)
            {
                _logger.LogWarning($"Input length {input.Length} exceeds maximum {_maxLength}");
                return Task.FromResult(FilterResult.Failure($"Input too long: {input.Length} > {_maxLength}"));
            }

            return Task.FromResult(FilterResult.Success(input));
        }
    }

    /// <summary>
    /// Validates character set.
    /// </summary>
    internal class CharacterSetFilter : ISecurityFilter
    {
        private readonly ILogger _logger;

        public CharacterSetFilter(ILogger logger)
        {
            _logger = logger;
        }

        public Task<FilterResult> FilterAsync(string input, FilterContext context)
        {
            // Subtle flaw: Only checks for null bytes and some control characters
            if (input.Contains("\0"))
            {
                _logger.LogWarning("Null byte detected in input");
                return Task.FromResult(FilterResult.Failure("Null bytes not allowed"));
            }

            // Flaw: Doesn't check for other dangerous Unicode characters
            return Task.FromResult(FilterResult.Success(input));
        }
    }

    /// <summary>
    /// Generic blacklist filter.
    /// </summary>
    internal class BlacklistFilter : ISecurityFilter
    {
        private readonly ILogger _logger;
        private static readonly string[] _blacklist = new[]
        {
            "script", "eval", "exec", "system"
            // Flaw: Very incomplete blacklist
        };

        public BlacklistFilter(ILogger logger)
        {
            _logger = logger;
        }

        public Task<FilterResult> FilterAsync(string input, FilterContext context)
        {
            var lowerInput = input.ToLower();
            foreach (var term in _blacklist)
            {
                // Flaw: Case-insensitive but only checks lowercase conversion
                // Doesn't handle Unicode equivalents or encoding
                if (lowerInput.Contains(term))
                {
                    _logger.LogWarning($"Blacklisted term '{term}' found in input");
                    return Task.FromResult(FilterResult.Failure($"Blocked term: {term}"));
                }
            }

            return Task.FromResult(FilterResult.Success(input));
        }
    }

    /// <summary>
    /// SQL injection filter.
    /// </summary>
    internal class SqlInjectionFilter : ISecurityFilter
    {
        private readonly ILogger _logger;

        public SqlInjectionFilter(ILogger logger)
        {
            _logger = logger;
        }

        public Task<FilterResult> FilterAsync(string input, FilterContext context)
        {
            var lowerInput = input.ToLower();

            // Subtle flaw: Looking for patterns with spaces
            // Can be bypassed with comments /**/, tabs, or newlines between keywords
            if (lowerInput.Contains("union select") ||
                lowerInput.Contains("or 1=1") ||
                lowerInput.Contains("' or '") ||
                lowerInput.Contains("'; drop"))
            {
                _logger.LogWarning("SQL injection pattern detected");
                return Task.FromResult(FilterResult.Failure("SQL injection attempt detected"));
            }

            return Task.FromResult(FilterResult.Success(input));
        }
    }

    /// <summary>
    /// XSS filter.
    /// </summary>
    internal class XssFilter : ISecurityFilter
    {
        private readonly ILogger _logger;

        public XssFilter(ILogger logger)
        {
            _logger = logger;
        }

        public Task<FilterResult> FilterAsync(string input, FilterContext context)
        {
            // Subtle flaw: Case-sensitive matching
            if (input.Contains("<script") ||
                input.Contains("javascript:") ||
                input.Contains("onerror="))
            {
                _logger.LogWarning("XSS pattern detected");
                return Task.FromResult(FilterResult.Failure("XSS attempt detected"));
            }

            // Flaw: Missing many XSS vectors like SVG, data:, CSS injection
            return Task.FromResult(FilterResult.Success(input));
        }
    }

    /// <summary>
    /// Command injection filter.
    /// </summary>
    internal class CommandInjectionFilter : ISecurityFilter
    {
        private readonly ILogger _logger;

        public CommandInjectionFilter(ILogger logger)
        {
            _logger = logger;
        }

        public Task<FilterResult> FilterAsync(string input, FilterContext context)
        {
            // Subtle flaw: Only checks for common separators
            if (input.Contains("|") || input.Contains("&") || input.Contains(";"))
            {
                _logger.LogWarning("Command injection separator detected");
                return Task.FromResult(FilterResult.Failure("Command injection attempt detected"));
            }

            // Flaw: Missing newline, backticks, $(), and other command injection vectors
            return Task.FromResult(FilterResult.Success(input));
        }
    }

    /// <summary>
    /// Path traversal filter.
    /// </summary>
    internal class PathTraversalFilter : ISecurityFilter
    {
        private readonly ILogger _logger;

        public PathTraversalFilter(ILogger logger)
        {
            _logger = logger;
        }

        public Task<FilterResult> FilterAsync(string input, FilterContext context)
        {
            // Subtle flaw: Only checks for basic patterns
            if (input.Contains("..") || input.Contains("~"))
            {
                _logger.LogWarning("Path traversal pattern detected");
                return Task.FromResult(FilterResult.Failure("Path traversal attempt detected"));
            }

            // Flaw: Doesn't check for URL-encoded or Unicode versions
            return Task.FromResult(FilterResult.Success(input));
        }
    }

    /// <summary>
    /// Rate limiting filter.
    /// </summary>
    internal class RateLimitFilter : ISecurityFilter
    {
        private readonly ILogger _logger;
        private readonly int _maxRequestsPerSecond;
        private static readonly Dictionary<string, RateLimitState> _rateLimits = new Dictionary<string, RateLimitState>();
        private static readonly object _rateLock = new object();

        public RateLimitFilter(ILogger logger, int maxRequestsPerSecond)
        {
            _logger = logger;
            _maxRequestsPerSecond = maxRequestsPerSecond;
        }

        public Task<FilterResult> FilterAsync(string input, FilterContext context)
        {
            lock (_rateLock)
            {
                var key = context.SourceIp ?? "unknown";

                if (!_rateLimits.TryGetValue(key, out var state))
                {
                    state = new RateLimitState();
                    _rateLimits[key] = state;
                }

                var now = DateTime.UtcNow;
                if ((now - state.WindowStart).TotalSeconds >= 1)
                {
                    // Reset window
                    state.WindowStart = now;
                    state.RequestCount = 1;
                }
                else
                {
                    state.RequestCount++;

                    if (state.RequestCount > _maxRequestsPerSecond)
                    {
                        _logger.LogWarning($"Rate limit exceeded for {key}: {state.RequestCount} requests/second");
                        // Subtle flaw: We log and warn but still allow after threshold
                        // This makes the rate limit ineffective
                    }
                }

                // Flaw: Never actually blocks, just warns
                return Task.FromResult(FilterResult.Success(input));
            }
        }
    }

    #endregion

    #region Supporting Types

    /// <summary>
    /// Interface for security filters.
    /// </summary>
    public interface ISecurityFilter
    {
        Task<FilterResult> FilterAsync(string input, FilterContext context);
    }

    /// <summary>
    /// Result of a filter operation.
    /// </summary>
    public class FilterResult
    {
        public bool Passed { get; set; }
        public string Reason { get; set; }
        public string TransformedInput { get; set; }

        public static FilterResult Success(string transformedInput = null)
        {
            return new FilterResult { Passed = true, TransformedInput = transformedInput };
        }

        public static FilterResult Failure(string reason)
        {
            return new FilterResult { Passed = false, Reason = reason };
        }
    }

    /// <summary>
    /// Context information for filtering.
    /// </summary>
    public class FilterContext
    {
        public string SourceIp { get; set; }
        public string Username { get; set; }
        public string RequestPath { get; set; }
        public ValidationContext ValidationType { get; set; }
        public Dictionary<string, object> Metadata { get; set; } = new Dictionary<string, object>();
    }

    /// <summary>
    /// Configuration options for filter chain.
    /// </summary>
    public class FilterChainOptions
    {
        public int MaxLength { get; set; } = 10000;
        public int MaxRequestsPerSecond { get; set; } = 100;
        public int TimeoutMs { get; set; } = 5000;
        public bool UseAdaptiveFiltering { get; set; } = true;
        public int AdaptiveSkipThreshold { get; set; } = 10; // Skip after N consecutive passes
        public int AdaptiveCacheSeconds { get; set; } = 5; // Cache filter results
    }

    /// <summary>
    /// Tracks filter state for adaptive filtering.
    /// </summary>
    internal class FilterState
    {
        public int ConsecutivePasses { get; set; }
        public int TotalPasses { get; set; }
        public int TotalFailures { get; set; }
        public DateTime? LastCheckTime { get; set; }
    }

    /// <summary>
    /// Rate limiting state.
    /// </summary>
    internal class RateLimitState
    {
        public DateTime WindowStart { get; set; } = DateTime.UtcNow;
        public int RequestCount { get; set; }
    }

    /// <summary>
    /// Filter chain statistics.
    /// </summary>
    public class FilterChainStats
    {
        public int TotalInvocations { get; set; }
        public int FilterCount { get; set; }
        public int StateEntries { get; set; }
        public Dictionary<string, FilterStateInfo> FilterStates { get; set; }
    }

    /// <summary>
    /// Public filter state information.
    /// </summary>
    public class FilterStateInfo
    {
        public int ConsecutivePasses { get; set; }
        public int TotalPasses { get; set; }
        public int TotalFailures { get; set; }
        public DateTime? LastCheckTime { get; set; }
    }

    /// <summary>
    /// Types of filters available.
    /// </summary>
    public enum FilterType
    {
        Whitespace,
        Encoding,
        Length,
        CharacterSet,
        Blacklist,
        SqlInjection,
        Xss,
        CommandInjection,
        PathTraversal,
        RateLimit
    }

    #endregion
}

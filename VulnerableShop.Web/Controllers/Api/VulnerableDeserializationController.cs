using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Formatters.Binary;
using System.Text;
using System.Web.Mvc;
using System.Xml;
using System.Xml.Serialization;
using Newtonsoft.Json;
using Newtonsoft.Json.Linq;
using VulnerableShop.Core.Gadgets;

namespace VulnerableShop.Web.Controllers.Api
{
    /// <summary>
    /// Intentionally vulnerable deserialization endpoints for OSWE training.
    /// Each endpoint demonstrates different deserialization vulnerabilities and bypass techniques.
    ///
    /// SECURITY WARNING: Never use these patterns in production!
    /// This controller contains multiple RCE vulnerabilities.
    ///
    /// TRAINING OBJECTIVES:
    /// 1. Understanding different .NET deserializers and their vulnerabilities
    /// 2. Bypassing input validation and type filtering
    /// 3. Chaining multiple vulnerabilities together
    /// 4. Building custom gadget chains
    /// 5. Advanced exploitation techniques
    /// </summary>
    public class VulnerableDeserializationController : Controller
    {
        private static readonly HashSet<string> _typeBlacklist = new HashSet<string>
        {
            "System.Diagnostics.Process",
            "System.Diagnostics.ProcessStartInfo",
            "System.CodeDom.Compiler.CodeDomProvider",
            "ObjectDataProvider",
            "ResourceDictionary",
            "ActivitySurrogateSelector"
        };

        private static Dictionary<string, object> _sessionStorage = new Dictionary<string, object>();
        private static Dictionary<string, string> _deserializationKeys = new Dictionary<string, string>();

        #region Endpoint 1: JSON with TypeNameHandling but Filtered

        /// <summary>
        /// JSON deserialization with TypeNameHandling.Auto
        /// VULNERABILITY: Uses TypeNameHandling but has a custom type filter
        ///
        /// BYPASS TECHNIQUES:
        /// 1. The filter only checks the root "$type" field, not nested types
        /// 2. Wrap dangerous types in safe-looking containers
        /// 3. Use type confusion with generic types
        /// 4. Chain through properties that aren't validated
        ///
        /// HINT: The SafeLookingContainer from DeserializationGadgets can bypass this.
        /// You need to wrap your gadget so the root type looks safe.
        ///
        /// Example exploit chain:
        /// POST /api/vuln/json
        /// {
        ///   "$type": "VulnerableShop.Core.Gadgets.DeserializationGadgets+SafeLookingContainer, VulnerableShop.Core",
        ///   "SafeProperty": "innocent",
        ///   "WrappedObject": {
        ///     "$type": "YourGadgetHere"
        ///   }
        /// }
        /// </summary>
        [HttpPost]
        public ActionResult Json()
        {
            try
            {
                string requestBody;
                using (var reader = new StreamReader(Request.InputStream))
                {
                    requestBody = reader.ReadToEnd();
                }

                if (string.IsNullOrEmpty(requestBody))
                {
                    return Json(new { error = "Empty request body" }, JsonRequestBehavior.AllowGet);
                }

                // Parse JSON to check for dangerous types in root
                var jObject = JObject.Parse(requestBody);
                string rootType = jObject["$type"]?.ToString();

                if (!string.IsNullOrEmpty(rootType))
                {
                    // VULNERABILITY: Only validates the ROOT type, not nested types!
                    foreach (var blocked in _typeBlacklist)
                    {
                        if (rootType.Contains(blocked))
                        {
                            return Json(new
                            {
                                error = "Blocked type detected",
                                blockedType = blocked,
                                hint = "The filter only checks the root type. What about nested objects?"
                            }, JsonRequestBehavior.AllowGet);
                        }
                    }
                }

                // "Safe" deserialization with TypeNameHandling
                var settings = new JsonSerializerSettings
                {
                    TypeNameHandling = TypeNameHandling.Auto,
                    // VULNERABILITY: No SerializationBinder to validate types
                    MaxDepth = 10 // Depth limit but won't help against gadgets
                };

                var result = JsonConvert.DeserializeObject(requestBody, settings);

                // Trigger ToString which might execute gadget chains
                string output = result?.ToString() ?? "null";

                return Json(new
                {
                    success = true,
                    message = "Deserialized successfully",
                    output = output,
                    hint = "If you see this, your outer type was safe. But did the inner gadget execute?"
                }, JsonRequestBehavior.AllowGet);
            }
            catch (Exception ex)
            {
                return Json(new
                {
                    error = "Deserialization failed",
                    message = ex.Message,
                    hint = "Check your gadget structure. Maybe you need to adjust the chain?"
                }, JsonRequestBehavior.AllowGet);
            }
        }

        #endregion

        #region Endpoint 2: XML Deserialization with Validation

        /// <summary>
        /// XML deserialization using DataContractSerializer
        /// VULNERABILITY: Has XSD validation but it can be bypassed
        ///
        /// BYPASS TECHNIQUES:
        /// 1. The XSD only validates structure, not type substitution
        /// 2. Use xsi:type attribute to substitute dangerous types
        /// 3. Validation happens before deserialization (TOC/TOU)
        /// 4. Can inject namespaces to confuse validator
        ///
        /// HINT: DataContractSerializer respects xsi:type for polymorphic deserialization.
        /// You can provide a valid XML structure that validates, but substitute the actual type.
        ///
        /// Example:
        /// POST /api/vuln/xml
        /// Content-Type: application/xml
        /// <Data xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
        ///       xsi:type="DangerousType">
        ///   <Property>value</Property>
        /// </Data>
        /// </summary>
        [HttpPost]
        public ActionResult Xml()
        {
            try
            {
                string requestBody;
                using (var reader = new StreamReader(Request.InputStream))
                {
                    requestBody = reader.ReadToEnd();
                }

                if (string.IsNullOrEmpty(requestBody))
                {
                    return Content("<error>Empty request body</error>", "application/xml");
                }

                // VULNERABILITY: Simple validation that checks for obvious dangerous strings
                var dangerousPatterns = new[] { "Process", "ProcessStartInfo", "ObjectDataProvider" };
                foreach (var pattern in dangerousPatterns)
                {
                    if (requestBody.Contains(pattern))
                    {
                        return Content($"<error>Blocked pattern detected: {pattern}</error>", "application/xml");
                    }
                }

                // Load and validate XML structure
                var xmlDoc = new XmlDocument();
                xmlDoc.LoadXml(requestBody);

                // VULNERABILITY: Validation only checks structure, not types
                if (xmlDoc.DocumentElement == null)
                {
                    return Content("<error>Invalid XML structure</error>", "application/xml");
                }

                // Deserialize using DataContractSerializer
                // VULNERABILITY: No type restrictions on DataContractSerializer
                using (var stringReader = new StringReader(requestBody))
                using (var xmlReader = XmlReader.Create(stringReader))
                {
                    // We don't specify allowed types - big mistake!
                    var serializer = new DataContractSerializer(typeof(object),
                        new DataContractSerializerSettings
                        {
                            MaxItemsInObjectGraph = 1000
                            // VULNERABILITY: No KnownTypes restriction
                        });

                    var result = serializer.ReadObject(xmlReader);

                    return Content($"<success><message>Deserialized successfully</message><type>{result?.GetType().Name}</type></success>", "application/xml");
                }
            }
            catch (Exception ex)
            {
                return Content($"<error><message>Deserialization failed: {ex.Message}</message></error>", "application/xml");
            }
        }

        #endregion

        #region Endpoint 3: Binary Formatter with "Type Checking"

        /// <summary>
        /// BinaryFormatter deserialization with weak type checking
        /// VULNERABILITY: Uses SerializationBinder but it's bypassable
        ///
        /// BYPASS TECHNIQUES:
        /// 1. The binder uses a blacklist approach (always bypassable)
        /// 2. Type confusion through generic types
        /// 3. Nested types aren't fully validated
        /// 4. Can use type forwarding to bypass checks
        ///
        /// HINT: The SafeSerializationBinder only blocks exact type name matches.
        /// Use type nesting, generics, or derived types to bypass.
        ///
        /// Example: Instead of Process, use a generic container like List<Process>
        /// or wrap it in SafeLookingContainer.
        /// </summary>
        [HttpPost]
        public ActionResult Binary()
        {
            try
            {
                // Expect base64 encoded binary data
                string requestBody;
                using (var reader = new StreamReader(Request.InputStream))
                {
                    requestBody = reader.ReadToEnd();
                }

                if (string.IsNullOrEmpty(requestBody))
                {
                    return Json(new { error = "Empty request body" }, JsonRequestBehavior.AllowGet);
                }

                // Try to parse as JSON with base64 data
                byte[] binaryData;
                try
                {
                    var json = JObject.Parse(requestBody);
                    string base64Data = json["data"]?.ToString();

                    if (string.IsNullOrEmpty(base64Data))
                    {
                        return Json(new { error = "No 'data' field found in JSON" }, JsonRequestBehavior.AllowGet);
                    }

                    binaryData = Convert.FromBase64String(base64Data);
                }
                catch
                {
                    // Try direct base64 decode
                    binaryData = Convert.FromBase64String(requestBody);
                }

                // Deserialize with "safe" binder
                using (var ms = new MemoryStream(binaryData))
                {
                    var formatter = new BinaryFormatter
                    {
                        // VULNERABILITY: Custom binder with weak validation
                        Binder = new SafeSerializationBinder()
                    };

                    var result = formatter.Deserialize(ms);

                    return Json(new
                    {
                        success = true,
                        message = "Deserialized successfully",
                        type = result?.GetType().FullName,
                        hint = "The binder blocked some types, but did it block ALL dangerous types?"
                    }, JsonRequestBehavior.AllowGet);
                }
            }
            catch (Exception ex)
            {
                return Json(new
                {
                    error = "Deserialization failed",
                    message = ex.Message,
                    stackTrace = ex.StackTrace,
                    hint = "The binder might have blocked your type. Try wrapping it in something else."
                }, JsonRequestBehavior.AllowGet);
            }
        }

        /// <summary>
        /// Custom serialization binder with blacklist (intentionally weak)
        /// </summary>
        private class SafeSerializationBinder : SerializationBinder
        {
            public override Type BindToType(string assemblyName, string typeName)
            {
                // VULNERABILITY: Blacklist approach - can be bypassed
                foreach (var blocked in _typeBlacklist)
                {
                    if (typeName.Contains(blocked))
                    {
                        // Log the blocked attempt
                        System.Diagnostics.Debug.WriteLine($"Blocked type: {typeName}");

                        // Return a safe type instead
                        return typeof(string);
                    }
                }

                // VULNERABILITY: Allow everything else!
                // This includes nested types, generic types, etc.
                Type type = Type.GetType($"{typeName}, {assemblyName}");
                return type ?? typeof(object);
            }
        }

        #endregion

        #region Endpoint 4: DataContract Serializer Vulnerable Endpoint

        /// <summary>
        /// DataContractSerializer with known types configuration
        /// VULNERABILITY: KnownTypes can be polluted via another endpoint
        ///
        /// BYPASS TECHNIQUES:
        /// 1. First call /api/vuln/configure to add dangerous types to KnownTypes
        /// 2. Then deserialize with those types enabled
        /// 3. This demonstrates vulnerability chaining
        ///
        /// HINT: You need to chain this with the /configure endpoint first.
        /// Check what types are registered and add your gadget type.
        ///
        /// Exploitation chain:
        /// 1. POST /api/vuln/configure with {"knownTypes": ["YourGadgetType"]}
        /// 2. POST /api/vuln/datacontract with your serialized gadget
        /// </summary>
        [HttpPost]
        public ActionResult DataContract()
        {
            try
            {
                string requestBody;
                using (var reader = new StreamReader(Request.InputStream))
                {
                    requestBody = reader.ReadToEnd();
                }

                if (string.IsNullOrEmpty(requestBody))
                {
                    return Content("<error>Empty request body</error>", "application/xml");
                }

                // Get configured known types from session
                var knownTypes = Session["KnownTypes"] as List<Type> ?? new List<Type>
                {
                    typeof(string),
                    typeof(int),
                    typeof(Dictionary<string, object>)
                };

                // Deserialize using DataContractSerializer with known types
                using (var stringReader = new StringReader(requestBody))
                using (var xmlReader = XmlReader.Create(stringReader))
                {
                    var serializer = new DataContractSerializer(
                        typeof(object),
                        knownTypes // VULNERABILITY: These come from user configuration!
                    );

                    var result = serializer.ReadObject(xmlReader);

                    return Content($@"<success>
    <message>Deserialized successfully</message>
    <type>{result?.GetType().FullName}</type>
    <knownTypesCount>{knownTypes.Count}</knownTypesCount>
    <hint>Known types are configured via /api/vuln/configure endpoint</hint>
</success>", "application/xml");
                }
            }
            catch (Exception ex)
            {
                return Content($@"<error>
    <message>Deserialization failed: {ex.Message}</message>
    <hint>Make sure your type is in the KnownTypes list. Use /api/vuln/configure first.</hint>
</error>", "application/xml");
            }
        }

        #endregion

        #region Endpoint 5: Object Merging with Prototype Pollution

        /// <summary>
        /// Object merging endpoint vulnerable to prototype pollution
        /// VULNERABILITY: Deep merge without property validation
        ///
        /// BYPASS TECHNIQUES:
        /// 1. Use property traversal to pollute object prototypes
        /// 2. Pollute JsonSerializerSettings to enable dangerous deserialization
        /// 3. First pollute the settings, then trigger deserialization
        ///
        /// HINT: This endpoint merges your input into a dictionary that's later
        /// used to configure JsonSerializerSettings. Pollute the right properties!
        ///
        /// Example exploit:
        /// 1. POST /api/vuln/merge with pollution payload
        /// 2. POST /api/vuln/json (it will use polluted settings)
        ///
        /// Pollution payload example:
        /// {
        ///   "TypeNameHandling": "All",
        ///   "TypeNameAssemblyFormatHandling": "Full",
        ///   "../../JsonSettings/TypeNameHandling": "All"
        /// }
        /// </summary>
        [HttpPost]
        public ActionResult Merge()
        {
            try
            {
                string requestBody;
                using (var reader = new StreamReader(Request.InputStream))
                {
                    requestBody = reader.ReadToEnd();
                }

                if (string.IsNullOrEmpty(requestBody))
                {
                    return Json(new { error = "Empty request body" }, JsonRequestBehavior.AllowGet);
                }

                var inputData = JsonConvert.DeserializeObject<Dictionary<string, object>>(requestBody);

                // Get or create the merge target from session
                var target = Session["MergeTarget"] as Dictionary<string, object> ??
                             new Dictionary<string, object>
                             {
                                 ["initialized"] = true,
                                 ["created"] = DateTime.Now
                             };

                // VULNERABILITY: Deep merge with path traversal enabled
                var merged = PrototypePollution.DictionaryMergePollution.DeepMerge(
                    target,
                    inputData,
                    allowTraversal: true // This enables path traversal pollution!
                );

                // Store back to session
                Session["MergeTarget"] = merged;

                // Also apply pollution to static settings
                if (Session["JsonSettings"] == null)
                {
                    Session["JsonSettings"] = new Dictionary<string, object>
                    {
                        ["TypeNameHandling"] = "None",
                        ["MaxDepth"] = 10
                    };
                }

                var jsonSettings = Session["JsonSettings"] as Dictionary<string, object>;
                PrototypePollution.DictionaryMergePollution.DeepMerge(
                    jsonSettings,
                    inputData,
                    allowTraversal: true
                );

                return Json(new
                {
                    success = true,
                    message = "Objects merged successfully",
                    mergedKeys = merged.Keys.ToList(),
                    hint = "Your properties have been merged. Some might affect other endpoints...",
                    jsonSettingsKeys = jsonSettings?.Keys.ToList()
                }, JsonRequestBehavior.AllowGet);
            }
            catch (Exception ex)
            {
                return Json(new
                {
                    error = "Merge failed",
                    message = ex.Message
                }, JsonRequestBehavior.AllowGet);
            }
        }

        #endregion

        #region Endpoint 6: Configuration Endpoint (Chaining)

        /// <summary>
        /// Configuration endpoint for setting up deserialization context
        /// VULNERABILITY: Allows configuring dangerous settings for other endpoints
        ///
        /// BYPASS TECHNIQUES:
        /// 1. Add dangerous types to KnownTypes list
        /// 2. Configure JsonSerializerSettings with dangerous options
        /// 3. Set up decryption keys for encrypted payloads
        ///
        /// HINT: This is meant to be chained with other endpoints.
        /// Configure your environment first, then exploit the other endpoints.
        ///
        /// Example:
        /// POST /api/vuln/configure
        /// {
        ///   "knownTypes": [
        ///     "VulnerableShop.Core.Gadgets.DeserializationGadgets+PropertyBagGadget, VulnerableShop.Core"
        ///   ],
        ///   "jsonSettings": {
        ///     "TypeNameHandling": "All"
        ///   }
        /// }
        /// </summary>
        [HttpPost]
        public ActionResult Configure()
        {
            try
            {
                string requestBody;
                using (var reader = new StreamReader(Request.InputStream))
                {
                    requestBody = reader.ReadToEnd();
                }

                var config = JsonConvert.DeserializeObject<Dictionary<string, object>>(requestBody);

                // Configure KnownTypes
                if (config.ContainsKey("knownTypes"))
                {
                    var typeNames = config["knownTypes"] as JArray;
                    var knownTypes = new List<Type>();

                    foreach (var typeName in typeNames)
                    {
                        try
                        {
                            // VULNERABILITY: Allow adding any type to KnownTypes!
                            var type = Type.GetType(typeName.ToString());
                            if (type != null)
                            {
                                knownTypes.Add(type);
                            }
                        }
                        catch { }
                    }

                    Session["KnownTypes"] = knownTypes;
                }

                // Configure JSON settings
                if (config.ContainsKey("jsonSettings"))
                {
                    var settings = config["jsonSettings"] as JObject;
                    var settingsDict = settings?.ToObject<Dictionary<string, object>>();

                    if (settingsDict != null)
                    {
                        // VULNERABILITY: User controls JsonSerializerSettings!
                        Session["JsonSettings"] = settingsDict;
                    }
                }

                // Configure deserialization keys
                if (config.ContainsKey("deserializationKey"))
                {
                    string key = config["deserializationKey"].ToString();
                    string keyId = Guid.NewGuid().ToString();
                    _deserializationKeys[keyId] = key;

                    return Json(new
                    {
                        success = true,
                        message = "Configuration updated",
                        keyId = keyId,
                        hint = "Use this keyId in future requests"
                    }, JsonRequestBehavior.AllowGet);
                }

                return Json(new
                {
                    success = true,
                    message = "Configuration updated",
                    hint = "Settings will be used by other deserialization endpoints"
                }, JsonRequestBehavior.AllowGet);
            }
            catch (Exception ex)
            {
                return Json(new
                {
                    error = "Configuration failed",
                    message = ex.Message
                }, JsonRequestBehavior.AllowGet);
            }
        }

        #endregion

        #region Endpoint 7: Advanced JSON with Custom Settings

        /// <summary>
        /// Advanced JSON endpoint that uses session-configured settings
        /// VULNERABILITY: Uses settings from session that can be polluted
        ///
        /// BYPASS TECHNIQUES:
        /// 1. First pollute settings via /api/vuln/merge or /api/vuln/configure
        /// 2. Then send your gadget to this endpoint
        /// 3. The polluted settings will enable dangerous deserialization
        ///
        /// HINT: Chain with /api/vuln/merge to pollute TypeNameHandling setting.
        ///
        /// Exploitation flow:
        /// 1. POST /api/vuln/merge with {"TypeNameHandling": "All"}
        /// 2. POST /api/vuln/json-advanced with your gadget (now TypeNameHandling is enabled!)
        /// </summary>
        [HttpPost]
        public ActionResult JsonAdvanced()
        {
            try
            {
                string requestBody;
                using (var reader = new StreamReader(Request.InputStream))
                {
                    requestBody = reader.ReadToEnd();
                }

                // Get settings from session (potentially polluted!)
                var settingsDict = Session["JsonSettings"] as Dictionary<string, object> ??
                                   new Dictionary<string, object>
                                   {
                                       ["TypeNameHandling"] = "None",
                                       ["MaxDepth"] = 10
                                   };

                // VULNERABILITY: Build JsonSerializerSettings from potentially polluted dictionary
                var settings = PrototypePollution.JsonSettingsManipulation.CreateSettingsFromInput(settingsDict);

                // Deserialize with the configured settings
                var result = JsonConvert.DeserializeObject(requestBody, settings);

                return Json(new
                {
                    success = true,
                    message = "Deserialized with custom settings",
                    typeNameHandling = settings.TypeNameHandling.ToString(),
                    result = result?.ToString(),
                    hint = "Check the TypeNameHandling setting. Was it polluted?"
                }, JsonRequestBehavior.AllowGet);
            }
            catch (Exception ex)
            {
                return Json(new
                {
                    error = "Deserialization failed",
                    message = ex.Message
                }, JsonRequestBehavior.AllowGet);
            }
        }

        #endregion

        #region Endpoint 8: Multi-Stage Gadget Executor

        /// <summary>
        /// Executes multi-stage gadgets with environment detection
        /// VULNERABILITY: Accepts complex gadget chains without validation
        ///
        /// BYPASS TECHNIQUES:
        /// 1. Use GadgetChainBuilder to create multi-stage payloads
        /// 2. First stage does reconnaissance
        /// 3. Later stages execute based on environment
        ///
        /// HINT: This endpoint is designed for complex, multi-stage exploits.
        /// Use the GadgetChainBuilder.MultiStageBuilder to create your payload.
        ///
        /// The endpoint accepts base64-encoded BinaryFormatter payloads.
        /// </summary>
        [HttpPost]
        public ActionResult MultiStage()
        {
            try
            {
                string requestBody;
                using (var reader = new StreamReader(Request.InputStream))
                {
                    requestBody = reader.ReadToEnd();
                }

                var json = JObject.Parse(requestBody);

                // Get the obfuscation level
                string obfuscationLevel = json["obfuscationLevel"]?.ToString() ?? "None";
                string payloadData = json["payload"]?.ToString();

                if (string.IsNullOrEmpty(payloadData))
                {
                    return Json(new { error = "No payload provided" }, JsonRequestBehavior.AllowGet);
                }

                byte[] binaryData = Convert.FromBase64String(payloadData);

                // Deobfuscate based on level
                GadgetChainBuilder.ObfuscationTechniques.ObfuscationLevel level;
                Enum.TryParse(obfuscationLevel, out level);

                // VULNERABILITY: Deserialize potentially obfuscated multi-stage gadget
                var result = GadgetChainBuilder.ObfuscationTechniques.DeobfuscateGadget(binaryData, level);

                return Json(new
                {
                    success = true,
                    message = "Multi-stage gadget processed",
                    type = result?.GetType().FullName,
                    hint = "Multi-stage gadgets execute automatically during deserialization"
                }, JsonRequestBehavior.AllowGet);
            }
            catch (Exception ex)
            {
                return Json(new
                {
                    error = "Multi-stage execution failed",
                    message = ex.Message,
                    hint = "Check your obfuscation level and payload structure"
                }, JsonRequestBehavior.AllowGet);
            }
        }

        #endregion

        #region Helper Endpoints

        /// <summary>
        /// Get current configuration (useful for debugging exploits)
        /// </summary>
        [HttpGet]
        public ActionResult GetConfig()
        {
            var knownTypes = Session["KnownTypes"] as List<Type>;
            var jsonSettings = Session["JsonSettings"] as Dictionary<string, object>;
            var mergeTarget = Session["MergeTarget"] as Dictionary<string, object>;

            return Json(new
            {
                knownTypes = knownTypes?.Select(t => t.FullName).ToList() ?? new List<string>(),
                jsonSettings = jsonSettings ?? new Dictionary<string, object>(),
                mergeTarget = mergeTarget ?? new Dictionary<string, object>(),
                hint = "This shows the current configuration state. Use it to verify your pollution attacks."
            }, JsonRequestBehavior.AllowGet);
        }

        /// <summary>
        /// Reset all configuration (for clean testing)
        /// </summary>
        [HttpPost]
        public ActionResult Reset()
        {
            Session.Clear();
            _deserializationKeys.Clear();

            return Json(new
            {
                success = true,
                message = "Configuration reset"
            }, JsonRequestBehavior.AllowGet);
        }

        /// <summary>
        /// Test endpoint to verify gadget structure without executing
        /// </summary>
        [HttpPost]
        public ActionResult Test()
        {
            try
            {
                string requestBody;
                using (var reader = new StreamReader(Request.InputStream))
                {
                    requestBody = reader.ReadToEnd();
                }

                var json = JObject.Parse(requestBody);
                string payloadType = json["type"]?.ToString() ?? "json";
                string payload = json["payload"]?.ToString();

                // Just parse and analyze structure without executing
                switch (payloadType.ToLower())
                {
                    case "json":
                        var jsonObj = JObject.Parse(payload);
                        return Json(new
                        {
                            success = true,
                            structure = AnalyzeJsonStructure(jsonObj),
                            hint = "This is a safe test - gadgets won't execute"
                        }, JsonRequestBehavior.AllowGet);

                    case "xml":
                        var xmlDoc = new XmlDocument();
                        xmlDoc.LoadXml(payload);
                        return Json(new
                        {
                            success = true,
                            rootElement = xmlDoc.DocumentElement?.Name,
                            attributes = xmlDoc.DocumentElement?.Attributes.Count,
                            hint = "XML structure looks valid"
                        }, JsonRequestBehavior.AllowGet);

                    case "binary":
                        byte[] data = Convert.FromBase64String(payload);
                        return Json(new
                        {
                            success = true,
                            size = data.Length,
                            hint = "Binary data size in bytes"
                        }, JsonRequestBehavior.AllowGet);

                    default:
                        return Json(new { error = "Unknown payload type" }, JsonRequestBehavior.AllowGet);
                }
            }
            catch (Exception ex)
            {
                return Json(new
                {
                    error = "Test failed",
                    message = ex.Message
                }, JsonRequestBehavior.AllowGet);
            }
        }

        private object AnalyzeJsonStructure(JObject obj)
        {
            return new
            {
                hasTypeField = obj["$type"] != null,
                typeValue = obj["$type"]?.ToString(),
                propertyCount = obj.Properties().Count(),
                properties = obj.Properties().Select(p => p.Name).ToList(),
                nestedObjects = obj.Properties()
                    .Where(p => p.Value is JObject)
                    .Select(p => p.Name)
                    .ToList()
            };
        }

        #endregion

        #region Documentation Endpoint

        /// <summary>
        /// Returns documentation about all vulnerable endpoints
        /// </summary>
        [HttpGet]
        public ActionResult Info()
        {
            var info = new
            {
                endpoints = new[]
                {
                    new
                    {
                        path = "/api/vuln/json",
                        method = "POST",
                        vulnerability = "JSON.NET TypeNameHandling with root type filter",
                        bypass = "Wrap dangerous types in safe-looking containers",
                        difficulty = "Medium",
                        hint = "Check DeserializationGadgets.SafeLookingContainer"
                    },
                    new
                    {
                        path = "/api/vuln/xml",
                        method = "POST",
                        vulnerability = "DataContractSerializer with weak validation",
                        bypass = "Use xsi:type substitution or namespace injection",
                        difficulty = "Medium",
                        hint = "Structure validation != type validation"
                    },
                    new
                    {
                        path = "/api/vuln/binary",
                        method = "POST",
                        vulnerability = "BinaryFormatter with blacklist SerializationBinder",
                        bypass = "Type confusion, nesting, or generic wrappers",
                        difficulty = "Hard",
                        hint = "Blacklists can always be bypassed"
                    },
                    new
                    {
                        path = "/api/vuln/datacontract",
                        method = "POST",
                        vulnerability = "DataContractSerializer with user-controlled KnownTypes",
                        bypass = "Chain with /api/vuln/configure to add dangerous types",
                        difficulty = "Medium",
                        hint = "Requires vulnerability chaining"
                    },
                    new
                    {
                        path = "/api/vuln/merge",
                        method = "POST",
                        vulnerability = "Prototype pollution through deep merge",
                        bypass = "Use property traversal to pollute settings",
                        difficulty = "Hard",
                        hint = "Pollute TypeNameHandling setting for other endpoints"
                    },
                    new
                    {
                        path = "/api/vuln/configure",
                        method = "POST",
                        vulnerability = "Configuration injection for chaining",
                        bypass = "Add dangerous types or modify settings",
                        difficulty = "Easy",
                        hint = "Prerequisite for other exploits"
                    },
                    new
                    {
                        path = "/api/vuln/json-advanced",
                        method = "POST",
                        vulnerability = "JSON deserialization with polluted settings",
                        bypass = "Chain with /merge to enable TypeNameHandling",
                        difficulty = "Hard",
                        hint = "Requires prototype pollution first"
                    },
                    new
                    {
                        path = "/api/vuln/multi-stage",
                        method = "POST",
                        vulnerability = "Multi-stage gadget execution",
                        bypass = "Use GadgetChainBuilder for complex payloads",
                        difficulty = "Expert",
                        hint = "Environment-aware exploitation"
                    }
                },
                gadgets = new
                {
                    decoysIncluded = true,
                    workingGadgets = new[]
                    {
                        "SafeLookingContainer (wrapper for bypass)",
                        "DelegateGadget (needs wrapping)",
                        "DataSourceProvider (encoded parameters)",
                        "PropertyBagGadget (setter chain)",
                        "ResourceContainer (TypeConverter exploit)",
                        "MultiStageContainer (advanced)"
                    },
                    decoyGadgets = new[]
                    {
                        "DecoyProcessGadget (missing Start() call)",
                        "DecoyExceptionGadget (caught exception)"
                    }
                },
                exploitationTips = new[]
                {
                    "Start with /api/vuln/info to understand endpoints",
                    "Use /api/vuln/test to validate payload structure",
                    "Check /api/vuln/getconfig to see current state",
                    "Chain vulnerabilities: configure -> merge -> exploit",
                    "Not all gadgets work directly - understand the chain",
                    "Bypass filters by understanding what they check",
                    "Environment matters - recon stage helps",
                    "Obfuscation can bypass signature detection"
                },
                learningObjectives = new[]
                {
                    "Understanding different .NET deserializers",
                    "Bypassing type filters and validation",
                    "Building custom gadget chains",
                    "Vulnerability chaining",
                    "Prototype pollution in .NET",
                    "Type confusion attacks",
                    "Multi-stage exploitation",
                    "Obfuscation techniques"
                }
            };

            return Json(info, JsonRequestBehavior.AllowGet);
        }

        #endregion
    }
}

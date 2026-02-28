using System;
using System.Collections;
using System.Collections.Generic;
using System.Dynamic;
using System.Linq;
using System.Reflection;
using Newtonsoft.Json;
using Newtonsoft.Json.Linq;

namespace VulnerableShop.Core.Gadgets
{
    /// <summary>
    /// Prototype pollution and dynamic object manipulation vulnerabilities.
    /// These demonstrate advanced exploitation of dynamic features in .NET.
    ///
    /// SECURITY NOTE: Intentionally vulnerable for training purposes.
    /// Demonstrates how dynamic typing and reflection can be abused.
    /// </summary>
    public static class PrototypePollution
    {
        #region ExpandoObject Pollution

        /// <summary>
        /// ExpandoObject pollution vulnerability.
        /// VULNERABILITY: ExpandoObject allows adding arbitrary properties at runtime.
        /// When merged with user input, can pollute the object prototype chain.
        ///
        /// BYPASS HINT: Use special property names like "__proto__", "constructor",
        /// "prototype" to pollute the object structure. In .NET, focus on properties
        /// that affect behavior like "_type", "_typeNameHandling", etc.
        /// </summary>
        public static class ExpandoObjectPollution
        {
            /// <summary>
            /// Merges user input into an ExpandoObject without sanitization.
            /// </summary>
            public static ExpandoObject MergeProperties(ExpandoObject target, Dictionary<string, object> source)
            {
                if (target == null)
                    target = new ExpandoObject();

                var targetDict = (IDictionary<string, object>)target;

                foreach (var kvp in source)
                {
                    // VULNERABILITY: No validation of property names
                    // Special properties like "__type__" can alter deserialization behavior
                    if (kvp.Value is Dictionary<string, object> nestedDict)
                    {
                        // Recursively merge nested objects
                        if (targetDict.ContainsKey(kvp.Key) && targetDict[kvp.Key] is ExpandoObject nestedExpando)
                        {
                            targetDict[kvp.Key] = MergeProperties(nestedExpando, nestedDict);
                        }
                        else
                        {
                            var newExpando = new ExpandoObject();
                            targetDict[kvp.Key] = MergeProperties(newExpando, nestedDict);
                        }
                    }
                    else
                    {
                        // VULNERABILITY: Overwrite or create properties without validation
                        targetDict[kvp.Key] = kvp.Value;
                    }
                }

                return target;
            }

            /// <summary>
            /// Creates an object from ExpandoObject, vulnerable to type confusion.
            /// </summary>
            public static T CreateFromExpando<T>(ExpandoObject expando) where T : new()
            {
                var result = new T();
                var targetDict = (IDictionary<string, object>)expando;
                var type = typeof(T);

                foreach (var kvp in targetDict)
                {
                    var prop = type.GetProperty(kvp.Key, BindingFlags.Public | BindingFlags.Instance);
                    if (prop != null && prop.CanWrite)
                    {
                        try
                        {
                            // VULNERABILITY: Type conversion without validation
                            object value = Convert.ChangeType(kvp.Value, prop.PropertyType);
                            prop.SetValue(result, value);
                        }
                        catch
                        {
                            // VULNERABILITY: Use reflection for complex types
                            prop.SetValue(result, kvp.Value);
                        }
                    }
                }

                return result;
            }

            /// <summary>
            /// Pollutes ExpandoObject with malicious properties that affect serialization.
            /// </summary>
            public static Dictionary<string, object> CreatePollutionPayload(string typeToInstantiate, Dictionary<string, object> typeProperties)
            {
                // This payload will pollute the object with type information
                // that affects how JSON.NET deserializes it
                return new Dictionary<string, object>
                {
                    ["$type"] = typeToInstantiate,
                    ["$values"] = typeProperties,
                    // These special properties can affect behavior
                    ["__type"] = typeToInstantiate,
                    ["__typeInfo"] = new Dictionary<string, object>
                    {
                        ["AssemblyName"] = "VulnerableShop.Core",
                        ["TypeName"] = typeToInstantiate
                    }
                };
            }
        }

        #endregion

        #region Dictionary Merge Pollution

        /// <summary>
        /// Dictionary merging with prototype pollution.
        /// VULNERABILITY: Deep merge operations can pollute object prototypes.
        ///
        /// BYPASS HINT: Use path traversal in property names like "../../constructor"
        /// or "__proto__.isAdmin" to pollute parent object properties.
        /// </summary>
        public static class DictionaryMergePollution
        {
            /// <summary>
            /// Deep merges two dictionaries, vulnerable to pollution.
            /// </summary>
            public static Dictionary<string, object> DeepMerge(Dictionary<string, object> target, Dictionary<string, object> source, bool allowTraversal = false)
            {
                if (target == null)
                    target = new Dictionary<string, object>();

                foreach (var kvp in source)
                {
                    string key = kvp.Key;

                    // VULNERABILITY: If allowTraversal is true, we process path traversal
                    if (allowTraversal && key.Contains(".."))
                    {
                        // This allows pollution through path traversal
                        ProcessTraversalKey(target, key, kvp.Value);
                        continue;
                    }

                    if (kvp.Value is Dictionary<string, object> sourceDict)
                    {
                        if (target.ContainsKey(key) && target[key] is Dictionary<string, object> targetDict)
                        {
                            // Recursively merge
                            target[key] = DeepMerge(targetDict, sourceDict, allowTraversal);
                        }
                        else
                        {
                            target[key] = new Dictionary<string, object>();
                            target[key] = DeepMerge((Dictionary<string, object>)target[key], sourceDict, allowTraversal);
                        }
                    }
                    else
                    {
                        // VULNERABILITY: No validation of what we're setting
                        target[key] = kvp.Value;
                    }
                }

                return target;
            }

            private static void ProcessTraversalKey(Dictionary<string, object> root, string path, object value)
            {
                // VULNERABILITY: Process path traversal to pollute arbitrary properties
                var parts = path.Split('/');
                Dictionary<string, object> current = root;

                for (int i = 0; i < parts.Length - 1; i++)
                {
                    string part = parts[i];

                    if (part == "..")
                    {
                        // Move up the hierarchy (in a real object graph)
                        // For dictionaries, we'll create a special __parent__ reference
                        if (current.ContainsKey("__parent__") && current["__parent__"] is Dictionary<string, object> parent)
                        {
                            current = parent;
                        }
                        continue;
                    }

                    if (!current.ContainsKey(part))
                    {
                        current[part] = new Dictionary<string, object>();
                    }

                    if (current[part] is Dictionary<string, object> next)
                    {
                        current = next;
                    }
                }

                // Set the final value
                current[parts[parts.Length - 1]] = value;
            }

            /// <summary>
            /// Merges with prototype pollution through special keys.
            /// </summary>
            public static Dictionary<string, object> MergeWithPrototypePollution(Dictionary<string, object> target, JObject sourceJson)
            {
                // VULNERABILITY: Convert JObject to dictionary with type information preserved
                var source = JsonToDictionary(sourceJson);
                return DeepMerge(target, source, allowTraversal: true);
            }

            private static Dictionary<string, object> JsonToDictionary(JObject json)
            {
                var result = new Dictionary<string, object>();

                foreach (var prop in json.Properties())
                {
                    if (prop.Value is JObject nestedObj)
                    {
                        result[prop.Name] = JsonToDictionary(nestedObj);
                    }
                    else if (prop.Value is JArray array)
                    {
                        result[prop.Name] = array.ToObject<object[]>();
                    }
                    else
                    {
                        // VULNERABILITY: Preserve type information from JSON
                        result[prop.Name] = ((JValue)prop.Value).Value;
                    }
                }

                return result;
            }
        }

        #endregion

        #region JSON.NET Settings Manipulation

        /// <summary>
        /// JSON.NET settings manipulation for prototype pollution.
        /// VULNERABILITY: User-controlled settings can enable dangerous features.
        ///
        /// BYPASS HINT: Pollute the JsonSerializerSettings object to enable
        /// TypeNameHandling.All, disable type validation, or change type resolvers.
        /// </summary>
        public static class JsonSettingsManipulation
        {
            /// <summary>
            /// Creates JsonSerializerSettings from user input - VULNERABLE!
            /// </summary>
            public static JsonSerializerSettings CreateSettingsFromInput(Dictionary<string, object> userSettings)
            {
                var settings = new JsonSerializerSettings();

                if (userSettings.ContainsKey("TypeNameHandling"))
                {
                    // VULNERABILITY: User can enable TypeNameHandling
                    if (Enum.TryParse<TypeNameHandling>(userSettings["TypeNameHandling"].ToString(), out var handling))
                    {
                        settings.TypeNameHandling = handling;
                    }
                }

                if (userSettings.ContainsKey("TypeNameAssemblyFormatHandling"))
                {
                    // VULNERABILITY: User can control assembly format
                    if (Enum.TryParse<TypeNameAssemblyFormatHandling>(userSettings["TypeNameAssemblyFormatHandling"].ToString(), out var format))
                    {
                        settings.TypeNameAssemblyFormatHandling = format;
                    }
                }

                if (userSettings.ContainsKey("SerializationBinder"))
                {
                    // VULNERABILITY: User can specify custom binder
                    string binderType = userSettings["SerializationBinder"].ToString();
                    try
                    {
                        Type type = Type.GetType(binderType);
                        if (type != null)
                        {
                            settings.SerializationBinder = (Newtonsoft.Json.Serialization.ISerializationBinder)Activator.CreateInstance(type);
                        }
                    }
                    catch { }
                }

                if (userSettings.ContainsKey("MaxDepth"))
                {
                    // Set max depth from user input
                    if (int.TryParse(userSettings["MaxDepth"].ToString(), out int depth))
                    {
                        settings.MaxDepth = depth;
                    }
                }

                // VULNERABILITY: Many more settings that can be manipulated
                if (userSettings.ContainsKey("PreserveReferencesHandling"))
                {
                    if (Enum.TryParse<PreserveReferencesHandling>(userSettings["PreserveReferencesHandling"].ToString(), out var preserve))
                    {
                        settings.PreserveReferencesHandling = preserve;
                    }
                }

                return settings;
            }

            /// <summary>
            /// Merges user settings into existing settings - pollution vector.
            /// </summary>
            public static void PolluteMergeSettings(JsonSerializerSettings target, Dictionary<string, object> pollution)
            {
                var targetType = typeof(JsonSerializerSettings);

                foreach (var kvp in pollution)
                {
                    var prop = targetType.GetProperty(kvp.Key);
                    if (prop != null && prop.CanWrite)
                    {
                        try
                        {
                            // VULNERABILITY: Set arbitrary properties on settings
                            if (prop.PropertyType.IsEnum)
                            {
                                var enumValue = Enum.Parse(prop.PropertyType, kvp.Value.ToString());
                                prop.SetValue(target, enumValue);
                            }
                            else
                            {
                                prop.SetValue(target, Convert.ChangeType(kvp.Value, prop.PropertyType));
                            }
                        }
                        catch { }
                    }
                }
            }

            /// <summary>
            /// Creates a pollution payload to enable dangerous deserialization.
            /// </summary>
            public static Dictionary<string, object> CreateDangerousSettingsPollution()
            {
                return new Dictionary<string, object>
                {
                    ["TypeNameHandling"] = "All",
                    ["TypeNameAssemblyFormatHandling"] = "Full",
                    ["MaxDepth"] = null, // No depth limit
                    ["PreserveReferencesHandling"] = "All",
                    // This effectively disables all safety checks
                };
            }
        }

        #endregion

        #region Property Traversal Vulnerabilities

        /// <summary>
        /// Property traversal and injection vulnerabilities.
        /// VULNERABILITY: Setting properties through reflection with user-controlled paths.
        ///
        /// BYPASS HINT: Use property paths like "StartInfo.FileName" on Process objects,
        /// or "TypeNameHandling" on JsonSerializerSettings to modify dangerous properties.
        /// </summary>
        public static class PropertyTraversal
        {
            /// <summary>
            /// Sets a property using a path like "Property.NestedProperty.Value"
            /// </summary>
            public static void SetPropertyByPath(object target, string propertyPath, object value)
            {
                if (target == null || string.IsNullOrEmpty(propertyPath))
                    return;

                var parts = propertyPath.Split('.');
                object current = target;

                // Navigate to the parent of the final property
                for (int i = 0; i < parts.Length - 1; i++)
                {
                    var prop = current.GetType().GetProperty(parts[i],
                        BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance);

                    if (prop == null)
                        return;

                    var next = prop.GetValue(current);
                    if (next == null)
                    {
                        // VULNERABILITY: Auto-create missing intermediate objects
                        if (prop.PropertyType.GetConstructor(Type.EmptyTypes) != null)
                        {
                            next = Activator.CreateInstance(prop.PropertyType);
                            prop.SetValue(current, next);
                        }
                        else
                        {
                            return;
                        }
                    }

                    current = next;
                }

                // Set the final property
                var finalProp = current.GetType().GetProperty(parts[parts.Length - 1],
                    BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance);

                if (finalProp != null && finalProp.CanWrite)
                {
                    try
                    {
                        // VULNERABILITY: Type conversion without validation
                        object convertedValue = Convert.ChangeType(value, finalProp.PropertyType);
                        finalProp.SetValue(current, convertedValue);
                    }
                    catch
                    {
                        // Try direct assignment
                        finalProp.SetValue(current, value);
                    }
                }
            }

            /// <summary>
            /// Batch sets multiple properties from a dictionary.
            /// </summary>
            public static void SetPropertiesFromDictionary(object target, Dictionary<string, object> properties)
            {
                foreach (var kvp in properties)
                {
                    // VULNERABILITY: No validation of property paths
                    SetPropertyByPath(target, kvp.Key, kvp.Value);
                }
            }

            /// <summary>
            /// Gets a property value using traversal.
            /// </summary>
            public static object GetPropertyByPath(object target, string propertyPath)
            {
                if (target == null || string.IsNullOrEmpty(propertyPath))
                    return null;

                var parts = propertyPath.Split('.');
                object current = target;

                foreach (var part in parts)
                {
                    var prop = current.GetType().GetProperty(part,
                        BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance);

                    if (prop == null)
                        return null;

                    current = prop.GetValue(current);
                    if (current == null)
                        return null;
                }

                return current;
            }
        }

        #endregion

        #region Recursive Merge with Pollution

        /// <summary>
        /// Recursive object merging with prototype pollution.
        /// VULNERABILITY: Merges objects recursively without depth limit or validation.
        ///
        /// BYPASS HINT: Create circular references to cause stack overflow,
        /// or use deep nesting to bypass security checks that only validate top-level properties.
        /// </summary>
        public static class RecursiveMerge
        {
            /// <summary>
            /// Recursively merges source into target without depth limit.
            /// </summary>
            public static object MergeObjects(object target, object source, bool deepCopy = false)
            {
                if (source == null)
                    return target;

                if (target == null)
                    return source;

                var targetType = target.GetType();
                var sourceType = source.GetType();

                // If types don't match, prefer source
                if (targetType != sourceType)
                {
                    return source;
                }

                // Handle dictionaries specially
                if (target is IDictionary targetDict && source is IDictionary sourceDict)
                {
                    return MergeDictionaries(targetDict, sourceDict, deepCopy);
                }

                // Handle regular objects
                return MergeObjectProperties(target, source, deepCopy);
            }

            private static object MergeDictionaries(IDictionary target, IDictionary source, bool deepCopy)
            {
                foreach (var key in source.Keys)
                {
                    if (target.Contains(key))
                    {
                        var targetValue = target[key];
                        var sourceValue = source[key];

                        // VULNERABILITY: Recursive merge without depth check
                        if (targetValue != null && sourceValue != null &&
                            targetValue.GetType() == sourceValue.GetType() &&
                            !targetValue.GetType().IsPrimitive)
                        {
                            target[key] = MergeObjects(targetValue, sourceValue, deepCopy);
                        }
                        else
                        {
                            target[key] = sourceValue;
                        }
                    }
                    else
                    {
                        // VULNERABILITY: No validation of keys or values
                        target[key] = deepCopy ? DeepCopy(source[key]) : source[key];
                    }
                }

                return target;
            }

            private static object MergeObjectProperties(object target, object source, bool deepCopy)
            {
                var type = target.GetType();
                var properties = type.GetProperties(BindingFlags.Public | BindingFlags.Instance);

                foreach (var prop in properties)
                {
                    if (!prop.CanWrite || !prop.CanRead)
                        continue;

                    var sourceValue = prop.GetValue(source);
                    var targetValue = prop.GetValue(target);

                    if (sourceValue == null)
                        continue;

                    if (targetValue != null && !prop.PropertyType.IsPrimitive && prop.PropertyType != typeof(string))
                    {
                        // VULNERABILITY: Recursive merge on complex types
                        prop.SetValue(target, MergeObjects(targetValue, sourceValue, deepCopy));
                    }
                    else
                    {
                        // VULNERABILITY: Direct assignment without validation
                        prop.SetValue(target, deepCopy ? DeepCopy(sourceValue) : sourceValue);
                    }
                }

                return target;
            }

            private static object DeepCopy(object obj)
            {
                if (obj == null)
                    return null;

                // VULNERABILITY: Deep copy using serialization (can trigger gadgets!)
                using (var ms = new System.IO.MemoryStream())
                {
                    var formatter = new System.Runtime.Serialization.Formatters.Binary.BinaryFormatter();
                    formatter.Serialize(ms, obj);
                    ms.Position = 0;
                    return formatter.Deserialize(ms);
                }
            }

            /// <summary>
            /// Creates a circular reference payload for DoS or bypass.
            /// </summary>
            public static Dictionary<string, object> CreateCircularReference()
            {
                var dict = new Dictionary<string, object>
                {
                    ["name"] = "circular",
                    ["value"] = "test"
                };

                // VULNERABILITY: Circular reference
                dict["self"] = dict;

                return dict;
            }
        }

        #endregion

        #region Reflection-based Setting Injection

        /// <summary>
        /// Setting injection through reflection and dynamic invocation.
        /// VULNERABILITY: Allows calling setters and methods through reflection.
        ///
        /// BYPASS HINT: Use this to call private setters, invoke methods with side effects,
        /// or modify readonly fields through reflection.
        /// </summary>
        public static class ReflectionInjection
        {
            /// <summary>
            /// Invokes a method through reflection with user-provided arguments.
            /// </summary>
            public static object InvokeMethod(object target, string methodName, object[] arguments)
            {
                if (target == null || string.IsNullOrEmpty(methodName))
                    return null;

                try
                {
                    var type = target.GetType();

                    // VULNERABILITY: Search for method including private methods
                    var method = type.GetMethod(methodName,
                        BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance | BindingFlags.Static);

                    if (method == null)
                        return null;

                    // VULNERABILITY: Invoke without parameter validation
                    return method.Invoke(method.IsStatic ? null : target, arguments);
                }
                catch
                {
                    return null;
                }
            }

            /// <summary>
            /// Sets a field value including private and readonly fields.
            /// </summary>
            public static void SetFieldValue(object target, string fieldName, object value)
            {
                if (target == null || string.IsNullOrEmpty(fieldName))
                    return;

                try
                {
                    var type = target.GetType();

                    // VULNERABILITY: Access private and readonly fields
                    var field = type.GetField(fieldName,
                        BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance | BindingFlags.Static);

                    if (field != null)
                    {
                        // VULNERABILITY: Can modify readonly fields!
                        field.SetValue(field.IsStatic ? null : target, value);
                    }
                }
                catch { }
            }

            /// <summary>
            /// Batch injection of properties, fields, and method calls.
            /// </summary>
            public static void BatchInject(object target, Dictionary<string, InjectionAction> actions)
            {
                foreach (var kvp in actions)
                {
                    kvp.Value.Execute(target);
                }
            }

            public abstract class InjectionAction
            {
                public abstract void Execute(object target);
            }

            public class PropertyInjection : InjectionAction
            {
                public string PropertyName { get; set; }
                public object Value { get; set; }

                public override void Execute(object target)
                {
                    PropertyTraversal.SetPropertyByPath(target, PropertyName, Value);
                }
            }

            public class FieldInjection : InjectionAction
            {
                public string FieldName { get; set; }
                public object Value { get; set; }

                public override void Execute(object target)
                {
                    SetFieldValue(target, FieldName, Value);
                }
            }

            public class MethodInjection : InjectionAction
            {
                public string MethodName { get; set; }
                public object[] Arguments { get; set; }

                public override void Execute(object target)
                {
                    InvokeMethod(target, MethodName, Arguments);
                }
            }

            /// <summary>
            /// Creates an injection payload to execute a command via Process.
            /// </summary>
            public static Dictionary<string, InjectionAction> CreateProcessInjectionPayload(string command)
            {
                return new Dictionary<string, InjectionAction>
                {
                    ["SetFileName"] = new PropertyInjection
                    {
                        PropertyName = "StartInfo.FileName",
                        Value = "cmd.exe"
                    },
                    ["SetArguments"] = new PropertyInjection
                    {
                        PropertyName = "StartInfo.Arguments",
                        Value = "/c " + command
                    },
                    ["Start"] = new MethodInjection
                    {
                        MethodName = "Start",
                        Arguments = new object[0]
                    }
                };
            }
        }

        #endregion
    }
}

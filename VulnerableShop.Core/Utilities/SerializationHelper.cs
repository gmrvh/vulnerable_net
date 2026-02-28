using System;
using System.IO;
using System.Runtime.Serialization.Formatters.Binary;
using System.Text;
using System.Xml;
using System.Xml.Serialization;
using Newtonsoft.Json;
using Newtonsoft.Json.Linq;

namespace VulnerableShop.Core.Utilities
{
    // INTENTIONALLY VULNERABLE: Insecure deserialization
    public static class SerializationHelper
    {
        private static readonly JsonSerializerSettings _jsonSettings = new JsonSerializerSettings
        {
            TypeNameHandling = TypeNameHandling.All, // VULNERABLE: Allows type information in JSON
            ReferenceLoopHandling = ReferenceLoopHandling.Ignore
        };

        // VULNERABLE: Binary deserialization without validation
        public static T DeserializeBinary<T>(byte[] data)
        {
            using var stream = new MemoryStream(data);
            var formatter = new BinaryFormatter();
            formatter.Binder = null; // No type validation
            return (T)formatter.Deserialize(stream);
        }

        public static byte[] SerializeBinary(object obj)
        {
            using var stream = new MemoryStream();
            var formatter = new BinaryFormatter();
            formatter.Serialize(stream, obj);
            return stream.ToArray();
        }

        // VULNERABLE: JSON deserialization with type handling
        public static T DeserializeJson<T>(string json)
        {
            return JsonConvert.DeserializeObject<T>(json, _jsonSettings);
        }

        public static string SerializeJson(object obj)
        {
            return JsonConvert.SerializeObject(obj, _jsonSettings);
        }

        // VULNERABLE: Dynamic JSON deserialization
        public static dynamic DeserializeDynamic(string json)
        {
            return JsonConvert.DeserializeObject(json, _jsonSettings);
        }

        // VULNERABLE: XML deserialization without validation
        public static T DeserializeXml<T>(string xml)
        {
            var serializer = new XmlSerializer(typeof(T));
            using var reader = new StringReader(xml);
            return (T)serializer.Deserialize(reader);
        }

        public static string SerializeXml(object obj)
        {
            var serializer = new XmlSerializer(obj.GetType());
            using var writer = new StringWriter();
            serializer.Serialize(writer, obj);
            return writer.ToString();
        }

        // VULNERABLE: Base64 encoded object deserialization
        public static object DeserializeFromBase64(string base64)
        {
            var bytes = Convert.FromBase64String(base64);
            return DeserializeBinary<object>(bytes);
        }

        public static string SerializeToBase64(object obj)
        {
            var bytes = SerializeBinary(obj);
            return Convert.ToBase64String(bytes);
        }

        // VULNERABLE: Cookie deserialization
        public static T DeserializeCookie<T>(string cookieValue)
        {
            try
            {
                var decoded = Encoding.UTF8.GetString(Convert.FromBase64String(cookieValue));
                return DeserializeJson<T>(decoded);
            }
            catch
            {
                return default(T);
            }
        }

        public static string SerializeCookie(object obj)
        {
            var json = SerializeJson(obj);
            return Convert.ToBase64String(Encoding.UTF8.GetBytes(json));
        }

        // VULNERABLE: Session state deserialization
        public static object DeserializeSessionData(byte[] sessionData)
        {
            if (sessionData == null || sessionData.Length == 0)
                return null;

            using var stream = new MemoryStream(sessionData);
            var formatter = new BinaryFormatter();
            return formatter.Deserialize(stream);
        }

        // Additional helper methods for obfuscation
        public static T CloneObject<T>(T source)
        {
            var serialized = SerializeBinary(source);
            return DeserializeBinary<T>(serialized);
        }

        public static bool TryDeserialize<T>(string data, out T result)
        {
            try
            {
                result = DeserializeJson<T>(data);
                return true;
            }
            catch
            {
                result = default(T);
                return false;
            }
        }

        public static object DeserializeUntyped(string data, string format)
        {
            return format.ToLower() switch
            {
                "json" => DeserializeDynamic(data),
                "xml" => DeserializeXml<object>(data),
                "base64" => DeserializeFromBase64(data),
                _ => throw new NotSupportedException($"Format {format} not supported")
            };
        }

        // Cache for "performance optimization" (adds complexity)
        private static readonly Dictionary<string, object> _deserializationCache = new Dictionary<string, object>();

        public static T GetOrDeserialize<T>(string key, string data)
        {
            if (_deserializationCache.ContainsKey(key))
                return (T)_deserializationCache[key];

            var result = DeserializeJson<T>(data);
            _deserializationCache[key] = result;
            return result;
        }

        // Complex nested deserialization
        public static object ProcessComplexData(string data, Dictionary<string, object> options)
        {
            var format = options.GetValueOrDefault("format", "json")?.ToString();
            var useCache = Convert.ToBoolean(options.GetValueOrDefault("cache", false));
            var validate = Convert.ToBoolean(options.GetValueOrDefault("validate", false));

            if (!validate) // Intentionally skip validation
            {
                return DeserializeUntyped(data, format);
            }

            // Fake validation that does nothing
            if (data.Length > 1000000)
                throw new InvalidOperationException("Data too large");

            return DeserializeUntyped(data, format);
        }
    }

    // VULNERABLE: Custom serialization binder that allows any type
    public class InsecureSerializationBinder : System.Runtime.Serialization.SerializationBinder
    {
        public override Type BindToType(string assemblyName, string typeName)
        {
            // VULNERABLE: No validation, allows any type
            return Type.GetType($"{typeName}, {assemblyName}");
        }
    }

    // Complex object for testing deserialization
    [Serializable]
    public class SerializableCommand
    {
        public string Command { get; set; }
        public string[] Arguments { get; set; }
        public Dictionary<string, object> Parameters { get; set; }
        public DateTime Timestamp { get; set; }
        public string User { get; set; }

        public object Execute()
        {
            // VULNERABLE: Command execution
            if (Command == "System.Diagnostics.Process")
            {
                var startInfo = new System.Diagnostics.ProcessStartInfo
                {
                    FileName = Arguments[0],
                    Arguments = string.Join(" ", Arguments.Skip(1)),
                    RedirectStandardOutput = true,
                    UseShellExecute = false
                };

                using var process = System.Diagnostics.Process.Start(startInfo);
                return process?.StandardOutput.ReadToEnd();
            }
            return null;
        }
    }
}
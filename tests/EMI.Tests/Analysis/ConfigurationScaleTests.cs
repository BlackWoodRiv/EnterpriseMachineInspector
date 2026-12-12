using System.Diagnostics;
using System.Text;
using EMI.Domain;
using EMI.Infrastructure.Windows.Collectors;

internal static class ConfigurationScaleTests
{
    internal static void Run(Action<bool, string> check)
    {
        const int cap = ExplicitTextSelectionLimits.MaximumFileBytes;
        var stopwatch = Stopwatch.StartNew();
        long allocated = GC.GetAllocatedBytesForCurrentThread();
        int inspected = 0;
        foreach (var (format, prefix, suffix, status) in new[]
        {
            (InferenceInput.Json, "{\"DetailedErrors\":true,\"padding\":\"", "\"}", "Evaluated"),
            (InferenceInput.Json, "{/*", "*/}", "Evaluated"),
            (InferenceInput.Json, "{\"padding\":\"", "", "Malformed"),
            (InferenceInput.Xml, "<configuration><!--", "--></configuration>", "Evaluated"),
            (InferenceInput.Xml, "<Project><PropertyGroup><AssemblyName>", "</AssemblyName></PropertyGroup></Project>", "Evaluated"),
            (InferenceInput.Text, "Note=", " # Debug=true", "Evaluated")
        })
        {
            foreach (int length in new[] { 1024, 32768, cap - 1, cap, cap + 1 })
            {
                var bytes = Encoding.UTF8.GetBytes(prefix + new string('a', length - prefix.Length - suffix.Length) + suffix);
                var result = ConfigurationInference.CheckExplicitFile(format, bytes);
                check(result.Coverage == (length > cap ? "LimitExceeded" : status),
                    $"Expected bounded {format} handling at {length} bytes. Received {result.Coverage}.");
                inspected++;
            }
        }
        if (Environment.GetEnvironmentVariable("EMI_SCALE_RESULTS") == "1")
            Console.Error.WriteLine($"Configuration scale: {inspected} inputs, {stopwatch.ElapsedMilliseconds} ms, {GC.GetAllocatedBytesForCurrentThread() - allocated} allocated bytes.");
    }
}

using System.Globalization;
using System.Net;
using System.Text;
using EMI.Domain;

namespace EMI.Reporting;

public static partial class ReportWriter
{
    private static void AppendInventoryOverview(StringBuilder page, ScanReport report)
    {
        static string Encode(string value) => WebUtility.HtmlEncode(value);
        static string Bidi(string value) => "<bdi dir=\"auto\">" + Encode(value) + "</bdi>";
        static string Count(long? count) => count?.ToString("N0", CultureInfo.InvariantCulture) ?? "Not recorded";
        static string Bytes(long? count)
        {
            if (count is not long value) return "Not recorded";
            string[] units = ["B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"];
            double size = value;
            int unit = 0;
            while (size >= 1024 && unit < units.Length - 1) { size /= 1024; unit++; }
            return size.ToString("0.#", CultureInfo.InvariantCulture) + " " + units[unit];
        }
        // Select one unambiguous present observation; unrelated supplied sources and duplicate
        // or denied observations must not manufacture a KPI or a utilization chart.
        static object? Field(IEnumerable<Observation> rows, string field) =>
            rows.Where(row => row.Field == field).Take(2).ToArray() is
                [{ ValueStatus: "Present", Value: var value }] ? value : null;
        static long? Integral(object? value) => value switch
        {
            ulong i when i <= long.MaxValue => (long)i,
            long i when i >= 0 => i,
            int i when i >= 0 => i,
            uint i => i,
            _ => null
        };
        static IReadOnlyList<Observation> Rows(ScanReport report, string id) =>
            report.Runs.Where(run => run.Collector.Id == id).Take(2).ToArray() is [var run] &&
                run.Result.Status is RunStatus.Success or RunStatus.Partial ? run.Result.Observations : [];
        static string Text(object? value) => value is string text && !string.IsNullOrWhiteSpace(text) ? text : "Not recorded";
        static bool DriveRoot(string s) => s is [var letter, ':', '\\'] && char.IsAsciiLetter(letter);
        static string Meter(long? total, long? free)
        {
            if (total is not > 0 || free is null || free > total) return "Not comparable";
            double percent = 100d * (total.Value - free.Value) / total.Value;
            string value = percent.ToString("0.#", CultureInfo.InvariantCulture);
            return "<meter min=\"0\" max=\"100\" value=\"" + value + "\" aria-label=\"Used capacity percent\"></meter>" +
                " <strong>" + value + "% used</strong>";
        }
        void Metric(string title, string value, string note) => page.Append("<div class=\"metric\"><dt>")
            .Append(ReportIcon(title switch
            {
                "Processor model" or "CPU model" or "Installed RAM" => "chip",
                "Drive letters observed" => "drive",
                _ => "network"
            })).Append(title).Append("</dt><dd>").Append(Bidi(value)).Append("<span class=\"meta\">")
            .Append(Encode(note)).Append("</span></dd></div>");
        void Row(params string[] values)
        {
            page.Append("<tr>");
            foreach (string value in values) page.Append("<td>").Append(Bidi(value)).Append("</td>");
            page.Append("</tr>");
        }

        var hardware = Rows(report, "03").ToLookup(row => row.Entity, StringComparer.Ordinal);
        var storage = Rows(report, "04").ToLookup(row => row.Entity, StringComparer.Ordinal);
        var network = Rows(report, "06").ToLookup(row => row.Entity, StringComparer.Ordinal);
        long? installed = Integral(Field(hardware["memory"], "installedPhysical"));
        long? usable = Integral(Field(hardware["memory"], "usablePhysical"));
        long? available = Integral(Field(hardware["memory"], "availablePhysical"));
        page.Append("<section class=\"panel inventory-overview\" aria-labelledby=\"machine-overview\">" +
            "<p class=\"section-kicker\">Inventory · at a glance</p><h2 id=\"machine-overview\" tabindex=\"-1\">" + ReportIcon("chip") + "Machine inventory</h2>" +
            "<p class=\"eyeline\">From the current scan only. An unavailable measurement is not a zero.</p><dl class=\"inventory-metrics\">");
        Metric("CPU model", Text(Field(hardware["cpu:0"], "modelName")), "Cores: " +
            Count(Integral(Field(hardware["cpu"], "systemPhysicalCoreCount"))) + " · Logical: " +
            Count(Integral(Field(hardware["cpu"], "systemActiveLogicalProcessors"))));
        Metric("Installed RAM", Bytes(installed), "Usable: " + Bytes(usable) + " · Available: " + Bytes(available));
        Metric("Drive letters observed", Count(Integral(Field(storage["storage:driveLetters"], "listedDriveLetterCount"))),
            "Fixed letters sampled: " + Count(Integral(Field(storage["storage:fixedDriveLetters"], "fixedDriveLettersSampled"))));
        Metric("Network interfaces sampled", Count(Integral(Field(network["network:coverage"], "sampledAdapters"))),
            "IPv4 unicast: " + Count(Integral(Field(network["network:coverage"], "sampledIpv4UnicastAddresses"))) +
            " · IPv6 unicast: " + Count(Integral(Field(network["network:coverage"], "sampledIpv6UnicastAddresses"))));
        page.Append("</dl></section>");

        page.Append("<section class=\"panel\" aria-labelledby=\"storage-overview\"><p class=\"section-kicker\">Inventory · storage</p>" +
            "<h2 id=\"storage-overview\" tabindex=\"-1\">" + ReportIcon("drive") + "Drive capacity</h2>" +
            "<p class=\"eyeline\">Drive letters are not physical disk counts. Usage is shown only when capacity and free space are comparable.</p>");
        var volumes = storage.Where(group => DriveRoot(group.Key) &&
                group.Any(row => row.Field is "capacity" or "free" or "driveRootReady"))
            .GroupBy(group => char.ToUpperInvariant(group.Key[0]) + ":", StringComparer.Ordinal)
            .ToDictionary(group => group.Key, group => group.Count() == 1 ? group.First().AsEnumerable() : [], StringComparer.Ordinal);
        var listed = storage.Where(group => group.Key.StartsWith("storage:driveLetter:", StringComparison.Ordinal))
            .Select(group => (Letter: Field(group, "listedDriveLetter") as string, Type: Text(Field(group, "listedDriveType"))))
            .Where(item => item.Letter is [var drive, ':'] && char.IsAsciiLetter(drive))
            .GroupBy(item => item.Letter!, StringComparer.Ordinal)
            .ToDictionary(group => group.Key, group => group.Count() == 1 ? group.First().Type : "Not recorded", StringComparer.Ordinal);
        string[] drives = [.. listed.Keys.Union(volumes.Keys, StringComparer.Ordinal).Order(StringComparer.Ordinal)];
        if (drives.Length == 0) page.Append("<p>No drive-letter details were recorded.</p>");
        else
        {
            OpenGrid(page, "storage-summary", "Drive inventory", ["Drive", "Type", "File system", "Capacity", "Used", "Free", "Utilization"]);
            foreach (string drive in drives)
            {
                IEnumerable<Observation> rows = volumes.TryGetValue(drive, out var group) ? group : [];
                long? total = Integral(Field(rows, "capacity"));
                long? free = Integral(Field(rows, "free"));
                bool comparable = Field(rows, "capacityEvidence") is "Comparable" && total is > 0 && free is not null && free <= total;
                page.Append("<tr><th scope=\"row\">").Append(Bidi(drive)).Append("</th><td>")
                    .Append(Bidi(listed.GetValueOrDefault(drive, "Not recorded"))).Append("</td><td>")
                    .Append(Bidi(Text(Field(rows, "fileSystem")))).Append("</td><td>").Append(Bytes(total))
                    .Append("</td><td>").Append(Bytes(comparable ? total - free : null))
                    .Append("</td><td>").Append(Bytes(free)).Append("</td><td>")
                    .Append(comparable ? Meter(total, free) : "Not comparable").Append("</td></tr>");
            }
            CloseGrid(page);
        }
        page.Append("</section><section class=\"panel\" aria-labelledby=\"network-overview\"><p class=\"section-kicker\">Inventory · networking</p>" +
            "<h2 id=\"network-overview\" tabindex=\"-1\">" + ReportIcon("network") + "Network interfaces &amp; IP</h2>" +
            "<p class=\"eyeline\">Local configuration recorded by the scan; link state is not a reachability test. No live lookup.</p>");
        var adapters = network.Where(group => group.Key.StartsWith("adapter:", StringComparison.Ordinal) &&
                group.Any(row => row.Field is "name" or "interfaceType" or "operationalStatus"))
            .ToDictionary(group => group.Key, StringComparer.Ordinal);
        if (adapters.Count == 0) page.Append("<p>No interface detail was recorded.</p>");
        else
        {
            var addresses = new Dictionary<string, List<(string Role, string Family, string Address, long? Prefix)>>(StringComparer.Ordinal);
            foreach (var rows in network)
            {
                if (Field(rows, "address") is not string address || !IPAddress.TryParse(address, out var ip) || ip.ToString() != address)
                    continue;
                // Validate the association using the internal adapter key; do not copy it into the table.
                int split = rows.Key.LastIndexOf('/');
                if (split < 0 || !rows.Key.AsSpan(split + 1).SequenceEqual(address)) continue;
                int roleStart = split > 0 ? rows.Key.LastIndexOf('/', split - 1) : -1;
                if (roleStart < 0) continue;
                var key = rows.Key[..roleStart];
                if (!adapters.ContainsKey(key)) continue;
                string family = ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? "IPv4" : "IPv6";
                long? prefix = Integral(Field(rows, "prefixLength"));
                if (prefix > (family == "IPv4" ? 32 : 128)) prefix = null;
                if (!addresses.TryGetValue(key, out var records))
                    addresses.Add(key, records = []);
                records.Add((rows.Key[(roleStart + 1)..split], family, address, prefix));
            }

            OpenGrid(page, "adapter-summary", "Network interfaces and addresses",
                ["Interface", "Address", "Prefix", "Family", "Role", "Type", "Link state", "Reported speed", "IPv4 DHCP"]);
            foreach (var (key, adapter) in adapters)
            {
                long? speed = Integral(Field(adapter, "linkSpeed"));
                string name = Text(Field(adapter, "name")), type = Text(Field(adapter, "interfaceType"));
                string link = Text(Field(adapter, "operationalStatus"));
                string rate = speed is > 0 ? (speed.Value / 1e6).ToString("0.###", CultureInfo.InvariantCulture) + " Mbps" : "Not recorded";
                string dhcp = Field(adapter, "ipv4DhcpEnabled") is bool enabled
                    ? (enabled ? "Enabled" : "Disabled") : "Not recorded";
                if (addresses.TryGetValue(key, out var records))
                {
                    foreach (var (role, family, address, prefix) in records)
                        Row(name, address, Count(prefix), family, role, type, link, rate, dhcp);
                }
                else Row(name, "No address recorded", "—", "—", "—", type, link, rate, dhcp);
            }
            CloseGrid(page);
        }
        page.Append("</section>");
    }

    private static void OpenGrid(StringBuilder page, string id, string caption, string[] headers)
    {
        page.Append("<div class=\"table-scroll\" tabindex=\"0\" role=\"region\" aria-label=\"").Append(caption)
            .Append("\"><table id=\"").Append(id).Append("\" data-summary-grid><caption>").Append(caption)
            .Append("</caption><thead><tr>");
        foreach (string header in headers) page.Append("<th scope=\"col\">").Append(header).Append("</th>");
        page.Append("</tr></thead><tbody>");
    }

    private static void CloseGrid(StringBuilder page) => page.Append("</tbody></table></div>");
}

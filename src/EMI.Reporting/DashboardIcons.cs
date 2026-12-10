namespace EMI.Reporting;

public static partial class ReportWriter
{
    // Static, offline decoration only. No observation or module name becomes SVG markup.
    private static string ReportIcon(string kind)
    {
        string path = kind switch
        {
            "overview" => "M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z",
            "brief" => "M5 5h14v16H5z M9 5V3h6v2 M8 10h8 M8 14h8 M8 18h5",
            "chip" => "M7 7h10v10H7z M10 10h4v4h-4z M9 3v4 M15 3v4 M9 17v4 M15 17v4 M3 9h4 M3 15h4 M17 9h4 M17 15h4",
            "drive" => "M5 5h14l2 8v5H3v-5z M3 13h18 M7 16h1 M11 16h1",
            "network" => "M9 3h6v5H9z M3 16h6v5H3z M15 16h6v5h-6z M12 8v4 M6 16v-4h12v4",
            "coverage" => "M3 20h18 M6 16v-4 M12 16V7 M18 16V4",
            "search" => "M14 14l6 6 M16 10a6 6 0 1 1-12 0 6 6 0 0 1 12 0z",
            "folder" => "M3 6h7l2 2h9v12H3z M3 11h18",
            "terminal" => "M3 5h18v14H3z M6 9l3 3-3 3 M12 15h5",
            "desktop" => "M3 4h18v12H3z M12 16v4 M8 20h8",
            "users" => "M3 21v-2a5 5 0 0 1 5-5h3a5 5 0 0 1 5 5v2 M13 7a3 3 0 1 1-6 0 3 3 0 0 1 6 0z M17 14a4 4 0 0 1 4 4v3",
            "shield" => "M12 3l8 3v5c0 5-4 8-8 10-4-2-8-5-8-10V6z M8 12l3 3 5-6",
            "package" => "M12 3l9 5v8l-9 5-9-5V8z M3 8l9 5 9-5 M12 13v8 M8 5l9 5",
            "gear" => "M12 3v3 M12 18v3 M3 12h3 M18 12h3 M6 6l2 2 M16 16l2 2 M18 6l-2 2 M8 16l-2 2 M18 12a6 6 0 1 1-12 0 6 6 0 0 1 12 0z",
            "pulse" => "M2 12h5l3-7 4 14 3-7h5",
            "server" => "M4 4h16v6H4z M4 14h16v6H4z M7 7h2 M7 17h2",
            "sliders" => "M4 6h16 M4 12h16 M4 18h16 M8 4v4 M16 10v4 M11 16v4",
            "database" => "M20 6c0 2-4 3-8 3S4 8 4 6s4-3 8-3 8 1 8 3z M4 6v12c0 2 4 3 8 3s8-1 8-3V6 M4 12c0 2 4 3 8 3s8-1 8-3",
            "log" => "M6 3h9l3 3v15H6z M9 9h6 M9 13h6 M9 17h4",
            "certificate" => "M5 3h14v14H5z M8 7h8 M8 10h5 M15 14l2 7 2-2 2 1-2-6",
            "clock" => "M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0z M12 7v5l3 2",
            "start" => "M7 4l13 8-13 8z",
            "update" => "M20 8a8 8 0 1 0 0 8 M20 3v5h-5",
            "share" => "M12 15V3 M8 7l4-4 4 4 M5 12v8h14v-8",
            "lock" => "M5 10h14v10H5z M8 10V7a4 4 0 0 1 8 0v3 M12 14v2",
            "remote" => "M5 5h14v14H5z M9 15l6-6 M10 9h5v5",
            "layers" => "M12 3l9 5-9 5-9-5z M3 12l9 5 9-5 M3 16l9 5 9-5",
            "archive" => "M3 4h18v5H3z M5 9v11h14V9 M10 12h4",
            "environment" => "M4 5h16v14H4z M8 9h2l2 3-2 3H8 M14 15h3",
            "warning" => "M12 3l10 17H2z M12 9v4 M12 16h.1",
            "compare" => "M4 7h14 M15 4l3 3-3 3 M20 17H6 M9 14l-3 3 3 3",
            "checklist" => "M9 6h11 M9 12h11 M9 18h11 M3 6l1 1 2-3 M3 12l1 1 2-3 M3 18l1 1 2-3",
            _ => "M5 4h14v16H5z M8 8h8 M8 12h8 M8 16h5"
        };
        return "<svg class=\"report-icon\" viewBox=\"0 0 24 24\" aria-hidden=\"true\" focusable=\"false\"><path d=\"" +
            path + "\"></path></svg>";
    }

    private static string ModuleIcon(string id) => ReportIcon(id switch
    {
        "01" => "terminal", "02" => "desktop", "03" or "26" => "chip", "04" => "drive",
        "05" => "users", "06" or "33" => "network", "07" or "22" => "shield",
        "08" or "15" or "29" => "package", "09" => "gear", "10" or "32" or "35" => "pulse",
        "11" => "server", "12" => "search", "13" => "sliders", "14" => "database",
        "16" or "18" => "log", "17" or "37" => "certificate", "19" => "folder",
        "20" or "38" => "clock", "21" => "start", "23" => "update", "24" => "share",
        "25" => "lock", "27" => "remote", "28" => "layers", "30" => "archive",
        "31" => "environment", "34" => "warning", "36" or "39" => "compare", "40" => "checklist",
        _ => "brief"
    });
}

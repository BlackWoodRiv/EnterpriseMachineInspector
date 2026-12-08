using EMI.Application;

internal static class ProfileTests
{
    internal static void Run(Action<bool, string> check)
    {
        var focusedProfiles = new (string Name, string Ids)[]
        {
            ("quick", "01 02 03 04 06 08 09 35"),
            ("standard", "01 02 03 04 05 06 07 08 09 10 11 17 18 20 21 22 23 26 27 31 35 38"),
            ("security", "01 05 06 07 17 18 20 21 22 24 25 26 27 34 40"),
            ("iis", "01 06 10 11 12 13 14 15 16 17 18 32 33"),
            ("application", "12 13 14 15 16 32 33"),
            ("database", "14 15 16 33"),
            ("network", "06 07 10 24 27"),
            ("performance", "03 04 06 10 35"),
            ("filesystem", "04 19")
        };

        foreach (var (name, ids) in focusedProfiles)
        {
            check(Catalog.ForProfile(name).Select(module => module.Id).SequenceEqual(ids.Split(' ')),
                $"Profile {name} follows the plan order and membership");
        }

        check(Catalog.ForProfile("full").SequenceEqual(Catalog.All) &&
            Catalog.ForProfile("deep").SequenceEqual(Catalog.All),
            "Full and deep retain coverage entries for all catalog modules");
        check(Catalog.NamedProfiles.Count == 11 && !Catalog.IsNamedProfile("custom") &&
            !Catalog.IsNamedProfile("invalid"), "Custom selection requires explicit module IDs");
    }
}

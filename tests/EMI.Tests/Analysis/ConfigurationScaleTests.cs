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
        static InferenceResult Ini(string input) =>
            ConfigurationInference.CheckIniExplicitFile(Encoding.UTF8.GetBytes(input));
        var colonIni = Ini("[one]\nmode: sample");
        check(colonIni.Coverage == "PartialCoverage" && colonIni.Findings.Any(f => f.Id == "T09" &&
            f.Outcome == "SupplementalEvidence" && f.Location is { Line: 2 }),
            "Colon-delimited INI is recognized without claiming dialect conformance.");
        check(Ini("[one]\nmode: sample\nmode=other").Findings.Any(f => f.Id == "T09" &&
            f.Outcome == "AmbiguousDeclaration"), "Mixed INI separators preserve duplicate diagnostics.");
        var distinct = Ini("[first]\nMode=one\n[second]\nMode=two\n;Mode=ignored");
        check(distinct.Coverage == "Evaluated" &&
            distinct.Findings.Any(f => f.Id == "T08" && f.Outcome == "InferredFromStructure") &&
            distinct.Findings.Any(f => f.Id == "T09" && f.Outcome == "InferredFromStructure"),
            "INI permits the same assignment name in different sections.");
        var duplicate = Ini("[first]\nMode=one\nmode=two");
        check(duplicate.Coverage == "PartialCoverage" &&
            duplicate.Findings.Any(f => f.Id == "T09" && f.Outcome == "AmbiguousDeclaration" &&
                f.Basis.Contains("line 3")), "INI reports repeated assignments without disclosing names or values.");
        var repeated = Ini("[first]\nMode=one\n[FIRST]\nOther=two");
        check(repeated.Coverage == "PartialCoverage" &&
            repeated.Findings.Any(f => f.Id == "T08" && f.Outcome == "AmbiguousDeclaration"),
            "INI repeated sections remain ambiguous.");
        var unsupported = Ini("[first]\nMode=one\nnot an assignment");
        check(unsupported.Coverage == "PartialCoverage" &&
            unsupported.Findings.Any(f => f.Id == "T09" && f.Outcome == "SupplementalEvidence"),
            "INI unsupported dialect syntax is not complete coverage.");
        check(Ini(";[fake]\n#Mode=one").Findings.All(f => f.Id is not ("T08" or "T09")),
            "INI comments do not become active structural declarations.");
        check(Ini("[" + new string('x', 1025) + "]\nmode=one").Coverage == "PartialCoverage",
            "Overlong INI section identity stays partial.");
        check(Ini(new string('x', 1025) + "=one").Coverage == "PartialCoverage",
            "Overlong INI assignment identity stays partial.");
        check(ConfigurationInference.CheckIniExplicitFile(new byte[cap + 1]).Coverage == "LimitExceeded",
            "INI preserves the explicit file byte limit.");
        check(Ini(new string('\n', 2048)).Coverage == "LimitExceeded",
            "INI preserves the line limit.");
        check(Ini("unrecognized directive").Findings.Any(f => f.Id == "T09" &&
            f.Outcome == "SupplementalEvidence" && f.Location is { Line: 1 }),
            "INI unsupported-only input retains a normalized diagnostic location.");
        check(Ini("[one]\r\nmode=one\r[ONE]\u2028mode=two").Findings.Any(f =>
            f.Id == "T08" && f.Outcome == "AmbiguousDeclaration" && f.Location is { Line: 3 }),
            "Bounded line splitting preserves INI locations across supported newline forms.");
        check(ExplicitTextSelectionLimits.MaximumProjectFileBytes == 100 * 1024 * 1024,
            "Automatic project file limit is exactly 100 MiB.");
        var largerJson = Encoding.UTF8.GetBytes("{\"padding\":\"" + new string('a', 150 * 1024) + "\",\"DetailedErrors\":true}");
        var projectJson = ConfigurationInference.CheckExplicitFile(InferenceInput.Json, largerJson, projectFile: true);
        check(projectJson.Coverage == "Evaluated" && projectJson.Findings.Any(f => f.Id == "J12"),
            "Automatic project JSON assessment reads beyond the former 100 KiB threshold.");
        check(ConfigurationInference.CheckExplicitFile(InferenceInput.Json, largerJson).Coverage == "LimitExceeded",
            "The separate explicit-file CLI retains its original byte limit.");
        var largerXml = Encoding.UTF8.GetBytes("<configuration><!--" + new string('a', 150 * 1024) + "--><system.web><compilation debug=\"true\"/></system.web></configuration>");
        var projectXml = ConfigurationInference.CheckExplicitFile(InferenceInput.Xml, largerXml, projectFile: true);
        check(projectXml.Coverage == "Evaluated" && projectXml.Findings.Any(f => f.Id == "X01"),
            "Automatic project XML assessment reads beyond the former threshold.");
        var largerIni = Encoding.UTF8.GetBytes(";" + new string('a', 150 * 1024) + "\n[Section]\nMode=one");
        var projectIni = ConfigurationInference.CheckIniExplicitFile(largerIni, projectFile: true);
        check(projectIni.Coverage == "Evaluated" && projectIni.Findings.Any(f => f.Id == "T09"),
            "Automatic project INI analysis accepts files beyond the former threshold.");
        static InferenceResult Structure(string input, bool yaml) =>
            ConfigurationInference.CheckStructuredTextFile(Encoding.UTF8.GetBytes(input), yaml);
        foreach (string integer in new[] { "9223372036854775807", "-9223372036854775808", "0x7fff_ffff_ffff_ffff" })
            check(Structure("mode=" + integer, false).Coverage == "Evaluated", "TOML signed 64-bit integer boundary.");
        foreach (string integer in new[] { "9223372036854775808", "-9223372036854775809", "0x8000000000000000" })
            check(Structure("mode=" + integer, false).Coverage == "PartialCoverage", "Out-of-profile TOML integers stay partial.");
        var toml = Structure("[one]\nmode=true\n[two]\nmode=false", false);
        check(toml.Coverage == "Evaluated" && toml.Findings.Any(f => f.Id == "T09" && f.Outcome == "InferredFromStructure"),
            "TOML assignment names may repeat in different tables.");
        var tomlDuplicate = Structure("[one]\nmode=true\nmode=false", false);
        check(tomlDuplicate.Coverage == "PartialCoverage" && tomlDuplicate.Findings.Any(f => f.Id == "T09" &&
            f.Outcome == "AmbiguousDeclaration" && f.Basis.Contains("line 3")), "TOML duplicate assignment is ambiguous.");
        check(Structure("[one]\nmode=true\n[one]", false).Coverage == "PartialCoverage",
            "TOML repeated table is partial coverage.");
        check(Structure("items=[1, 2]", false).Coverage == "Evaluated",
            "TOML single-line arrays are supported.");
        check(Structure("items=[1, 'sample', [true, false,], 0xFF, 0o17, 0b10, 1_000, -1.25e+3, +inf, nan,] # note", false).Coverage == "Evaluated",
            "TOML nested mixed arrays, bases, separators, exponents and special floats are recognized structurally.");
        check(Structure("mode=\"escaped \\\" quote and \\u0041\" # note", false).Coverage == "Evaluated",
            "TOML basic strings support recognized escapes and Unicode scalar escapes.");
        check(Structure("mode='literal \\ value # inside'", false).Coverage == "Evaluated",
            "TOML literal strings preserve literal backslashes and comment-like characters.");
        foreach (string invalid in new[] { "01", "1__2", "1_", "+0x1", "0b2", "0x", "1.", ".5", "1e", "1 2",
            "[1,,2]", "[1 2]", "[1,", "\"\\q\"", "\"\\uD800\"", "\"\\U00110000\"", "{a=1,}", "{a=1,a=2}", "{a=}", "{a.b=1,a=2}" })
            check(Structure("mode=" + invalid, false).Coverage == "PartialCoverage",
                "Invalid or unsupported TOML scalar is never treated as complete: " + invalid);
        check(Structure("mode=" + new string('[', 18) + "0" + new string(']', 18), false).Coverage == "PartialCoverage",
            "Nested TOML arrays respect the structural depth budget.");
        check(Structure("mode=[\n  1,\n  2\n]", false).Coverage == "Evaluated",
            "Bounded multiline TOML arrays are recognized.");
        check(Structure("mode=[ # start\n  1, # comment\n  [2,\n  3,],\n]\nnext=true", false).Coverage == "Evaluated",
            "Multiline arrays support comments, nesting and a subsequent assignment.");
        check(Structure("mode=[\n 1,\n]\nmode=false", false).Findings.Any(f => f.Id == "T09" &&
            f.Outcome == "AmbiguousDeclaration" && f.Location is { Line: 4 }),
            "The following declaration retains its source line for duplicate detection.");
        check(Structure("mode=[\n1\nnext=true", false).Coverage == "PartialCoverage",
            "An unfinished multiline array cannot consume a subsequent assignment.");
        check(Structure("mode=[\n" + new string('\n', 64) + "1]", false).Coverage == "PartialCoverage",
            "Multiline arrays remain bounded to 64 physical lines.");
        check(Structure("mode={a=1,b={x=true},c=[2,3],d={}}", false).Coverage == "Evaluated",
            "Single-line inline tables support independent nested bare keys.");
        check(Structure("mode=[{a=1},{a=2}]", false).Coverage == "Evaluated",
            "Inline table keys are independent between array elements.");
        foreach (string temporal in new[] { "2024-02-29", "12:34:56.123456789", "2024-01-02T03:04:05Z",
            "2024-01-02 03:04:05+05:30", "2024-01-02t03:04:05", "2024-01-02T03:04:05-03:00" })
            check(Structure("mode=" + temporal, false).Coverage == "Evaluated", "TOML valid temporal literal.");
        foreach (string temporal in new[] { "2023-02-29", "25:00:00", "12:60:00", "2024-01-02T03:04:05+24:00",
            "2024-01-02T03:04:05+01:60", "2024-01-02T03:04", "2024-13-01" })
            check(Structure("mode=" + temporal, false).Coverage == "PartialCoverage", "TOML invalid temporal literal.");
        check(Structure("mode=\"\"\"sample\"\"\"", false).Coverage == "Evaluated",
            "A bounded top-level TOML basic multiline string is recognized structurally.");
        check(Structure("mode='''first\nsecond # literal\n'''\nnext=true", false).Coverage == "Evaluated",
            "A literal multiline string preserves its structural boundary.");
        check(Structure("mode=\"\"\"first\\\n  second \\u0041\n\"\"\" # note\nnext=true", false).Coverage == "Evaluated",
            "A basic multiline string accepts supported escapes and continuation.");
        var multiline = Structure("mode=\"\"\"\nmode=false\n# note\n\"\"\"\nnext=true", false);
        check(multiline.Coverage == "Evaluated" && multiline.Findings.All(f => f.Id == "T09"),
            "Line-oriented findings are withheld for documents with recognized multiline strings.");
        check(Structure("mode='''one\n two\n'''\nmode=false", false).Findings.Any(f => f.Id == "T09" &&
            f.Outcome == "AmbiguousDeclaration" && f.Location is { Line: 4 }),
            "The declaration following a multiline string retains its original line number.");
        foreach (string invalidString in new[] { "mode=\"\"\"unfinished", "mode=\"\"\"\\q\"\"\"",
            "mode=\"\"\"\\uD800\"\"\"", "mode='''sample''' trailing", "mode='''sample''''''",
            "mode='''\n" + new string('\n', 64) + "'''" })
            check(Structure(invalidString, false).Coverage == "PartialCoverage",
                "Malformed or over-budget TOML multiline strings stay partial.");
        var oversizedMultiline = ConfigurationInference.CheckStructuredTextFile(
            Encoding.UTF8.GetBytes("mode='''" + new string('x', 32 * 1024) + "'''"), false, projectFile: true);
        check(oversizedMultiline.Coverage == "PartialCoverage",
            "The internal multiline character budget remains separate from the project file byte limit.");
        check(Structure("mode=[\"\"\"nested\"\"\"]", false).Coverage == "Evaluated",
            "Nested multiline strings are recognized in TOML arrays.");
        check(Structure("mode=[\n \"\"\"first\nsecond\"\"\",\n '''literal\ntext'''\n]\nnext=true", false).Coverage == "Evaluated",
            "Nested multiline values preserve array boundaries and the next declaration.");
        check(Structure("mode={a=\"\"\"first\nsecond\"\"\"}\nnext=true", false).Coverage == "Evaluated",
            "Inline tables can contain a multiline string value.");
        check(Structure("mode=[\"\"\"bad\\q\"\"\"]", false).Coverage == "PartialCoverage",
            "Invalid nested multiline escapes stay partial.");
        var brokenMultiline = Structure("mode=[\n \"\"\"unfinished\n# Debug=true", false);
        check(brokenMultiline.Coverage == "PartialCoverage" &&
            brokenMultiline.Findings.All(f => f.Id == "T09"),
            "An unfinished nested multiline value cannot contribute comment findings.");
        check(Structure("invalid syntax\n# Debug=true\nmode=\"\"\"unfinished", false).Findings.All(f => f.Id == "T09"),
            "Unsupported TOML syntax prevents unverified comment evidence when later string boundaries are unknown.");
        check(Structure("[[a]]\nx=1\n[[a]]\nx=2\n[a.details]\ny=3", false).Coverage == "Evaluated",
            "Array-table elements have independent keys and child tables.");
        check(Structure("[[a]]\n[[a.b]]\nx=1\n[[a]]\n[[a.b]]\nx=2", false).Coverage == "Evaluated",
            "Nested array tables follow the latest parent element.");
        foreach (string conflict in new[] { "a=[]\n[[a]]", "[a]\n[[a]]", "[[a]]\n[a]", "[[a]]\nx=1\nx=2" })
            check(Structure(conflict, false).Coverage == "PartialCoverage",
                "Array-table namespace collisions and duplicate element keys stay partial.");
        check(Structure("a.b=1\na.c=2\n\"a.b\"=3\n'quoted key'=4\n\"\"=5", false).Coverage == "Evaluated",
            "Dotted paths, literal dots in quoted keys, quoted spaces and empty quoted keys remain distinct.");
        check(Structure("[a.b]\nx=1\n[a]\ny=2", false).Coverage == "Evaluated",
            "An implicit parent table may receive its explicit header later.");
        check(Structure("[\"a.b\"]\nx=1\n[a.b]\nx=2", false).Coverage == "Evaluated",
            "Quoted dots in headers are not path delimiters.");
        check(Structure("mode={a.b=1,a.c=2,'a.b'=3}", false).Coverage == "Evaluated",
            "Inline table paths use the same normalized identity rules.");
        foreach (string conflict in new[] { "a=1\na.b=2", "a.b=1\na=2", "a.b=1\n[a]", "a=1\n[a.b]",
            "[a]\nx=1\n[a]", "name=1\n\"name\"=2", "name=1\n\"n\\u0061me\"=2", "[a]\nx=1\n['a']",
            "mode={a.b=1,a.b=2}", "mode={a=1,a.b=2}" })
            check(Structure(conflict, false).Coverage == "PartialCoverage", "TOML conflicting namespace is not complete.");
        check(Structure("a..b=1", false).Coverage == "PartialCoverage" &&
            Structure("\"bad\\q\"=1", false).Coverage == "PartialCoverage" &&
            Structure("[[a]\nx=1", false).Coverage == "PartialCoverage",
            "Invalid keys and incomplete array-table headers remain explicitly partial.");
        check(Structure("items:\n  - name: one\n    mode: true\n  - name: two\n    mode: false", true).Coverage == "Evaluated",
            "Compact sequence mappings have independent item scopes.");
        check(Structure("items:\n  - name: one\n    name: two", true).Findings.Any(f =>
            f.Id == "T09" && f.Outcome == "AmbiguousDeclaration" && f.Location is { Line: 3 }),
            "Repeated compact mapping keys remain ambiguous.");
        check(Structure("base: &a {mode: true}\nother:\n  <<: *a\n  mode: false", true).Findings.Any(f =>
            f.Id == "T09" && f.Outcome == "SupplementalEvidence" && f.Description.Contains("Merge declaration")),
            "Merge declaration targeting a known flow mapping is recognized without resolution.");
        check(Structure("base: &a {mode: true}\nother:\n  <<: [*a]", true).Coverage == "PartialCoverage",
            "Merge lists remain unresolved even when anchors are known.");
        check(Structure("base: &a true\nother:\n  <<: *a", true).Coverage == "PartialCoverage",
            "A scalar anchor is not treated as a mapping merge target.");
        var yaml = Structure("one:\n  mode: true\ntwo:\n  mode: false", true);
        check(yaml.Coverage == "Evaluated" && yaml.Findings.Any(f => f.Id == "T09" && f.Outcome == "InferredFromStructure"),
            "YAML indentation creates independent mapping scopes.");
        var yamlDuplicate = Structure("one:\n  mode: true\n  mode: false", true);
        check(yamlDuplicate.Coverage == "PartialCoverage" && yamlDuplicate.Findings.Any(f => f.Id == "T09" &&
            f.Outcome == "AmbiguousDeclaration"), "YAML duplicate mapping key is ambiguous.");
        check(Structure("one: true\n  mode: false", true).Coverage == "PartialCoverage",
            "YAML scalar cannot introduce a nested mapping in this subset.");
        var block = Structure("one: |\n  mode: true\n  # Debug=true\nnext: true", true);
        check(block.Coverage == "Evaluated" && block.Findings.All(f => f.Id == "T09"),
            "YAML block scalar content never contributes line-oriented findings.");
        check(Structure("one: >-\n  first\n  second\none: true", true).Findings.Any(f =>
            f.Id == "T09" && f.Outcome == "AmbiguousDeclaration" && f.Location is { Line: 4 }),
            "The declaration following a block scalar retains its source line.");
        check(Structure("one: |2\n  fixture\nnext: true", true).Coverage == "Evaluated",
            "Explicit block scalar indentation is recognized.");
        check(Structure("parent:\n  one: >-2\n    fixture\n  next: true", true).Coverage == "Evaluated",
            "Explicit indentation is relative to the enclosing mapping and accepts chomping before the digit.");
        check(Structure("one: |2+\n  # Debug=true\nnext: true", true).Findings.All(f => f.Id == "T09"),
            "A block scalar with explicit indentation cannot contribute misleading comment findings.");
        foreach (string marker in new[] { "|0", "|22", ">++", "|2-+", "|x" })
            check(Structure("one: " + marker + "\n  fixture", true).Coverage == "PartialCoverage",
                "Invalid block scalar indicators stay partial.");
        check(Structure("one: |3\n  fixture", true).Coverage == "PartialCoverage",
            "Under-indented explicit scalar content stays partial.");
        check(Structure("one: |\n    \n  fixture", true).Coverage == "PartialCoverage",
            "Leading blank indentation cannot exceed inferred content indentation.");
        check(Structure("one: |2\n    more\n  less\nnext: true", true).Coverage == "Evaluated",
            "More-indented scalar content can precede content at the explicit indentation.");
        check(Structure("one: |\n    first\n  second", true).Coverage == "PartialCoverage",
            "Inconsistent block scalar indentation is not complete coverage.");
        check(Structure("one: {a: [one, {b: true}], c: []}", true).Coverage == "Evaluated",
            "Nested flow mappings and sequences have independent scopes.");
        check(Structure("one: {a: true, a: false}", true).Coverage == "PartialCoverage",
            "Duplicate flow mapping keys stay partial.");
        check(Structure("one: &a true\ntwo: [*a, {nested: *a}]", true).Coverage == "Evaluated",
            "Backward aliases in nested flow structures are recognized without expansion.");
        check(Structure("one: [*missing]", true).Coverage == "PartialCoverage",
            "Unresolved aliases in flow collections stay partial.");
        check(Structure("one: " + new string('[', 17) + "true" + new string(']', 17), true).Coverage == "PartialCoverage",
            "YAML flow collection depth remains bounded.");
        check(Structure("# mode: true", true).Findings.All(f => f.Id != "T09"),
            "YAML comments are not structural assignments.");
        check(Structure("one: &anchor true\ntwo: *anchor", true).Coverage == "Evaluated",
            "A declared YAML anchor and backward alias are recognized structurally, never expanded.");
        check(Structure("one: *missing", true).Coverage == "PartialCoverage",
            "An unresolved alias stays partial.");
        check(Structure("one: &a true\ntwo: &a false", true).Coverage == "PartialCoverage",
            "Repeated anchor labels remain outside the conservative subset.");
        check(Structure("items:\n  - one\n  - two\nnext: true", true).Coverage == "Evaluated",
            "Indented block sequences of simple scalars are recognized.");
        check(Structure("items: [one, 'two, three', true,]\nempty: []", true).Coverage == "Evaluated",
            "Bounded simple flow sequences support quoted commas and empty arrays.");
        check(Structure("items: [one,,two]", true).Coverage == "PartialCoverage",
            "Empty intermediate flow sequence entries stay partial.");
        check(Structure("items:\n  - one\n  key: two", true).Coverage == "PartialCoverage",
            "A structural scope cannot mix mapping and sequence items.");
        check(Structure("unsupported syntax\n# Debug=true\nnote: |\n  # Debug=true", true).Findings.All(f => f.Id == "T09"),
            "Unresolved YAML structure cannot establish subsequent comment boundaries.");
        var malformedEmbedded = ConfigurationInference.CheckExplicitFile(InferenceInput.Text,
            Encoding.UTF8.GetBytes("header\n{\"DetailedErrors\":true, invalid}\nfooter"));
        check(malformedEmbedded.Coverage == "PartialCoverage" &&
            malformedEmbedded.Findings.Any(f => f.Id == "J23" && f.Location is { Line: 2 }),
            "Malformed balanced embedded JSON retains only supplemental parse diagnostics with rebased location.");
        check(malformedEmbedded.CriteriaAvailable == ConfigurationInference.Catalog.Count(c =>
            c.Format is InferenceInput.Json or InferenceInput.Text),
            "Malformed balanced fragments account for attempted JSON diagnostic criteria.");
        static InferenceResult Properties(string content) =>
            ConfigurationInference.CheckPropertiesFile(Encoding.UTF8.GetBytes(content));
        var properties = Properties("one:alpha\ntwo beta\nthree=gamma");
        check(properties.Coverage == "Evaluated" && properties.Findings.Any(f => f.Id == "T09" &&
            f.Outcome == "InferredFromStructure"), "Properties accepts colon, whitespace and equals separators.");
        var duplicateProperty = Properties("mode=one\nm\\u006fde=two");
        check(duplicateProperty.Coverage == "PartialCoverage" && duplicateProperty.Findings.Any(f => f.Id == "T09" &&
            f.Outcome == "AmbiguousDeclaration" && f.Basis.Contains("line 2")), "Escaped keys participate in duplicate detection.");
        check(Properties("one\\:two=alpha\none\\:two=beta").Coverage == "PartialCoverage",
            "Escaped separators remain inside a Properties key.");
        check(Properties("Mode=one\nmode=two").Coverage == "Evaluated", "Properties keys are case-sensitive.");
        check(Properties("one=alpha\\\n  beta\nsecond=gamma").Coverage == "Evaluated",
            "Properties continued lines form one logical assignment.");
        check(Properties("one=\\u00xx").Coverage == "PartialCoverage", "Invalid Unicode escape is incomplete coverage.");
        check(Properties("one=alpha\\").Coverage == "PartialCoverage", "Incomplete continuation is reported.");
        check(Properties("one=1\r\nother=2\rone=3").Findings.Any(f => f.Id == "T09" &&
            f.Outcome == "AmbiguousDeclaration" && f.Location is { Line: 3 }),
            "Properties line splitting preserves duplicate evidence across newline forms.");
        var propertyComments = Properties("! Debug=true\n# DetailedErrors=true");
        check(propertyComments.Findings.Any(f => f.Id == "T16" && f.Outcome == "Commented") &&
            propertyComments.Findings.Any(f => f.Id == "T17" && f.Outcome == "Commented") &&
            propertyComments.Findings.All(f => f.Id != "T09"), "Properties comment markers are separated from assignments.");
        var propertyPrivate = Properties("fixture\\u003akey=PRIVATE_FIXTURE");
        check(!System.Text.Json.JsonSerializer.Serialize(propertyPrivate).Contains("PRIVATE_FIXTURE"),
            "Properties values stay out of normalized findings.");
        foreach (string separator in new[] { "\r\n", "\r", "\n", "\f", "\u0085", "\u2028", "\u2029" })
        {
            check(ConfigurationInference.CheckExplicitFile(InferenceInput.Text,
                Encoding.UTF8.GetBytes(string.Join(separator, Enumerable.Repeat("x", 2048)))).Coverage == "Evaluated",
                "Exactly 2048 logical lines are supported.");
            check(ConfigurationInference.CheckExplicitFile(InferenceInput.Text,
                Encoding.UTF8.GetBytes(string.Join(separator, Enumerable.Repeat("x", 2049)))).Coverage == "LimitExceeded",
                "All supported newline forms enforce the logical line cap.");
        }
        check(ConfigurationInference.CheckExplicitFile(InferenceInput.Text, new byte[0]).Coverage == "Empty",
            "Empty input remains distinct from the line budget.");
        var manyLines = Encoding.UTF8.GetBytes(new string('\n', 1024 * 1024));
        check(ConfigurationInference.CheckExplicitFile(InferenceInput.Text, manyLines, projectFile: true).Coverage == "LimitExceeded",
            "Large newline-only files stop before splitting into a large line array.");
        var tomlComments = Structure("mode=true# Debug=true\n# DetailedErrors=true", false);
        check(tomlComments.Coverage == "Evaluated" &&
            tomlComments.Findings.Any(f => f.Id == "T16" && f.Outcome == "Commented") &&
            tomlComments.Findings.Any(f => f.Id == "T17" && f.Outcome == "Commented"),
            "TOML hash comments preserve comment-specific evidence even without whitespace.");
        var yamlComments = Structure("mode: true # Debug=true\n# DetailedErrors=true", true);
        check(yamlComments.Findings.Any(f => f.Id == "T16" && f.Outcome == "Commented") &&
            yamlComments.Findings.Any(f => f.Id == "T17" && f.Outcome == "Commented"),
            "YAML hash comment evidence is preserved.");
        check(Structure("mode: value ; Debug=true", true).Findings.All(f => f.Id != "T16"),
            "A semicolon in YAML is not a comment delimiter.");
        check(Structure("mode: value // Debug=true", true).Findings.All(f => f.Id != "T16"),
            "A double slash in YAML is not a comment delimiter.");
        check(Structure("mode=\"value # Debug=true\"", false).Findings.All(f => f.Id != "T16"),
            "A hash inside a TOML quoted value is not a comment.");
        var jsonPosition = ConfigurationInference.CheckExplicitFile(InferenceInput.Json,
            Encoding.UTF8.GetBytes("{\n  \"DetailedErrors\":true\n}")).Findings.Single(f => f.Id == "J12");
        check(jsonPosition.Location is { Line: 2, Column: 3, ColumnUnit: "Utf8Byte" },
            "JSON evidence points to the property in UTF-8 byte coordinates.");
        var nestedPosition = ConfigurationInference.CheckExplicitFile(InferenceInput.Json,
            Encoding.UTF8.GetBytes("{\"Logging\":{\"LogLevel\":{\n  \"Default\":\"Debug\"}}}")).Findings.Single(f => f.Id == "J01");
        check(nestedPosition.Location is { Line: 2, Column: 3 }, "Nested JSON paths retain their property position.");
        var duplicatePosition = ConfigurationInference.CheckExplicitFile(InferenceInput.Json,
            Encoding.UTF8.GetBytes("{\"DetailedErrors\":true,\"DetailedErrors\":false}")).Findings.Single(f => f.Id == "J12");
        check(duplicatePosition.Location is null, "Ambiguous JSON declarations have no single claimed location.");
        var xmlPosition = ConfigurationInference.CheckExplicitFile(InferenceInput.Xml,
            Encoding.UTF8.GetBytes("<configuration><system.web>\n<compilation debug=\"true\"/>\n</system.web></configuration>"))
            .Findings.Single(f => f.Id == "X01");
        check(xmlPosition.Location is { Line: 2, Column: > 0, ColumnUnit: "XmlReaderCharacter" },
            "XML coordinates distinguish reader characters from UTF-8 bytes.");
        var embeddedPosition = ConfigurationInference.CheckExplicitFile(InferenceInput.Text,
            Encoding.UTF8.GetBytes("prefix\n{\n\"DetailedErrors\":true\n}\nsuffix")).Findings.Single(f => f.Id == "J12");
        check(embeddedPosition.Location is { Line: 3, Column: null },
            "Embedded normalized JSON is rebased to the original source line without a misleading byte column.");
        check(Properties("one=1\none=2").Findings.Single(f => f.Id == "T09").Location is { Line: 2 },
            "Properties duplicate evidence has a normalized logical-line position.");
        // Synthetic padding, not a file from the host, exercises the exact advertised byte boundary.
        int projectCap = ExplicitTextSelectionLimits.MaximumProjectFileBytes;
        byte[] boundary = new byte[projectCap + 1];
        Array.Fill(boundary, (byte)' ');
        "{\"DetailedErrors\":true}"u8.CopyTo(boundary);
        var atLimit = ConfigurationInference.CheckExplicitFile(InferenceInput.Json, boundary.AsMemory(0, projectCap), projectFile: true);
        check(atLimit.Coverage == "Evaluated" && atLimit.Findings.Any(f => f.Id == "J12"),
            "A synthetic JSON document at exactly 100 MiB is evaluated.");
        check(ConfigurationInference.CheckExplicitFile(InferenceInput.Json, boundary, projectFile: true).Coverage == "LimitExceeded",
            "A document one byte above the automatic project limit is rejected.");
        check(ConfigurationInference.CheckExplicitFile(InferenceInput.Text, Encoding.UTF8.GetBytes("Note=" + new string('a', 256 * 1024)),
            projectFile: true).Coverage == "Evaluated", "Long plain-text lines without comment delimiters remain evaluable.");
        check(ConfigurationInference.CheckExplicitFile(InferenceInput.Text, "/*\nDebug=true\n*/"u8.ToArray()).Findings
            .Any(f => f.Id == "T16" && f.Outcome == "Commented"), "The allocation fast path does not bypass an open block comment.");
        static InferenceResult Json5(string content) => ConfigurationInference.CheckJson5File(Encoding.UTF8.GetBytes(content));
        check(Json5("{\u00a0note:\vtrue}").Coverage == "Evaluated", "JSON5 accepts ECMAScript whitespace.");
        check(Json5("{\u0085note:true}").Coverage == "Malformed", "NEL is not JSON5 whitespace.");
        check(Json5("{note:'\\x A'}").Coverage == "Malformed" && Json5("{note:'\\u 041'}").Coverage == "Malformed",
            "JSON5 hexadecimal escapes require exact ASCII hexadecimal digits.");
        var json5 = Json5("{// note\nDetailedErrors:true, Logging:{LogLevel:{Default:'Debug',},}, note:'SYNTHETIC_NOTE',}");
        check(json5.Coverage == "Evaluated" && json5.Findings.Any(f => f.Id == "J12") &&
            json5.Findings.Any(f => f.Id == "J01" && f.Location is { Line: 2, Column: null }) &&
            json5.Findings.Any(f => f.Id == "J12" && f.Location is { Line: 2, Column: null }) &&
            json5.Findings.All(f => f.Location?.Column is null) &&
            json5.ComparableSettings is null && !System.Text.Json.JsonSerializer.Serialize(json5).Contains("SYNTHETIC_NOTE"),
            "JSON5 normalized findings retain only safe fixed evidence, without invented coordinates.");
        check(Json5("{DetailedErrors:true,DetailedErrors:false}").Findings.Any(f =>
            f.Id == "J12" && f.Outcome == "AmbiguousDeclaration"), "JSON5 preserves duplicate declarations.");
        check(Json5("{Kestrel:{Limits:{MaxRequestBodySize:0x4000001}}}").Findings.Any(f => f.Id == "J09"),
            "JSON5 hexadecimal numbers are normalized without changing their value.");
        check(Json5("{\u006dode:'x', list:[+.5,1.,-0x2,true,null,],}").Coverage == "Evaluated",
            "JSON5 supports finite number extensions and arrays.");
        check(Json5("{\\u0044etailedErrors:true}").Findings.Any(f => f.Id == "J12"),
            "JSON5 escaped identifiers are decoded before applying fixed rules.");
        check(Json5("{note:'a\\\r\nb', other:'\\x41'}").Coverage == "Evaluated",
            "JSON5 string continuations and hexadecimal escapes are accepted.");
        check(Json5("{note:Infinity}").Coverage == "PartialCoverage" &&
            Json5("{note:NaN}").Coverage == "PartialCoverage", "Non-finite numbers are never silently coerced.");
        check(Json5("{note:01}").Coverage == "Malformed" && Json5("{note:1e}").Coverage == "Malformed" &&
            Json5("{note:call()}").Coverage == "Malformed" && Json5("{note:'unfinished}").Coverage == "Malformed",
            "JSON5 rejects malformed numbers, expressions and incomplete strings.");
        check(Json5("{/*unfinished").Coverage == "Malformed", "Unterminated JSON5 comments are malformed.");
        check(Json5(new string('[', 18) + "0" + new string(']', 18)).Coverage == "LimitExceeded",
            "JSON5 normalization enforces nesting limits.");
        check(ConfigurationInference.CheckJson5File(new byte[cap + 1]).Coverage == "LimitExceeded",
            "JSON5 preserves the explicit file byte limit.");
        var json5Comments = Json5("{\r\n// DetailedErrors:true,\r\n/*\r\n * 'AllowedHosts':'*',\r\n */\r\nDetailedErrors:false,\r\nnote:'// DetailedErrors:true',\r\n}");
        check(json5Comments.Coverage == "Evaluated" &&
            json5Comments.Findings.Any(f => f.Id == "J21" && f.Outcome == "Commented" && f.Location is { Line: 2, Column: null }) &&
            json5Comments.Findings.Any(f => f.Id == "J22" && f.Outcome == "Commented" && f.Location is { Line: 4, Column: null }) &&
            json5Comments.Findings.All(f => f.Id != "J12" && f.Id != "J14"),
            "JSON5 comment evidence preserves source lines without becoming an active declaration.");
        check(Json5("{note:'// DetailedErrors:true',other:'/* AllowedHosts:* */'}").Findings
            .All(f => f.Id is not ("J21" or "J22")), "Quoted JSON5 comment-like text is not comment evidence.");
        check(Json5("{note:'one\\\r\ntwo',\u2028DetailedErrors:true}").Findings.Any(f =>
            f.Id == "J12" && f.Location is { Line: 3, Column: null }),
            "JSON5 source line mapping handles CRLF continuations and Unicode separators.");
        check(Json5("{/* synthetic-private-comment */ DetailedErrors:true, DetailedErrors:false}").Findings.Any(f =>
            f.Id == "J12" && f.Outcome == "AmbiguousDeclaration" && f.Location is null),
            "Ambiguous JSON5 declarations do not receive a single asserted source location.");
        static InferenceResult Docker(string content) => ConfigurationInference.CheckDockerfile(Encoding.UTF8.GetBytes(content));
        var docker = Docker("# syntax=docker/dockerfile:1\nARG MODE=fixture\nFROM scratch AS first\nENV MODE=fixture \\\n  OTHER=synthetic\nFROM scratch\nCOPY [\"input\", \"output\"]\nCMD [\"sample\"]");
        check(docker.Coverage == "Evaluated" && docker.Findings is [{ Id: "T09", Outcome: "InferredFromStructure", Location.Line: 2 }] &&
            !System.Text.Json.JsonSerializer.Serialize(docker).Contains("synthetic"), "Dockerfile review recognizes static assignment structure without retaining arguments.");
        check(Docker("FROM scratch AS first\nFROM scratch AS FIRST").Coverage == "PartialCoverage",
            "Repeated Dockerfile stage aliases are unresolved.");
        check(Docker("FROM --platform= scratch").Coverage == "Malformed",
            "An empty platform selector is malformed.");
        check(Docker("FROM scratch\nCOPY [\"only-source\"]").Coverage == "Malformed" &&
            Docker("FROM scratch\nRUN []").Coverage == "Malformed" &&
            Docker("FROM scratch\nSHELL []").Coverage == "Malformed",
            "Exec-form instructions enforce the minimum argument shape.");
        check(Docker("FROM scratch\nRUN " + new string('x', ConfigurationInference.MaximumBytes)).Coverage == "PartialCoverage",
            "Logical instructions have an independent structural budget.");
        check(Docker("# FROM scratch\nENV MODE=fixture").Coverage == "Malformed",
            "A commented FROM cannot establish a build stage.");
        check(Docker("FROM scratch\nRUN <<EOF\nFROM fake\nEOF").Coverage == "PartialCoverage",
            "A heredoc is never interpreted as a sequence of instructions.");
        check(Docker("# syntax=other/frontend\nFROM scratch").Coverage == "PartialCoverage",
            "Custom frontend syntax is never invoked or assumed.");
        check(Docker("FROM scratch\nCMD [1]").Coverage == "Malformed" &&
            Docker("FROM scratch\nSHELL not-json").Coverage == "Malformed",
            "Exec-form instructions require JSON string arrays.");
        check(Docker("FROM scratch\nUNKNOWN fixture").Coverage == "PartialCoverage" &&
            Docker("FROM scratch\nRUN --mount=fixture echo demo").Coverage == "PartialCoverage",
            "Unsupported instructions and frontend-specific flags are explicit partial coverage.");
        check(Docker("FROM scratch\nRUN echo fixture\\").Coverage == "Malformed",
            "An unfinished instruction continuation is rejected.");
        check(Docker("# escape=\u0060\nFROM scratch\nENV MODE=fixture \u0060\n  OTHER=fixture").Coverage == "Evaluated",
            "The supported alternate continuation directive is honored.");
        check(ConfigurationInference.CheckDockerfile(new byte[cap + 1]).Coverage == "LimitExceeded",
            "Dockerfile structural review retains the approved byte budget.");
        static InferenceResult Conf(string content) => ConfigurationInference.CheckConfFile(Encoding.UTF8.GetBytes(content));
        var conf = Conf("[client]\nmode=fixture\n[server]\nmode=synthetic");
        check(conf.Coverage == "PartialCoverage" && conf.Findings.Any(f => f.Id == "T08" && f.Location is { Line: 1 }) &&
            conf.Findings.Any(f => f.Id == "T09" && f.Location is { Line: 2 } && f.Outcome == "SupplementalEvidence") &&
            !System.Text.Json.JsonSerializer.Serialize(conf).Contains("synthetic"), "CONF section assignments retain normalized structural evidence only.");
        check(Conf("[section]\nmode=one\nMODE=two").Findings.Any(f => f.Id == "T09" &&
            f.Outcome == "AmbiguousDeclaration" && f.Location is { Line: 3 }), "CONF duplicate keys remain ambiguous.");
        check(Conf("http {\n server {\n  listen 80;\n }\n}").Findings.Any(f => f.Id == "T08"),
            "CONF brace blocks are recognized without evaluation.");
        check(Conf("<VirtualHost fixture>\n  Option fixture\n</VirtualHost>").Findings.Any(f => f.Id == "T08"),
            "CONF angle blocks are recognized without evaluation.");
        check(Conf("[section]\nmode=one\n[invalid\nmode=two").Findings.Any(f => f.Id == "T09" &&
            f.Outcome == "SupplementalEvidence" && f.Location is { Line: 3 }),
            "An invalid CONF section cannot cause a false duplicate in the preceding scope.");
        check(Conf("http {\n listen 80;\n").Findings.Any(f => f.Id == "T09" && f.Location is { Line: 1 }),
            "An unclosed CONF block points to its opening line.");
        check(Conf("<VirtualHost fixture>\n</Directory>").Findings.Any(f => f.Id == "T09" && f.Location is { Line: 2 }),
            "Mismatched angle blocks are unresolved.");
        check(Conf("http {\n include other.conf;\n}").Findings.Any(f => f.Id == "T09" && f.Location is { Line: 2 }),
            "External CONF includes are not opened or treated as established declarations.");
        check(Conf("[section]\nmode=\"unterminated").Findings.Any(f => f.Id == "T09" && f.Location is { Line: 2 }),
            "An unterminated quoted declaration is unresolved.");
        check(Conf("# Debug=true\n[section]\nmode=fixture").Findings.Any(f =>
            f.Id == "T16" && f.Outcome == "Commented"),
            "CONF comment evidence remains distinct from structural declarations.");
        check(Conf("# [fake]\n; mode=ignored").Findings.All(f => f.Id is not ("T08" or "T09")),
            "Whole-line CONF comments are not active structures.");
        check(ConfigurationInference.CheckConfFile(new byte[cap + 1]).Coverage == "LimitExceeded",
            "CONF review preserves the explicit byte budget.");
        if (Environment.GetEnvironmentVariable("EMI_SCALE_RESULTS") == "1")
            Console.Error.WriteLine($"Configuration scale: {inspected} inputs, {stopwatch.ElapsedMilliseconds} ms, {GC.GetAllocatedBytesForCurrentThread() - allocated} allocated bytes.");
    }
}

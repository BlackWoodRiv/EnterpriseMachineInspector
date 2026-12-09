"""Build disposable SDK publishes and pass them as bytes to the static evidence fixture."""

import argparse
from pathlib import Path
import subprocess
import tempfile
import xml.etree.ElementTree as ET


def verify(dotnet: str, rid: str, pack_source: Path | None) -> None:
    repo = Path(__file__).resolve().parents[2]
    fixtures = repo / "tests" / "EMI.StaticBundle.Fixtures" / "EMI.StaticBundle.Fixtures.csproj"
    with tempfile.TemporaryDirectory(prefix="emi-static-publish-") as directory:
        root = Path(directory)
        config = ET.Element("configuration")
        sources = ET.SubElement(config, "packageSources")
        ET.SubElement(sources, "clear")
        if pack_source is not None:
            ET.SubElement(sources, "add", key="approved-local-packs", value=str(pack_source))
        nuget_config = root / "NuGet.Config"
        ET.ElementTree(config).write(nuget_config, encoding="utf-8", xml_declaration=True)

        project = root / "OwnedTarget.csproj"
        project.write_text(
            '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup>'
            '<TargetFramework>net10.0</TargetFramework><OutputType>Exe</OutputType>'
            '<EnableSingleFileAnalyzer>false</EnableSingleFileAnalyzer><NuGetAudit>false</NuGetAudit>'
            '</PropertyGroup></Project>',
            encoding="utf-8",
        )
        program = root / "Program.cs"

        def write_program(symbol: str) -> None:
            program.write_text(
                "internal static class Fixture {"
                f"private static string {symbol}() => \"Owned static fixture.\";"
                f"public static string Describe() => {symbol}();"
                "}internal static class Program {"
                "private static void Main() => System.Console.WriteLine(Fixture.Describe());"
                "}\n",
                encoding="utf-8",
            )

        targets: list[Path] = []
        executable = "OwnedTarget.exe" if rid == "win-x64" else "OwnedTarget"

        def publish(label: str, single: str) -> Path:
            output = root / label
            subprocess.run(
                [dotnet, "publish", str(project), "-c", "Release", "-r", rid, "--self-contained", "false",
                 f"-p:PublishSingleFile={single}", f"-p:RestoreConfigFile={nuget_config}", "-p:UseSharedCompilation=false",
                 "-o", str(output), "--nologo", "-v", "quiet"],
                cwd=repo, check=True, timeout=180,
            )
            target = output / executable
            if not target.is_file() or target.is_symlink() or target.stat().st_size == 0:
                raise RuntimeError(f"Missing owned publish output for {rid}, single-file={single}")
            if any(path.suffix in (".cs", ".csproj") for path in output.iterdir()):
                raise RuntimeError("Owned publish directory unexpectedly contains source fixtures.")
            return target

        write_program("ExplainPrivateFixtureValue")
        targets.extend((publish("single", "true"), publish("normal", "false")))
        normal_assembly = root / "normal" / "OwnedTarget.dll"
        if not (root / "normal" / "OwnedTarget.runtimeconfig.json").is_file() or not normal_assembly.is_file():
            raise RuntimeError("The publish-only fixture lacks explicit runtime configuration or assembly evidence.")
        write_program("a")
        publish("renamed", "false")
        targets.extend((normal_assembly, root / "renamed" / "OwnedTarget.dll"))

        subprocess.run(
            [dotnet, "build", str(fixtures), "-c", "Release", "--nologo", "-m:1", "-nr:false",
             f"-p:RestoreConfigFile={nuget_config}", "-p:UseSharedCompilation=false"],
            cwd=repo, check=True, timeout=180,
        )
        subprocess.run(
            [dotnet, "run", "--project", str(fixtures), "-c", "Release", "--no-build",
             "--", *(str(path) for path in targets)],
            cwd=repo, check=True, timeout=45,
        )
        print(f"{rid}: parsed owned SDK publishes; neither target was run.", flush=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dotnet", default="dotnet")
    parser.add_argument("--rid", choices=("linux-x64", "win-x64"), default="linux-x64")
    parser.add_argument("--local-pack-source", type=Path)
    args = parser.parse_args()
    source = args.local_pack_source.resolve(strict=True) if args.local_pack_source else None
    if source and not source.is_dir():
        parser.error("--local-pack-source must be a local directory")
    verify(args.dotnet, args.rid, source)


if __name__ == "__main__":
    main()

"""Portable checks of the explicit non-elevating application manifest."""
from pathlib import Path
import unittest
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1] / "src" / "EMI.Console"


class ExecutionManifestTests(unittest.TestCase):
    def test_project_references_manifest(self):
        project = ET.parse(ROOT / "EMI.Console.csproj")
        self.assertEqual([x.text for x in project.findall(".//ApplicationManifest")],
                         ["app.manifest"])

    def test_manifest_declares_invoker_without_ui_access(self):
        manifest = ET.parse(ROOT / "app.manifest")
        levels = manifest.findall(".//{urn:schemas-microsoft-com:asm.v3}requestedExecutionLevel")
        self.assertEqual(len(levels), 1)
        self.assertEqual(levels[0].attrib, {"level": "asInvoker", "uiAccess": "false"})


if __name__ == "__main__":
    unittest.main()

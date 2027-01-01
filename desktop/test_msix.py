"""Offline desktop package identity tests. No product registration or network."""
import json
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

from msix import load_identities, xml


class PackageIdentityTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.path = self.root / "fixture.json"
        self.products = ["Sandbox", "Stackliner"]
        self.input = {
            name: {"Product": name, "Name": "LocalFixture." + name,
                   "Publisher": "CN=Local Fixture", "PublisherDisplayName": "A & B",
                   "ConfirmedPartnerCenter": True, "Version": "2.31.0.0"}
            for name in self.products
        }

    def read(self):
        self.path.write_text(json.dumps(self.input), encoding="utf-8-sig")
        return load_identities(self.path, self.products)

    def test_both_manifest_identities_and_xml(self):
        items = self.read()
        for name, entry in items.items():
            xml(self.root, name, entry)
            doc = ET.parse(self.root / "AppxManifest.xml")
            fields = doc.find("{*}Identity").attrib
            for key in ("Name", "Version", "Publisher"):
                self.assertEqual(fields[key], entry[key])
            self.assertEqual(doc.findtext(".//{*}PublisherDisplayName"), "A & B")
            self.assertEqual(doc.find(".//{*}Application").get("Executable"), "app\\" + name + ".Windows.exe")
            self.assertEqual(len(doc.findall(".//{*}Resource")), 7)

    def test_store_application_id_is_stable_and_title_matches_reservation(self):
        for product, entry in self.input.items():
            name = "Sandbox Runtime" if product == "Sandbox" else product
            entry["DisplayName"] = name
            del entry["Version"]
            _, version = xml(self.root, product, entry)
            doc = ET.parse(self.root / "AppxManifest.xml")
            self.assertEqual(version, "1.0.1.0")
            self.assertEqual(doc.findtext(".//{*}DisplayName"), name)
            self.assertEqual(doc.find(".//{*}VisualElements").get("DisplayName"), name)
            self.assertEqual(doc.find(".//{*}Application").get("Id"), name.replace(" ", ""))
            self.assertNotIn(".Test", doc.find("{*}Identity").get("Name"))

    def test_reject_invalid_reservation_title(self):
        for display in ["", None, "Leading space ", "ms-resource:Unknown", "unsafe\n", "A" * 257]:
            self.input["Stackliner"]["DisplayName"] = display
            with self.subTest(display=display), self.assertRaises(ValueError):
                self.read()

    def test_no_input_keeps_isolated_test_ids(self):
        items = load_identities(None, self.products)
        for name in self.products:
            ident, version = xml(self.root, name, items[name], 1)
            self.assertTrue(ident.endswith(".Source.Test"))
            self.assertEqual(version, "1.0.1.1")

    def test_one_product_accepts_one_entry(self):
        self.input.pop("Stackliner")
        with self.assertRaises(ValueError):
            self.read()
        self.assertEqual(load_identities(self.path, ["Sandbox"]), self.input)

    def test_no_silent_fallback_on_null(self):
        self.input["Stackliner"] = None
        with self.assertRaises(ValueError):
            self.read()

    def test_shared_package_name(self):
        self.input["Stackliner"]["Name"] = self.input["Sandbox"]["Name"].upper()
        with self.assertRaises(ValueError):
            self.read()

    def test_duplicate_keys(self):
        for data in ['{"Sandbox":1,"Sandbox":2}', '{"Sandbox":{"Name":"a","Name":"b"}}']:
            self.path.write_text(data, encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "duplicate"):
                load_identities(self.path, self.products)

    def test_revision_reserved_for_tests(self):
        with self.assertRaises(ValueError):
            xml(self.root, "Sandbox", self.input["Sandbox"], 1)

    def test_bad_values_rejected_before_any_package_is_written(self):
        for key, value in [
            ("Product", "Sandbox"), ("ConfirmedPartnerCenter", 1), ("ConfirmedPartnerCenter", False),
            ("Name", "Fake.Test"), ("Name", "../identity"), ("Name", None),
            ("Publisher", "CN=A, oid.2.25.123=1"), ("Publisher", "CN=User\n"),
            ("PublisherDisplayName", ""), ("PublisherDisplayName", "Org\tTab"),
            ("Version", "1.0.0.1"), ("Version", "0.1.0.0"), ("Version", "65536.0.0.0"),
            ("Version", 1234), ("Version", "1.２.0.0")
        ]:
            original = self.input["Stackliner"][key]
            self.input["Stackliner"][key] = value
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                self.read()
            self.input["Stackliner"][key] = original
        self.assertFalse((self.root / "AppxManifest.xml").exists())


if __name__ == "__main__":
    unittest.main()

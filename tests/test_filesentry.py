import json
import tempfile
import unittest
from pathlib import Path

from filesentry import create_manifest, sha256_file, verify_manifest


class FileSentryTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.base = Path(self.temp_dir.name)
        self.folder = self.base / "sample"
        self.folder.mkdir()
        self.manifest = self.base / "manifest.json"

    def test_hash_matches_known_sha256(self):
        target = self.folder / "hello.txt"
        target.write_text("hello", encoding="utf-8")
        self.assertEqual(
            sha256_file(target),
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
        )

    def test_clean_folder_passes(self):
        (self.folder / "one.txt").write_text("one", encoding="utf-8")
        create_manifest(self.folder, self.manifest)
        result = verify_manifest(self.folder, self.manifest)
        self.assertEqual(result["changed"], [])
        self.assertEqual(result["missing"], [])
        self.assertEqual(result["added"], [])

    def test_detects_changed_missing_and_added_files(self):
        (self.folder / "changed.txt").write_text("before", encoding="utf-8")
        (self.folder / "removed.txt").write_text("remove", encoding="utf-8")
        create_manifest(self.folder, self.manifest)

        (self.folder / "changed.txt").write_text("after", encoding="utf-8")
        (self.folder / "removed.txt").unlink()
        (self.folder / "new.txt").write_text("new", encoding="utf-8")

        result = verify_manifest(self.folder, self.manifest)
        self.assertEqual(result["changed"], ["changed.txt"])
        self.assertEqual(result["missing"], ["removed.txt"])
        self.assertEqual(result["added"], ["new.txt"])

    def test_manifest_inside_scanned_folder_is_ignored(self):
        inside_manifest = self.folder / "filesentry-manifest.json"
        (self.folder / "data.txt").write_text("data", encoding="utf-8")
        create_manifest(self.folder, inside_manifest)

        result = verify_manifest(self.folder, inside_manifest)
        self.assertEqual(result["changed"], [])
        self.assertEqual(result["missing"], [])
        self.assertEqual(result["added"], [])

    def test_rejects_invalid_manifest(self):
        self.manifest.write_text(json.dumps({"algorithm": "md5", "files": {}}))
        with self.assertRaises(ValueError):
            verify_manifest(self.folder, self.manifest)


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
import hashlib, json, pathlib, shutil, sys, tarfile, tempfile, unittest

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
import package

class PackagingTests(unittest.TestCase):
    def setUp(self):
        self.paths = []
        self.base = ROOT / "target"
        self.base.mkdir(exist_ok=True)

    def tearDown(self):
        for path in self.paths:
            shutil.rmtree(path, ignore_errors=True)

    def fresh(self):
        path = pathlib.Path(tempfile.mkdtemp(prefix="package-test-", dir=self.base))
        shutil.rmtree(path)
        self.paths.append(path)
        return path

    def test_determinism_members_notices_and_checksums(self):
        first, second = self.fresh(), self.fresh()
        package.package(first); package.package(second)
        a = first / package.NAME; b = second / package.NAME
        self.assertEqual(a.read_bytes(), b.read_bytes())
        self.assertEqual((first / "SHA256SUMS").read_text(), (second / "SHA256SUMS").read_text())
        with tarfile.open(a, "r:gz") as archive:
            members = archive.getmembers()
            self.assertEqual(len(members), 110)
            names = [m.name for m in members]
            self.assertEqual(names, sorted(names))
            self.assertTrue(all(not pathlib.PurePosixPath(n).is_absolute() and ".." not in pathlib.PurePosixPath(n).parts for n in names))
            self.assertIn("share/retris/NOTICE-INVENTORY.json", names)
            inventory = json.loads(archive.extractfile("share/retris/NOTICE-INVENTORY.json").read())
            self.assertEqual(len(inventory), 54)
            self.assertEqual(sum(1 for item in inventory if item["source"].startswith("crates.io:")), 51)
            self.assertEqual(sum(len(item["files"]) for item in inventory), 103)
            self.assertTrue(any(item["files"] for item in inventory if item["source"]))
            sums = archive.extractfile("share/retris/BINARY-SHA256SUMS").read().decode().splitlines()
            self.assertEqual({line.split("  ", 1)[1] for line in sums}, {"bin/retris-cli", "bin/retrisd"})
            for line in sums:
                checksum, name = line.split("  ", 1)
                self.assertEqual(checksum, hashlib.sha256(archive.extractfile(name).read()).hexdigest())
            sbom = json.loads(archive.extractfile("share/retris/sbom.spdx.json").read())
            self.assertEqual(sbom["spdxVersion"], "SPDX-2.3")
            self.assertEqual(len(sbom["documentDescribes"]), 2)
            self.assertFalse(any("licenseFiles" in p for p in sbom["packages"]))
            self.assertTrue(any(r["relationshipType"] == "DEPENDS_ON" for r in sbom["relationships"]))

if __name__ == "__main__":
    unittest.main()

import hashlib, io, os, pathlib, shutil, subprocess, sys, tarfile, tempfile, unittest
sys.path.insert(0, str(pathlib.Path(__file__).parent))
import verify_install as vi
ROOT = pathlib.Path(__file__).parents[2]

class VerifyInstallTests(unittest.TestCase):
    def setUp(self): self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="verify-install-", dir=ROOT / "target"))
    def tearDown(self): shutil.rmtree(self.tmp, ignore_errors=True)
    def archive(self, extra=None):
        files = {n: b"notice" for n in vi.FIXED}; files["bin/retris-cli"] = b"cli"; files["bin/retrisd"] = b"daemon"
        files["share/retris/NOTICE-INVENTORY.json"] = b"[]"
        files["share/retris/BINARY-SHA256SUMS"] = (hashlib.sha256(files["bin/retris-cli"]).hexdigest()+"  bin/retris-cli\n"+hashlib.sha256(files["bin/retrisd"]).hexdigest()+"  bin/retrisd\n").encode()
        if extra: files.update(extra)
        out = io.BytesIO()
        with tarfile.open(fileobj=out, mode="w:gz") as t:
            for name, data in files.items():
                m=tarfile.TarInfo(name); m.size=len(data); t.addfile(m, io.BytesIO(data))
        return out.getvalue()
    def test_real_install_uninstall_and_refusals(self):
        if os.geteuid() == 0: self.skipTest("root cannot exercise rootless install")
        p=self.tmp/"prefix"; p.mkdir(); (p/"unrelated").write_text("keep"); files={"bin/retris-cli":b"one", "bin/retrisd":b"two"}
        vi.install_verified(p, files)
        with self.assertRaises(vi.VerifyError): vi.install_verified(p, files)
        (p/"bin/retris-cli").write_bytes(b"changed")
        with self.assertRaises(vi.VerifyError): vi.uninstall(p)
        (p/"bin/retris-cli").write_bytes(b"one"); vi.uninstall(p)
        self.assertEqual((p/"unrelated").read_text(), "keep")
    def test_prefix_and_state_symlinks_and_absent_uninstall(self):
        if os.geteuid() == 0: self.skipTest("root cannot exercise rootless install")
        with self.assertRaises(vi.VerifyError): vi.uninstall(self.tmp/"absent")
        p=self.tmp/"prefix"; p.mkdir(); (p/"bin").symlink_to(self.tmp/"else")
        with self.assertRaises(vi.VerifyError): vi.install_verified(p, {"bin/retris-cli":b"a", "bin/retrisd":b"b"})
    def test_archive_rejects_real_bad_inputs(self):
        with self.assertRaises(vi.VerifyError): vi.parse_archive(self.archive({"../escape":b"x"}))
        with self.assertRaises(vi.VerifyError): vi.parse_archive(self.archive({"extra":b"x"}))
        dup=io.BytesIO()
        with tarfile.open(fileobj=dup, mode="w:gz") as t:
            for _ in range(2):
                m=tarfile.TarInfo("bin/retris-cli"); m.size=1; t.addfile(m, io.BytesIO(b"x"))
        with self.assertRaises(vi.VerifyError): vi.parse_archive(dup.getvalue())
    def test_manifest_and_inventory_are_strict(self):
        with self.assertRaises(vi.VerifyError): vi.parse_manifest(b"a"*64+b"  x\n", "y")
        with self.assertRaises(vi.VerifyError): vi.parse_archive(self.archive({"share/retris/NOTICE-INVENTORY.json":b"{"}))
    def test_cli_returns_two_without_traceback_for_bad_verify(self):
        env=dict(os.environ, HOME=str(self.tmp/"home"), TMPDIR=str(self.tmp/"tmp")); (self.tmp/"home").mkdir(); (self.tmp/"tmp").mkdir()
        cp=subprocess.run([sys.executable,str(ROOT/"scripts/release/verify_install.py"),"verify","--archive",str(self.tmp/"missing"),"--sums",str(self.tmp/"missing"),"--signature",str(self.tmp/"missing"),"--key",str(self.tmp/"missing"),"--fingerprint","0"*40],env=env,text=True,capture_output=True)
        self.assertEqual(cp.returncode,2); self.assertNotIn("Traceback",cp.stderr)
if __name__ == "__main__":
    result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(VerifyInstallTests)); print(f"test_count={result.testsRun}"); raise SystemExit(not result.wasSuccessful())

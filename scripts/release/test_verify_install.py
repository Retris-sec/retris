import hashlib, io, os, pathlib, shutil, subprocess, sys, tarfile, tempfile, unittest
sys.path.insert(0, str(pathlib.Path(__file__).parent))
import verify_install as vi
ROOT = pathlib.Path(__file__).parents[2]

class VerifyInstallTests(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="verify-install-"))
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
        p=self.tmp/"prefix"; p.mkdir(mode=0o700); os.chmod(p, 0o700); (p/"unrelated").write_text("keep"); files={"bin/retris-cli":b"one", "bin/retrisd":b"two"}
        vi.install_verified(p, files)
        with self.assertRaises(vi.VerifyError): vi.install_verified(p, files)
        (p/"bin/retris-cli").write_bytes(b"changed")
        with self.assertRaises(vi.VerifyError): vi.uninstall(p)
        (p/"bin/retris-cli").write_bytes(b"one"); vi.uninstall(p)
        self.assertEqual((p/"unrelated").read_text(), "keep")
    def test_prefix_and_state_symlinks_and_absent_uninstall(self):
        if os.geteuid() == 0: self.skipTest("root cannot exercise rootless install")
        with self.assertRaises(vi.VerifyError): vi.uninstall(self.tmp/"absent")
        p=self.tmp/"prefix"; p.mkdir(mode=0o700); os.chmod(p, 0o700); (p/"bin").symlink_to(self.tmp/"else")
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
    def test_install_creates_private_prefix_with_umask_0002(self):
        old = os.umask(0o0002)
        try:
            prefix = self.tmp / "new-prefix"
            vi.install_verified(prefix, {"bin/retris-cli": b"one", "bin/retrisd": b"two"})
        finally:
            os.umask(old)
        self.assertEqual(prefix.stat().st_mode & 0o777, 0o700)
        vi.uninstall(prefix)

    def test_preexisting_binary_preserved_without_share_tree(self):
        prefix = self.tmp / "collision"
        prefix.mkdir(mode=0o700)
        (prefix / "bin").mkdir(mode=0o700)
        original = b"unrelated"
        (prefix / "bin" / "retris-cli").write_bytes(original)
        with self.assertRaisesRegex(vi.VerifyError, "install target already exists"):
            vi.install_verified(prefix, {"bin/retris-cli": b"one", "bin/retrisd": b"two"})
        self.assertEqual((prefix / "bin" / "retris-cli").read_bytes(), original)
        self.assertFalse((prefix / "share").exists())

    def test_status_ok_accepts_utf8_goodsig_and_sha512(self):
        status = b"\n".join([
            b"[GNUPG:] NEWSIG",
            "[GNUPG:] GOODSIG 1234 Caf\u00e9 \u2603".encode("utf-8"),
            b"[GNUPG:] VALIDSIG ABCDEF 19700101 0 4 0 1 0 10 0",
            b"[GNUPG:] TRUST_UNDEFINED",
        ])
        vi._status_ok(status, "ABCDEF")

    def test_status_ok_rejects_bad_hash_and_bad_statuses(self):
        for line in (
            b"[GNUPG:] VALIDSIG ABCDEF 19700101 0 4 0 1 2 0",
            b"[GNUPG:] KEYREVOKED ABCDEF",
            b"[GNUPG:] KEYEXPIRED ABCDEF",
            b"[GNUPG:] SOMETHING_UNKNOWN",
        ):
            with self.assertRaises(vi.VerifyError):
                vi._status_ok(b"[GNUPG:] NEWSIG\n" + line, "ABCDEF")
        with self.assertRaises(UnicodeDecodeError):
            vi._status_ok(b"[GNUPG:] NEWSIG\n\xff", "ABCDEF")

    def test_uninstall_rejects_fifo_state_without_blocking(self):
        prefix = self.tmp / "fifo-prefix"
        vi.install_verified(prefix, {"bin/retris-cli": b"one", "bin/retrisd": b"two"})
        state = prefix / "share" / "retris" / ".install-state.json"
        state.unlink()
        os.mkfifo(state)
        with self.assertRaises(vi.VerifyError):
            vi.uninstall(prefix)
        self.assertEqual((prefix / "bin" / "retris-cli").read_bytes(), b"one")
        self.assertEqual((prefix / "bin" / "retrisd").read_bytes(), b"two")

    @unittest.skipUnless(os.environ.get("RETRIS_TEST_FIXTURE"), "RETRIS_TEST_FIXTURE not set")
    def test_optional_signed_fixture_and_wrong_fingerprint(self):
        fixture = pathlib.Path(os.environ["RETRIS_TEST_FIXTURE"])
        fingerprint = (fixture / "fingerprint.txt").read_text().strip()
        args = [fixture / n for n in ("retris-cli-beta-x86_64.tar.gz", "SHA256SUMS", "SHA256SUMS.sig", "test-only-public.asc")]
        vi.verify(*args, fingerprint)
        with self.assertRaises(vi.VerifyError):
            vi.verify(*args, "0" * 40 if fingerprint != "0" * 40 else "1" * 40)
if __name__ == "__main__":
    result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(VerifyInstallTests)); print(f"test_count={result.testsRun}"); raise SystemExit(not result.wasSuccessful())

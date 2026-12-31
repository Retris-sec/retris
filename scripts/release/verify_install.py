#!/usr/bin/env python3
"""Verify a signed Retris package and perform a deliberately narrow rootless install."""
from __future__ import annotations
import argparse, gzip, hashlib, io, json, os, pathlib, stat, subprocess, sys, tarfile, tempfile, zlib
from contextlib import ExitStack, contextmanager

BINARIES = ("retris-cli", "retrisd")
FIXED = {"bin/retris-cli", "bin/retrisd", "share/retris/LICENSE-MIT", "share/retris/LICENSE-APACHE",
         "share/retris/NOTICE-INVENTORY.json", "share/retris/sbom.spdx.json", "share/retris/BINARY-SHA256SUMS"}
MAX_EXPANDED = 64 * 1024 * 1024
MAX_MEMBER = 16 * 1024 * 1024
MAX_MEMBERS = 10000
ARCHIVE_NAME = "retris-cli-beta-x86_64.tar.gz"
NOTICE_ROOT = "share/retris/notices/"

class VerifyError(ValueError): pass

def _read_regular(path: pathlib.Path, limit: int = MAX_EXPANDED) -> bytes:
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0))
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode): raise VerifyError(f"not a regular file: {path}")
        if st.st_size > limit: raise VerifyError(f"file too large: {path}")
        out = bytearray()
        while True:
            chunk = os.read(fd, min(1024 * 1024, limit + 1 - len(out)))
            if not chunk: break
            out += chunk
            if len(out) > limit: raise VerifyError("input grew beyond limit")
        return bytes(out)
    finally: os.close(fd)

def parse_manifest(data: bytes, expected: str) -> str:
    try: text = data.decode("ascii")
    except UnicodeDecodeError: raise VerifyError("manifest is not ASCII")
    if not text.endswith("\n") or text.count("\n") != 1: raise VerifyError("manifest must contain exactly one line")
    parts = text[:-1].split("  ")
    if len(parts) != 2 or len(parts[0]) != 64 or any(c not in "0123456789abcdef" for c in parts[0]):
        raise VerifyError("malformed manifest")
    if parts[1] != expected or not parts[1] or "/" in parts[1] or "\\" in parts[1] or parts[1].strip() != parts[1]:
        raise VerifyError("manifest filename mismatch")
    return parts[0]

def _status_ok(status: bytes, fingerprint: str) -> None:
    lines = status.decode("utf-8", "strict").splitlines()
    valid = []
    allowed = {"NEWSIG", "KEY_CONSIDERED", "SIG_ID", "GOODSIG", "VALIDSIG", "TRUST_UNDEFINED", "TRUST_NEVER", "TRUST_MARGINAL", "TRUST_FULLY", "TRUST_ULTIMATE", "NOTATION"}
    bad = {"BADSIG", "ERRSIG", "NO_PUBKEY", "REVKEYSIG", "EXPSIG", "EXPKEYSIG", "SIGEXPIRED", "KEYEXPIRED", "KEYREVOKED", "REVKEYSIG", "FAILURE", "BADMASC", "BADARMOR"}
    for line in lines:
        if not line.startswith("[GNUPG:] "): raise VerifyError("unexpected GPG output")
        fields = line[len("[GNUPG:] "):].split()
        if not fields or fields[0] in bad or fields[0] not in allowed: raise VerifyError("unknown or invalid GPG signature status")
        if fields and fields[0] == "VALIDSIG" and len(fields) >= 2: valid.append(fields)
    if len(valid) != 1 or valid[0][1].upper() != fingerprint.upper() or len(valid[0]) < 10 or valid[0][8] not in {"8", "9", "10"}:
        raise VerifyError("signature signer does not match requested primary fingerprint")

def verify_signature(manifest: pathlib.Path, signature: pathlib.Path, key: pathlib.Path, fingerprint: str) -> None:
    if len(fingerprint) != 40 or any(c not in "0123456789abcdefABCDEF" for c in fingerprint): raise VerifyError("bad fingerprint")
    with tempfile.TemporaryDirectory(prefix="retris-gpg-", dir=pathlib.Path(tempfile.gettempdir())) as td:
        home = pathlib.Path(td); os.chmod(home, 0o700)
        env = dict(os.environ); env["GNUPGHOME"] = str(home)
        staged = {"manifest": _read_regular(manifest, 1024), "signature": _read_regular(signature, 1024 * 1024), "key": _read_regular(key, 1024 * 1024)}
        for name, data in staged.items(): (home / name).write_bytes(data)
        gpg, gpgconf = "/usr/bin/gpg", "/usr/bin/gpgconf"
        if not pathlib.Path(gpg).is_file() or not pathlib.Path(gpgconf).is_file(): raise VerifyError("trusted system GPG paths required")
        base = [gpg, "--no-options", "--homedir", str(home), "--batch", "--no-auto-key-retrieve", "--no-auto-check-trustdb", "--no-autostart", "--weak-digest", "SHA1"]
        shown = subprocess.run(base + ["--show-keys", "--with-colons", str(home / "key")], env=env, capture_output=True)
        records = shown.stdout.decode("utf-8", "replace").splitlines()
        pubs = [i for i, x in enumerate(records) if x.startswith("pub:")]
        if shown.returncode or len(pubs) != 1 or any(x.startswith(("sec:", "ssb:", "sub:")) for x in records): raise VerifyError("key must contain exactly one public primary")
        pub = records[pubs[0]].split(":")
        if len(pub) <= 11 or pub[0] != "pub": raise VerifyError("malformed public key record")
        if any(flag in pub[1] for flag in "rdei") or "D" in pub[11]: raise VerifyError("key is revoked, expired, disabled, or invalid")
        if pubs[0] + 1 >= len(records) or not records[pubs[0] + 1].startswith("fpr:"): raise VerifyError("missing primary fingerprint")
        fpr = records[pubs[0] + 1].split(":")
        if len(fpr) < 10 or fpr[9].upper() != fingerprint.upper(): raise VerifyError("public key fingerprint mismatch")
        imp = subprocess.run(base + ["--import", str(home / "key")], env=env, capture_output=True)
        if imp.returncode: raise VerifyError("public key import failed")
        listed = subprocess.run(base + ["--with-colons", "--list-keys"], env=env, capture_output=True)
        if listed.returncode: raise VerifyError("requested key absent")
        listed_records = listed.stdout.decode("utf-8", "replace").splitlines()
        listed_pubs = [i for i, x in enumerate(listed_records) if x.startswith("pub:")]
        listed_fprs = [x.split(":") for x in listed_records if x.startswith("fpr:")]
        if len(listed_pubs) != 1 or len(listed_fprs) != 1 or len(listed_fprs[0]) < 10 or listed_fprs[0][9].upper() != fingerprint.upper(): raise VerifyError("imported key set mismatch")
        try:
            p = subprocess.run(base + ["--status-fd", "1", "--verify", str(home / "signature"), str(home / "manifest")], env=env, capture_output=True)
            _status_ok(p.stdout, fingerprint)
            if p.returncode: raise VerifyError("GPG verification failed")
        finally:
            subprocess.run([gpgconf, "--homedir", str(home), "--kill", "gpg-agent"], env=env, capture_output=True)

def parse_archive(data: bytes) -> dict[str, bytes]:
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(data), mode="rb") as gz:
            expanded = gz.read(MAX_EXPANDED + 1)
    except (OSError, EOFError, zlib.error) as e: raise VerifyError("invalid gzip archive") from e
    if len(expanded) > MAX_EXPANDED: raise VerifyError("archive expanded size exceeded")
    try: archive = tarfile.open(fileobj=io.BytesIO(expanded), mode="r:")
    except (tarfile.TarError, OSError) as e: raise VerifyError("invalid archive") from e
    out = {}; inventory = None
    with archive:
        count = 0; total = 0
        for m in archive:
            count += 1
            if count > MAX_MEMBERS: raise VerifyError("too many members")
            p = pathlib.PurePosixPath(m.name)
            if m.name != p.as_posix() or p.is_absolute() or not m.name or ".." in p.parts or "\\" in m.name or any(ord(c) < 32 or ord(c) == 127 for c in m.name) or m.name in out:
                raise VerifyError("unsafe or duplicate member")
            if not m.isfile() or m.issym() or m.islnk() or m.size > MAX_MEMBER: raise VerifyError("unsupported member")
            f = archive.extractfile(m)
            if f is None: raise VerifyError("unreadable member")
            data = f.read(MAX_MEMBER + 1)
            out[m.name] = data; total += len(data)
            if total > MAX_EXPANDED: raise VerifyError("archive expanded size exceeded")
            if len(out[m.name]) != m.size: raise VerifyError("member size mismatch")
        if not FIXED <= out.keys(): raise VerifyError("missing fixed member")
        try:
            inventory = json.loads(out["share/retris/NOTICE-INVENTORY.json"])
        except (json.JSONDecodeError, UnicodeDecodeError) as e:
            raise VerifyError("invalid notice inventory") from e
        if not isinstance(inventory, list): raise VerifyError("invalid notice inventory")
        notice_paths = set()
        for item in inventory:
            if not isinstance(item, dict) or set(item) != {"files", "id", "name", "source", "version"} or not isinstance(item["files"], list): raise VerifyError("invalid notice inventory")
            for notice in item["files"]:
                if not isinstance(notice, dict) or set(notice) != {"path", "sha256", "size"}: raise VerifyError("invalid notice inventory")
                rel = notice["path"]
                if not isinstance(rel, str) or not rel or any(c.isspace() or ord(c) < 32 or c == "\\" for c in rel): raise VerifyError("invalid notice inventory")
                if pathlib.PurePosixPath(rel).as_posix() != rel or rel.startswith(("/", "./")) or any(x in ("", ".", "..") for x in rel.split("/")): raise VerifyError("invalid notice inventory")
                path = NOTICE_ROOT + rel
                if path in notice_paths or path not in out or path in FIXED: raise VerifyError("invalid notice inventory")
                notice_paths.add(path)
                if isinstance(notice["size"], bool) or not isinstance(notice["size"], int) or notice["size"] > 1024*1024 or not isinstance(notice["sha256"], str) or len(notice["sha256"]) != 64 or notice["size"] != len(out[path]) or notice["sha256"] != hashlib.sha256(out[path]).hexdigest(): raise VerifyError("notice hash mismatch")
        if set(out) != FIXED | notice_paths: raise VerifyError("unexpected archive member")
        sums = out["share/retris/BINARY-SHA256SUMS"].decode("ascii").splitlines(keepends=True)
        if len(sums) != 2 or any(not x.endswith("\n") for x in sums): raise VerifyError("binary manifest must contain two lines")
        seen = set()
        for line in sums:
            parts = line[:-1].split("  ")
            if len(parts) != 2 or parts[1] not in {"bin/retris-cli", "bin/retrisd"} or parts[1] in seen or len(parts[0]) != 64 or any(c not in "0123456789abcdef" for c in parts[0]): raise VerifyError("malformed binary manifest")
            seen.add(parts[1])
            if parts[0] != hashlib.sha256(out[parts[1]]).hexdigest(): raise VerifyError("binary hash mismatch")
        return {x: out[x] for x in ("bin/retris-cli", "bin/retrisd")}

def verify(archive: pathlib.Path, sums: pathlib.Path, signature: pathlib.Path, key: pathlib.Path, fingerprint: str) -> dict[str, bytes]:
    data = _read_regular(archive); manifest = _read_regular(sums, 1024)
    with tempfile.TemporaryDirectory(prefix="retris-stage-", dir=pathlib.Path(tempfile.gettempdir())) as td:
        staged = pathlib.Path(td) / "SHA256SUMS"; staged.write_bytes(manifest)
        verify_signature(staged, signature, key, fingerprint)
    expected = parse_manifest(manifest, ARCHIVE_NAME)
    if hashlib.sha256(data).hexdigest() != expected: raise VerifyError("archive checksum mismatch")
    return parse_archive(data)

@contextmanager
def managed_tree(prefix: pathlib.Path, create: bool):
    if os.getuid() == 0 or os.geteuid() == 0:
        raise VerifyError("root installation refused")
    p = pathlib.Path(prefix).expanduser()
    if not p.is_absolute():
        p = pathlib.Path.cwd() / p
    if len(p.parts) < 2 or p.parts[0] != "/" or ".." in p.parts:
        raise VerifyError("unsafe prefix")
    uid = os.getuid()
    created = []
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    with ExitStack() as stack:
        root = os.open("/", flags)
        stack.callback(os.close, root)
        def child(parent, name, managed):
            try:
                fd = os.open(name, flags, dir_fd=parent)
            except FileNotFoundError:
                if not create:
                    raise VerifyError("managed directory missing")
                os.mkdir(name, 0o700, dir_fd=parent)
                created.append((parent, name))
                fd = os.open(name, flags, dir_fd=parent)
            except OSError as exc:
                raise VerifyError("unsafe directory") from exc
            stack.callback(os.close, fd)
            st = os.fstat(fd)
            allowed = (st.st_uid == uid and not st.st_mode & 0o022) if managed else (
                st.st_uid in (0, uid) and (not st.st_mode & 0o022 or
                (st.st_uid == 0 and bool(st.st_mode & stat.S_ISVTX))))
            if not allowed:
                raise VerifyError("unsafe directory owner or permissions")
            return fd
        try:
            parent = root
            for index, name in enumerate(p.parts[1:]):
                parent = child(parent, name, index == len(p.parts) - 2)
            bindir = child(parent, "bin", True)
            share = child(parent, "share", True)
            retris = child(share, "retris", True)
            yield bindir, retris
        except BaseException:
            for parent, name in reversed(created):
                try:
                    os.rmdir(name, dir_fd=parent)
                except OSError:
                    pass
            raise

def _absent(fd, name):
    try:
        os.stat(name, dir_fd=fd, follow_symlinks=False)
    except FileNotFoundError:
        return
    raise VerifyError("install target already exists")

def install_verified(prefix: pathlib.Path, files: dict[str, bytes]) -> None:
    with managed_tree(prefix, True) as (bindir, retris):
        state_name = ".install-state.json"
        for name in BINARIES:
            _absent(bindir, name)
        _absent(retris, state_name)
        made = []
        def write(parent, name, data, mode):
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode, dir_fd=parent)
            made.append((parent, name))
            with os.fdopen(fd, "wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
        try:
            for name in BINARIES:
                write(bindir, name, files["bin/" + name], 0o755)
            records = {n: hashlib.sha256(files["bin/" + n]).hexdigest() for n in BINARIES}
            write(retris, state_name, json.dumps(records, sort_keys=True).encode("utf-8"), 0o600)
        except BaseException:
            for parent, name in reversed(made):
                try:
                    os.unlink(name, dir_fd=parent)
                except OSError:
                    pass
            raise

def _read_managed(parent, name, limit, state=False):
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    except OSError as exc:
        raise VerifyError("managed file missing or unsafe") from exc
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_size > limit:
            raise VerifyError("unsafe managed file")
        if (state and st.st_mode & 0o077) or (not state and (st.st_mode & 0o022 or not st.st_mode & 0o100)):
            raise VerifyError("unsafe managed file permissions")
        data = f.read(limit + 1)
        if len(data) > limit:
            raise VerifyError("managed file too large")
        return data

def uninstall(prefix: pathlib.Path) -> None:
    with managed_tree(prefix, False) as (bindir, retris):
        state_name = ".install-state.json"
        records = json.loads(_read_managed(retris, state_name, 4096, state=True))
        if not isinstance(records, dict) or set(records) != set(BINARIES) or any(
            not isinstance(v, str) or len(v) != 64 or any(c not in "0123456789abcdef" for c in v)
            for v in records.values()):
            raise VerifyError("invalid install state")
        for n in BINARIES:
            if hashlib.sha256(_read_managed(bindir, n, MAX_MEMBER)).hexdigest() != records[n]:
                raise VerifyError("installed file modified or missing")
        for n in BINARIES:
            os.unlink(n, dir_fd=bindir)
        os.unlink(state_name, dir_fd=retris)

def main() -> int:
    ap = argparse.ArgumentParser(); sub = ap.add_subparsers(dest="cmd", required=True)
    v=sub.add_parser("verify");
    for n in ("archive","sums","signature","key"): v.add_argument("--"+n, required=True, type=pathlib.Path)
    v.add_argument("--fingerprint", required=True); i=sub.add_parser("install"); i.add_argument("--prefix", type=pathlib.Path, default=pathlib.Path.home()/".local");
    for n in ("archive","sums","signature","key"): i.add_argument("--"+n, required=True, type=pathlib.Path)
    i.add_argument("--fingerprint", required=True); u=sub.add_parser("uninstall"); u.add_argument("--prefix", type=pathlib.Path, default=pathlib.Path.home()/".local")
    a=ap.parse_args()
    try:
        if a.cmd == "uninstall": uninstall(a.prefix)
        else:
            files=verify(a.archive,a.sums,a.signature,a.key,a.fingerprint)
            if a.cmd == "install": install_verified(a.prefix, files)
        return 0
    except (VerifyError, OSError, EOFError, zlib.error, tarfile.TarError, UnicodeDecodeError, json.JSONDecodeError, subprocess.SubprocessError) as e: print(f"verify-install: {e}", file=sys.stderr); return 2
if __name__ == "__main__": sys.exit(main())

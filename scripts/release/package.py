#!/usr/bin/env python3
"""Build the unsigned, deterministic Retris distribution archive."""
from __future__ import annotations
import argparse, hashlib, json, os, pathlib, shutil, stat, subprocess, sys, tarfile, tempfile, tomllib, re
from gzip import GzipFile

ROOT = pathlib.Path(__file__).resolve().parents[2]
TARGET_TRIPLE = "x86_64-unknown-linux-gnu"
NAME = "retris-cli-beta-x86_64.tar.gz"
MAX_GLIBC = (2, 39)
BINARIES = ("retris-cli", "retrisd")

def fail(message: str) -> "NoReturn":
    raise SystemExit(f"package: {message}")

def digest(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()

def run(argv, **kwargs):
    print("+", " ".join(map(str, argv)), file=sys.stderr)
    return subprocess.run(argv, check=True, **kwargs)

def regular(path: pathlib.Path) -> bool:
    return path.is_file() and not path.is_symlink()

def cargo_metadata() -> dict:
    return json.loads(subprocess.run([
        "cargo", "metadata", "--locked", "--offline", "--format-version", "1",
        "--filter-platform", TARGET_TRIPLE], cwd=ROOT, capture_output=True,
        text=True, check=True).stdout)

def glibc_versions(binary: pathlib.Path) -> set[tuple[int, int]]:
    env = dict(os.environ); env["LC_ALL"] = "C"
    readelf = "/usr/bin/readelf"
    if not pathlib.Path(readelf).is_file(): fail("trusted /usr/bin/readelf is required")
    p = subprocess.run([readelf, "--version-info", str(binary)], capture_output=True,
                       env=env,
                       text=True, check=True)
    import re
    if "GLIBC_PRIVATE" in p.stdout: fail(f"{binary.name} references GLIBC_PRIVATE")
    return {(int(a), int(b)) for a, b in re.findall(r"GLIBC_(\d+)\.(\d+)", p.stdout)}

def check_binary(path: pathlib.Path) -> None:
    if not regular(path): fail(f"binary is not a regular file: {path}")
    env = dict(os.environ); env["LC_ALL"] = "C"
    header = subprocess.run(["/usr/bin/readelf", "-h", str(path)], capture_output=True, env=env, text=True, check=True).stdout
    if "Class:                             ELF64" not in header or "Machine:                           Advanced Micro Devices X86-64" not in header:
        fail(f"{path.name} is not a Linux x86_64 ELF binary")
    versions = glibc_versions(path)
    newest = max(versions, default=(0, 0))
    print(f"{path.name}: max GLIBC_{newest[0]}.{newest[1]}", file=sys.stderr)
    if newest > MAX_GLIBC: fail(f"{path.name} requires GLIBC_{newest[0]}.{newest[1]} > 2.39")

def crate_cache(name: str, version: str, checksum: str) -> pathlib.Path:
    cargo_home = pathlib.Path(os.environ.get("CARGO_HOME", pathlib.Path.home() / ".cargo"))
    for path in (cargo_home / "registry" / "cache").glob(f"*/{name}-{version}.crate"):
        if digest(path) == checksum: return path
    fail(f"verified crate archive absent or hash mismatch: {name}-{version}")

def safe_member(member: tarfile.TarInfo) -> bool:
    p = pathlib.PurePosixPath(member.name)
    return member.isfile() and not member.issym() and not member.islnk() and not p.is_absolute() and ".." not in p.parts

def package_graph(meta: dict) -> tuple[dict, list[dict], list[dict]]:
    packages = {p["id"]: p for p in meta["packages"]}
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
    roots = [p["id"] for p in meta["packages"] if p.get("source") is None and p["name"] in BINARIES]
    seen, edges, todo = set(), [], list(roots)
    while todo:
        current = todo.pop()
        if current in seen: continue
        seen.add(current)
        for dep in sorted(nodes[current].get("deps", []), key=lambda d: d["pkg"]):
            kinds = {k.get("kind") for k in dep.get("dep_kinds", [])}
            if not kinds.intersection({None, "build"}): continue
            if None in kinds: edges.append({"from": current, "to": dep["pkg"], "kind": "runtime"})
            if "build" in kinds: edges.append({"from": current, "to": dep["pkg"], "kind": "build"})
            todo.append(dep["pkg"])
    edges = sorted({(e["from"], e["to"], e["kind"]) for e in edges},
                   key=lambda e: (source_label(packages[e[0]]), source_label(packages[e[1]]), e[2]))
    return packages, [packages[i] for i in sorted(seen)], [{"from":a,"to":b,"kind":c} for a,b,c in edges]

def lock_packages() -> dict[tuple[str, str, str], dict]:
    return {(p["name"], p["version"], p.get("source") or "workspace"):
            p for p in tomllib.loads((ROOT / "Cargo.lock").read_text())["package"]}

def source_label(package: dict) -> str:
    source = package.get("source")
    if source is None: return f"workspace:{package['name']}:{package['version']}"
    if source != "registry+https://github.com/rust-lang/crates.io-index":
        fail(f"unknown crate source for {package['name']}: {source}")
    return f"crates.io:{package['name']}:{package['version']}"

def notices_for(crate: pathlib.Path, out: pathlib.Path, label: str) -> list[dict]:
    found = []
    with tarfile.open(crate, "r:gz") as archive:
        for member in sorted(archive.getmembers(), key=lambda x: x.name):
            base = pathlib.PurePosixPath(member.name).name.upper()
            candidate = base.startswith(("LICENSE", "NOTICE", "COPYING", "COPYRIGHT", "UNLICENSE"))
            if candidate and (not safe_member(member) or member.size > 1024 * 1024):
                fail(f"unsafe or oversized notice candidate in {label}")
            if not candidate: continue
            data = archive.extractfile(member).read(1024 * 1024 + 1)
            if len(data) > 1024 * 1024: fail(f"oversized notice candidate in {label}")
            rel = pathlib.PurePosixPath(label) / member.name
            destination = out / pathlib.Path(*rel.parts)
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(data)
            found.append({"path": rel.as_posix(), "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)})
    return found

def write_metadata(root: pathlib.Path, meta: dict, packages: list[dict], edges: list[dict], binaries: list[pathlib.Path]) -> None:
    lock = lock_packages(); notice_dir = root / "share/retris/notices"; notice_dir.mkdir(parents=True)
    ids = {}
    inventory = []
    for p in packages:
        label = source_label(p)
        identity = label
        ids[p["id"]] = "SPDXRef-Package-" + hashlib.sha256(identity.encode()).hexdigest()[:24]
        item = {"id": ids[p["id"]], "name": p["name"], "version": p["version"], "source": label, "files": []}
        if p.get("source"):
            lp = lock[(p["name"], p["version"], p["source"])]
            if not lp.get("checksum"): fail(f"registry package has no checksum: {label}")
            item["files"] = notices_for(crate_cache(p["name"], p["version"], lp["checksum"]), notice_dir,
                                         f"{p['name']}-{p['version']}")
        inventory.append(item)
    if sum(x["size"] for i in inventory for x in i["files"]) > 32 * 1024 * 1024: fail("notice inventory exceeds aggregate limit")
    (root / "share/retris/NOTICE-INVENTORY.json").write_text(json.dumps(inventory, sort_keys=True, separators=(",", ":")) + "\n")
    namespace_fingerprint = hashlib.sha256((digest(ROOT / "Cargo.lock") + "\n" +
                                            "\n".join(sorted(digest(binary) for binary in binaries))).encode()).hexdigest()
    spdx = {"spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT",
            "name": "retris-cli-beta", "documentNamespace": "https://retris.invalid/spdx/" + namespace_fingerprint,
            "creationInfo": {"created": "1970-01-01T00:00:00Z", "creators": ["Tool: retris package.py"]},
            "documentDescribes": [ids[r["id"]] for r in packages if r["id"] in ids and r["name"] in BINARIES],
            "packages": [], "relationships": []}
    for p in packages:
        lp = lock.get((p["name"], p["version"], p.get("source") or "workspace"))
        license_declared = p.get("license") or "NOASSERTION"
        license_declared = {"MIT/Apache-2.0": "MIT OR Apache-2.0", "MIT OR Apache-2.0": "MIT OR Apache-2.0"}.get(license_declared, license_declared)
        if "/" in license_declared: fail(f"invalid SPDX license declaration: {license_declared}")
        item = {"SPDXID": ids[p["id"]], "name": p["name"], "versionInfo": p["version"],
                "downloadLocation": p.get("source") or "NOASSERTION", "licenseDeclared": p.get("license") or "NOASSERTION",
                "licenseConcluded": "NOASSERTION", "filesAnalyzed": False}
        item["licenseDeclared"] = license_declared
        if lp and lp.get("checksum"): item["checksums"] = [{"algorithm": "SHA256", "checksumValue": lp["checksum"]}]
        spdx["packages"].append(item)
    for edge in edges:
        if edge["from"] not in ids or edge["to"] not in ids: continue
        if edge["kind"] == "build":
            spdx["relationships"].append({"spdxElementId": ids[edge["to"]], "relationshipType": "BUILD_DEPENDENCY_OF", "relatedSpdxElement": ids[edge["from"]]})
        else:
            spdx["relationships"].append({"spdxElementId": ids[edge["from"]], "relationshipType": "DEPENDS_ON", "relatedSpdxElement": ids[edge["to"]]})
    for binary in binaries:
        file_id = "SPDXRef-File-" + binary.name
        spdx["files"] = spdx.get("files", []) + [{"SPDXID": file_id, "fileName": "bin/" + binary.name,
            "checksums": [{"algorithm": "SHA256", "checksumValue": digest(binary)}], "licenseConcluded": "NOASSERTION", "licenseInfoInFiles": ["NOASSERTION"]}]
        owner = next(ids[p["id"]] for p in packages if p["name"] == binary.name)
        spdx["relationships"].append({"spdxElementId": owner, "relationshipType": "CONTAINS", "relatedSpdxElement": file_id})
    (root / "share/retris/sbom.spdx.json").write_text(json.dumps(spdx, sort_keys=True, separators=(",", ":")) + "\n")

def make_tar(source: pathlib.Path, archive: pathlib.Path) -> None:
    with archive.open("wb") as raw, GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as gz, tarfile.open(fileobj=gz, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for path in sorted(p for p in source.rglob("*") if regular(p)):
            name = path.relative_to(source).as_posix(); info = tar.gettarinfo(str(path), arcname=name)
            info.uid = info.gid = 0; info.uname = info.gname = ""; info.mtime = 0; info.mode = 0o755 if name.startswith("bin/") else 0o644
            with path.open("rb") as f: tar.addfile(info, f)

def package(output: pathlib.Path) -> None:
    output = output.resolve()
    target_root = (ROOT / "target").resolve()
    if output.exists(): fail(f"output must be new: {output}")
    if target_root not in output.parents: fail(f"output must be inside {target_root}")
    output.mkdir(parents=True); root = output / "root"; (root / "bin").mkdir(parents=True); (root / "share/retris").mkdir(parents=True)
    if os.environ.get("RUSTFLAGS") or os.environ.get("CARGO_ENCODED_RUSTFLAGS"): fail("caller Rust flags are not allowed")
    cargo_home = pathlib.Path(os.environ.get("CARGO_HOME", pathlib.Path.home()/".cargo")).resolve()
    rustup_home = pathlib.Path(os.environ.get("RUSTUP_HOME", pathlib.Path.home()/".rustup")).resolve()
    sysroot = pathlib.Path(subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip()).resolve()
    flags = [f"--remap-path-prefix={p}={dst}" for p,dst in sorted(((ROOT,"/src"),(cargo_home,"/cargo"),(rustup_home,"/rustup"),(sysroot,"/rustc")), key=lambda x: len(str(x[0])), reverse=True)]
    env = dict(os.environ); env.pop("RUSTFLAGS", None); env.pop("CARGO_ENCODED_RUSTFLAGS", None); env.update({"CARGO_NET_OFFLINE": "true", "SOURCE_DATE_EPOCH": "0", "LC_ALL": "C", "CARGO_ENCODED_RUSTFLAGS": "\x1f".join(flags)})
    if env.get("CARGO_BUILD_TARGET") and env["CARGO_BUILD_TARGET"] != TARGET_TRIPLE:
        fail("CARGO_BUILD_TARGET conflicts with packaging target")
    cargo_target = pathlib.Path(env.get("CARGO_TARGET_DIR", ROOT / "target"))
    if not cargo_target.is_absolute(): cargo_target = ROOT / cargo_target
    cargo_target = cargo_target.resolve()
    run(["cargo", "build", "--release", "--target", TARGET_TRIPLE, "--locked", "--offline", "-p", "retris-cli", "-p", "retrisd"], cwd=ROOT, env=env)
    candidates = [cargo_target / TARGET_TRIPLE / "release"]
    binaries = []
    for name in BINARIES:
        source = next((p / name for p in candidates if regular(p / name)), None)
        if source is None: fail(f"missing release binary {name}")
        check_binary(source); dest = root / "bin" / name; shutil.copyfile(source, dest); os.chmod(dest, 0o755); binaries.append(dest)
    shutil.copyfile(ROOT / "LICENSE-MIT", root / "share/retris/LICENSE-MIT"); shutil.copyfile(ROOT / "LICENSE-APACHE", root / "share/retris/LICENSE-APACHE")
    meta = cargo_metadata(); packages, selected, edges = package_graph(meta); write_metadata(root, meta, selected, edges, binaries)
    (root / "share/retris/BINARY-SHA256SUMS").write_text("".join(f"{digest(p)}  bin/{p.name}\n" for p in binaries))
    archive = output / NAME; make_tar(root, archive); (output / "SHA256SUMS").write_text(f"{digest(archive)}  {NAME}\n")
    print(f"archive {archive} sha256 {digest(archive)}")

def main() -> int:
    parser = argparse.ArgumentParser(); parser.add_argument("output", type=pathlib.Path); args = parser.parse_args(); package(args.output); return 0
if __name__ == "__main__": sys.exit(main())

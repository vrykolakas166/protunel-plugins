#!/usr/bin/env python3
"""Tools for the protunel plugin registry. Standard library only.

  registry.py validate [ENTRY ...]   check entry files (default: all)
  registry.py verify ENTRY ...       download each package and check it
  registry.py build OUT.json         write the unsigned index
  registry.py pack DIR OUT.ptplugin --key SECRET.key
                                     build and sign a package (publishers)

Signatures use the `minisign` command.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import urllib.request
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PLUGINS = ROOT / "plugins"
REVOKED = ROOT / "revoked.json"
OFFICIAL_KEY = ROOT / "keys" / "official-publisher.pub"

INDEX_FORMAT = 1
# The app refuses an index past `expires` (a stale copy could hide a
# revocation); publish.yml re-signs weekly, far inside this window.
EXPIRES_DAYS = 45
MAX_MANIFEST = 64 * 1024
PLATFORMS = ("linux-x86_64", "linux-aarch64", "windows-x86_64", "windows-aarch64")
BADGES = ("official", "verified")
MAX_PACKAGE = 100 * 1024 * 1024
MAX_UNPACKED = 300 * 1024 * 1024
SUMS = "SHA256SUMS"
SUMS_SIG = "SHA256SUMS.minisig"

ID_RE = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
SEMVER_RE = re.compile(
    r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$"
)
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
# A minisign public key: base64 of "Ed" + 8-byte key id + 32-byte key.
PUBKEY_RE = re.compile(r"^RW[A-Za-z0-9+/]{54}$")


class Invalid(Exception):
    pass


def load_json(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise Invalid(f"{path.name}: cannot read JSON: {e}") from e


def entry_files(args: list[str]) -> list[Path]:
    if args:
        return [Path(a).resolve() for a in args]
    return sorted(PLUGINS.glob("*.json"))


def read_pubkey_file(path: Path) -> str | None:
    if not path.exists():
        return None
    lines = [l.strip() for l in path.read_text().splitlines() if l.strip()]
    keys = [l for l in lines if not l.startswith("untrusted comment:")]
    return keys[0] if keys else None


def require(cond: object, msg: str):
    if not cond:
        raise Invalid(msg)


def check_string(obj: dict, key: str, where: str, max_len: int, required=True):
    value = obj.get(key)
    if value is None and not required:
        return
    require(isinstance(value, str) and 0 < len(value) <= max_len,
            f"{where}: '{key}' must be a non-empty string of at most {max_len} characters")


def check_https(url, where: str):
    require(isinstance(url, str) and url.startswith("https://") and len(url) <= 2048,
            f"{where}: url must be https://")


def validate_entry(path: Path) -> dict:
    """Check one entry file; return it parsed."""
    entry = load_json(path)
    where = path.name
    require(isinstance(entry, dict), f"{where}: must be an object")
    allowed = {"id", "name", "description", "publisher", "homepage", "license",
               "badge", "publisherKey", "versions"}
    extra = set(entry) - allowed
    require(not extra, f"{where}: unknown fields {sorted(extra)}")

    pid = entry.get("id")
    require(isinstance(pid, str) and 2 <= len(pid) <= 64 and ID_RE.match(pid),
            f"{where}: 'id' must match {ID_RE.pattern}")
    require(path.name == f"{pid}.json", f"{where}: file must be named {pid}.json")
    check_string(entry, "name", where, 80)
    check_string(entry, "description", where, 500)
    check_string(entry, "license", where, 64)
    check_https(entry.get("homepage"), f"{where} homepage")

    pub = entry.get("publisher")
    require(isinstance(pub, dict) and set(pub) <= {"name", "url"},
            f"{where}: 'publisher' must be {{name, url}}")
    check_string(pub, "name", f"{where} publisher", 80)
    if "url" in pub:
        check_https(pub["url"], f"{where} publisher")

    badge = entry.get("badge")
    require(badge in BADGES, f"{where}: 'badge' must be one of {BADGES}")
    key = entry.get("publisherKey")
    require(isinstance(key, str) and PUBKEY_RE.match(key),
            f"{where}: 'publisherKey' must be a minisign public key (RW...)")
    if badge == "official":
        official = read_pubkey_file(OFFICIAL_KEY)
        require(official is not None and key == official,
                f"{where}: badge 'official' needs the key in keys/official-publisher.pub")

    versions = entry.get("versions")
    require(isinstance(versions, list) and versions, f"{where}: 'versions' must be a non-empty list")
    seen = set()
    for i, v in enumerate(versions):
        vw = f"{where} versions[{i}]"
        require(isinstance(v, dict), f"{vw}: must be an object")
        extra = set(v) - {"version", "protocol", "minProtunel", "releaseNotes", "packages", "manifest"}
        require(not extra, f"{vw}: unknown fields {sorted(extra)}")
        ver = v.get("version")
        require(isinstance(ver, str) and SEMVER_RE.match(ver), f"{vw}: 'version' must be SemVer")
        require(ver not in seen, f"{vw}: version {ver} listed twice")
        seen.add(ver)
        proto = v.get("protocol")
        require(isinstance(proto, dict) and set(proto) == {"min", "max"}
                and all(isinstance(proto[k], int) and proto[k] >= 1 for k in proto)
                and proto["max"] >= proto["min"],
                f"{vw}: 'protocol' must be {{min, max}} with 1 <= min <= max")
        mp = v.get("minProtunel")
        require(isinstance(mp, str) and SEMVER_RE.match(mp), f"{vw}: 'minProtunel' must be SemVer")
        check_string(v, "releaseNotes", vw, 2000, required=False)
        pkgs = v.get("packages")
        require(isinstance(pkgs, dict) and pkgs, f"{vw}: 'packages' must be a non-empty object")
        for plat, pkg in pkgs.items():
            pw = f"{vw} {plat}"
            require(plat in PLATFORMS, f"{pw}: unknown platform (use {PLATFORMS})")
            require(isinstance(pkg, dict) and set(pkg) == {"url", "sha256", "size"},
                    f"{pw}: must be {{url, sha256, size}}")
            check_https(pkg["url"], pw)
            require(isinstance(pkg["sha256"], str) and SHA256_RE.match(pkg["sha256"]),
                    f"{pw}: 'sha256' must be 64 lowercase hex digits")
            require(isinstance(pkg["size"], int) and 0 < pkg["size"] <= MAX_PACKAGE,
                    f"{pw}: 'size' must be 1..{MAX_PACKAGE}")
        check_listed_manifest(v.get("manifest"), entry, v, vw)
    return entry


def check_listed_manifest(m, entry: dict, v: dict, vw: str):
    """The version's plugin.json, copied into the entry so the app can show
    the plugin (kind, file types, form) before installing it. `verify` checks
    it equals the package's plugin.json; this checks it agrees with the entry."""
    require(isinstance(m, dict), f"{vw}: 'manifest' must be the version's plugin.json")
    require(len(json.dumps(m, separators=(",", ":"))) <= MAX_MANIFEST,
            f"{vw}: 'manifest' is larger than {MAX_MANIFEST} bytes")
    require(m.get("id") == entry["id"], f"{vw}: manifest id differs from the entry")
    require(m.get("version") == v["version"], f"{vw}: manifest version differs")
    require(m.get("protocol") == v["protocol"], f"{vw}: manifest protocol differs")
    check_string(m, "name", f"{vw} manifest", 80)
    kind = m.get("kind", "vpn")
    require(isinstance(kind, str) and ID_RE.match(kind), f"{vw}: manifest 'kind' must match {ID_RE.pattern}")
    exes = m.get("executables")
    require(isinstance(exes, dict), f"{vw}: manifest has no 'executables'")
    for plat in v["packages"]:
        require(isinstance(exes.get(plat), str), f"{vw}: manifest has no executable for {plat}")


def validate_revoked(ids: dict[str, set[str]]) -> list:
    data = load_json(REVOKED)
    require(isinstance(data, dict) and set(data) == {"revoked"} and isinstance(data["revoked"], list),
            "revoked.json: must be {\"revoked\": [...]}")
    for i, r in enumerate(data["revoked"]):
        w = f"revoked.json [{i}]"
        require(isinstance(r, dict) and set(r) == {"id", "version", "reason"}, f"{w}: must be {{id, version, reason}}")
        require(r["id"] in ids, f"{w}: unknown plugin {r['id']}")
        require(r["version"] in ids[r["id"]], f"{w}: {r['id']} has no version {r['version']}")
        check_string(r, "reason", w, 500)
    return data["revoked"]


def cmd_validate(files: list[str]) -> list[dict]:
    entries = [validate_entry(p) for p in entry_files(files)]
    if not files:
        validate_revoked({e["id"]: {v["version"] for v in e["versions"]} for e in entries})
    return entries


# --- package checks --------------------------------------------------------

def download(url: str, size: int, dest: Path):
    req = urllib.request.Request(url, headers={"User-Agent": "protunel-plugins-ci"})
    got = 0
    with urllib.request.urlopen(req, timeout=60) as resp, dest.open("wb") as out:
        while chunk := resp.read(1 << 16):
            got += len(chunk)
            if got > size:
                raise Invalid(f"{url}: larger than the declared {size} bytes")
            out.write(chunk)
    require(got == size, f"{url}: {got} bytes, declared {size}")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(1 << 16):
            h.update(chunk)
    return h.hexdigest()


def minisign_verify(file: Path, sig: Path, pubkey: str):
    r = subprocess.run(["minisign", "-V", "-q", "-m", str(file), "-x", str(sig), "-P", pubkey],
                       capture_output=True, text=True)
    require(r.returncode == 0, f"signature check failed: {(r.stderr or r.stdout).strip()}")


def safe_members(zf: zipfile.ZipFile) -> list[zipfile.ZipInfo]:
    total = 0
    files = []
    for info in zf.infolist():
        name = info.filename
        require(not name.startswith("/") and "\\" not in name and ".." not in name.split("/"),
                f"unsafe path in package: {name!r}")
        mode = (info.external_attr >> 16) & 0o170000
        require(mode in (0, stat.S_IFREG, stat.S_IFDIR), f"links are not allowed: {name!r}")
        total += info.file_size
        require(total <= MAX_UNPACKED, "package unpacks to more than the limit")
        if not info.is_dir():
            files.append(info)
    return files


def check_package(path: Path, entry: dict, version: dict, platform: str):
    with zipfile.ZipFile(path) as zf, tempfile.TemporaryDirectory() as tmp:
        members = safe_members(zf)
        names = {m.filename for m in members}
        for required in ("plugin.json", SUMS, SUMS_SIG):
            require(required in names, f"package lacks {required}")
        zf.extractall(tmp)
        root = Path(tmp)
        minisign_verify(root / SUMS, root / SUMS_SIG, entry["publisherKey"])

        listed = {}
        for line in (root / SUMS).read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            digest, _, name = line.partition("  ")
            require(SHA256_RE.match(digest) and name, f"bad {SUMS} line: {line!r}")
            listed[name] = digest
        payload = names - {SUMS, SUMS_SIG}
        require(set(listed) == payload,
                f"{SUMS} does not list exactly the package files "
                f"(not listed: {sorted(payload - set(listed))}, listed but absent: {sorted(set(listed) - payload)})")
        for name, digest in listed.items():
            require(sha256_file(root / name) == digest, f"{name}: hash differs from {SUMS}")

        manifest = load_json(root / "plugin.json")
        require(manifest == version["manifest"],
                "plugin.json differs from the entry's 'manifest' (copy it from the package exactly)")
        require(manifest.get("id") == entry["id"], "plugin.json id differs from the entry")
        require(manifest.get("version") == version["version"], "plugin.json version differs from the entry")
        require(manifest.get("protocol") == version["protocol"], "plugin.json protocol differs from the entry")
        exe = (manifest.get("executables") or {}).get(platform)
        require(isinstance(exe, str) and exe in names, f"plugin.json has no executable for {platform} in the package")


def cmd_verify(files: list[str]):
    require(files, "verify needs entry files")
    for path in entry_files(files):
        entry = validate_entry(path)
        for v in entry["versions"]:
            for plat, pkg in v["packages"].items():
                label = f"{entry['id']} {v['version']} {plat}"
                with tempfile.TemporaryDirectory() as tmp:
                    dest = Path(tmp) / "package.ptplugin"
                    try:
                        download(pkg["url"], pkg["size"], dest)
                        require(sha256_file(dest) == pkg["sha256"], "sha256 differs from the entry")
                        check_package(dest, entry, v, plat)
                    except (Invalid, OSError, zipfile.BadZipFile) as e:
                        raise Invalid(f"{label}: {e}") from e
                print(f"ok  {label}")


# --- index and packing -----------------------------------------------------

def cmd_build(out: str):
    entries = cmd_validate([])
    revoked = validate_revoked({e["id"]: {v["version"] for v in e["versions"]} for e in entries})
    now = datetime.now(timezone.utc).replace(microsecond=0)
    index = {
        "format": INDEX_FORMAT,
        "generatedAt": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "expires": (now + timedelta(days=EXPIRES_DAYS)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "plugins": entries,
        "revoked": revoked,
    }
    Path(out).write_text(json.dumps(index, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {out}: {len(entries)} plugins, {len(revoked)} revoked")


def cmd_pack(src: str, out: str, key: str):
    root = Path(src).resolve()
    manifest = load_json(root / "plugin.json")
    files = sorted(p for p in root.rglob("*") if p.is_file() and p.name not in (SUMS, SUMS_SIG))
    for p in root.rglob("*"):
        require(not p.is_symlink(), f"links are not allowed: {p}")
    lines = [f"{sha256_file(p)}  {p.relative_to(root).as_posix()}" for p in files]
    (root / SUMS).write_text("\n".join(lines) + "\n", encoding="utf-8")
    comment = f"{manifest.get('id')} {manifest.get('version')}"
    r = subprocess.run(["minisign", "-S", "-s", key, "-m", str(root / SUMS),
                        "-x", str(root / SUMS_SIG), "-t", comment])
    require(r.returncode == 0, "minisign could not sign SHA256SUMS")
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        for p in files + [root / SUMS, root / SUMS_SIG]:
            info = zipfile.ZipInfo(p.relative_to(root).as_posix(), date_time=(1980, 1, 1, 0, 0, 0))
            info.external_attr = (stat.S_IFREG | (0o755 if os.access(p, os.X_OK) else 0o644)) << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(info, p.read_bytes())
    print(f"wrote {out}: size {Path(out).stat().st_size}, sha256 {sha256_file(Path(out))}")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("validate").add_argument("files", nargs="*")
    sub.add_parser("verify").add_argument("files", nargs="+")
    sub.add_parser("build").add_argument("out")
    p = sub.add_parser("pack")
    p.add_argument("dir")
    p.add_argument("out")
    p.add_argument("--key", required=True, help="publisher's minisign secret key")
    a = ap.parse_args()
    try:
        if a.cmd == "validate":
            n = len(cmd_validate(a.files))
            print(f"ok  {n} entries")
        elif a.cmd == "verify":
            cmd_verify(a.files)
        elif a.cmd == "build":
            cmd_build(a.out)
        else:
            cmd_pack(a.dir, a.out, a.key)
    except Invalid as e:
        print(f"error: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()

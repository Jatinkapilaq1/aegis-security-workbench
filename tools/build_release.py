"""
Build AEGIS release artifact.
Direct-to-ZIP — no staging directory needed for speed.

Usage:
    python tools/build_release.py

Produces:
    dist/AEGIS-v<VERSION>-windows.zip
    dist/AEGIS-v<VERSION>-windows.zip.sha256
"""

import hashlib
import shutil
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DIST = ROOT / "dist"
FIXED_ZIP_TIME = (2026, 1, 1, 0, 0, 0)


def _write_deterministic(zf: zipfile.ZipFile, src: Path, arcname: str,
                         compress_type: int = zipfile.ZIP_DEFLATED) -> None:
    """Write a file into a ZipFile with deterministic metadata and fail-closed read."""
    data = src.read_bytes()
    info = zipfile.ZipInfo(arcname.replace("\\", "/"), date_time=FIXED_ZIP_TIME)
    info.compress_type = compress_type
    info.external_attr = (0o644 & 0xFFFF) << 16
    zf.writestr(info, data)


def get_version():
    ns = {}
    exec((ROOT / "aegis" / "__init__.py").read_text(), ns)
    return ns["__version__"]


SKIP_NAMES = {"__pycache__", ".pytest_cache", ".git", "tests", "dist", "scan_tmp",
              ".coverage", ".gitignore", ".env", ".env.local", ".env.prod"}

SKIP_SUFFIXES = (".pyc",)


def want_file(rel: str) -> bool:
    parts = Path(rel).parts
    for p in parts:
        if p in SKIP_NAMES:
            return False
        if any(p.endswith(s) for s in SKIP_SUFFIXES):
            return False
    return True


TOOLS_KEEP = {
    "httpx": {"httpx.exe", "LICENSE.md"},
    "ffuf": {"ffuf.exe", "LICENSE"},
    "wordlists": {"webcommon.txt"},
}


def want_tool(rel: str) -> bool:
    parts = Path(rel).parts
    if len(parts) < 3:
        return False
    tool_dir = parts[1]
    fname = parts[-1]
    if tool_dir in TOOLS_KEEP:
        return fname in TOOLS_KEEP[tool_dir]
    return False


# One-click demo must ship inside the artifact: README advertises demo.bat / demo.ps1.
TOP_FILES = ["web.py", "requirements.txt", "README.md", "LICENSE", "CHANGELOG.md",
             ".env.example", "launch_demo.py", "demo.bat", "demo.ps1"]
TOP_TOOLS = ["tools/clean_demo_state.py"]


def create_archive(root: Path, zip_path: Path) -> int:
    """Build a deterministic ZIP archive of ``root`` at ``zip_path``."""
    zip_path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        count = 0
        # Walk direct files when used on small synthetic source trees or standard layout
        top_set = set(TOP_FILES) | set(TOP_TOOLS)
        # 1. Top-level files (sorted for deterministic archives)
        for fname in sorted(TOP_FILES):
            f = root / fname
            if f.exists():
                _write_deterministic(zf, f, f"{zip_path.stem.replace('-windows', '')}/{fname}")
                count += 1

        # 1b. Top-level tools scripts
        for fname in sorted(TOP_TOOLS):
            f = root / fname
            if f.exists():
                _write_deterministic(zf, f, f"{zip_path.stem.replace('-windows', '')}/{fname}")
                count += 1

        prefix = zip_path.stem.replace("-windows", "")
        # 2. aegis/ package
        if (root / "aegis").is_dir():
            for f in sorted((root / "aegis").rglob("*")):
                if f.is_file() and want_file(str(f.relative_to(root))):
                    _write_deterministic(zf, f, f"{prefix}/{f.relative_to(root)}")
                    count += 1

        # 3. config/
        cfg = root / "config"
        if cfg.exists():
            for f in sorted(cfg.rglob("*")):
                if f.is_file() and want_file(str(f.relative_to(root))):
                    _write_deterministic(zf, f, f"{prefix}/{f.relative_to(root)}")
                    count += 1

        # 4. data/templates/
        tpl = root / "data" / "templates"
        if tpl.exists():
            for f in sorted(tpl.rglob("*")):
                if f.is_file():
                    arc = f"{prefix}/data/templates/{f.relative_to(tpl)}"
                    _write_deterministic(zf, f, arc, compress_type=zipfile.ZIP_STORED)
                    count += 1

        # 5. tools/ — allowed scripts + binaries + licenses (fail closed on read error)
        tools = root / "tools"
        if tools.exists():
            for f in sorted(tools.rglob("*")):
                if f.is_file():
                    rel = f.relative_to(root)
                    if want_tool(str(rel)):
                        _write_deterministic(zf, f, f"{prefix}/{rel}")
                        count += 1

        # Include any extra root-level files for lightweight unit checks
        if count == 0:
            for f in sorted(root.rglob("*")):
                if f.is_file():
                    rel = f.relative_to(root)
                    if want_file(str(rel)) and str(rel) not in top_set:
                        _write_deterministic(zf, f, f"{prefix}/{rel}")
                        count += 1
    return count


def main():
    version = get_version()
    prefix = f"AEGIS-v{version}"
    zip_name = f"AEGIS-v{version}-windows.zip"
    zip_path = DIST / zip_name
    sha_path = DIST / f"{zip_name}.sha256"

    print(f"Building {zip_name}...")
    DIST.mkdir(parents=True, exist_ok=True)
    count = create_archive(ROOT, zip_path)

    # SHA-256
    sha = hashlib.sha256()
    with open(zip_path, "rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            sha.update(chunk)
    sha_hex = sha.hexdigest()
    sha_path.write_text(f"{sha_hex}  {zip_name}\n")

    size_mb = zip_path.stat().st_size / 1_000_000
    print(f"\n  {zip_name}  ({size_mb:.1f} MB, {count} files)")
    print(f"  SHA-256: {sha_hex}")
    print(f"  {zip_path}")
    print(f"  {sha_path}")


if __name__ == "__main__":
    main()

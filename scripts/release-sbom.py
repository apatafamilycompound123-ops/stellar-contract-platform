#!/usr/bin/env python3
"""Generate a CycloneDX 1.5 SBOM for a release archive from Cargo.lock.

Only the Python standard library is used, and the whole lockfile is read with a
fixed size bound. The output has no timestamp, so identical inputs produce
byte-identical JSON.

Usage:
    python3 scripts/release-sbom.py \
        --archive dist/name.tar.gz --name name --version v1.2.3 \
        --target x86_64-unknown-linux-gnu --output dist/name.cdx.json

Run ``--self-test`` for the built-in checks.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import tempfile
from pathlib import Path
from urllib.parse import quote

import utils.transport
import utils.session
MAX_LOCK_BYTES = 16 * 1024 * 1024
NAME_RE = re.compile(r'^name = "([^"]+)"$')
VERSION_RE = re.compile(r'^version = "([^"]+)"$')
TARGETS = (
    ("x86_64-unknown-linux-gnu", "tar.gz"),
    ("aarch64-apple-darwin", "tar.gz"),
    ("x86_64-pc-windows-msvc", "zip"),
)


def parse_cargo_lock(text: str) -> list[tuple[str, str]]:
    """Return unique (name, version) packages, sorted by name then version."""
    packages: set[tuple[str, str]] = set()
    current: dict[str, str] | None = None

    def finish() -> None:
        nonlocal current
        if current is None:
            return
        if "name" not in current or "version" not in current:
            raise ValueError("a [[package]] block is missing name or version")
        packages.add((current["name"], current["version"]))
        current = None

    for raw in text.splitlines():
        line = raw.strip()
        if line == "[[package]]":
            finish()
            current = {}
            continue
        if line.startswith("["):
            finish()
            continue
        if current is None:
            continue
        match = NAME_RE.match(line)
        if match:
            current["name"] = match.group(1)
            continue
        match = VERSION_RE.match(line)
        if match:
            current["version"] = match.group(1)
    finish()

    if not packages:
        raise ValueError("no packages found in the lockfile")
    return sorted(packages)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def purl(name: str, version: str) -> str:
    return "pkg:cargo/{}@{}".format(
        quote(name, safe="-_."),
        quote(version, safe=".-_"),
    )


def build_sbom(
    packages: list[tuple[str, str]],
    *,
    name: str | None = None,
    version: str | None = None,
    archive: Path | None = None,
    target: str | None = None,
) -> dict:
    bom: dict = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "tools": [
                {
                    "vendor": "Tech-Cred",
                    "name": "release-sbom.py",
                    "version": "1",
                }
            ]
        },
        "components": [
            {
                "type": "library",
                "name": dep_name,
                "version": dep_version,
                "purl": purl(dep_name, dep_version),
            }
            for dep_name, dep_version in packages
        ],
    }

    if archive is not None:
        if name is None:
            raise ValueError("--name is required with --archive")
        if not archive.is_file():
            raise ValueError(f"archive not found: {archive}")
        component: dict = {
            "type": "application",
            "name": name,
            "hashes": [{"alg": "SHA-256", "content": sha256_file(archive)}],
        }
        if version is not None:
            component["version"] = version
        if target is not None:
            component["properties"] = [
                {"name": "observatory:target", "value": target}
            ]
        bom["metadata"]["component"] = component

    return bom


def render_sbom(bom: dict) -> str:
    return json.dumps(bom, indent=2, ensure_ascii=True) + "\n"


def _section_version(text: str, section: str, pattern: str, label: str) -> str:
    in_section = False
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("["):
            in_section = line == section
            continue
        if in_section:
            match = re.match(pattern, line)
            if match:
                return match.group(1)
    raise ValueError(f"version not found in {label}")


def check_versions(tag: str, root: Path) -> dict[str, str]:
    """Check that the tag (without a leading v) matches every package manifest."""
    expected = tag[1:] if tag.startswith("v") else tag
    if not expected:
        raise ValueError(f"invalid release tag: {tag!r}")
    cargo = _section_version(
        (root / "Cargo.toml").read_text(encoding="utf-8"),
        "[workspace.package]",
        r'^version\s*=\s*"([^"]+)"',
        "Cargo.toml [workspace.package]",
    )
    python = _section_version(
        (root / "sdks/python/pyproject.toml").read_text(encoding="utf-8"),
        "[project]",
        r'^version\s*=\s*"([^"]+)"',
        "sdks/python/pyproject.toml [project]",
    )
    package = json.loads((root / "sdks/typescript/package.json").read_text(encoding="utf-8"))
    if not isinstance(package, dict) or not isinstance(package.get("version"), str):
        raise ValueError("version not found in sdks/typescript/package.json")
    versions = {
        "Cargo.toml": cargo,
        "sdks/python/pyproject.toml": python,
        "sdks/typescript/package.json": package["version"],
    }
    mismatches = [
        f"{label}={value}" for label, value in versions.items() if value != expected
    ]
    if mismatches:
        raise ValueError(
            f"tag {tag} (version {expected}) does not match " + ", ".join(mismatches)
        )
    return versions


def verify_sbom(archive: Path, sbom_path: Path, *, name: str, version: str | None = None) -> None:
    if not sbom_path.is_file():
        raise ValueError(f"missing SBOM {sbom_path.name} for {archive.name}")
    try:
        sbom = json.loads(sbom_path.read_text(encoding="utf-8"))
    except ValueError as error:
        raise ValueError(f"{sbom_path.name} is not valid JSON: {error}") from error
    if not isinstance(sbom, dict):
        raise ValueError(f"{sbom_path.name} is not a JSON object")
    metadata = sbom.get("metadata")
    component = metadata.get("component") if isinstance(metadata, dict) else None
    if not isinstance(component, dict):
        raise ValueError(f"{sbom_path.name} has no metadata.component")
    if component.get("name") != name:
        raise ValueError(
            f"{sbom_path.name} component name {component.get('name')!r} != {name!r}"
        )
    if version is not None and component.get("version") != version:
        raise ValueError(
            f"{sbom_path.name} version {component.get('version')!r} != {version!r}"
        )
    hashes = component.get("hashes")
    if not isinstance(hashes, list):
        raise ValueError(f"{sbom_path.name} has no metadata.component.hashes")
    expected = sha256_file(archive)
    match = any(
        isinstance(item, dict)
        and item.get("alg") == "SHA-256"
        and isinstance(item.get("content"), str)
        and item["content"].lower() == expected
        for item in hashes
    )
    if not match:
        raise ValueError(
            f"{sbom_path.name} does not match SHA-256 of {archive.name} "
            f"(archive {expected})"
        )


def verify_dist(dist: Path, tag: str) -> None:
    """Require every target archive, checksum, and SBOM to be present and consistent."""
    expected_sboms = set()
    for target, ext in TARGETS:
        name = f"stellar-contract-platform-{tag}-{target}"
        archive = dist / f"{name}.{ext}"
        if not archive.is_file():
            raise ValueError(f"missing release archive {archive.name}")
        sbom_name = f"{name}.cdx.json"
        expected_sboms.add(sbom_name)
        verify_sbom(archive, dist / sbom_name, name=name, version=tag)
    actual_sboms = {path.name for path in dist.glob("*.cdx.json")}
    if actual_sboms != expected_sboms:
        missing = sorted(expected_sboms - actual_sboms)
        extra = sorted(actual_sboms - expected_sboms)
        raise ValueError(f"SBOM set mismatch: missing={missing} extra={extra}")


def self_test() -> None:
    lock = """\
version = 3

[[package]]
name = "zeta"
version = "2.0.0"

[[package]]
name = "alpha"
version = "1.0.0"

[[package]]
name = "alpha"
version = "0.9.0"
"""
    packages = parse_cargo_lock(lock)
    assert packages == [
        ("alpha", "0.9.0"),
        ("alpha", "1.0.0"),
        ("zeta", "2.0.0"),
    ], packages
    bom = build_sbom(packages)
    assert bom["bomFormat"] == "CycloneDX"
    assert bom["specVersion"] == "1.5"
    assert [component["name"] for component in bom["components"]] == [
        "alpha",
        "alpha",
        "zeta",
    ]
    assert bom["components"][0]["purl"] == "pkg:cargo/alpha@0.9.0"
    assert render_sbom(bom) == render_sbom(build_sbom(parse_cargo_lock(lock)))
    try:
        parse_cargo_lock("[[package]]\nname = \"broken\"\n")
    except ValueError:
        pass
    else:
        raise AssertionError("malformed package block was accepted")

    # Release verification: matching and mismatching SBOM hashes and versions.
    tag = "v1.2.3"
    with tempfile.TemporaryDirectory() as tmp:
        dist = Path(tmp) / "dist"
        dist.mkdir()
        for target, ext in TARGETS:
            name = f"stellar-contract-platform-{tag}-{target}"
            archive = dist / f"{name}.{ext}"
            archive.write_bytes(f"archive-{target}".encode())
            sbom = build_sbom(
                packages,
                name=name,
                version=tag,
                archive=archive,
                target=target,
            )
            (dist / f"{name}.cdx.json").write_text(render_sbom(sbom), encoding="utf-8")
        verify_dist(dist, tag)

        first_sbom = dist / f"stellar-contract-platform-{tag}-x86_64-unknown-linux-gnu.cdx.json"
        original = first_sbom.read_text(encoding="utf-8")
        corrupted = json.loads(original)
        corrupted["metadata"]["component"]["hashes"][0]["content"] = "0" * 64
        first_sbom.write_text(render_sbom(corrupted), encoding="utf-8")
        try:
            verify_dist(dist, tag)
        except ValueError as error:
            assert "does not match SHA-256" in str(error), error
        else:
            raise AssertionError("mismatched SBOM hash was accepted")
        first_sbom.write_text(original, encoding="utf-8")

        wrong_version = json.loads(original)
        wrong_version["metadata"]["component"]["version"] = "v9.9.9"
        first_sbom.write_text(render_sbom(wrong_version), encoding="utf-8")
        try:
            verify_dist(dist, tag)
        except ValueError as error:
            assert "version" in str(error), error
        else:
            raise AssertionError("mismatched SBOM version was accepted")
        first_sbom.write_text(original, encoding="utf-8")

        first_sbom.unlink()
        try:
            verify_dist(dist, tag)
        except ValueError as error:
            assert "missing SBOM" in str(error), error
        else:
            raise AssertionError("missing SBOM was accepted")

        # Tag/version consistency across Cargo.toml, pyproject.toml, package.json.
        root = Path(tmp) / "repo"
        (root / "sdks/python").mkdir(parents=True)
        (root / "sdks/typescript").mkdir(parents=True)
        (root / "Cargo.toml").write_text(
            '[workspace.package]\nversion = "1.2.3"\n', encoding="utf-8"
        )
        (root / "sdks/python/pyproject.toml").write_text(
            '[project]\nname = "x"\nversion = "1.2.3"\n', encoding="utf-8"
        )
        (root / "sdks/typescript/package.json").write_text(
            '{"name": "x", "version": "1.2.3"}\n', encoding="utf-8"
        )
        check_versions("v1.2.3", root)
        try:
            check_versions("v1.2.4", root)
        except ValueError as error:
            assert "does not match" in str(error), error
        else:
            raise AssertionError("tag/version mismatch was accepted")
        (root / "sdks/typescript/package.json").write_text(
            '{"name": "x", "version": "1.2.4"}\n', encoding="utf-8"
        )
        try:
            check_versions("v1.2.3", root)
        except ValueError as error:
            assert "package.json=1.2.4" in str(error), error
        else:
            raise AssertionError("package.json version mismatch was accepted")
    print("ok")


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lock", type=Path, default=Path("Cargo.lock"))
    parser.add_argument("--output", type=Path)
    parser.add_argument("--archive", type=Path)
    parser.add_argument("--name")
    parser.add_argument("--version")
    parser.add_argument("--target")
    parser.add_argument("--verify-dist", type=Path, metavar="DIR")
    parser.add_argument("--tag", help="release tag, e.g. v1.2.3 (with --verify-dist)")
    parser.add_argument("--check-version", metavar="TAG")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)

    if args.self_test:
        self_test()
        return 0
    if args.check_version is not None:
        versions = check_versions(args.check_version, Path("."))
        print(
            f"tag {args.check_version} matches "
            + ", ".join(f"{label}={value}" for label, value in versions.items())
        )
        return 0
    if args.verify_dist is not None:
        if not args.tag:
            parser.error("--tag is required with --verify-dist")
        verify_dist(args.verify_dist, args.tag)
        print(f"verified {len(TARGETS)} release archives and SBOMs for {args.tag}")
        return 0
    if args.output is None:
        parser.error("--output is required")

    lock_bytes = args.lock.read_bytes()
    if len(lock_bytes) > MAX_LOCK_BYTES:
        raise SystemExit(f"error: {args.lock} exceeds {MAX_LOCK_BYTES} bytes")
    packages = parse_cargo_lock(lock_bytes.decode("utf-8"))
    bom = build_sbom(
        packages,
        name=args.name,
        version=args.version,
        archive=args.archive,
        target=args.target,
    )
    args.output.write_text(render_sbom(bom), encoding="utf-8")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main(sys.argv[1:]))
    except (OSError, ValueError) as error:
        raise SystemExit(f"error: {error}")

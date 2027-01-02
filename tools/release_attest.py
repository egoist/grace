#!/usr/bin/env python3
"""Deterministic release attestation for Grace (SPDX 2.3 SBOM + provenance + checksums).

Design principles:
- Zero hidden dependencies: Python standard library only; no implicit network calls.
- Zero silent failures: `--sign-cmd` always fails closed when signing fails, produces
  no signature, or produces a signature that fails `--verify-cmd`; `--require-signature`
  fails closed when no signature is produced or when verification cannot be performed;
  verification checks checksums, SBOM, provenance, signature coverage and digest binding.
- Signing is explicit: pass `--sign-cmd` / `--verify-cmd` (e.g.
  `gpg --detach-sign --armor --batch --yes --output {sig} {file}` /
  `gpg --verify {sig} {file}`). Nothing is signed or claimed signed by default.
  Template placeholders: `{file}` (target path), `{sig}` (signature path),
  `{digest}` (SHA-256 hex digest of `{file}`).
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path

TOOL_VERSION = "1.2.0"
HEX_CHARS = set("0123456789abcdefABCDEF")
PLACEHOLDERS = {"file", "sig", "digest"}
PLACEHOLDER_RE = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")
GENERATED_FILES = {
    "SHA256SUMS.txt",
    "SHA256SUMS.txt.sig",
    "sbom.spdx.json",
    "PROVENANCE.json",
}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def git_info(root: Path):
    try:
        commit = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=root, stderr=subprocess.DEVNULL, text=True
        ).strip()
        dirty = bool(
            subprocess.check_output(
                ["git", "status", "--porcelain"], cwd=root, stderr=subprocess.DEVNULL, text=True
            ).strip()
        )
        return commit, dirty
    except Exception:
        return "", True


def validate_artifact_name(name: str, dist: Path | None = None) -> Path | None:
    if not name or name in (".", ".."):
        raise ValueError(f"invalid artifact filename: {name!r}")
    if "/" in name or "\\" in name or Path(name).is_absolute():
        raise ValueError(f"path traversal or separator in artifact filename: {name!r}")
    if len(name) >= 2 and name[1] == ":":
        raise ValueError(f"drive-prefixed artifact filename not allowed: {name!r}")
    if ".." in Path(name).parts:
        raise ValueError(f"path traversal in artifact filename: {name!r}")
    if dist is not None:
        dist_resolved = dist.resolve()
        target = (dist_resolved / name).resolve()
        try:
            rel = target.relative_to(dist_resolved)
        except ValueError:
            raise ValueError(f"artifact path escapes dist directory: {name!r}")
        if target == dist_resolved or len(rel.parts) != 1:
            raise ValueError(f"artifact path must be a direct file in dist: {name!r}")
        return target
    return None


def resolve_signature_path(dist: Path, rel: str) -> Path:
    if not isinstance(rel, str) or not rel:
        raise ValueError("signature path must be a non-empty string")
    p = Path(rel)
    if p.is_absolute() or ".." in p.parts:
        raise ValueError(f"unsafe signature path: {rel!r}")
    dist_resolved = dist.resolve()
    target = (dist_resolved / p).resolve()
    try:
        target.relative_to(dist_resolved)
    except ValueError:
        raise ValueError(f"signature path escapes dist directory: {rel!r}")
    return target


def read_checksums(path: Path, dist: Path | None = None) -> dict:
    out = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        digest, sep, name = line.partition("  ")
        if not sep or not name or len(digest) != 64 or any(c not in HEX_CHARS for c in digest):
            raise ValueError(f"malformed checksum line: {line!r}")
        validate_artifact_name(name, dist)
        if name in out:
            raise ValueError(f"duplicate checksum entry: {name!r}")
        out[name] = digest
    if not out:
        raise ValueError("SHA256SUMS.txt contains no artifact entries")
    return out


def validate_cmd_template(template: str, label: str) -> bool:
    try:
        raw_tokens = shlex.split(template, posix=(os.name != "nt"))
    except ValueError as e:
        print(f"error: invalid {label} template: {e}", file=sys.stderr)
        return False
    if not raw_tokens:
        print(f"error: empty {label} template", file=sys.stderr)
        return False
    for tok in raw_tokens:
        for name in PLACEHOLDER_RE.findall(tok):
            if name not in PLACEHOLDERS:
                print(
                    f"error: unknown placeholder {{{name}}} in {label} template "
                    "(allowed: {file}, {sig}, {digest})",
                    file=sys.stderr,
                )
                return False
    return True


def run_cmd_template(
    template: str,
    target: Path,
    sig_path: Path | None = None,
    digest: str | None = None,
    label: str = "command",
) -> bool:
    if not validate_cmd_template(template, label):
        return False
    raw_tokens = shlex.split(template, posix=(os.name != "nt"))
    if sig_path is None:
        sig_path = Path(f"{target}.sig")
    if digest is None:
        digest = sha256_file(target)
    values = {
        "file": str(target),
        "sig": str(sig_path),
        "digest": digest,
    }
    has_file_placeholder = False

    def _subst(m: re.Match) -> str:
        nonlocal has_file_placeholder
        key = m.group(1)
        if key == "file":
            has_file_placeholder = True
        return values[key]

    cmd = []
    for tok in raw_tokens:
        if os.name == "nt" and len(tok) >= 2 and tok[0] == tok[-1] and tok[0] in ('"', "'"):
            tok = tok[1:-1]
        tok = PLACEHOLDER_RE.sub(_subst, tok)
        cmd.append(tok)
    if not has_file_placeholder:
        cmd.append(str(target))
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True)
    except OSError as e:
        print(f"error: failed to execute {label} {cmd[0]!r} for {target.name}: {e}", file=sys.stderr)
        return False
    if proc.returncode != 0:
        if proc.stderr.strip():
            sys.stderr.write(proc.stderr.strip() + "\n")
        print(f"error: {label} exited {proc.returncode} for {target.name}", file=sys.stderr)
        return False
    return True


def find_signature_files(dist: Path) -> set[str]:
    """Return all `.sig` files in `dist` root and recursively under `dist/signatures/`."""
    found = set()
    for p in dist.iterdir():
        if p.is_file() and p.name.endswith(".sig"):
            found.add(p.name)
    sig_dir = dist / "signatures"
    if sig_dir.is_dir():
        for p in sig_dir.rglob("*.sig"):
            if p.is_file():
                found.add(p.relative_to(dist).as_posix())
    return found


def clean_stale_signatures(dist: Path) -> None:
    """Remove leftover `.sig` files in dist root and under signatures/ so unsigned or failed runs never ship stale signatures."""
    for p in dist.iterdir():
        if p.is_file() and p.name.endswith(".sig"):
            p.unlink()
    sig_dir = dist / "signatures"
    if sig_dir.is_dir():
        for p in sig_dir.rglob("*.sig"):
            if p.is_file():
                p.unlink()
        for d in sorted(
            [sig_dir, *(p for p in sig_dir.rglob("*") if p.is_dir())],
            key=lambda x: len(x.parts),
            reverse=True,
        ):
            try:
                d.rmdir()
            except OSError:
                pass


def generate(args) -> int:
    if args.require_signature and not args.sign_cmd:
        print("error: --require-signature set but no --sign-cmd provided", file=sys.stderr)
        return 1
    if args.require_signature and not args.verify_cmd:
        print(
            "error: --require-signature requires --verify-cmd so produced signatures are "
            "cryptographically verified (never claim an unverified signature)",
            file=sys.stderr,
        )
        return 1
    if args.verify_cmd and not args.sign_cmd:
        print("error: --verify-cmd requires --sign-cmd", file=sys.stderr)
        return 1
    if args.sign_targets == "all" and args.sign_cmd and "{sig}" not in args.sign_cmd:
        print(
            "error: --sign-targets all requires {sig} in --sign-cmd so per-artifact "
            "signatures are written under signatures/ (avoids polluting dist root)",
            file=sys.stderr,
        )
        return 1
    if args.sign_cmd and not validate_cmd_template(args.sign_cmd, "sign-cmd"):
        return 1
    if args.verify_cmd and not validate_cmd_template(args.verify_cmd, "verify-cmd"):
        return 1

    dist = Path(args.dist).resolve()
    if not dist.is_dir():
        print(f"error: {dist} is not a directory", file=sys.stderr)
        return 1
    clean_stale_signatures(dist)
    files = sorted(
        p.name for p in dist.iterdir()
        if p.is_file()
        and p.name not in GENERATED_FILES
        and not p.name.startswith(".")
        and not p.name.endswith(".sig")
    )
    if not files:
        print(f"error: no release artifacts found in {dist}", file=sys.stderr)
        return 1

    checksums = {name: sha256_file(dist / name) for name in files}
    sums_path = dist / "SHA256SUMS.txt"
    sums_path.write_text(
        "".join(f"{checksums[n]}  {n}\n" for n in files), encoding="utf-8"
    )

    version = args.version or "unversioned"
    if args.commit:
        commit = args.commit
        _, dirty = git_info(Path(args.repo).resolve())
    else:
        commit, dirty = git_info(Path(args.repo).resolve())
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    doc_id = "SPDXRef-DOCUMENT"

    packages = []
    relationships = []
    for name in files:
        spdx_id = "SPDXRef-" + hashlib.sha256(name.encode("utf-8")).hexdigest()[:16]
        packages.append({
            "name": name,
            "SPDXID": spdx_id,
            "versionInfo": version,
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "licenseDeclared": "MIT",
            "copyrightText": "Copyright (c) Grace contributors",
            "checksums": [{"algorithm": "SHA256", "checksumValue": checksums[name]}],
        })
        relationships.append({
            "spdxElementId": doc_id,
            "relatedSpdxElement": spdx_id,
            "relationshipType": "DESCRIBES",
        })

    sbom = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": doc_id,
        "name": f"grace-{version}",
        "documentNamespace": f"https://github.com/egoist/grace/spdxdocs/{version}-{commit[:12] or 'local'}",
        "creationInfo": {
            "created": now,
            "creators": [f"Tool: grace-release-attest-{TOOL_VERSION}", "Organization: Grace"],
        },
        "packages": packages,
        "relationships": relationships,
    }
    sbom_path = dist / "sbom.spdx.json"
    sbom_path.write_text(json.dumps(sbom, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    signature = None
    sig_path = dist / "SHA256SUMS.txt.sig"

    if args.sign_cmd:
        targets = [("SHA256SUMS.txt", sums_path, sig_path)]
        if args.sign_targets == "all":
            (dist / "signatures").mkdir(exist_ok=True)
            for name in files:
                targets.append((name, dist / name, dist / "signatures" / f"{name}.sig"))
        entries = {}
        for name, target_path, out_sig in targets:
            digest = sha256_file(target_path)
            if not run_cmd_template(
                args.sign_cmd, target_path, out_sig, digest=digest, label="sign-cmd"
            ):
                print(f"error: signing command failed for {name}", file=sys.stderr)
                clean_stale_signatures(dist)
                return 1
            if not out_sig.is_file() or out_sig.stat().st_size == 0:
                print(
                    f"error: signing command did not produce a non-empty signature for "
                    f"{name} at {out_sig.relative_to(dist).as_posix()}",
                    file=sys.stderr,
                )
                clean_stale_signatures(dist)
                return 1
            if args.verify_cmd and not run_cmd_template(
                args.verify_cmd, target_path, out_sig, digest=digest, label="verify-cmd"
            ):
                print(
                    f"error: produced signature failed verification for {name} "
                    "(invalid, tampered or stale signature)",
                    file=sys.stderr,
                )
                clean_stale_signatures(dist)
                return 1
            entries[name] = {
                "sig": out_sig.relative_to(dist).as_posix(),
                "sig_sha256": sha256_file(out_sig),
                "signed_sha256": digest,
            }
        signature = {
            "file": sig_path.name,
            "algorithm": "detached",
            "sha256": entries["SHA256SUMS.txt"]["sig_sha256"],
            "signed_file": "SHA256SUMS.txt",
            "signed_sha256": entries["SHA256SUMS.txt"]["signed_sha256"],
            "scope": args.sign_targets,
            "covered_files": sorted(entries),
            "signatures": entries,
            "verified_at_generate": bool(args.verify_cmd),
        }

    prov = {
        "schema": "grace.provenance.v1",
        "tool": f"grace-release-attest-{TOOL_VERSION}",
        "version": version,
        "git_commit": commit,
        "git_clean": not dirty,
        "generated_at": now,
        "sha256sums_sha256": sha256_file(sums_path),
        "sbom_sha256": sha256_file(sbom_path),
        "checksums": checksums,
        "signature": signature,
        "reproducible_build": {
            "method": "sh bootstrap/build.sh --verify && GRACE_NO_CACHE=1 ./build/grace build compiler/main.grace --release --target <target>",
            "bootstrap_seeds": "bootstrap/SHA256SUMS",
        },
    }
    (dist / "PROVENANCE.json").write_text(json.dumps(prov, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    if signature:
        scope_note = (
            f"signed {len(signature['covered_files'])} target(s) (scope={signature['scope']})"
        )
        verify_note = (
            "cryptographically verified at generate"
            if args.verify_cmd
            else "NOT cryptographically verified at generate; pass --verify-cmd to verify"
        )
        print(f"attested {len(files)} artifact(s) in {dist}; {scope_note}, {verify_note}")
    else:
        print(f"attested {len(files)} artifact(s) in {dist} (unsigned)")
    return 0


def verify(args) -> int:
    dist = Path(args.dist).resolve()
    sums_path = dist / "SHA256SUMS.txt"
    sbom_path = dist / "sbom.spdx.json"
    prov_path = dist / "PROVENANCE.json"
    sig_path = dist / "SHA256SUMS.txt.sig"
    for p in (sums_path, sbom_path, prov_path):
        if not p.is_file():
            print(f"error: missing attestation file {p}", file=sys.stderr)
            return 1

    try:
        checksums = read_checksums(sums_path, dist)
        sbom = json.loads(sbom_path.read_text(encoding="utf-8"))
        prov = json.loads(prov_path.read_text(encoding="utf-8"))
    except Exception as e:
        print(f"error: malformed attestation: {e}", file=sys.stderr)
        return 1

    if args.expected_artifacts:
        parts = [p.strip() for p in args.expected_artifacts.split(",") if p.strip()]
        if not parts or len(parts) != len(set(parts)):
            print("error: invalid or duplicate --expected-artifacts list", file=sys.stderr)
            return 1
        for name in parts:
            try:
                validate_artifact_name(name, dist)
            except ValueError as e:
                print(f"error: invalid expected artifact name: {e}", file=sys.stderr)
                return 1
        expected_set = set(parts)
        actual_set = set(checksums)
        if expected_set != actual_set:
            print(
                f"error: full artifact set mismatch: "
                f"missing {sorted(expected_set - actual_set)}, unexpected {sorted(actual_set - expected_set)}",
                file=sys.stderr,
            )
            return 1

    if not isinstance(sbom, dict):
        print("error: malformed sbom.spdx.json: root must be a JSON object", file=sys.stderr)
        return 1
    if not isinstance(prov, dict):
        print("error: malformed PROVENANCE.json: root must be a JSON object", file=sys.stderr)
        return 1

    for name, expected in checksums.items():
        try:
            target = validate_artifact_name(name, dist)
        except ValueError as e:
            print(f"error: invalid artifact path in SHA256SUMS.txt: {e}", file=sys.stderr)
            return 1
        if target is None or not target.is_file():
            print(f"error: missing artifact {name}", file=sys.stderr)
            return 1
        got = sha256_file(target)
        if got != expected:
            print(f"error: checksum mismatch for {name}: expected {expected}, got {got}", file=sys.stderr)
            return 1

    try:
        if sbom.get("spdxVersion") != "SPDX-2.3" or sbom.get("SPDXID") != "SPDXRef-DOCUMENT":
            raise ValueError("invalid spdxVersion or document SPDXID (expected SPDX-2.3 / SPDXRef-DOCUMENT)")
        pkgs = sbom.get("packages")
        if not isinstance(pkgs, list):
            raise ValueError("packages must be a JSON list")
        sbom_checksums = {}
        for p in pkgs:
            if not isinstance(p, dict):
                raise ValueError("each package entry must be a JSON object")
            pname = p.get("name")
            if not isinstance(pname, str) or not pname:
                raise ValueError("package entry missing non-empty string name")
            if pname in sbom_checksums:
                raise ValueError(f"duplicate package entry {pname!r}")
            cs_list = p.get("checksums")
            if not isinstance(cs_list, list):
                raise ValueError(f"package {pname!r} checksums must be a JSON list")
            val = None
            for c in cs_list:
                if not isinstance(c, dict):
                    raise ValueError(f"package {pname!r} checksum entry must be a JSON object")
                if c.get("algorithm") == "SHA256":
                    cval = c.get("checksumValue")
                    if not isinstance(cval, str):
                        raise ValueError(f"package {pname!r} checksumValue must be a string")
                    val = cval
                    break
            sbom_checksums[pname] = val
    except Exception as e:
        print(f"error: malformed sbom.spdx.json: {e}", file=sys.stderr)
        return 1

    if sbom_checksums != checksums:
        print("error: SPDX SBOM does not match SHA256SUMS.txt", file=sys.stderr)
        return 1
    prov_checksums = prov.get("checksums")
    if not isinstance(prov_checksums, dict) or prov_checksums != checksums:
        print("error: PROVENANCE.json does not match SHA256SUMS.txt", file=sys.stderr)
        return 1
    if prov.get("sha256sums_sha256") != sha256_file(sums_path):
        print("error: PROVENANCE.json checksum of SHA256SUMS.txt mismatch", file=sys.stderr)
        return 1
    if prov.get("sbom_sha256") != sha256_file(sbom_path):
        print("error: PROVENANCE.json checksum of sbom.spdx.json mismatch", file=sys.stderr)
        return 1

    prov_sig = prov.get("signature")
    if args.require_signature and not args.verify_cmd:
        print(
            "error: --require-signature requires --verify-cmd to cryptographically verify "
            "the signature (a recorded signature alone is not verification)",
            file=sys.stderr,
        )
        return 1
    need_sig = args.require_signature or args.verify_cmd or prov_sig is not None
    if not need_sig:
        stray_sigs = find_signature_files(dist)
        if stray_sigs:
            print(
                f"error: unexpected signature files in unsigned dist: {sorted(stray_sigs)}",
                file=sys.stderr,
            )
            return 1
        print(f"verified {len(checksums)} artifact(s): checksums, SPDX SBOM and provenance consistent (unsigned)")
        return 0

    if not sig_path.is_file():
        print("error: signature required or recorded in provenance but SHA256SUMS.txt.sig not found", file=sys.stderr)
        return 1
    if not isinstance(prov_sig, dict):
        print("error: provenance does not record a valid signature", file=sys.stderr)
        return 1

    has_scoped_fields = any(k in prov_sig for k in ("signatures", "scope", "covered_files"))
    entries = prov_sig.get("signatures")
    if has_scoped_fields:
        if not isinstance(entries, dict):
            print(
                "error: malformed provenance signatures record (scoped provenance requires a signatures map)",
                file=sys.stderr,
            )
            return 1
        scope = prov_sig.get("scope")
        if scope not in ("sums", "all"):
            print(f"error: invalid signature scope in provenance: {scope!r}", file=sys.stderr)
            return 1
        expected = {"SHA256SUMS.txt"}
        if scope == "all":
            expected |= set(checksums)
        covered = prov_sig.get("covered_files")
        if not isinstance(covered, list) or not all(isinstance(x, str) for x in covered):
            print(
                f"error: malformed covered_files in provenance (scope={scope}): expected list of strings",
                file=sys.stderr,
            )
            return 1
        covered_set = set(covered)
        if (
            len(covered) != len(covered_set)
            or covered_set != expected
            or set(entries) != expected
        ):
            missing = sorted(expected - covered_set)
            extra = sorted(covered_set - expected)
            print(
                f"error: signature coverage mismatch (scope={scope}): "
                f"missing {missing}, unexpected {extra}",
                file=sys.stderr,
            )
            return 1
        expected_sigs = {
            "SHA256SUMS.txt.sig" if name == "SHA256SUMS.txt" else f"signatures/{name}.sig"
            for name in expected
        }
        sums_sha = sha256_file(sums_path)
        if prov_sig.get("signed_file") != "SHA256SUMS.txt":
            print(
                f"error: provenance signed_file mismatch: expected 'SHA256SUMS.txt', got {prov_sig.get('signed_file')!r}",
                file=sys.stderr,
            )
            return 1
        if prov_sig.get("signed_sha256") != sums_sha:
            print(
                "error: stale signature: provenance top-level signed_sha256 does not match SHA256SUMS.txt",
                file=sys.stderr,
            )
            return 1
        seen_sig_paths = set()
        for name in sorted(expected):
            entry = entries[name]
            if not isinstance(entry, dict):
                print(f"error: malformed signature entry for {name}", file=sys.stderr)
                return 1
            canonical_rel = "SHA256SUMS.txt.sig" if name == "SHA256SUMS.txt" else f"signatures/{name}.sig"
            rel_sig = entry.get("sig")
            if rel_sig != canonical_rel or rel_sig in seen_sig_paths:
                print(
                    f"error: non-canonical or aliased signature path for {name}: "
                    f"expected {canonical_rel!r}, got {rel_sig!r}",
                    file=sys.stderr,
                )
                return 1
            seen_sig_paths.add(rel_sig)
            try:
                out_sig = resolve_signature_path(dist, rel_sig)
            except ValueError as e:
                print(f"error: invalid signature path for {name}: {e}", file=sys.stderr)
                return 1
            if not out_sig.is_file() or out_sig.stat().st_size == 0:
                print(
                    f"error: missing or empty signature file {rel_sig} for {name}",
                    file=sys.stderr,
                )
                return 1
            target = sums_path if name == "SHA256SUMS.txt" else (dist / name)
            target_sha = sums_sha if name == "SHA256SUMS.txt" else sha256_file(target)
            sig_sha = sha256_file(out_sig)
            if entry.get("sig_sha256") != sig_sha:
                print(
                    f"error: provenance signature sha256 mismatch for {name}: "
                    f"expected {entry.get('sig_sha256')}, got {sig_sha}",
                    file=sys.stderr,
                )
                return 1
            if entry.get("signed_sha256") != target_sha:
                print(
                    f"error: stale signature for {name}: signed digest "
                    f"{entry.get('signed_sha256')} does not match current {target_sha}",
                    file=sys.stderr,
                )
                return 1
            if name == "SHA256SUMS.txt":
                if prov_sig.get("file") != out_sig.name or prov_sig.get("sha256") != sig_sha:
                    print("error: provenance primary signature record mismatch", file=sys.stderr)
                    return 1
            if args.verify_cmd and not run_cmd_template(
                args.verify_cmd, target, out_sig, digest=target_sha, label="verify-cmd"
            ):
                print(
                    f"error: signature verification failed for {name} (tampered or stale signature)",
                    file=sys.stderr,
                )
                return 1
        found_sigs = find_signature_files(dist)
        if found_sigs != expected_sigs:
            print(
                f"error: stray or missing signature files in dist: "
                f"unexpected {sorted(found_sigs - expected_sigs)}, missing {sorted(expected_sigs - found_sigs)}",
                file=sys.stderr,
            )
            return 1
    else:
        # Backward-compatible single-signature record (legacy releases).
        if prov_sig.get("file") != sig_path.name:
            print(f"error: provenance signature file mismatch: {prov_sig.get('file')!r}", file=sys.stderr)
            return 1
        actual_sig_sha = sha256_file(sig_path)
        if prov_sig.get("sha256") != actual_sig_sha:
            print(
                f"error: provenance signature sha256 mismatch: expected {prov_sig.get('sha256')}, got {actual_sig_sha}",
                file=sys.stderr,
            )
            return 1
        sums_sha = sha256_file(sums_path)
        if find_signature_files(dist) != {"SHA256SUMS.txt.sig"}:
            print("error: unexpected signature files in dist for single-signature provenance", file=sys.stderr)
            return 1
        if "signed_file" in prov_sig and prov_sig.get("signed_file") != "SHA256SUMS.txt":
            print(
                f"error: provenance signed_file mismatch: {prov_sig.get('signed_file')!r}",
                file=sys.stderr,
            )
            return 1
        if "signed_sha256" in prov_sig and prov_sig.get("signed_sha256") != sums_sha:
            print(
                "error: stale signature: provenance signed_sha256 does not match SHA256SUMS.txt",
                file=sys.stderr,
            )
            return 1
        if args.verify_cmd and not run_cmd_template(
            args.verify_cmd, sums_path, sig_path, digest=sums_sha, label="verify-cmd"
        ):
            print(
                "error: signature verification failed for SHA256SUMS.txt (tampered or stale signature)",
                file=sys.stderr,
            )
            return 1

    sig_status = (
        "cryptographically verified signature(s)"
        if args.verify_cmd
        else "signature record consistent (NOT cryptographically verified; pass --verify-cmd)"
    )
    print(f"verified {len(checksums)} artifact(s): checksums, SPDX SBOM, provenance and {sig_status}")
    return 0


# SELFTEST-ONLY deterministic HMAC-SHA256 signer. This is NOT a production signature
# algorithm: it uses a hardcoded symmetric key purely to exercise the sign/verify plumbing.
_TEST_HMAC_KEY = "grace-selftest-hmac-key-not-for-production"


def _test_sign_cmd(py: str) -> str:
    code = (
        "import hashlib,hmac,pathlib,sys;"
        f"key=b'{_TEST_HMAC_KEY}';"
        "p=pathlib.Path(sys.argv[1]);sig=pathlib.Path(sys.argv[2]);digest=sys.argv[3];"
        "assert digest==hashlib.sha256(p.read_bytes()).hexdigest(),'digest mismatch';"
        "sig.parent.mkdir(parents=True,exist_ok=True);"
        "sig.write_text(hmac.new(key,(p.name+':'+digest).encode(),hashlib.sha256).hexdigest()+'\\n')"
    )
    return f'"{py}" -c "{code}" {{file}} {{sig}} {{digest}}'


def _test_verify_cmd(py: str) -> str:
    code = (
        "import hashlib,hmac,pathlib,sys;"
        f"key=b'{_TEST_HMAC_KEY}';"
        "sig=pathlib.Path(sys.argv[1]).read_text().strip();"
        "p=pathlib.Path(sys.argv[2]);digest=sys.argv[3];"
        "expected=hmac.new(key,(p.name+':'+digest).encode(),hashlib.sha256).hexdigest();"
        "sys.exit(0 if hmac.compare_digest(sig,expected) else 1)"
    )
    return f'"{py}" -c "{code}" {{sig}} {{file}} {{digest}}'


def _stale_sign_cmd(py: str, stale_digest: str) -> str:
    """Selftest-only lying signer: ignores {digest} and emits a signature over an old digest."""
    code = (
        "import hashlib,hmac,pathlib,sys;"
        f"key=b'{_TEST_HMAC_KEY}';"
        "sig=pathlib.Path(sys.argv[1]);"
        f"digest='{stale_digest}';"
        "sig.parent.mkdir(parents=True,exist_ok=True);"
        "sig.write_text(hmac.new(key,('SHA256SUMS.txt:'+digest).encode(),hashlib.sha256).hexdigest()+'\\n')"
    )
    return f'"{py}" -c "{code}" {{sig}} {{file}} {{digest}}'


def selftest(_args) -> int:
    py = sys.executable
    sign_cmd = _test_sign_cmd(py)
    verify_cmd = _test_verify_cmd(py)
    explicit_commit = "0123456789abcdef0123456789abcdef01234567"

    def gen(dist, **overrides):
        opts = dict(
            dist=str(dist), version="v0.0.0", repo=str(ROOT), commit=explicit_commit,
            sign_cmd="", require_signature=False, verify_cmd="", sign_targets="sums",
        )
        opts.update(overrides)
        return generate(argparse.Namespace(**opts))

    def ver(dist, **overrides):
        opts = dict(dist=str(dist), require_signature=False, verify_cmd="", expected_artifacts="")
        opts.update(overrides)
        return verify(argparse.Namespace(**opts))

    with tempfile.TemporaryDirectory(prefix="grace attest ") as td:
        dist = Path(td)
        tar_name = "grace-v0.0.0-test.tar.gz"
        zip_name = "grace-v0.0.0-test.zip"
        (dist / tar_name).write_bytes(b"grace test archive payload\n")
        (dist / zip_name).write_bytes(b"grace test zip payload\n")

        # 1. Baseline unsigned generate + verify, fail-closed unsigned-with-require.
        assert gen(dist) == 0
        sbom = json.loads((dist / "sbom.spdx.json").read_text(encoding="utf-8"))
        assert sbom["SPDXID"] == "SPDXRef-DOCUMENT", f"unexpected SPDXID: {sbom['SPDXID']}"
        assert all(r["spdxElementId"] == "SPDXRef-DOCUMENT" for r in sbom["relationships"])
        prov = json.loads((dist / "PROVENANCE.json").read_text(encoding="utf-8"))
        assert prov["git_commit"] == explicit_commit, f"--commit did not override: {prov['git_commit']}"
        assert prov["signature"] is None
        assert ver(dist) == 0
        assert ver(dist, require_signature=True, verify_cmd=verify_cmd) == 1, "expected fail-closed unsigned-with-require"

        # 2. --sign-cmd fails closed even WITHOUT --require-signature.
        fail_cmd = f'"{py}" -c "import sys; sys.exit(2)" {{file}}'
        assert gen(dist, sign_cmd=fail_cmd) == 1, "expected failing --sign-cmd to exit 1"
        noop_cmd = f'"{py}" -c "pass" {{file}}'
        assert gen(dist, sign_cmd=noop_cmd) == 1, "expected --sign-cmd producing no .sig to exit 1"
        assert gen(dist, require_signature=True) == 1, "expected --require-signature without --sign-cmd to exit 1"
        no_sig_placeholder = f'"{py}" -c "pass" {{file}} {{file}}.sig'
        assert gen(dist, sign_cmd=no_sig_placeholder, sign_targets="all") == 1, "expected --sign-targets all without {sig} to fail"
        assert gen(dist, sign_cmd=f'"{py}" -c "pass" {{bad_placeholder}} {{file}}') == 1, "expected unknown placeholder rejection"
        assert not (dist / "SHA256SUMS.txt.sig").exists()

        # 3. Signed generate with {file}/{sig}/{digest} (dist path contains spaces!) + immediate verify.
        assert gen(dist, sign_cmd=sign_cmd, require_signature=True, verify_cmd=verify_cmd) == 0, "expected signed generate to succeed"
        prov_sig = json.loads((dist / "PROVENANCE.json").read_text(encoding="utf-8"))["signature"]
        assert prov_sig["verified_at_generate"] is True
        assert prov_sig["scope"] == "sums"
        assert prov_sig["covered_files"] == ["SHA256SUMS.txt"]
        assert prov_sig["signed_sha256"] == sha256_file(dist / "SHA256SUMS.txt")
        assert ver(dist, require_signature=True, verify_cmd=verify_cmd) == 0, "expected signed verify to succeed"
        assert ver(dist, require_signature=True) == 1, "expected fail-closed when --require-signature lacks --verify-cmd"
        assert ver(dist, require_signature=False, verify_cmd=verify_cmd) == 0
        # Legacy single-signature provenance records remain verifiable.
        legacy_prov = json.loads((dist / "PROVENANCE.json").read_text(encoding="utf-8"))
        legacy_prov["signature"] = {
            k: legacy_prov["signature"][k] for k in ("file", "algorithm", "sha256")
        }
        (dist / "PROVENANCE.json").write_text(json.dumps(legacy_prov, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        assert ver(dist, require_signature=True, verify_cmd=verify_cmd) == 0, "expected legacy signature record to verify"
        assert gen(dist, sign_cmd=sign_cmd, require_signature=True, verify_cmd=verify_cmd) == 0

        # 4. Tampered .sig must fail even when --require-signature is False.
        orig_sig = (dist / "SHA256SUMS.txt.sig").read_bytes()
        (dist / "SHA256SUMS.txt.sig").write_bytes(b"tampered-signature\n")
        assert ver(dist, require_signature=False, verify_cmd="") == 1, "expected tampered .sig rejection"
        assert ver(dist, require_signature=True, verify_cmd=verify_cmd) == 1, "expected tampered .sig rejection with verify-cmd"
        (dist / "SHA256SUMS.txt.sig").write_bytes(orig_sig)
        assert ver(dist, require_signature=True, verify_cmd=verify_cmd) == 0

        # 5. Stale signature: lying sign-cmd produces a signature over an old digest;
        #    generate with --verify-cmd must fail closed (and delete the bad .sig).
        old_sums_sha = sha256_file(dist / "SHA256SUMS.txt")
        saved_sig = orig_sig
        saved_prov = (dist / "PROVENANCE.json").read_text(encoding="utf-8")
        (dist / tar_name).write_bytes(b"grace test archive payload v2\n")
        assert gen(dist, sign_cmd=_stale_sign_cmd(py, old_sums_sha), verify_cmd=verify_cmd) == 1, "expected stale/forged signature rejection at generate"
        assert not (dist / "SHA256SUMS.txt.sig").exists(), "expected invalid signature to be removed"
        assert ver(dist, require_signature=True, verify_cmd=verify_cmd) == 1

        # Restoring old sig + old PROVENANCE after changing an artifact must also fail.
        assert gen(dist) == 0, "unsigned regeneration should clean stale signature"
        assert not (dist / "SHA256SUMS.txt.sig").exists(), "expected stale signature cleanup"
        assert ver(dist, require_signature=True, verify_cmd=verify_cmd) == 1
        (dist / "SHA256SUMS.txt.sig").write_bytes(saved_sig)
        (dist / "PROVENANCE.json").write_text(saved_prov, encoding="utf-8")
        assert ver(dist, require_signature=True, verify_cmd=verify_cmd) == 1, "expected stale signature/old provenance rejection"
        # Even if provenance is rewritten to claim the new SHA256SUMS digest while keeping the
        # old signature, cryptographic verification must reject the stale signature.
        assert gen(dist) == 0
        new_prov = json.loads((dist / "PROVENANCE.json").read_text(encoding="utf-8"))
        new_prov["signature"] = json.loads(saved_prov)["signature"]
        new_prov["signature"]["signed_sha256"] = sha256_file(dist / "SHA256SUMS.txt")
        new_prov["signature"]["signatures"]["SHA256SUMS.txt"]["signed_sha256"] = new_prov["signature"]["signed_sha256"]
        (dist / "SHA256SUMS.txt.sig").write_bytes(saved_sig)
        (dist / "PROVENANCE.json").write_text(json.dumps(new_prov, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        assert ver(dist, require_signature=True, verify_cmd=verify_cmd) == 1, "expected stale signature rejection despite rewritten provenance"
        (dist / tar_name).write_bytes(b"grace test archive payload\n")
        assert gen(dist, sign_cmd=sign_cmd, require_signature=True, verify_cmd=verify_cmd) == 0

        # 6. Batch/multi-file signing coverage (--sign-targets all).
        assert gen(dist, sign_cmd=sign_cmd, require_signature=True, verify_cmd=verify_cmd, sign_targets="all") == 0
        all_prov = json.loads((dist / "PROVENANCE.json").read_text(encoding="utf-8"))
        assert all_prov["signature"]["scope"] == "all"
        assert all_prov["signature"]["covered_files"] == sorted(["SHA256SUMS.txt", tar_name, zip_name])
        assert (dist / "signatures" / f"{tar_name}.sig").is_file()
        assert ver(dist, require_signature=True, verify_cmd=verify_cmd) == 0
        # Missing one per-artifact signature -> coverage failure.
        artifact_sig = dist / "signatures" / f"{tar_name}.sig"
        saved_artifact_sig = artifact_sig.read_bytes()
        artifact_sig.unlink()
        assert ver(dist, require_signature=True, verify_cmd=verify_cmd) == 1, "expected missing coverage rejection"
        artifact_sig.write_bytes(saved_artifact_sig)
        # Tampered per-artifact signature -> failure.
        artifact_sig.write_bytes(b"tampered\n")
        assert ver(dist, require_signature=True, verify_cmd=verify_cmd) == 1, "expected tampered per-artifact signature rejection"
        artifact_sig.write_bytes(saved_artifact_sig)
        # Extra signature not backed by SHA256SUMS.txt -> coverage failure.
        (dist / "signatures" / "unlisted.tar.gz.sig").write_bytes(saved_artifact_sig)
        assert ver(dist, require_signature=True, verify_cmd=verify_cmd) == 1, "expected unexpected signature rejection"
        (dist / "signatures" / "unlisted.tar.gz.sig").unlink()
        # Stale per-artifact signature (digest binding check).
        saved_zip_sig = (dist / "signatures" / f"{zip_name}.sig").read_bytes()
        (dist / tar_name).write_bytes(b"grace test archive payload v3\n")
        assert gen(dist) == 0
        stale_all_prov = json.loads((dist / "PROVENANCE.json").read_text(encoding="utf-8"))
        stale_all_prov["signature"] = all_prov["signature"]
        stale_all_prov["signature"]["signatures"][tar_name]["signed_sha256"] = sha256_file(dist / tar_name)
        (dist / "signatures").mkdir(exist_ok=True)
        (dist / "SHA256SUMS.txt.sig").write_bytes(saved_sig)
        (dist / "signatures" / f"{tar_name}.sig").write_bytes(saved_artifact_sig)
        (dist / "signatures" / f"{zip_name}.sig").write_bytes(saved_zip_sig)
        (dist / "PROVENANCE.json").write_text(json.dumps(stale_all_prov, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        assert ver(dist, require_signature=True, verify_cmd=verify_cmd) == 1, "expected stale per-artifact signature rejection"
        (dist / tar_name).write_bytes(b"grace test archive payload\n")
        assert gen(dist, sign_cmd=sign_cmd, require_signature=True, verify_cmd=verify_cmd) == 0

        # 7. Tampered artifact detection.
        orig_tar = (dist / tar_name).read_bytes()
        (dist / tar_name).write_bytes(b"tampered payload\n")
        assert ver(dist) == 1, "expected tamper detection"
        (dist / tar_name).write_bytes(orig_tar)

        # 8. Path traversal rejection in SHA256SUMS.txt.
        orig_sums = (dist / "SHA256SUMS.txt").read_text(encoding="utf-8")
        (dist / "SHA256SUMS.txt").write_text(f"{'a' * 64}  ../escape.txt\n", encoding="utf-8")
        assert ver(dist) == 1, "expected path traversal rejection"

        # 9. Empty SHA256SUMS.txt rejection.
        (dist / "SHA256SUMS.txt").write_text("\n", encoding="utf-8")
        assert ver(dist) == 1, "expected empty SHA256SUMS.txt rejection"

        # 10. Duplicate checksum entry rejection.
        first_line = orig_sums.splitlines()[0]
        (dist / "SHA256SUMS.txt").write_text(f"{first_line}\n{first_line}\n", encoding="utf-8")
        assert ver(dist) == 1, "expected duplicate checksum entry rejection"
        (dist / "SHA256SUMS.txt").write_text(orig_sums, encoding="utf-8")

        # 11. Malformed SBOM structure rejection (clean return 1, no unhandled traceback).
        orig_sbom = (dist / "sbom.spdx.json").read_text(encoding="utf-8")
        (dist / "sbom.spdx.json").write_text(
            json.dumps({"spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT", "packages": [123]}),
            encoding="utf-8",
        )
        assert ver(dist) == 1, "expected malformed SBOM rejection"
        (dist / "sbom.spdx.json").write_text(orig_sbom, encoding="utf-8")

        # 12. Hardening checks (all 7 defects):
        # 12a. Legacy downgrade (`signatures: null` or missing when `scope: "all"`) rejected.
        assert gen(dist, sign_cmd=sign_cmd, require_signature=True, verify_cmd=verify_cmd, sign_targets="all") == 0
        full_prov = json.loads((dist / "PROVENANCE.json").read_text(encoding="utf-8"))
        for bad_sigs in (None, [], "bad"):
            downgraded = json.loads(json.dumps(full_prov))
            downgraded["signature"]["signatures"] = bad_sigs
            (dist / "PROVENANCE.json").write_text(json.dumps(downgraded, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            assert ver(dist, require_signature=True, verify_cmd=verify_cmd) == 1, f"expected downgrade rejection for signatures={bad_sigs!r}"
        missing_sigs = json.loads(json.dumps(full_prov))
        del missing_sigs["signature"]["signatures"]
        (dist / "PROVENANCE.json").write_text(json.dumps(missing_sigs, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        assert ver(dist, require_signature=True, verify_cmd=verify_cmd) == 1, "expected rejection when scope=all lacks signatures"
        (dist / "PROVENANCE.json").write_text(json.dumps(full_prov, indent=2, sort_keys=True) + "\n", encoding="utf-8")

        # 12b. Stray `.sig` in dist root or nested under signatures/ rejected on signed AND unsigned releases.
        (dist / "stray.sig").write_bytes(b"stray\n")
        assert ver(dist, require_signature=True, verify_cmd=verify_cmd) == 1, "expected stray root .sig rejection on signed release"
        (dist / "stray.sig").unlink()
        nested_dir = dist / "signatures" / "nested"
        nested_dir.mkdir(parents=True, exist_ok=True)
        (nested_dir / "sneaky.sig").write_bytes(b"sneaky\n")
        assert ver(dist, require_signature=True, verify_cmd=verify_cmd) == 1, "expected nested stray .sig rejection on signed release"
        (nested_dir / "sneaky.sig").unlink()
        nested_dir.rmdir()
        assert ver(dist, require_signature=True, verify_cmd=verify_cmd) == 0

        # 12c. Aliasing / non-canonical signature paths rejected.
        aliased = json.loads(json.dumps(full_prov))
        aliased["signature"]["signatures"][tar_name]["sig"] = "SHA256SUMS.txt.sig"
        aliased["signature"]["signatures"][tar_name]["sig_sha256"] = aliased["signature"]["sha256"]
        (dist / "PROVENANCE.json").write_text(json.dumps(aliased, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        assert ver(dist, require_signature=True, verify_cmd=verify_cmd) == 1, "expected aliased sig path rejection"
        (dist / "PROVENANCE.json").write_text(json.dumps(full_prov, indent=2, sort_keys=True) + "\n", encoding="utf-8")

        # 12d. Tampered top-level `signed_file` or `signed_sha256` rejected.
        bad_sf = json.loads(json.dumps(full_prov))
        bad_sf["signature"]["signed_file"] = tar_name
        (dist / "PROVENANCE.json").write_text(json.dumps(bad_sf, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        assert ver(dist, require_signature=True, verify_cmd=verify_cmd) == 1, "expected tampered signed_file rejection"
        bad_ss = json.loads(json.dumps(full_prov))
        bad_ss["signature"]["signed_sha256"] = "0" * 64
        (dist / "PROVENANCE.json").write_text(json.dumps(bad_ss, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        assert ver(dist, require_signature=True, verify_cmd=verify_cmd) == 1, "expected tampered top-level signed_sha256 rejection"
        (dist / "PROVENANCE.json").write_text(json.dumps(full_prov, indent=2, sort_keys=True) + "\n", encoding="utf-8")

        # 12e. Stray `.sig` in unsigned dist rejected; leftover root `*.sig` cleaned by `generate` (never hashed into SHA256SUMS.txt).
        (dist / "leftover.tar.gz.sig").write_bytes(b"leftover\n")
        assert gen(dist) == 0, "unsigned generate must clean leftover root *.sig"
        assert not (dist / "leftover.tar.gz.sig").exists(), "leftover root .sig should be cleaned"
        assert "leftover.tar.gz.sig" not in (dist / "SHA256SUMS.txt").read_text(encoding="utf-8")
        assert ver(dist) == 0
        (dist / "unsigned_stray.sig").write_bytes(b"stray\n")
        assert ver(dist) == 1, "expected stray root .sig rejection on unsigned release"
        (dist / "unsigned_stray.sig").unlink()
        (dist / "signatures" / "deep").mkdir(parents=True, exist_ok=True)
        (dist / "signatures" / "deep" / "stray.sig").write_bytes(b"stray\n")
        assert ver(dist) == 1, "expected nested stray .sig rejection on unsigned release"
        clean_stale_signatures(dist)
        assert ver(dist) == 0

        # 12f. Mid-batch signing failure cleans up partial signatures cleanly.
        fail_on_zip_code = (
            "import hashlib,hmac,pathlib,sys;"
            f"key=b'{_TEST_HMAC_KEY}';"
            "p=pathlib.Path(sys.argv[1]);sig=pathlib.Path(sys.argv[2]);digest=sys.argv[3];"
            f"sys.exit(1) if p.name=='{zip_name}' else None;"
            "sig.parent.mkdir(parents=True,exist_ok=True);"
            "sig.write_text(hmac.new(key,(p.name+':'+digest).encode(),hashlib.sha256).hexdigest()+'\\n')"
        )
        fail_mid_cmd = f'"{py}" -c "{fail_on_zip_code}" {{file}} {{sig}} {{digest}}'
        assert gen(dist, sign_cmd=fail_mid_cmd, sign_targets="all") == 1, "expected mid-batch signing failure"
        assert find_signature_files(dist) == set(), f"partial signatures leaked on mid-batch failure: {find_signature_files(dist)}"

    # 12g. Single-pass template substitution preserves literal `{sig}` / `{file}` in paths.
    with tempfile.TemporaryDirectory(prefix="grace_{sig}_{file}_") as td_lit:
        dist_lit = Path(td_lit)
        (dist_lit / "artifact.tar.gz").write_bytes(b"literal placeholder path test\n")
        assert gen(dist_lit, sign_cmd=sign_cmd, require_signature=True, verify_cmd=verify_cmd, sign_targets="all") == 0
        assert ver(dist_lit, require_signature=True, verify_cmd=verify_cmd) == 0

        # 13. Release-workflow gate scenarios: fail-closed signing + exact artifact set binding.
        assert gen(dist_lit, sign_cmd=sign_cmd, require_signature=True, verify_cmd="") == 1, \
            "expected --require-signature without --verify-cmd to fail at generate"
        assert ver(dist_lit, require_signature=True, verify_cmd=verify_cmd, expected_artifacts="artifact.tar.gz") == 0
        assert ver(dist_lit, require_signature=True, verify_cmd=verify_cmd, expected_artifacts="artifact.tar.gz,missing.tar.gz") == 1, \
            "expected missing expected artifact rejection"
        assert ver(dist_lit, require_signature=True, verify_cmd=verify_cmd, expected_artifacts="") == 0
        assert ver(dist_lit, require_signature=True, verify_cmd=verify_cmd, expected_artifacts="../artifact.tar.gz") == 1, \
            "expected path traversal in --expected-artifacts rejection"
        assert ver(dist_lit, require_signature=True, verify_cmd=verify_cmd, expected_artifacts="artifact.tar.gz,artifact.tar.gz") == 1, \
            "expected duplicate --expected-artifacts rejection"
        # Missing signature file must fail closed even when provenance claims a signature.
        saved_lit_sig = (dist_lit / "SHA256SUMS.txt.sig").read_bytes()
        (dist_lit / "SHA256SUMS.txt.sig").unlink()
        assert ver(dist_lit, require_signature=True, verify_cmd=verify_cmd) == 1, "expected missing signature rejection"
        (dist_lit / "SHA256SUMS.txt.sig").write_bytes(saved_lit_sig)
        # Path traversal in provenance signature path must fail closed.
        trav_prov = json.loads((dist_lit / "PROVENANCE.json").read_text(encoding="utf-8"))
        trav_prov["signature"]["signatures"]["SHA256SUMS.txt"]["sig"] = "../escape.sig"
        (dist_lit / "PROVENANCE.json").write_text(json.dumps(trav_prov, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        assert ver(dist_lit, require_signature=True, verify_cmd=verify_cmd) == 1, "expected signature path traversal rejection"

    print("ok: release_attest selftest (generate, verify, SPDXRef-DOCUMENT, --commit, {file}/{sig}/{digest}, signed, unsigned-with-require, generate-require-without-verify-cmd, missing/tampered/stale signature, batch coverage, downgrade/stray/aliasing/mid-batch/literal-placeholder hardening, --expected-artifacts, tamper, traversal, empty/dup sums, malformed SBOM)")
    return 0


ROOT = Path(__file__).resolve().parent.parent


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("generate", help="generate checksums, SPDX SBOM and provenance")
    g.add_argument("--dist", required=True)
    g.add_argument("--version", default="")
    g.add_argument("--repo", default=str(ROOT))
    g.add_argument("--commit", default="")
    g.add_argument("--sign-cmd", default="", help="command to sign targets; {file}/{sig}/{digest} placeholders optional")
    g.add_argument("--sign-targets", choices=("sums", "all"), default="sums",
                   help="sums: sign SHA256SUMS.txt only; all: also sign every artifact (requires {sig})")
    g.add_argument("--verify-cmd", default="", help="optional immediate verification of produced signatures ({sig}/{file}/{digest})")
    g.add_argument("--require-signature", action="store_true")
    g.set_defaults(func=generate)
    v = sub.add_parser("verify", help="verify checksums, SPDX SBOM, provenance and signatures")
    v.add_argument("--dist", required=True)
    v.add_argument("--require-signature", action="store_true",
                   help="fail closed unless --verify-cmd cryptographically verifies the recorded signature(s)")
    v.add_argument("--verify-cmd", default="", help="command to verify signatures ({sig}/{file}/{digest} placeholders optional)")
    v.add_argument("--expected-artifacts", default="",
                   help="comma-separated exact set of expected release artifact filenames (full artifact binding check)")
    v.set_defaults(func=verify)
    s = sub.add_parser("selftest", help="run built-in self-test")
    s.set_defaults(func=selftest)
    args = ap.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())

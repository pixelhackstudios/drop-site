#!/usr/bin/env python3
"""DropSite automated repository, architecture, source-size, and license checker."""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

REQUIRED_DOCS = [
    "AGENTS.md",
    "MODULARITY.md",
    "INVARIANTS.md",
    "SECURITY.md",
    "THREAT_MODEL.md",
    "PROTOCOL.md",
    "deny.toml",
    "docs/decisions/README.md",
]

# Permitted internal dependencies for Phase 1+ production crates (MODULARITY.md).
PERMITTED_DAG: dict[str, set[str]] = {
    "dropsite-identity": set(),
    "dropsite-protocol": {"dropsite-identity"},
    "dropsite-transport": {"dropsite-identity"},
    "dropsite-transfers": {"dropsite-identity", "dropsite-protocol"},
    "dropsite-core": {
        "dropsite-identity",
        "dropsite-protocol",
        "dropsite-transport",
        "dropsite-transfers",
    },
    "dropsite-cli": {"dropsite-core"},
    "dropsite-desktop": {"dropsite-core"},
}

FORBIDDEN_GUI_CRATES = {
    "iced",
    "iced_core",
    "iced_wgpu",
    "iced_winit",
    "slint",
    "winit",
    "wgpu",
    "rfd",
    "eframe",
    "egui",
    "gtk",
    "gtk4",
}

ALLOWED_LICENSES = {
    "MIT",
    "Apache-2.0",
    "Apache-2.0 WITH LLVM-exception",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "ISC",
    "Zlib",
    "BSL-1.0",
    "CC0-1.0",
    "Unlicense",
    "0BSD",
    "Unicode-3.0",
    "Unicode-DFS-2016",
    "MPL-2.0",
    "CDLA-Permissive-2.0",
    "OpenSSL",
    "MIT-0",
}

# Source-size guardrails evaluated strictly AFTER standard `cargo fmt --all -- --check`:
# - <=300 lines: preferred guideline
# - 301-500 lines: advisory warning (no per-file allowlist required; cohesion is the requirement)
# - >500 lines: hard error unless explicitly approved by the project owner in APPROVED_OVER_500
APPROVED_OVER_500: dict[str, str] = {
    "crates/dropsite-core/tests/core_suite/core_folder_consent_and_cancel_tests.rs": "Approved M1.3 test suite exception (owner review of 940773b)",
    "crates/dropsite-core/tests/core_suite/core_folder_isolation_and_hostile_tests.rs": "Approved M1.3 test suite exception (owner review of 940773b)",
    "crates/dropsite-core/tests/core_suite/core_m1_1_tests.rs": "Approved M1.1 acceptance test suite exception (owner review of 940773b)",
    "crates/dropsite-core/tests/core_suite/core_slice2_p1_hardening_tests.rs": "Approved M1.2 Slice 2 hardening test suite exception (owner review of 940773b)",
    "crates/dropsite-core/tests/core_suite/core_slice3_review_regressions.rs": "Approved M1.3 Slice 3 review regression suite exception (owner review of 940773b)",
    "crates/dropsite-core/tests/core_suite/core_transfer_hostile_slice2_tests.rs": "Approved M1.2 hostile transfer test suite exception (owner review of 940773b)",
    "crates/dropsite-transfers/tests/transfers_suite/transfers_p1_hardening_tests.rs": "Approved transfers P1 hardening test suite exception (owner review of 940773b)",
}


def check_docs(errors: list[str]) -> None:
    for rel in REQUIRED_DOCS:
        if not (ROOT / rel).is_file():
            errors.append(f"Missing required governance document: {rel}")


def check_rust_formatting(errors: list[str]) -> None:
    """Enforce stock rustfmt defaults and verify formatting before source-size checks."""
    for name in ("rustfmt.toml", ".rustfmt.toml"):
        for candidate in sorted(ROOT.rglob(name)):
            rel = candidate.relative_to(ROOT).as_posix()
            if rel.startswith(("target/", "spikes/target/", ".harness/")) or "/target/" in rel:
                continue
            errors.append(
                f"Disallowed custom rustfmt config `{rel}` (standard rustfmt defaults are mandatory)"
            )
    manifests = [ROOT / "Cargo.toml", ROOT / "spikes" / "Cargo.toml"]
    for manifest in manifests:
        if not manifest.is_file():
            continue
        cmd = ["cargo", "fmt", "--manifest-path", str(manifest), "--all", "--", "--check"]
        proc = subprocess.run(cmd, capture_output=True, text=True, cwd=ROOT)
        if proc.returncode != 0:
            rel = manifest.relative_to(ROOT).as_posix()
            errors.append(
                f"Rust formatting check failed for `{rel}` (run `cargo fmt --all` before checking source sizes)"
            )


def check_source_sizes(errors: list[str], warnings: list[str]) -> int:
    checked = 0
    for ext in ("*.rs", "*.py"):
        for path in sorted(ROOT.rglob(ext)):
            rel = path.relative_to(ROOT).as_posix()
            if (
                rel.startswith("target/")
                or rel.startswith("spikes/target/")
                or rel.startswith(".harness/")
                or "/target/" in rel
            ):
                continue
            checked += 1
            lines = len(path.read_text(encoding="utf-8", errors="replace").splitlines())
            if lines > 500:
                if rel not in APPROVED_OVER_500:
                    errors.append(
                        f"Source file exceeds 500 lines without explicit approval: {rel} ({lines} lines)"
                    )
            elif lines > 300:
                warnings.append(
                    f"Advisory: source file in 301-500 line band: {rel} ({lines} lines)"
                )
    return checked


def spdx_term_allowed(term: str) -> bool:
    t = term.strip().strip("()")
    return t in ALLOWED_LICENSES


def spdx_expr_allowed(expr: str) -> bool:
    """Evaluate simple SPDX OR/AND expressions conservatively for commercial compatibility."""
    norm = expr.replace("/", " OR ")
    # Split on top-level OR: any single allowed disjunct satisfies commercial use.
    or_parts = re.split(r"\s+OR\s+", norm)
    for part in or_parts:
        part = part.strip()
        if part.startswith("(") and part.endswith(")"):
            part = part[1:-1].strip()
        and_parts = re.split(r"\s+AND\s+", part)
        if all(spdx_term_allowed(p) for p in and_parts):
            return True
    return False


def run_cargo_metadata(manifest: Path) -> dict | None:
    proc = subprocess.run(
        ["cargo", "metadata", "--manifest-path", str(manifest), "--format-version", "1"],
        capture_output=True,
        text=True,
        cwd=ROOT,
    )
    if proc.returncode != 0:
        return None
    return json.loads(proc.stdout)


def check_workspace_licenses(manifest: Path, errors: list[str], warnings: list[str]) -> int:
    meta = run_cargo_metadata(manifest)
    if meta is None:
        warnings.append(f"Skipping license metadata audit for {manifest.relative_to(ROOT)} (cargo metadata failed)")
        return 0
    workspace_ids = set(meta.get("workspace_members", []))
    audited = 0
    for pkg in meta.get("packages", []):
        if pkg["id"] in workspace_ids:
            continue
        audited += 1
        lic = pkg.get("license")
        name = f"{pkg['name']}@{pkg['version']}"
        if not lic:
            if pkg.get("license_file"):
                warnings.append(f"Custom license_file requires manual review: {name} ({pkg['license_file']})")
            else:
                errors.append(f"Dependency missing SPDX license metadata: {name}")
        elif not spdx_expr_allowed(lic):
            errors.append(f"Unapproved/potentially non-commercial license: {name} -> {lic}")
    return audited


# Resume fault hooks may only reach test builds. `unreleased-file-resume` is
# the retired pre-activation name and stays forbidden.
TEST_ONLY_FEATURES = ("resume-test-hooks", "unreleased-file-resume")


def check_production_layering(errors: list[str]) -> None:
    root_cargo = ROOT / "Cargo.toml"
    if not root_cargo.is_file():
        # Phase 0: verify production directories are not prematurely populated.
        for prod_dir in ("crates", "apps"):
            d = ROOT / prod_dir
            if d.exists() and any(d.iterdir()):
                errors.append(f"Phase 0 violation: production directory `{prod_dir}/` must remain empty")
        return

    meta = run_cargo_metadata(root_cargo)
    if meta is None:
        errors.append("Failed to run cargo metadata on root Cargo.toml")
        return
    pkgs = {p["id"]: p for p in meta["packages"]}
    resolve = {n["id"]: n for n in meta["resolve"]["nodes"]}
    for ws_id in meta["workspace_members"]:
        pkg = pkgs[ws_id]
        name = pkg["name"]
        if name not in PERMITTED_DAG:
            continue
        allowed_internal = PERMITTED_DAG[name]
        # Resume fault hooks may only reach test builds.
        for feature in TEST_ONLY_FEATURES:
            if any(feature in entry for entry in pkg.get("features", {}).get("default", [])):
                errors.append(f"Release gate violation: `{name}` enables `{feature}` by default")
        # Direct internal deps check
        for dep in pkg["dependencies"]:
            dname = dep["name"]
            for feature in TEST_ONLY_FEATURES:
                if feature in dep.get("features", []) and dep.get("kind") != "dev":
                    errors.append(
                        f"Release gate violation: `{name}` enables `{feature}` outside dev-dependencies"
                    )
            if dname.startswith("spike-"):
                errors.append(f"Layering violation: production crate `{name}` depends on spike `{dname}`")
            if dname in PERMITTED_DAG and dname not in allowed_internal:
                errors.append(f"Layering violation: `{name}` may not depend on `{dname}`")
        # Transitive GUI check for non-desktop crates
        if name != "dropsite-desktop":
            seen: set[str] = set()
            stack = [ws_id]
            while stack:
                cur = stack.pop()
                if cur in seen:
                    continue
                seen.add(cur)
                for dep_id in resolve.get(cur, {}).get("dependencies", []):
                    dep_name = pkgs[dep_id]["name"]
                    if dep_name in FORBIDDEN_GUI_CRATES:
                        errors.append(
                            f"GUI leakage violation: non-desktop crate `{name}` transitively depends on `{dep_name}`"
                        )
                    stack.append(dep_id)


def main() -> int:
    errors: list[str] = []
    warnings: list[str] = []

    check_docs(errors)
    check_rust_formatting(errors)
    files_checked = check_source_sizes(errors, warnings)
    check_production_layering(errors)

    audited_deps = 0
    for manifest in (ROOT / "Cargo.toml", ROOT / "spikes" / "Cargo.toml"):
        if manifest.is_file():
            audited_deps += check_workspace_licenses(manifest, errors, warnings)

    summary = {
        "status": "fail" if errors else "ok",
        "source_files_checked": files_checked,
        "transitive_crates_audited": audited_deps,
        "warnings": warnings,
        "errors": errors,
    }
    print(json.dumps(summary, indent=2))
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())

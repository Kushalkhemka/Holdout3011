#!/usr/bin/env python3
"""
Generate an Excel-friendly CSV from an OSV results JSON and a composer.lock file.

Output columns (in order):
  - SNo
  - Primary Language of Benchmark
  - Vulnerability
  - CVE ID
  - Severity
  - Common Weakness Enumeration (CWE) Id
  - file name with path
  - line number
  - Code Snippet at the line

Notes:
  - Primary language is inferred from the ecosystem (Packagist -> PHP).
  - The evidence line for each package is the package "name" line in composer.lock.
  - The snippet includes the name and version lines.
  - Severity prefers database_specific.severity, then falls back to CVSS types if needed.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import re
from typing import Any, Dict, Iterable, List, Optional, Tuple


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Generate Excel-ready CSV from OSV JSON and evidence files (e.g., composer.lock)")
    parser.add_argument("osv_json", help="Path to OSV JSON (e.g., sca_results/Software_Stack_B2.osv.json)")
    parser.add_argument("--evidence", "-e", action="append", default=[], help="Additional evidence file(s) to search for package entries. Repeatable.")
    parser.add_argument("--output-csv", dest="output_csv", help="Explicit path to write CSV. If omitted, a name is derived from the OSV JSON under --out-dir.")
    parser.add_argument("--out-dir", default="/Users/kushalkhemka/Downloads/PRE-EVALUATION/submission", help="Directory to write CSV when --output-csv is not provided.")
    parser.add_argument("--evidence-root", help="Optional root directory to auto-discover common lockfiles (e.g., package-lock.json, yarn.lock, pnpm-lock.yaml, composer.lock).")
    parser.add_argument("--strip-prefix", default="/Users/kushalkhemka/Downloads/PRE-EVALUATION/", help="If set, this path prefix is removed from file name with path cells.")
    return parser.parse_args()


def detect_language(ecosystem: str) -> str:
    if ecosystem.lower() == "packagist":
        return "PHP"
    return ecosystem


def read_json(path: str) -> Dict[str, Any]:
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def load_lock_lines(lock_path: str) -> List[str]:
    with open(lock_path, "r", encoding="utf-8") as f:
        return f.readlines()


def find_pkg_block_start(lock_lines: List[str], package_name: str) -> Optional[int]:
    # Primary: composer.lock style
    pattern_name = re.compile(r"\"name\"\s*:\s*\"" + re.escape(package_name) + r"\"\s*,?\s*$")
    # Fallback: package.json deps style:  "<pkg>": "<version>"
    pattern_pkgjson = re.compile(r'"' + re.escape(package_name) + r'"\s*:\s*"[^"]*"')
    # Maven coordinates support: groupId:artifactId in pom.xml
    maven_coords: Optional[Tuple[str, str]] = None
    if ":" in package_name:
        parts = package_name.split(":", 1)
        if len(parts) == 2 and parts[0] and parts[1]:
            maven_coords = (parts[0], parts[1])
    for idx, line in enumerate(lock_lines, start=1):
        if pattern_name.search(line) or pattern_pkgjson.search(line):
            return idx
        if maven_coords is not None:
            group, artifact = maven_coords
            if f"<groupId>{group}</groupId>" in line:
                # check upcoming lines for matching artifactId
                for j in range(idx, min(idx + 8, len(lock_lines) + 1)):
                    if j-1 < len(lock_lines) and f"<artifactId>{artifact}</artifactId>" in lock_lines[j-1]:
                        return idx
    return None


def discover_lockfiles(root: str) -> List[str]:
    names = {
        "composer.lock",
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "npm-shrinkwrap.json",
        "installed.json",  # vendor/composer/installed.json
        "package.json",
        # Java / JVM
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
        "gradle.lockfile",
        # Python
        "requirements.txt",
        "Pipfile.lock",
        "poetry.lock",
        # Go / Rust / others
        "go.mod",
        "go.sum",
        "Cargo.lock",
    }
    discovered: List[str] = []
    if not root or not os.path.isdir(root):
        return discovered
    # Walk a reasonable depth to avoid scanning huge trees
    max_depth = 10
    root_parts = os.path.abspath(root).rstrip(os.sep).split(os.sep)
    for dirpath, _dirnames, filenames in os.walk(root):
        depth = len(os.path.abspath(dirpath).split(os.sep)) - len(root_parts)
        if depth > max_depth:
            continue
        for fn in filenames:
            if fn in names:
                discovered.append(os.path.join(dirpath, fn))
    return discovered


def extract_name_version_snippet(lock_lines: List[str], start_idx: int) -> str:
    # Return the name and version lines as the snippet (trimmed of trailing newlines)
    # start_idx is 1-based
    i = start_idx - 1
    name_line = lock_lines[i].rstrip("\n")
    version_line = ""
    # Look ahead a few lines (up to 7) for the version line
    for j in range(i + 1, min(i + 8, len(lock_lines))):
        if "\"version\"" in lock_lines[j]:
            version_line = lock_lines[j].rstrip("\n")
            break
    snippet = name_line
    if version_line:
        snippet += "\n" + version_line
    return snippet


def cvss_to_text(severity_list: Optional[List[Dict[str, Any]]]) -> Optional[str]:
    if not severity_list:
        return None
    # Prefer CVSS_V3, then CVSS_V4
    order = ["CVSS_V3", "CVSS_V4"]
    for pref in order:
        for s in severity_list:
            if s.get("type") == pref and isinstance(s.get("score"), str):
                return s["score"]
    # fallback to first
    s = severity_list[0]
    return s.get("score") if isinstance(s, dict) else None


def normalize_severity(entry: Dict[str, Any]) -> str:
    # Try database_specific.severity (HIGH, MODERATE, etc.)
    db = entry.get("database_specific") or {}
    if isinstance(db, dict):
        sev = db.get("severity")
        if isinstance(sev, str) and sev.strip():
            return sev
    # Fall back to CVSS text if present
    sev_vec = cvss_to_text(entry.get("severity"))
    if isinstance(sev_vec, str) and sev_vec:
        return sev_vec
    return "UNKNOWN"


def extract_cwes(entry: Dict[str, Any]) -> str:
    db = entry.get("database_specific") or {}
    if isinstance(db, dict):
        cwes = db.get("cwe_ids")
        if isinstance(cwes, list) and cwes:
            return ",".join(cwes)
    return ""


def iter_osv_findings(osv: Dict[str, Any]):
    # Handle osv_client.py format: { "vulnerability_matches": [ { "dependency": {...}, "vulnerability": {...} } ] }
    if "vulnerability_matches" in osv:
        matches = osv.get("vulnerability_matches", [])
        for match in matches:
            dep = match.get("dependency", {})
            vuln = match.get("vulnerability", {})
            if not vuln:
                continue
            # Convert to expected format
            package = {
                "name": dep.get("name", ""),
                "ecosystem": dep.get("package_manager", ""),
            }
            source = {
                "path": dep.get("file_path", ""),
                "ecosystem": dep.get("package_manager", ""),
            }
            # Convert vulnerability to expected format
            vuln_dict = {
                "id": vuln.get("vuln_id", ""),
                "summary": vuln.get("summary", ""),
                "details": vuln.get("details", ""),
                "severity": vuln.get("severity", []),
                "aliases": vuln.get("aliases", []),
                "database_specific": vuln.get("database_specific", {}),
                "affected": vuln.get("affected_packages", []),
                "references": vuln.get("references", []),
            }
            yield {
                "source": source,
                "package": package,
                "vuln": vuln_dict,
            }
        return
    
    # Original format: { "results": [ { "packages": [ { package, vulnerabilities: [...] } ] } ] }
    results = osv.get("results") or []
    for res in results:
        source = res.get("source") or {}
        packages = res.get("packages") or []
        for pkg_entry in packages:
            package = pkg_entry.get("package") or {}
            vulnerabilities = pkg_entry.get("vulnerabilities") or []
            for vuln in vulnerabilities:
                yield {
                    "source": source,
                    "package": package,
                    "vuln": vuln,
                }


def collect_target_filenames(vuln: Dict[str, Any]) -> List[str]:
    targets: List[str] = []
    db = vuln.get("database_specific") or {}
    if isinstance(db, dict):
        vanir = db.get("vanir_signatures") or []
        for sig in vanir:
            if not isinstance(sig, dict):
                continue
            tgt = sig.get("target") or {}
            if isinstance(tgt, dict):
                fn = tgt.get("file")
                if isinstance(fn, str) and fn:
                    # normalize style separators
                    targets.append(os.path.basename(fn))
    return list(dict.fromkeys(targets))


def find_file_in_tree(root: str, filename: str, max_depth: int = 6) -> Optional[str]:
    if not root or not os.path.isdir(root):
        return None
    base_depth = len(os.path.abspath(root).split(os.sep))
    for dirpath, _dirnames, filenames in os.walk(root):
        depth = len(os.path.abspath(dirpath).split(os.sep)) - base_depth
        if depth > max_depth:
            continue
        if filename in filenames:
            return os.path.join(dirpath, filename)
    return None


def choose_cve_id(vuln: Dict[str, Any]) -> str:
    # Prefer CVE-* from aliases, else use OSV id
    aliases = vuln.get("aliases") or []
    if isinstance(aliases, list):
        for a in aliases:
            if isinstance(a, str) and a.upper().startswith("CVE-"):
                return a
    return vuln.get("id") or ""


def main() -> None:
    args = parse_args()

    osv = read_json(args.osv_json)

    rows: List[List[str]] = []
    serial = 1

    # Check if this is osv_client.py format to extract dependency info
    is_osv_client_format = "vulnerability_matches" in osv
    dependency_map = {}
    if is_osv_client_format:
        # Build a map of package name -> dependency info for quick lookup
        for match in osv.get("vulnerability_matches", []):
            dep = match.get("dependency", {})
            pkg_name = dep.get("name", "")
            if pkg_name and pkg_name not in dependency_map:
                dependency_map[pkg_name] = dep

    for item in iter_osv_findings(osv):
        src = item["source"]
        pkg = item["package"]
        vuln = item["vuln"]

        ecosystem = pkg.get("ecosystem") or src.get("ecosystem") or ""
        primary_lang = detect_language(str(ecosystem))

        package_name = pkg.get("name") or ""

        summary = vuln.get("summary") or ""
        cve_id = choose_cve_id(vuln)
        severity = normalize_severity(vuln)
        cwes = extract_cwes(vuln)

        # Build candidate evidence files: OSV-provided source.path first, then any --evidence-root discovered files, then --evidence args
        candidates: List[str] = []
        src_path = src.get("path")
        if isinstance(src_path, str) and src_path:
            candidates.append(src_path)
        if args.evidence_root:
            for p in discover_lockfiles(args.evidence_root):
                if p not in candidates:
                    candidates.append(p)
        for p in args.evidence:
            if isinstance(p, str) and p not in candidates:
                candidates.append(p)

        found_file: Optional[str] = None
        start_line: Optional[int] = None
        code_snippet = ""
        
        # For osv_client.py format, try to use the line_number from dependency
        if is_osv_client_format and package_name in dependency_map:
            dep_info = dependency_map[package_name]
            dep_line = dep_info.get("line_number", 0)
            dep_file = dep_info.get("file_path", "")
            if dep_line > 0 and dep_file and os.path.exists(dep_file):
                try:
                    lines = load_lock_lines(dep_file)
                    if dep_line <= len(lines):
                        found_file = os.path.abspath(dep_file)
                        start_line = dep_line
                        code_snippet = extract_name_version_snippet(lines, dep_line)
                except Exception:
                    pass
        
        # If not found yet, try the standard search
        if found_file is None:
            for cand in candidates:
                if not cand or not os.path.exists(cand):
                    continue
                try:
                    lines = load_lock_lines(cand)
                except Exception:
                    continue
                start_line = find_pkg_block_start(lines, package_name) if package_name else None
                if start_line is not None:
                    found_file = os.path.abspath(cand)
                    code_snippet = extract_name_version_snippet(lines, start_line)
                    break

        # If no exact anchor found but source.path is a directory and OSV provides target files, try to anchor to file start
        if found_file is None and isinstance(src_path, str) and src_path and os.path.isdir(src_path):
            for tgt in collect_target_filenames(vuln):
                located = find_file_in_tree(src_path, tgt)
                if located and os.path.isfile(located):
                    try:
                        f_lines = load_lock_lines(located)
                    except Exception:
                        continue
                    found_file = os.path.abspath(located)
                    # Use first non-empty line as anchor
                    anchor_idx = 1
                    for idx0, l in enumerate(f_lines, start=1):
                        if l.strip():
                            anchor_idx = idx0
                            break
                    start_line = anchor_idx
                    snippet = f_lines[anchor_idx - 1: min(anchor_idx + 1, len(f_lines))]
                    code_snippet = "".join([s.rstrip("\n") for s in snippet])
                    break

        line_number_str = str(start_line) if start_line is not None else ""

        display_path = found_file or (os.path.abspath(src_path) if isinstance(src_path, str) and src_path else "")
        if display_path and args.strip_prefix and display_path.startswith(args.strip_prefix):
            display_path = display_path[len(args.strip_prefix):]

        rows.append([
            str(serial),
            primary_lang,
            summary,
            cve_id,
            severity,
            cwes,
            display_path,
            line_number_str,
            code_snippet,
        ])
        serial += 1

    # Resolve output path
    if args.output_csv:
        output_csv_path = os.path.abspath(args.output_csv)
    else:
        base = os.path.splitext(os.path.basename(args.osv_json))[0]
        filename = f"{base}_findings.csv"
        output_csv_path = os.path.abspath(os.path.join(args.out_dir, filename))

    # Ensure output directory exists
    out_dir = os.path.dirname(output_csv_path)
    if out_dir and not os.path.exists(out_dir):
        os.makedirs(out_dir, exist_ok=True)

    headers = [
        "SNo",
        "Primary Language of Benchmark",
        "Vulnerability",
        "CVE ID",
        "Severity",
        "Common Weakness Enumeration (CWE) Id",
        "file name with path",
        "line number",
        "Code Snippet at the line",
    ]
    with open(output_csv_path, "w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(headers)
        writer.writerows(rows)

    print(f"Wrote {len(rows)} rows to {output_csv_path}")


if __name__ == "__main__":
    main()



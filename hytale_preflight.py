#!/usr/bin/env python3
"""
Hytale Pre-Flight & Safe-Update Checker (v1.0.0)
Zero-dependency CLI utility (100% Python 3 Standard Library).

Commands:
  check      Run 7 pre-launch & update-safety diagnostics on a Hytale server folder.
  safe-prep  Create a clean, secret-scrubbed config backup before patching Hytale.
  pack-audit Verify an export/setup folder contains zero leaked auth keys or .jar files.
"""

from __future__ import annotations

import argparse
import datetime as dt
import fnmatch
import json
import os
import re
import socket
import stat
import subprocess
import sys
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8")

VERSION = "1.0.0"
EOCD_SIGNATURE = b"PK\x05\x06"
REQUIRED_JAVA_MAJOR = 25


class CheckFinding:
    def __init__(self, check_id: str, status: str, summary: str, remediation: str = "") -> None:
        self.check_id = check_id  # e.g. "JAVA_RUNTIME"
        self.status = status      # "PASS" | "WARN" | "FAIL"
        self.summary = summary
        self.remediation = remediation

    def to_dict(self) -> Dict[str, str]:
        return {
            "check_id": self.check_id,
            "status": self.status,
            "summary": self.summary,
            "remediation": self.remediation,
        }


def parse_java_major(version_output: str) -> Optional[int]:
    """Extract major Java version from `java -version` output."""
    m = re.search(r'version\s+"(\d+)(?:\.(\d+))?', version_output)
    if not m:
        m = re.search(r"(?:openjdk|java)\s+(\d+)", version_output, re.IGNORECASE)
    if not m:
        return None
    first = int(m.group(1))
    if first == 1 and m.group(2):
        return int(m.group(2))
    return first


def check_java_and_aot(server_dir: Path, java_cmd: str = "java") -> CheckFinding:
    jar_path = server_dir / "HytaleServer.jar"
    aot_path = server_dir / "HytaleServer.aot"
    try:
        proc = subprocess.run(
            [java_cmd, "-version"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        combined = f"{proc.stdout}\n{proc.stderr}".strip()
    except FileNotFoundError:
        return CheckFinding(
            "1_JAVA_25_AOT",
            "FAIL",
            f"Java executable '{java_cmd}' not found in PATH.",
            "Install OpenJDK / Adoptium Temurin Java 25 and ensure `java -version` returns 25+.",
        )
    except Exception as exc:
        return CheckFinding(
            "1_JAVA_25_AOT",
            "WARN",
            f"Could not query `{java_cmd} -version`: {exc}",
            "Verify Java 25 is installed inside your host or panel Docker container.",
        )

    major = parse_java_major(combined)
    if major is None:
        return CheckFinding(
            "1_JAVA_25_AOT",
            "WARN",
            "Unable to parse Java major version from runtime output.",
            "Confirm `java -version` reports Java 25+.",
        )
    if major < REQUIRED_JAVA_MAJOR:
        return CheckFinding(
            "1_JAVA_25_AOT",
            "FAIL",
            f"Detected Java {major}, but Hytale dedicated servers strictly require Java {REQUIRED_JAVA_MAJOR}+.",
            "Switch your system JAVA_HOME or Pelican/Pterodactyl Docker image to Java 25 to avoid UnsupportedClassVersionError.",
        )

    if jar_path.exists() and aot_path.exists():
        if aot_path.stat().st_mtime + 1.0 < jar_path.stat().st_mtime:
            return CheckFinding(
                "1_JAVA_25_AOT",
                "WARN",
                f"Java {major} OK, but HytaleServer.aot is older than HytaleServer.jar (stale AOT cache).",
                "Delete or regenerate HytaleServer.aot after updating HytaleServer.jar to prevent startup mismatch.",
            )

    return CheckFinding(
        "1_JAVA_25_AOT",
        "PASS",
        f"Java {major} runtime verified (meets Java {REQUIRED_JAVA_MAJOR}+ requirement).",
    )


def has_valid_zip_eocd(path: Path) -> Tuple[bool, str]:
    """Verify binary ZIP End-of-Central-Directory header (`zip END header not found` prevention)."""
    if not path.exists():
        return False, "File does not exist."
    size = path.stat().st_size
    if size < 22:
        return False, f"File is truncated ({size} bytes < minimum 22-byte ZIP EOCD header)."

    read_len = min(size, 65557)
    try:
        with path.open("rb") as f:
            f.seek(size - read_len)
            tail = f.read(read_len)
    except PermissionError:
        return False, "OS file lock denied read access (another process is locking the archive)."
    except OSError as exc:
        return False, f"I/O error while reading archive tail: {exc}"

    if EOCD_SIGNATURE not in tail:
        return False, "Missing ZIP EOCD signature (triggers `zip END header not found` crash)."

    try:
        with zipfile.ZipFile(path, "r") as zf:
            _ = zf.infolist()
    except zipfile.BadZipFile as exc:
        return False, f"Corrupt central directory: {exc}"
    return True, "Valid ZIP EOCD signature and readable central directory."


def is_file_write_locked(path: Path) -> bool:
    """Test whether an existing file is locked against exclusive write/append."""
    if not path.exists():
        return False
    try:
        with path.open("r+b"):
            return False
    except PermissionError:
        return True
    except OSError:
        return True


def check_assets_zip(server_dir: Path) -> CheckFinding:
    assets = server_dir / "Assets.zip"
    if not assets.exists():
        return CheckFinding(
            "2_ASSETS_ZIP",
            "FAIL",
            "Assets.zip not found in server root.",
            "Download Assets.zip cleanly via the official Hytale Downloader CLI before launching.",
        )

    locked = is_file_write_locked(assets)
    valid, detail = has_valid_zip_eocd(assets)
    if not valid:
        return CheckFinding(
            "2_ASSETS_ZIP",
            "FAIL",
            f"Assets.zip failed integrity check: {detail}",
            "Stop HytaleServer completely, clear partial staging files, and pull a fresh Assets.zip.",
        )
    if locked:
        return CheckFinding(
            "2_ASSETS_ZIP",
            "WARN",
            "Assets.zip header is valid, but the file is currently write-locked by an OS process.",
            "Do NOT run server updates or overwrite Assets.zip until the running server cleanly exits.",
        )
    return CheckFinding("2_ASSETS_ZIP", "PASS", f"Assets.zip verified ({detail})")


def detect_running_hytale_process() -> bool:
    """Best-effort check for an active HytaleServer.jar JVM process."""
    try:
        proc = subprocess.run(["jps", "-l"], capture_output=True, text=True, timeout=4)
        if proc.returncode == 0 and "HytaleServer.jar" in proc.stdout:
            return True
    except Exception:
        pass

    if os.name != "nt":
        try:
            proc = subprocess.run(["ps", "-ef"], capture_output=True, text=True, timeout=4)
            for line in proc.stdout.splitlines():
                if "HytaleServer.jar" in line and "hytale_preflight.py" not in line:
                    return True
        except Exception:
            pass
    return False


def check_process_lock() -> CheckFinding:
    if detect_running_hytale_process():
        return CheckFinding(
            "3_PROCESS_LOCK",
            "WARN",
            "Detected a live `HytaleServer.jar` JVM process running on this host.",
            "Perform a clean console shutdown before applying staged updates or editing world/asset files.",
        )
    return CheckFinding("3_PROCESS_LOCK", "PASS", "No conflicting live HytaleServer.jar process detected.")


def check_json_and_udp(server_dir: Path, udp_port: int) -> CheckFinding:
    core_jsons = [
        server_dir / "config.json",
        server_dir / "permissions.json",
        server_dir / "whitelist.json",
        server_dir / "bans.json",
    ]
    worlds_dir = server_dir / "universe" / "worlds"
    if worlds_dir.is_dir():
        core_jsons.extend(sorted(worlds_dir.glob("*/config.json")))

    checked_count = 0
    for jf in core_jsons:
        if not jf.exists():
            continue
        checked_count += 1
        try:
            json.loads(jf.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            rel = jf.relative_to(server_dir)
            return CheckFinding(
                "4_JSON_AND_UDP",
                "FAIL",
                f"Malformed JSON in `{rel}` at line {exc.lineno}, column {exc.colno}: {exc.msg}.",
                f"Fix the syntax error (e.g., trailing comma or missing quote) in `{rel}`.",
            )

    udp_busy = False
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.bind(("127.0.0.1", udp_port))
    except OSError:
        udp_busy = True
    finally:
        sock.close()

    if udp_busy:
        return CheckFinding(
            "4_JSON_AND_UDP",
            "WARN",
            f"Validated {checked_count} JSON file(s), but UDP port {udp_port} is already bound locally.",
            f"Confirm no zombie server holds UDP {udp_port}, and ensure your firewall forwards UDP (not just TCP) {udp_port}.",
        )
    return CheckFinding(
        "4_JSON_AND_UDP",
        "PASS",
        f"Validated {checked_count} JSON config(s) cleanly; UDP port {udp_port} is available (remember to allow UDP in firewall).",
    )


def check_auth_hygiene(server_dir: Path) -> CheckFinding:
    auth_key = server_dir / "auth.key"
    auth_enc = server_dir / "auth.enc"

    logs_dir = server_dir / "logs"
    if logs_dir.is_dir():
        for lf in list(logs_dir.glob("*.log"))[:10]:
            try:
                sample = lf.read_text(encoding="utf-8", errors="ignore")
                if "PRIVATE KEY" in sample or "auth.key" in sample and "BEGIN" in sample:
                    return CheckFinding(
                        "5_AUTH_HYGIENE",
                        "FAIL",
                        f"Potential credential dump detected inside `{lf.name}`.",
                        "Scrub log files before uploading crash reports to Discord, GitHub, or Pastebin.",
                    )
            except OSError:
                pass

    if not auth_key.exists() and not auth_enc.exists():
        return CheckFinding(
            "5_AUTH_HYGIENE",
            "WARN",
            "No persistent headless credentials (`auth.enc` / `auth.key`) found yet.",
            "On first boot, run `/auth login device` in console and persist encrypted tokens so restarts don't lock out.",
        )

    if os.name != "nt" and auth_key.exists():
        mode = stat.S_IMODE(auth_key.stat().st_mode)
        if mode & 0o077:
            return CheckFinding(
                "5_AUTH_HYGIENE",
                "WARN",
                f"`auth.key` has overly permissive POSIX mode ({oct(mode)}).",
                "Run `chmod 600 auth.key auth.enc` so other container/system users cannot read your server identity key.",
            )

    return CheckFinding("5_AUTH_HYGIENE", "PASS", "Persistent auth files present with no detected log leaks.")


def check_mods_and_npe_guard(server_dir: Path) -> CheckFinding:
    mods_dir = server_dir / "mods"
    if not mods_dir.is_dir():
        return CheckFinding(
            "6_MODS_NPE_GUARD",
            "WARN",
            "`mods/` directory does not exist yet.",
            "Create `mods/` and consider installing runtime NPE protection (e.g. HyFixes from official GitHub/CurseForge).",
        )

    archives = sorted(list(mods_dir.glob("*.jar")) + list(mods_dir.glob("*.zip")))
    has_hyfixes = False
    for arch in archives:
        if "hyfixes" in arch.name.lower():
            has_hyfixes = True
        ok, detail = has_valid_zip_eocd(arch)
        if not ok:
            return CheckFinding(
                "6_MODS_NPE_GUARD",
                "FAIL",
                f"Corrupt mod/datapack archive `mods/{arch.name}`: {detail}",
                f"Re-download `{arch.name}` cleanly from its official source.",
            )

    if not has_hyfixes:
        return CheckFinding(
            "6_MODS_NPE_GUARD",
            "WARN",
            f"Verified {len(archives)} archive(s) in `mods/`, but no `HyFixes` NPE crash sanitizer was detected.",
            "Vanilla Early Access servers suffer bed/workbench NPE crashes; consider downloading HyFixes from https://github.com/John-Willikers/hyfixes.",
        )

    return CheckFinding(
        "6_MODS_NPE_GUARD",
        "PASS",
        f"Verified {len(archives)} valid archive(s) in `mods/` including HyFixes runtime NPE protection.",
    )


def _scan_json_buy_sell(node: Any, path_prefix: str, issues: List[str]) -> int:
    count = 0
    if isinstance(node, dict):
        b_keys = ("buy", "buy_price", "buyPrice", "cost")
        s_keys = ("sell", "sell_price", "sellPrice", "worth")
        b_val = next((node[k] for k in b_keys if k in node and isinstance(node[k], (int, float))), None)
        s_val = next((node[k] for k in s_keys if k in node and isinstance(node[k], (int, float))), None)
        if b_val is not None or s_val is not None:
            count += 1
            item_name = str(node.get("id") or node.get("item") or path_prefix or "item")
            if b_val is not None and s_val is not None and b_val >= 0 and s_val >= 0:
                if b_val == 0 and s_val > 0:
                    issues.append(f"{item_name} (buy=0, sell={s_val})")
                elif s_val > b_val:
                    issues.append(f"{item_name} (buy={b_val} < sell={s_val})")
        else:
            for k, v in node.items():
                nxt = str(k) if not path_prefix else f"{path_prefix}.{k}"
                count += _scan_json_buy_sell(v, nxt, issues)
    elif isinstance(node, list):
        for idx, elem in enumerate(node):
            count += _scan_json_buy_sell(elem, f"{path_prefix}[{idx}]", issues)
    return count


def _scan_yaml_text_buy_sell(text: str, file_label: str, issues: List[str]) -> int:
    """Lightweight stdlib-only scanner for simple YAML shop blocks (zero PyYAML dependency)."""
    current_key = file_label
    cur_buy: Optional[float] = None
    cur_sell: Optional[float] = None
    cur_indent = -1
    scanned = 0

    def flush() -> None:
        nonlocal cur_buy, cur_sell, scanned
        if cur_buy is not None or cur_sell is not None:
            scanned += 1
            if cur_buy is not None and cur_sell is not None and cur_buy >= 0 and cur_sell >= 0:
                if cur_buy == 0 and cur_sell > 0:
                    issues.append(f"{current_key} (buy=0, sell={cur_sell})")
                elif cur_sell > cur_buy:
                    issues.append(f"{current_key} (buy={cur_buy} < sell={cur_sell})")
        cur_buy = None
        cur_sell = None

    key_re = re.compile(r"^(\s*)(?:-\s*)?([A-Za-z0-9_.-]+)\s*:\s*(.*)$")
    num_re = re.compile(r"^-?\d+(?:\.\d+)?$")

    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].rstrip()
        if not line.strip():
            continue
        m = key_re.match(line)
        if not m:
            continue
        indent = len(m.group(1))
        k = m.group(2)
        val_str = m.group(3).strip().strip("\"'")

        if val_str == "":
            flush()
            current_key = k
            cur_indent = indent
        elif k in ("id", "item", "material") and val_str:
            if cur_buy is not None or cur_sell is not None:
                flush()
            current_key = val_str
        elif k in ("buy", "buy_price", "buyPrice", "cost") and num_re.match(val_str):
            if indent <= cur_indent and (cur_buy is not None or cur_sell is not None):
                flush()
            cur_buy = float(val_str)
        elif k in ("sell", "sell_price", "sellPrice", "worth") and num_re.match(val_str):
            if indent <= cur_indent and (cur_buy is not None or cur_sell is not None):
                flush()
            cur_sell = float(val_str)
    flush()
    return scanned


def check_shop_economy(server_dir: Path) -> CheckFinding:
    search_roots = [server_dir / "mods", server_dir / "config"]
    candidates: List[Path] = []
    patterns = ("*shop*.json", "*shop*.yml", "*shop*.yaml", "*economy*.json", "*economy*.yml", "*economy*.yaml")
    for root in search_roots:
        if root.is_dir():
            for pat in patterns:
                candidates.extend(root.rglob(pat))

    if not candidates:
        return CheckFinding(
            "7_SHOP_ECONOMY",
            "PASS",
            "No shop price files (`*shop*.json/yml`) found to trigger economy loops.",
        )

    issues: List[str] = []
    total_items = 0
    for cf in sorted(set(candidates)):
        try:
            raw = cf.read_text(encoding="utf-8")
        except OSError:
            continue
        if cf.suffix.lower() == ".json":
            try:
                data = json.loads(raw)
                total_items += _scan_json_buy_sell(data, cf.stem, issues)
            except json.JSONDecodeError as exc:
                return CheckFinding(
                    "7_SHOP_ECONOMY",
                    "FAIL",
                    f"Malformed shop JSON `{cf.name}` (line {exc.lineno}): {exc.msg}",
                    f"Fix JSON syntax in `{cf}`.",
                )
        else:
            total_items += _scan_yaml_text_buy_sell(raw, cf.stem, issues)

    if issues:
        preview = "; ".join(issues[:4])
        extra = f" (+{len(issues) - 4} more)" if len(issues) > 4 else ""
        return CheckFinding(
            "7_SHOP_ECONOMY",
            "FAIL",
            f"Infinite-money shop exploit detected in {len(issues)} item(s): {preview}{extra}",
            "Ensure `sell_price <= buy_price` and `buy_price > 0` for all purchasable shop items.",
        )

    return CheckFinding(
        "7_SHOP_ECONOMY",
        "PASS",
        f"Audited {total_items} shop item entries across {len(set(candidates))} file(s): zero buy/sell exploits.",
    )


def run_all_checks(server_dir: Path, udp_port: int, java_cmd: str) -> List[CheckFinding]:
    return [
        check_java_and_aot(server_dir, java_cmd=java_cmd),
        check_assets_zip(server_dir),
        check_process_lock(),
        check_json_and_udp(server_dir, udp_port=udp_port),
        check_auth_hygiene(server_dir),
        check_mods_and_npe_guard(server_dir),
        check_shop_economy(server_dir),
    ]


def cmd_check(args: argparse.Namespace) -> int:
    server_dir = Path(args.server_dir).resolve()
    findings = run_all_checks(server_dir, udp_port=args.udp_port, java_cmd=args.java_cmd)
    fails = sum(1 for f in findings if f.status == "FAIL")
    warns = sum(1 for f in findings if f.status == "WARN")

    if args.json:
        print(
            json.dumps(
                {
                    "tool": "hytale_preflight",
                    "version": VERSION,
                    "server_dir": str(server_dir),
                    "fail_count": fails,
                    "warn_count": warns,
                    "ready": fails == 0,
                    "findings": [f.to_dict() for f in findings],
                },
                indent=2,
                ensure_ascii=False,
            )
        )
    else:
        print(f"=== Hytale Pre-Flight & Safe-Update Checker v{VERSION} ===")
        print(f"Target Server Directory: {server_dir}\n")
        for f in findings:
            badge = {"PASS": "[PASS]", "WARN": "[WARN]", "FAIL": "[FAIL]"}[f.status]
            print(f"{badge} {f.check_id}: {f.summary}")
            if f.remediation and f.status != "PASS":
                print(f"       -> Fix: {f.remediation}")
        print("\n------------------------------------------------------------")
        print(f"Summary: {len(findings) - fails - warns} PASS | {warns} WARN | {fails} FAIL")
        if fails > 0:
            print("Verdict: BLOCKED — Resolve [FAIL] items above before starting or updating HytaleServer.")
        else:
            print("Verdict: READY — Safe to launch or proceed with scheduled maintenance.")

    return 1 if fails > 0 else 0


def cmd_safe_prep(args: argparse.Namespace) -> int:
    server_dir = Path(args.server_dir).resolve()
    assets = server_dir / "Assets.zip"
    if not args.force:
        if detect_running_hytale_process():
            print("[ABORT] HytaleServer.jar is currently running. Stop the server cleanly before running safe-prep.")
            return 1
        if assets.exists() and is_file_write_locked(assets):
            print("[ABORT] Assets.zip is currently locked by an OS process. Wait for shutdown before updating.")
            return 1

    out_dir = Path(args.output_dir).resolve() if args.output_dir else (server_dir / "backups")
    out_dir.mkdir(parents=True, exist_ok=True)
    ts = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
    backup_zip = out_dir / f"pre_update_configs_{ts}.zip"

    excluded_names = {"hytaleserver.jar", "hytaleserver.aot", "assets.zip", "auth.key", "auth.enc"}
    included_files: List[Path] = []

    for root_file in ("config.json", "permissions.json", "whitelist.json", "bans.json", "start.sh", "start.bat"):
        p = server_dir / root_file
        if p.is_file():
            included_files.append(p)

    worlds_dir = server_dir / "universe" / "worlds"
    if worlds_dir.is_dir():
        included_files.extend(worlds_dir.glob("*/config.json"))

    mods_dir = server_dir / "mods"
    if mods_dir.is_dir():
        for p in mods_dir.rglob("*"):
            if p.is_file() and p.suffix.lower() not in (".jar", ".zip") and p.name.lower() not in excluded_names:
                included_files.append(p)

    with zipfile.ZipFile(backup_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for fpath in sorted(set(included_files)):
            zf.write(fpath, arcname=str(fpath.relative_to(server_dir)))

    print(
        json.dumps(
            {
                "status": "safe_prep_complete",
                "backup_archive": str(backup_zip),
                "backed_up_files_count": len(set(included_files)),
                "secrets_and_binaries_scrubbed": True,
            },
            indent=2,
            ensure_ascii=False,
        )
    )
    return 0


def cmd_pack_audit(args: argparse.Namespace) -> int:
    """Ensure a setup/export folder contains zero leaked secrets, game binaries, or redistributed 3rd-party .jars."""
    target_dir = Path(args.target_dir).resolve()
    if not target_dir.is_dir():
        print(f"[FAIL] Target directory does not exist: {target_dir}")
        return 1

    forbidden_patterns = [
        ("auth.key", "CRITICAL SECRET: Local server authentication private key"),
        ("auth.enc", "CRITICAL SECRET: Encrypted server OAuth session token"),
        ("hytaleserver.jar", "COPYRIGHTED BINARY: Official Hytale server executable"),
        ("hytaleserver.aot", "COPYRIGHTED BINARY: Official Hytale AOT cache"),
        ("assets.zip", "COPYRIGHTED ASSET: Official Hytale Assets.zip"),
        ("*.jar", "REDISTRIBUTION VIOLATION: Third-party .jar binary (list in BuiltByBit Dependencies tab instead)"),
    ]

    violations: List[Dict[str, str]] = []
    for p in sorted(target_dir.rglob("*")):
        if not p.is_file():
            continue
        lname = p.name.lower()
        for pat, reason in forbidden_patterns:
            if fnmatch.fnmatch(lname, pat):
                violations.append(
                    {"file": str(p.relative_to(target_dir)), "reason": reason}
                )
                break

    result = {
        "target_dir": str(target_dir),
        "compliant": len(violations) == 0,
        "violations_count": len(violations),
        "violations": violations,
    }
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0 if not violations else 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Hytale Pre-Flight & Safe-Update Checker (Zero-Dependency CLI)"
    )
    sub = p.add_subparsers(dest="cmd", required=True)

    s_chk = sub.add_parser("check", help="Run 7 pre-flight diagnostics on a Hytale server")
    s_chk.add_argument("--server-dir", default=".", help="Path to Hytale server root")
    s_chk.add_argument("--udp-port", type=int, default=5520, help="Hytale UDP game port (default: 5520)")
    s_chk.add_argument("--java-cmd", default="java", help="Java executable to inspect (default: java)")
    s_chk.add_argument("--json", action="store_true", help="Emit machine-readable JSON report")
    s_chk.set_defaults(func=cmd_check)

    s_prep = sub.add_parser("safe-prep", help="Create secret-scrubbed config backup before updating")
    s_prep.add_argument("--server-dir", default=".", help="Path to Hytale server root")
    s_prep.add_argument("--output-dir", default=None, help="Backup output folder (default: <server-dir>/backups)")
    s_prep.add_argument("--force", action="store_true", help="Run backup even if lock check warns")
    s_prep.set_defaults(func=cmd_safe_prep)

    s_pack = sub.add_parser("pack-audit", help="Audit a setup/export folder for leaked keys or .jar files")
    s_pack.add_argument("--target-dir", required=True, help="Directory to audit before zipping/uploading")
    s_pack.set_defaults(func=cmd_pack_audit)

    return p


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    sys.exit(args.func(args))


if __name__ == "__main__":
    main()

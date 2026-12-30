#!/usr/bin/env python3
"""DeepBlue.py - Hardened Python EVTX threat-hunting parser aligned with DeepBlueCLI rules."""

import argparse
import base64
import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

try:
    from Evtx.Evtx import Evtx
except ImportError:
    print("Please install python-evtx: pip install python-evtx", file=sys.stderr)
    sys.exit(1)

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
TARGET_IDS = {"4688", "1", "4625", "4104"}

DEFAULT_PATTERNS = [
    r"Net\.WebClient|DownloadString|DownloadFile|Invoke-WebRequest|iwr|curl|wget",
    r"(?:^|\s)-(?:e|enc|encodedcommand)\s+|FromBase64String|IO\.Compression",
    r"lsadump::sam|sekurlsa::logonpasswords|Invoke-Mimikatz|PsExec|wmic\s+process\s+call\s+create",
]

ENCODED_CMD_RE = re.compile(
    r"""(?i)(?:^|\s)[-/](?:e|ec|enc|encodedcommand)\s+["']?([A-Za-z0-9+/=\s]{8,})["']?"""
)


def load_list_file(path: Path, fallback: list[str] | None = None) -> list[re.Pattern[str]]:
    if path.exists():
        lines = [
            line.strip()
            for line in path.read_text(encoding="utf-8", errors="replace").splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        ]
    else:
        lines = fallback or []
    return [re.compile(pat, re.IGNORECASE) for pat in lines]


def is_safelisted(value: str | None, safelist: list[re.Pattern[str]]) -> bool:
    if not value or not safelist:
        return False
    return any(rx.search(value) for rx in safelist)


def decode_base64_payloads(text: str) -> list[str]:
    decoded_items: list[str] = []
    if not text:
        return decoded_items

    for match in ENCODED_CMD_RE.finditer(text):
        b64 = re.sub(r"\s+", "", match.group(1))
        rem = len(b64) % 4
        if rem:
            b64 += "=" * (4 - rem)
        try:
            raw = base64.b64decode(b64, validate=False)
        except Exception:
            continue

        for encoding in ("utf-16-le", "utf-8"):
            try:
                decoded = raw.decode(encoding, errors="strict").strip("\x00").strip()
                if decoded and re.search(r"[\w\-./\\]", decoded):
                    decoded_items.append(decoded)
                    break
            except UnicodeDecodeError:
                continue

    return decoded_items


def get_event_data(root: ET.Element, name: str) -> str | None:
    for elem in root.findall(".//e:EventData/e:Data", NS):
        if elem.attrib.get("Name") == name and elem.text:
            return elem.text
    return None


def match_patterns(text: str | None, patterns: list[re.Pattern[str]], prefix: str = "") -> list[str]:
    if not text:
        return []
    return [f"{prefix}{rx.pattern}" for rx in patterns if rx.search(text)]


def parse_evtx(
    evtx_path: Path,
    patterns: list[re.Pattern[str]],
    safelist: list[re.Pattern[str]],
    include_all_4625: bool = False,
) -> list[dict]:
    findings: list[dict] = []

    with Evtx(str(evtx_path)) as log:
        for record in log.records():
            xml_content = record.xml()
            # Fast pre-filter before full XML evaluation
            if not any(f">{eid}</EventID>" in xml_content for eid in TARGET_IDS):
                continue

            try:
                root = ET.fromstring(xml_content)
            except ET.ParseError:
                continue

            event_id_el = root.find(".//e:System/e:EventID", NS)
            event_id = event_id_el.text.strip() if (event_id_el is not None and event_id_el.text) else "Unknown"
            if event_id not in TARGET_IDS:
                continue

            time_el = root.find(".//e:System/e:TimeCreated", NS)
            timestamp = time_el.attrib.get("SystemTime") if time_el is not None else None

            matched_rules: list[str] = []
            decoded_payloads: list[str] = []
            details: str | None = None
            alert: str | None = None

            if event_id in {"4688", "1"}:
                cmd = get_event_data(root, "CommandLine")
                details = cmd
                if is_safelisted(cmd, safelist):
                    continue
                matched_rules.extend(match_patterns(cmd, patterns))
                decoded_payloads = decode_base64_payloads(cmd or "")
                for payload in decoded_payloads:
                    matched_rules.extend(match_patterns(payload, patterns, prefix="Decoded:"))
                if matched_rules or decoded_payloads:
                    alert = "Suspicious Process Creation"

            elif event_id == "4625":
                target_user = get_event_data(root, "TargetUserName")
                details = target_user
                if is_safelisted(target_user, safelist):
                    continue
                if include_all_4625:
                    alert = "Failed Logon Observed"

            elif event_id == "4104":
                script_block = get_event_data(root, "ScriptBlockText")
                details = script_block
                if is_safelisted(script_block, safelist):
                    continue
                matched_rules.extend(match_patterns(script_block, patterns))
                decoded_payloads = decode_base64_payloads(script_block or "")
                if matched_rules or decoded_payloads:
                    alert = "Suspicious PowerShell Script Block"

            if alert:
                findings.append(
                    {
                        "record_id": record.record_num(),
                        "timestamp": timestamp,
                        "event_id": event_id,
                        "alert": alert,
                        "matched_patterns": sorted(set(matched_rules)),
                        "decoded_payloads": decoded_payloads,
                        "details": details,
                    }
                )

    return findings


def main() -> int:
    parser = argparse.ArgumentParser(description="DeepBlue.py - Offline EVTX threat hunter")
    parser.add_argument("evtx_path", type=Path, help="Path to .evtx file")
    parser.add_argument("--regexes", type=Path, default=Path("regexes.txt"), help="Regex rules file")
    parser.add_argument("--safelist", type=Path, default=Path("safelist.txt"), help="Safelist regex file")
    parser.add_argument("--include-all-4625", action="store_true", help="Emit all non-safelisted 4625 failures")
    parser.add_argument("--json", action="store_true", help="Output findings as JSONL")
    args = parser.parse_args()

    if not args.evtx_path.exists():
        print(f"File not found: {args.evtx_path}", file=sys.stderr)
        return 1

    patterns = load_list_file(args.regexes, fallback=DEFAULT_PATTERNS)
    safelist = load_list_file(args.safelist)

    findings = parse_evtx(
        evtx_path=args.evtx_path,
        patterns=patterns,
        safelist=safelist,
        include_all_4625=args.include_all_4625,
    )

    for item in findings:
        if args.json:
            print(json.dumps(item, ensure_ascii=False))
        else:
            rules = "; ".join(item["matched_patterns"]) or "Base64-Encoded"
            print(f"[ALERT] {item['timestamp']} EventID {item['event_id']} ({rules}) -> {item['details']}")

    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""DeepBlue.py - Hardened Python EVTX threat-hunting parser aligned with DeepBlueCLI rules."""

import argparse
import base64
import json
import re
import sys
import xml.etree.ElementTree as ET
from collections import defaultdict
from collections.abc import Iterator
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
PREFILTER_ID_RE = re.compile(r"<EventID\b[^>]*>\s*(4688|1|4625|4104)\s*</EventID>")


def load_list_file(path: Path, fallback: list[str] | None = None) -> list[re.Pattern[str]]:
    if path.exists():
        lines = [
            line.strip()
            for line in path.read_text(encoding="utf-8", errors="replace").splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        ]
    else:
        lines = fallback or []

    compiled: list[re.Pattern[str]] = []
    for idx, pat in enumerate(lines, start=1):
        try:
            compiled.append(re.compile(pat, re.IGNORECASE))
        except re.error as exc:
            print(f"[WARN] Skipping invalid regex in {path} (line {idx}): {exc}", file=sys.stderr)
    return compiled


def is_safelisted(values: list[str | None], safelist: list[re.Pattern[str]]) -> bool:
    if not safelist:
        return False
    for val in values:
        if val and any(rx.search(val) for rx in safelist):
            return True
    return False


def decode_base64_payloads(text: str) -> list[str]:
    decoded_items: list[str] = []
    if not text:
        return decoded_items

    for match in ENCODED_CMD_RE.finditer(text):
        b64 = re.sub(r"\s+", "", match.group(1))
        if not re.fullmatch(r"[A-Za-z0-9+/=]+", b64):
            continue
        rem = len(b64) % 4
        if rem == 1:
            continue
        if rem:
            b64 += "=" * (4 - rem)
        try:
            raw = base64.b64decode(b64, validate=True)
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


def _record_xml_fast(record: object) -> str | None:
    """Use chunk-level XML rendering if available, falling back to full record.xml()."""
    chunk = getattr(record, "_chunk", None)
    elem_start = getattr(record, "offset", None)
    if chunk is not None and hasattr(chunk, "xml_string") and elem_start is not None:
        try:
            return chunk.xml_string(elem_start)
        except Exception:
            pass
    xml_fn = getattr(record, "xml", None)
    return xml_fn() if callable(xml_fn) else None


def iter_evtx_findings(
    evtx_path: Path,
    patterns: list[re.Pattern[str]],
    safelist: list[re.Pattern[str]],
    include_all_4625: bool = False,
    threshold_4625: int = 1,
    inner_safelist: list[re.Pattern[str]] | None = None,
) -> Iterator[dict]:
    inner_safelist = inner_safelist or []
    failed_logon_counts: dict[tuple[str | None, str | None, str | None], int] = defaultdict(int)
    script_block_buffers: dict[str, dict[int, str]] = defaultdict(dict)
    script_block_totals: dict[str, int] = {}
    script_block_meta: dict[str, tuple[int | None, str | None]] = {}

    def evaluate_script_block(
        script_text: str,
        record_id: int | None,
        timestamp: str | None,
        script_id: str | None = None,
        reassembled: bool = False,
    ) -> dict | None:
        decoded_payloads = decode_base64_payloads(script_text)

        # Outer safelist applies to container/envelope text; inner safelist guards decoded payloads
        if is_safelisted([script_text], safelist):
            decoded_payloads = [p for p in decoded_payloads if not is_safelisted([p], inner_safelist)]
            if not decoded_payloads:
                return None
            matched_rules = []
            for payload in decoded_payloads:
                matched_rules.extend(match_patterns(payload, patterns, prefix="Decoded:"))
            if not matched_rules:
                return None
            alert = "Suspicious Decoded Payload in Safelisted Script Block"
        else:
            if is_safelisted(decoded_payloads, safelist):
                return None
            matched_rules = match_patterns(script_text, patterns)
            for payload in decoded_payloads:
                matched_rules.extend(match_patterns(payload, patterns, prefix="Decoded:"))
            if not (matched_rules or decoded_payloads):
                return None
            alert = "Suspicious PowerShell Script Block"

        finding = {
            "record_id": record_id,
            "timestamp": timestamp,
            "event_id": "4104",
            "alert": alert,
            "matched_patterns": sorted(set(matched_rules)),
            "decoded_payloads": decoded_payloads,
            "details": script_text,
        }
        if script_id:
            finding["script_block_id"] = script_id
            finding["reassembled"] = reassembled
        return finding

    with Evtx(str(evtx_path)) as log:
        for record in log.records():
            xml_content = _record_xml_fast(record)
            if not xml_content or not PREFILTER_ID_RE.search(xml_content):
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
            record_num = getattr(record, "record_num", lambda: None)()

            if event_id in {"4688", "1"}:
                cmd = get_event_data(root, "CommandLine")
                image = get_event_data(root, "Image") or get_event_data(root, "NewProcessName")
                details = cmd or image
                decoded_payloads = decode_base64_payloads(cmd or "")

                if is_safelisted([cmd, image], safelist):
                    decoded_payloads = [p for p in decoded_payloads if not is_safelisted([p], inner_safelist)]
                    if not decoded_payloads:
                        continue
                    matched_rules = []
                    for payload in decoded_payloads:
                        matched_rules.extend(match_patterns(payload, patterns, prefix="Decoded:"))
                    if not matched_rules:
                        continue
                    alert = "Suspicious Decoded Payload in Safelisted Process"
                else:
                    if is_safelisted(decoded_payloads, safelist):
                        continue
                    matched_rules = match_patterns(cmd, patterns)
                    for payload in decoded_payloads:
                        matched_rules.extend(match_patterns(payload, patterns, prefix="Decoded:"))
                    if not (matched_rules or decoded_payloads):
                        continue
                    alert = "Suspicious Process Creation"

                yield {
                    "record_id": record_num,
                    "timestamp": timestamp,
                    "event_id": event_id,
                    "alert": alert,
                    "matched_patterns": sorted(set(matched_rules)),
                    "decoded_payloads": decoded_payloads,
                    "details": details,
                }

            elif event_id == "4625":
                target_user = get_event_data(root, "TargetUserName")
                ip_addr = get_event_data(root, "IpAddress")
                workstation = get_event_data(root, "WorkstationName")
                if is_safelisted([target_user, ip_addr, workstation], safelist):
                    continue
                if include_all_4625:
                    key = (target_user, ip_addr, workstation)
                    failed_logon_counts[key] += 1
                    count = failed_logon_counts[key]
                    if count >= max(1, threshold_4625):
                        yield {
                            "record_id": record_num,
                            "timestamp": timestamp,
                            "event_id": event_id,
                            "alert": "Failed Logon Threshold Exceeded" if threshold_4625 > 1 else "Failed Logon Observed",
                            "matched_patterns": [],
                            "decoded_payloads": [],
                            "failure_count": count,
                            "details": f"user={target_user} ip={ip_addr} host={workstation} count={count}",
                        }

            elif event_id == "4104":
                script_block = get_event_data(root, "ScriptBlockText") or ""
                script_id = get_event_data(root, "ScriptBlockId")
                msg_num_raw = get_event_data(root, "MessageNumber")
                msg_total_raw = get_event_data(root, "MessageTotal")

                if script_id and msg_num_raw and msg_total_raw:
                    try:
                        msg_num = int(msg_num_raw)
                        msg_total = int(msg_total_raw)
                    except ValueError:
                        msg_num, msg_total = 1, 1

                    if msg_total > 1:
                        script_block_buffers[script_id][msg_num] = script_block
                        script_block_totals[script_id] = msg_total
                        script_block_meta.setdefault(script_id, (record_num, timestamp))

                        if len(script_block_buffers[script_id]) == msg_total:
                            assembled = "".join(
                                script_block_buffers[script_id][i]
                                for i in sorted(script_block_buffers[script_id])
                            )
                            rec_id, ts = script_block_meta.pop(script_id)
                            del script_block_buffers[script_id]
                            script_block_totals.pop(script_id, None)
                            finding = evaluate_script_block(
                                assembled, rec_id, ts, script_id=script_id, reassembled=True
                            )
                            if finding:
                                yield finding
                        continue

                finding = evaluate_script_block(
                    script_block, record_num, timestamp, script_id=script_id, reassembled=False
                )
                if finding:
                    yield finding

    # Flush any incomplete multi-part 4104 chunks at EOF
    for script_id, parts in script_block_buffers.items():
        assembled = "".join(parts[i] for i in sorted(parts))
        rec_id, ts = script_block_meta.get(script_id, (None, None))
        finding = evaluate_script_block(assembled, rec_id, ts, script_id=script_id, reassembled=False)
        if finding:
            finding["incomplete_chunks"] = f"{len(parts)}/{script_block_totals.get(script_id, '?')}"
            yield finding


def main() -> int:
    parser = argparse.ArgumentParser(description="DeepBlue.py - Offline EVTX threat hunter")
    parser.add_argument("evtx_path", type=Path, help="Path to .evtx file")
    parser.add_argument("--regexes", type=Path, default=Path("regexes.txt"), help="Regex rules file")
    parser.add_argument("--safelist", type=Path, default=Path("safelist.txt"), help="Safelist regex file")
    parser.add_argument(
        "--inner-safelist",
        type=Path,
        default=None,
        help="Optional safelist applied only to decoded Base64 payloads",
    )
    parser.add_argument("--include-all-4625", action="store_true", help="Emit non-safelisted 4625 failures")
    parser.add_argument(
        "--threshold-4625",
        type=int,
        default=1,
        help="Minimum failed logons per (user, ip, host) before alerting (used with --include-all-4625)",
    )
    parser.add_argument("--json", action="store_true", help="Output findings as JSONL")
    args = parser.parse_args()

    if not args.evtx_path.exists():
        print(f"File not found: {args.evtx_path}", file=sys.stderr)
        return 1

    patterns = load_list_file(args.regexes, fallback=DEFAULT_PATTERNS)
    safelist = load_list_file(args.safelist)
    inner_safelist = load_list_file(args.inner_safelist) if args.inner_safelist else []

    for item in iter_evtx_findings(
        evtx_path=args.evtx_path,
        patterns=patterns,
        safelist=safelist,
        include_all_4625=args.include_all_4625,
        threshold_4625=args.threshold_4625,
        inner_safelist=inner_safelist,
    ):
        if args.json:
            print(json.dumps(item, ensure_ascii=False))
        else:
            rules = "; ".join(item["matched_patterns"]) or "Base64-Encoded"
            print(f"[ALERT] {item['timestamp']} EventID {item['event_id']} ({rules}) -> {item['details']}")

    return 0


if __name__ == "__main__":
    sys.exit(main())

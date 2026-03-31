#!/usr/bin/env python3
"""
cert_monitor.py

Inventory certificate expiry status for xAPI-capable Webex devices.

Required:
    - --token <token> or WEBEX_TOKEN

Optional:
    - --room-id <room_id>
    - --webhook-url <url>

Quick start:
    Inventory only:
        python3 cert_monitor.py

    Send Webex room alerts:
        python3 cert_monitor.py --room-id <room_id>

    Send room and webhook alerts:
        python3 cert_monitor.py --room-id <room_id> --webhook-url <url>

Output files:
    - webex_cert_inventory.csv
    - webex_cert_state.json

Severity levels:
    - URGENT, HIGH, MEDIUM, OK, UNKNOWN

Notes:
    - Uses xAPI command: Security.Certificates.Services.Show
    - Avoids duplicate alerts by tracking prior certificate state
    - Required scopes: spark-admin:devices_read, spark:xapi_commands
    - Optional room alert scope: spark:messages_write
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import time
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple

import requests


WEBEX_BASE_URL = "https://webexapis.com/v1"
DEFAULT_XAPI_COMMAND = "Security.Certificates.Services.Show"


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Monitor Webex device certificate expirations")
    parser.add_argument("--token", default=os.getenv("WEBEX_TOKEN"), help="Webex access token")
    parser.add_argument("--xapi-command", default=DEFAULT_XAPI_COMMAND, help="xAPI command name")
    parser.add_argument("--xapi-filter", default=None, help="Optional xAPI Filter argument")
    parser.add_argument("--xapi-format", default="Text", choices=["Text", "PEM"], help="xAPI Format argument")
    parser.add_argument("--warn-days", type=int, default=30, help="MEDIUM threshold in days")
    parser.add_argument("--high-days", type=int, default=7, help="HIGH threshold in days")
    parser.add_argument("--max-devices", type=int, default=0, help="Optional cap for pilot runs")
    parser.add_argument("--csv-out", default="webex_cert_inventory.csv", help="CSV output path")
    parser.add_argument("--state-file", default="webex_cert_state.json", help="State file path")
    parser.add_argument("--room-id", default=os.getenv("ALERT_ROOM_ID"), help="Optional Webex roomId")
    parser.add_argument(
        "--webhook-url",
        default=os.getenv("ALERT_WEBHOOK_URL"),
        help="Optional outbound webhook URL (SIEM/PagerDuty/ServiceNow bridge)",
    )
    parser.add_argument("--timeout", type=int, default=30, help="HTTP timeout in seconds")
    parser.add_argument("--retries", type=int, default=5, help="Retry count for transient API errors")
    parser.add_argument("--fail-on-urgent", action="store_true", help="Return exit code 3 when URGENT certs exist")
    parser.add_argument("--verbose", action="store_true", help="Verbose logs")
    return parser.parse_args()


def build_session(token: str) -> requests.Session:
    session = requests.Session()
    session.headers.update(
        {
            "Authorization": f"Bearer {token}",
            "Accept": "application/json",
            "Content-Type": "application/json",
        }
    )
    return session


def request_with_retries(
    session: requests.Session,
    method: str,
    url: str,
    timeout: int,
    retries: int,
    **kwargs: Any,
) -> requests.Response:
    last_response: Optional[requests.Response] = None
    last_exception: Optional[Exception] = None

    for attempt in range(1, retries + 1):
        try:
            response = session.request(method, url, timeout=timeout, **kwargs)
        except requests.RequestException as exc:
            last_exception = exc
            if attempt < retries:
                time.sleep(min(60, 2 ** (attempt - 1)))
                continue
            raise RuntimeError(f"HTTP request failed after {attempt} attempts: {exc}") from exc

        last_response = response

        if response.status_code < 400:
            return response

        if response.status_code in (429, 500, 502, 503, 504) and attempt < retries:
            retry_after = response.headers.get("Retry-After")
            if retry_after and retry_after.isdigit():
                sleep_s = int(retry_after)
            else:
                sleep_s = min(60, 2 ** (attempt - 1))
            time.sleep(sleep_s)
            continue

        return response

    # Should never be reached in normal flow, but keep a safe fallback.
    if last_response is None:
        if last_exception is not None:
            raise RuntimeError(f"HTTP request failed: {last_exception}") from last_exception
        raise RuntimeError("No HTTP response received")
    return last_response


def list_xapi_devices(
    session: requests.Session,
    timeout: int,
    retries: int,
    max_devices: int,
) -> List[Dict[str, Any]]:
    devices: List[Dict[str, Any]] = []
    start = 0
    page_size = 100

    while True:
        params: Dict[str, Any] = {
            "capability": "xapi",
            "max": page_size,
            "start": start,
        }

        response = request_with_retries(
            session,
            "GET",
            f"{WEBEX_BASE_URL}/devices",
            timeout,
            retries,
            params=params,
        )

        if response.status_code >= 400:
            raise RuntimeError(f"Device listing failed: {response.status_code} {response.text[:500]}")

        items = response.json().get("items") or []
        if not items:
            break

        devices.extend(items)
        if max_devices > 0 and len(devices) >= max_devices:
            return devices[:max_devices]

        if len(items) < page_size:
            break
        start += page_size

    return devices


def validate_access_token(session: requests.Session, timeout: int, retries: int) -> Optional[str]:
    try:
        response = request_with_retries(
            session,
            "GET",
            f"{WEBEX_BASE_URL}/people/me",
            timeout,
            retries,
        )
    except RuntimeError as exc:
        return f"Token validation request failed: {exc}"

    if response.status_code == 401:
        return (
            "Webex rejected the token (401 Unauthorized). Verify that WEBEX_TOKEN is current and was exported "
            "correctly"
        )

    if response.status_code >= 400:
        return f"Token validation failed: {response.status_code} {response.text[:500]}"

    return None


def run_xapi_certificate_show(
    session: requests.Session,
    command: str,
    device_id: str,
    fmt: str,
    xapi_filter: Optional[str],
    timeout: int,
    retries: int,
) -> Tuple[Optional[List[Dict[str, Any]]], Optional[str]]:
    payload: Dict[str, Any] = {"deviceId": device_id, "arguments": {"Format": fmt}}
    if xapi_filter:
        payload["arguments"]["Filter"] = xapi_filter

    try:
        response = request_with_retries(
            session,
            "POST",
            f"{WEBEX_BASE_URL}/xapi/command/{command}",
            timeout,
            retries,
            json=payload,
        )
    except RuntimeError as exc:
        return None, str(exc)

    if response.status_code >= 400:
        return None, f"{response.status_code} {response.text[:500]}"

    data = response.json()
    details = ((data.get("result") or {}).get("Details")) or []
    if not isinstance(details, list):
        return None, "Unexpected xAPI response shape: result.Details is not a list"

    return details, None


def parse_not_after(raw: str) -> Optional[datetime]:
    if not raw:
        return None

    date_formats = [
        "%b %d %H:%M:%S %Y GMT",
        "%b  %d %H:%M:%S %Y GMT",
    ]
    for fmt in date_formats:
        try:
            return datetime.strptime(raw, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def classify_severity(days_remaining: Optional[int], high_days: int, warn_days: int) -> str:
    if days_remaining is None:
        return "UNKNOWN"
    if days_remaining < 0:
        return "URGENT"
    if days_remaining <= high_days:
        return "HIGH"
    if days_remaining <= warn_days:
        return "MEDIUM"
    return "OK"


def alertable_severity(severity: str) -> bool:
    return severity in {"URGENT", "HIGH", "MEDIUM"}


def load_state(path: str) -> Dict[str, Any]:
    if not os.path.exists(path):
        return {"certs": {}}

    try:
        with open(path, "r", encoding="utf-8") as f:
            state = json.load(f)
    except Exception:
        return {"certs": {}}

    if not isinstance(state, dict):
        return {"certs": {}}
    if "certs" not in state or not isinstance(state["certs"], dict):
        state["certs"] = {}
    return state


def save_state(path: str, state: Dict[str, Any]) -> None:
    temp_path = f"{path}.tmp"
    with open(temp_path, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=2, sort_keys=True)
    os.replace(temp_path, path)


def chunks(items: List[str], size: int) -> Iterable[List[str]]:
    for i in range(0, len(items), size):
        yield items[i : i + size]


def post_webex_room_alert(
    session: requests.Session,
    room_id: str,
    lines: List[str],
    timeout: int,
    retries: int,
) -> Tuple[bool, str]:
    if not lines:
        return True, "no-alert-lines"

    # Keep each message compact and avoid oversized payloads.
    for block in chunks(lines, 30):
        text = "Webex certificate alerts\n" + "\n".join(block)
        try:
            response = request_with_retries(
                session,
                "POST",
                f"{WEBEX_BASE_URL}/messages",
                timeout,
                retries,
                json={"roomId": room_id, "text": text},
            )
        except RuntimeError as exc:
            return False, str(exc)

        if response.status_code >= 400:
            return False, f"{response.status_code} {response.text[:500]}"

    return True, "ok"


def post_webhook_alert(url: str, payload: Dict[str, Any], timeout: int) -> Tuple[bool, str]:
    try:
        response = requests.post(url, json=payload, timeout=timeout)
    except Exception as exc:
        return False, str(exc)

    if response.status_code >= 400:
        return False, f"{response.status_code} {response.text[:500]}"
    return True, "ok"


def write_csv(path: str, rows: List[Dict[str, Any]]) -> None:
    fieldnames = [
        "deviceName",
        "deviceId",
        "product",
        "software",
        "usedFor",
        "subjectName",
        "issuerName",
        "serialNumber",
        "fingerprint",
        "notBefore",
        "notAfter",
        "daysRemaining",
        "severity",
        "statusDetail",
    ]
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def main() -> int:
    args = parse_args()
    if not args.token:
        print("ERROR: Missing token. Provide --token or WEBEX_TOKEN")
        return 2

    now = datetime.now(timezone.utc)
    session = build_session(args.token)

    auth_error = validate_access_token(session, args.timeout, args.retries)
    if auth_error:
        print(f"ERROR: {auth_error}")
        return 2

    state = load_state(args.state_file)

    devices = list_xapi_devices(
        session,
        args.timeout,
        args.retries,
        args.max_devices,
    )

    rows: List[Dict[str, Any]] = []
    new_alerts: List[Dict[str, Any]] = []
    inventoried_device_keys: Dict[str, set[str]] = {}

    for idx, device in enumerate(devices, start=1):
        device_id = device.get("id", "")
        device_name = device.get("displayName", "")
        product = device.get("product", "")
        software = device.get("software", "")

        if args.verbose:
            print(f"[{idx}/{len(devices)}] device={device_name} id={device_id}")

        details, err = run_xapi_certificate_show(
            session,
            args.xapi_command,
            device_id,
            args.xapi_format,
            args.xapi_filter,
            args.timeout,
            args.retries,
        )

        if err:
            rows.append(
                {
                    "deviceName": device_name,
                    "deviceId": device_id,
                    "product": product,
                    "software": software,
                    "usedFor": "",
                    "subjectName": "",
                    "issuerName": "",
                    "serialNumber": "",
                    "fingerprint": "",
                    "notBefore": "",
                    "notAfter": "",
                    "daysRemaining": "",
                    "severity": "UNSUPPORTED_OR_ERROR",
                    "statusDetail": err,
                }
            )
            continue

        inventoried_device_keys[device_id] = set()

        if not details:
            rows.append(
                {
                    "deviceName": device_name,
                    "deviceId": device_id,
                    "product": product,
                    "software": software,
                    "usedFor": "",
                    "subjectName": "",
                    "issuerName": "",
                    "serialNumber": "",
                    "fingerprint": "",
                    "notBefore": "",
                    "notAfter": "",
                    "daysRemaining": "",
                    "severity": "NO_CERTS_RETURNED",
                    "statusDetail": "",
                }
            )
            continue

        for cert in details:
            not_after_raw = cert.get("notAfter", "")
            not_before_raw = cert.get("notBefore", "")
            dt_not_after = parse_not_after(not_after_raw)
            days_remaining = None
            if dt_not_after is not None:
                days_remaining = int((dt_not_after - now).total_seconds() // 86400)

            sev = classify_severity(days_remaining, args.high_days, args.warn_days)

            used_for = cert.get("UsedFor", "")
            subject_name = cert.get("SubjectName", "")
            issuer_name = cert.get("IssuerName", "")
            serial_number = cert.get("SerialNumber", "")
            fingerprint = cert.get("Fingerprint", "")

            row = {
                "deviceName": device_name,
                "deviceId": device_id,
                "product": product,
                "software": software,
                "usedFor": used_for,
                "subjectName": subject_name,
                "issuerName": issuer_name,
                "serialNumber": serial_number,
                "fingerprint": fingerprint,
                "notBefore": not_before_raw,
                "notAfter": not_after_raw,
                "daysRemaining": "" if days_remaining is None else str(days_remaining),
                "severity": sev,
                "statusDetail": "",
            }
            rows.append(row)

            cert_key = "|".join(
                [
                    device_id,
                    fingerprint,
                    used_for,
                    subject_name,
                ]
            )
            inventoried_device_keys[device_id].add(cert_key)

            prev_sev = (state["certs"].get(cert_key) or {}).get("severity")
            state["certs"][cert_key] = {
                "severity": sev,
                "daysRemaining": days_remaining,
                "notAfter": not_after_raw,
                "lastSeen": now.isoformat(),
            }

            if alertable_severity(sev) and sev != prev_sev:
                new_alerts.append(
                    {
                        "deviceName": device_name,
                        "deviceId": device_id,
                        "usedFor": used_for,
                        "subjectName": subject_name,
                        "fingerprint": fingerprint,
                        "notAfter": not_after_raw,
                        "daysRemaining": days_remaining,
                        "severity": sev,
                    }
                )

    # Prune state entries only for devices whose certificate inventory completed successfully.
    stale_keys = []
    for key in state["certs"].keys():
        device_id, _, _ = key.partition("|")
        if device_id not in inventoried_device_keys:
            continue
        if key not in inventoried_device_keys[device_id]:
            stale_keys.append(key)

    for key in stale_keys:
        del state["certs"][key]

    write_csv(args.csv_out, rows)
    save_state(args.state_file, state)

    severity_counts: Dict[str, int] = {}
    urgent_count = 0
    for row in rows:
        sev = row["severity"]
        severity_counts[sev] = severity_counts.get(sev, 0) + 1
        if sev == "URGENT":
            urgent_count += 1

    print(f"devices_scanned={len(devices)}")
    print(f"rows_written={len(rows)}")
    print(f"csv_out={args.csv_out}")
    print(f"state_file={args.state_file}")
    print(f"severity_counts={severity_counts}")
    print(f"new_alerts={len(new_alerts)}")

    if new_alerts:
        alert_lines = []
        for alert in new_alerts:
            status = "expired" if (alert.get("daysRemaining") is not None and alert["daysRemaining"] < 0) else "expiring"
            alert_lines.append(
                f"{alert['severity']} | {status} | {alert['deviceName']} | "
                f"{alert.get('usedFor') or '-'} | days={alert.get('daysRemaining')} | notAfter={alert.get('notAfter')}"
            )

        if args.room_id:
            ok, detail = post_webex_room_alert(session, args.room_id, alert_lines, args.timeout, args.retries)
            print("room_alert_status=OK" if ok else f"room_alert_status=FAILED {detail}")

        if args.webhook_url:
            payload = {
                "source": "webex-cert-monitor",
                "generatedAt": now.isoformat(),
                "newAlerts": new_alerts,
                "severityCounts": severity_counts,
            }
            ok, detail = post_webhook_alert(args.webhook_url, payload, args.timeout)
            print("webhook_alert_status=OK" if ok else f"webhook_alert_status=FAILED {detail}")

    if args.fail_on_urgent and urgent_count > 0:
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

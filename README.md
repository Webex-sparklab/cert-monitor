# Webex Certificate Monitor

This script inventories certificate details from xAPI-capable Webex devices, writes a CSV report, tracks prior certificate state, and can post alerts for newly detected `MEDIUM`, `HIGH`, and `URGENT` certificates.

## Quick Start

1. Install Python 3.9 or later.
2. Install the required package:

```bash
python -m pip install requests
```

3. Set your Webex token.

macOS and Linux:

```bash
export WEBEX_TOKEN='your_webex_token'
```

Windows PowerShell:

```powershell
$env:WEBEX_TOKEN = 'your_webex_token'
```

4. Run the script from the `cert-monitor` directory.

macOS, Linux, and most virtual environments:

```bash
python cert_monitor.py
```

Windows with the Python launcher:

```powershell
py cert_monitor.py
```

5. Review the generated files:
  `webex_cert_inventory.csv`
  `webex_cert_state.json`

## Requirements

- Python 3.9+
- `requests`
- A valid Webex access token with these scopes:
  - `spark-admin:devices_read`
  - `spark:xapi_commands`
- Optional for room alerts:
  - `spark:messages_write`

## Environment Variables

Required:

```text
WEBEX_TOKEN
```

Optional:

```text
ALERT_ROOM_ID
ALERT_WEBHOOK_URL
```

Examples.

macOS and Linux:

```bash
export WEBEX_TOKEN='your_webex_token'
export ALERT_ROOM_ID='your_room_id'
export ALERT_WEBHOOK_URL='https://example.invalid/webhook'
```

Windows PowerShell:

```powershell
$env:WEBEX_TOKEN = 'your_webex_token'
$env:ALERT_ROOM_ID = 'your_room_id'
$env:ALERT_WEBHOOK_URL = 'https://example.invalid/webhook'
```

## Run

Basic inventory run:

```bash
python cert_monitor.py
```

Windows alternative:

```powershell
py cert_monitor.py
```

## Common Examples

Inventory only:

```bash
python cert_monitor.py
```

Send alerts to a Webex room:

```bash
python cert_monitor.py --room-id your_room_id
```

Send alerts to a webhook:

```bash
python cert_monitor.py --webhook-url https://example.invalid/webhook
```

Send alerts to both a Webex room and a webhook:

```bash
python cert_monitor.py --room-id your_room_id --webhook-url https://example.invalid/webhook
```

Pilot run against a small device set:

```bash
python cert_monitor.py --max-devices 5 --verbose
```

Fail the run when an urgent certificate exists:

```bash
python cert_monitor.py --fail-on-urgent
```

Use this when the script is run by automation. It does not change scanning or alerting behavior. It only makes the process exit with code `3` when one or more `URGENT` certificates are found.

Custom thresholds and output paths:

```bash
python cert_monitor.py \
  --warn-days 30 \
  --high-days 7 \
  --csv-out custom_inventory.csv \
  --state-file custom_state.json
```

## What The Script Does

- Validates the supplied Webex token before scanning devices
- Lists xAPI-capable devices from Webex inventory
- Runs `Security.Certificates.Services.Show` against each device
- Writes the latest inventory to `webex_cert_inventory.csv`
- Stores prior certificate state in `webex_cert_state.json`
- Avoids duplicate alerts unless certificate severity changes

## Command-Line Parameters

| Parameter | Required | Default | Purpose |
| --- | --- | --- | --- |
| `--token` | No if `WEBEX_TOKEN` is set | `WEBEX_TOKEN` | Webex access token |
| `--xapi-command` | No | `Security.Certificates.Services.Show` | xAPI command used to retrieve certificate details |
| `--xapi-filter` | No | unset | Optional xAPI `Filter` argument |
| `--xapi-format` | No | `Text` | xAPI `Format` argument, either `Text` or `PEM` |
| `--warn-days` | No | `30` | `MEDIUM` threshold in days |
| `--high-days` | No | `7` | `HIGH` threshold in days |
| `--max-devices` | No | `0` | Limit the number of devices scanned for testing or pilot runs |
| `--csv-out` | No | `webex_cert_inventory.csv` | Output CSV path |
| `--state-file` | No | `webex_cert_state.json` | Persistent state file used for alert deduplication |
| `--room-id` | No | `ALERT_ROOM_ID` or unset | Target Webex room for alert messages |
| `--webhook-url` | No | `ALERT_WEBHOOK_URL` or unset | Target webhook for alert payloads |
| `--timeout` | No | `30` | HTTP timeout in seconds |
| `--retries` | No | `5` | Retry count for transient API failures |
| `--fail-on-urgent` | No | disabled | Exit with code `3` if any `URGENT` certificate exists |
| `--verbose` | No | disabled | Print per-device progress logs |

## Alerting Configuration

Webex room alerting requires:

- A valid `--room-id` value or `ALERT_ROOM_ID`
- Token scope `spark:messages_write`

Webhook alerting requires:

- A valid `--webhook-url` value or `ALERT_WEBHOOK_URL`

Alerting behavior:

- Alerts are generated only for `MEDIUM`, `HIGH`, and `URGENT` certificates
- Alerts are sent only when a certificate becomes newly alertable or changes severity
- Existing alert state is tracked in `webex_cert_state.json`

## Output Files

- `webex_cert_inventory.csv`: full current inventory
- `webex_cert_state.json`: persisted alert/state tracking

## Exit Codes

- `0`: success
- `2`: configuration or authentication failure
- `3`: run completed and at least one `URGENT` certificate exists when `--fail-on-urgent` is used

## Notes

- The script expects the token value to be provided correctly. If the token is invalid, expired, or missing required scopes, startup validation will fail before the device scan begins.
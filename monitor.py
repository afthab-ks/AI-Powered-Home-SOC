import json
import os
import time
from datetime import datetime
import urllib.error
from pathlib import Path

from analyst import (
    API_KEY,
    MODEL,
    prepare_alert,
    investigate_alert,
    ask_gemini,
)

ALERT_FILE = Path("/var/ossec/logs/alerts/alerts.json")
POLL_INTERVAL = 1
REPORT_DIR = Path.home() / "wazuh-ai-analyst" / "reports"



def save_report(report):
    """Save an incident report as a separate JSON file."""
    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    rule_id = str(
        report["prepared_alert"].get("rule_id", "unknown")
    )
    safe_rule_id = "".join(
        char for char in rule_id
        if char.isalnum() or char in "-_"
    ) or "unknown"

    filename = (
        f"{datetime.now().strftime('%Y%m%dT%H%M%S_%f')}"
        f"_rule-{safe_rule_id}.json"
    )

    report_path = REPORT_DIR / filename
    temporary_path = REPORT_DIR / f".{filename}.tmp"

    temporary_path.write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    temporary_path.replace(report_path)

    return report_path


def process_alert(raw_alert):
    """Investigate, analyse, and save one Wazuh alert."""
    alert = prepare_alert(raw_alert)
    findings = investigate_alert(alert)

    report = {
        "report_created_at": datetime.now().astimezone().isoformat(),
        "raw_wazuh_alert": raw_alert,
        "prepared_alert": alert,
        "initial_investigation": findings,
        "ai_analysis": None,
        "ai_analysis_status": "not_run",
        "errors": [],
    }

    print("\n" + "=" * 65, flush=True)
    print("NEW WAZUH ALERT", flush=True)

    print("\n1. ALERT DETAILS")
    print(json.dumps(alert, indent=2))

    print("\n2. INITIAL INVESTIGATION")
    print(json.dumps(findings, indent=2))

    if not API_KEY:
        report["ai_analysis_status"] = "skipped_no_api_key"
        print("\nGemini skipped: GEMINI_API_KEY is not loaded.")
    else:
        print(f"\n3. AI ANALYSIS ({MODEL})")
        print("Sending alert to Gemini...", flush=True)

        try:
            analysis = ask_gemini(alert, findings)
            report["ai_analysis"] = analysis
            report["ai_analysis_status"] = "success"
            print(json.dumps(analysis, indent=2))

        except urllib.error.HTTPError as error:
            details = error.read().decode("utf-8", errors="replace")
            report["ai_analysis_status"] = "http_error"
            report["errors"].append(
                f"Gemini returned HTTP {error.code}: {details[:1500]}"
            )
            print(f"Gemini API returned HTTP {error.code}.")

        except urllib.error.URLError as error:
            report["ai_analysis_status"] = "connection_error"
            report["errors"].append(
                f"Gemini connection failed: {error.reason}"
            )
            print(f"Could not connect to Gemini: {error.reason}")

        except (KeyError, IndexError, json.JSONDecodeError) as error:
            report["ai_analysis_status"] = "response_error"
            report["errors"].append(
                f"Could not interpret Gemini response: {error}"
            )
            print(f"Could not interpret Gemini's response: {error}")

        except TimeoutError:
            report["ai_analysis_status"] = "timeout"
            report["errors"].append("Gemini request timed out.")
            print("Gemini request timed out. Try again later.")

    print(
        "\nNote: AI analysis is advisory. Verify findings against "
        "the actual logs."
    )

    try:
        report_path = save_report(report)
        print(f"Incident report saved: {report_path}", flush=True)
    except OSError as error:
        print(f"Could not save incident report: {error}", flush=True)


def monitor_alerts():
    """Watch for new JSON-lines records in the Wazuh alert log."""
    try:
        log = ALERT_FILE.open("r", encoding="utf-8")
    except OSError as error:
        print(f"Could not open Wazuh alert log: {error}")
        return

    with log:
        # Start at the end so historical alerts are not reprocessed.
        log.seek(0, os.SEEK_END)
        current_inode = os.fstat(log.fileno()).st_ino

        print("=== Wazuh AI Analyst: Monitor Mode ===")
        print(f"Watching: {ALERT_FILE}")
        print("Waiting for new alerts...")
        print("Press Ctrl+C to stop.\n", flush=True)

        try:
            while True:
                try:
                    path_stat = ALERT_FILE.stat()
                except OSError:
                    time.sleep(POLL_INTERVAL)
                    continue

                # Detect replacement or rotation of the log file.
                if path_stat.st_ino != current_inode:
                    print("Wazuh log changed; reopening it.")
                    log.close()
                    log = ALERT_FILE.open("r", encoding="utf-8")
                    current_inode = os.fstat(log.fileno()).st_ino

                # Handle a log that has been truncated.
                elif path_stat.st_size < log.tell():
                    print("Wazuh log was truncated; restarting at its beginning.")
                    log.seek(0)

                # Process all complete records currently available.
                while True:
                    line_start = log.tell()
                    line = log.readline()

                    if not line:
                        break

                    # Wait until an incomplete final line is finished.
                    if not line.endswith("\n"):
                        log.seek(line_start)
                        break

                    if not line.strip():
                        continue

                    try:
                        alert = json.loads(line)
                    except json.JSONDecodeError:
                        print("Skipping a malformed alert record.")
                        continue

                    if isinstance(alert, dict):
                        process_alert(alert)

                time.sleep(POLL_INTERVAL)

        except KeyboardInterrupt:
            print("\nMonitoring stopped by user.")


if __name__ == "__main__":
    monitor_alerts()

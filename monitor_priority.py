import hashlib
import json
import sqlite3
import time
import urllib.error
from datetime import datetime
from pathlib import Path

from analyst import (
    API_KEY,
    MODEL,
    prepare_alert,
    investigate_alert,
    ask_gemini,
)

ALERT_FILE = Path("/var/ossec/logs/alerts/alerts.json")
PROJECT_DIR = Path.home() / "wazuh-ai-analyst"
REPORT_DIR = PROJECT_DIR / "reports"
STATE_DB = PROJECT_DIR / "monitor_state.sqlite3"
POLL_INTERVAL = 1
RETRY_SAVE_DELAY = 5


def alert_id_for(alert):
    """Return a stable ID, with a hash fallback for unusual records."""
    if alert.get("id") is not None:
        return str(alert["id"])

    data = json.dumps(alert, sort_keys=True, ensure_ascii=False)
    return "sha256:" + hashlib.sha256(data.encode("utf-8")).hexdigest()


def alert_priority(alert):
    """Prioritize urgent events without dropping lower-priority alerts."""
    rule = alert.get("rule", {})
    rule_id = str(rule.get("id", ""))

    try:
        level = int(rule.get("level", 0))
    except (TypeError, ValueError):
        level = 0

    # Very high-severity alerts come first.
    if level >= 12:
        return 1_000_000 + level

    # Handle Windows file creation/modification promptly.
    if rule_id in {"550", "554"}:
        return 900_000 + level

    if level >= 8:
        return 800_000 + level

    if level >= 5:
        return 700_000 + level

    return 100_000 + level


def save_report(report):
    """Save an incident report using the existing report structure."""
    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    rule_id = str(report["prepared_alert"].get("rule_id", "unknown"))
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
    """Analyse one alert and save a report even if Gemini fails."""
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
    print(
        f"Agent: {alert.get('agent', 'unknown')} | "
        f"Rule: {alert.get('rule_id', 'unknown')} | "
        f"Priority: {alert_priority(raw_alert)}",
        flush=True,
    )

    if not API_KEY:
        report["ai_analysis_status"] = "skipped_no_api_key"
        print("Gemini skipped: API key is not loaded.", flush=True)
    else:
        print(f"AI ANALYSIS ({MODEL})", flush=True)
        print("Sending alert to Gemini...", flush=True)

        try:
            analysis = ask_gemini(alert, findings)
            report["ai_analysis"] = analysis
            report["ai_analysis_status"] = "success"

        except urllib.error.HTTPError as error:
            details = error.read().decode("utf-8", errors="replace")
            report["ai_analysis_status"] = "http_error"
            report["errors"].append(
                f"Gemini returned HTTP {error.code}: {details[:1500]}"
            )
            print(f"Gemini API returned HTTP {error.code}.", flush=True)

        except urllib.error.URLError as error:
            report["ai_analysis_status"] = "connection_error"
            report["errors"].append(
                f"Gemini connection failed: {error.reason}"
            )
            print(f"Gemini connection failed: {error.reason}", flush=True)

        except (KeyError, IndexError, json.JSONDecodeError) as error:
            report["ai_analysis_status"] = "response_error"
            report["errors"].append(
                f"Could not interpret Gemini response: {error}"
            )
            print(f"Gemini response error: {error}", flush=True)

        except (TimeoutError, OSError) as error:
            report["ai_analysis_status"] = "timeout"
            report["errors"].append(f"Gemini request failed: {error}")
            print(f"Gemini request failed: {error}", flush=True)

    try:
        report_path = save_report(report)
        print(f"Incident report saved: {report_path}", flush=True)
        return report_path
    except OSError as error:
        print(f"Could not save incident report: {error}", flush=True)
        return None


def connect_database():
    """Create the persistent queue and its indexes."""
    PROJECT_DIR.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(STATE_DB, timeout=30)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA journal_mode=WAL")

    connection.executescript("""
        CREATE TABLE IF NOT EXISTS metadata (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS processed_ids (
            alert_id TEXT PRIMARY KEY,
            report_path TEXT NOT NULL,
            processed_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS pending_alerts (
            alert_id TEXT PRIMARY KEY,
            alert_json TEXT NOT NULL,
            alert_timestamp TEXT NOT NULL,
            agent TEXT NOT NULL,
            rule_id TEXT NOT NULL,
            rule_level INTEGER NOT NULL,
            priority INTEGER NOT NULL,
            queued_at TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS pending_priority
        ON pending_alerts(priority DESC, alert_timestamp ASC);
    """)
    connection.commit()
    return connection


def seed_processed_reports(connection):
    """Record reports already saved, so they won't be queued again."""
    count = 0

    for path in REPORT_DIR.glob("*.json"):
        try:
            report = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue

        raw_alert = report.get("raw_wazuh_alert", {})
        alert_id = raw_alert.get("id")
        if alert_id is None:
            continue

        connection.execute(
            """INSERT OR IGNORE INTO processed_ids
               (alert_id, report_path, processed_at)
               VALUES (?, ?, ?)""",
            (
                str(alert_id),
                str(path),
                str(report.get("report_created_at", "")),
            ),
        )
        count += 1

    connection.execute("""
        DELETE FROM pending_alerts
        WHERE alert_id IN (SELECT alert_id FROM processed_ids)
    """)
    connection.commit()
    return count


def find_bootstrap_cursor():
    """
    Resume after the newest saved report's alert.
    This preserves alerts that arrived after that report.
    """
    if not ALERT_FILE.exists():
        raise FileNotFoundError(f"Wazuh alert log not found: {ALERT_FILE}")

    reports = sorted(
        REPORT_DIR.glob("*.json"),
        key=lambda path: path.stat().st_mtime,
        reverse=True,
    )

    if not reports:
        # Preserve the original behaviour if no reports exist.
        stat = ALERT_FILE.stat()
        return stat.st_ino, stat.st_size

    report_ids = set()

    for path in reports:
        try:
            report = json.loads(path.read_text(encoding="utf-8"))
            alert_id = report.get("raw_wazuh_alert", {}).get("id")
            if alert_id is not None:
                report_ids.add(str(alert_id))
        except (OSError, json.JSONDecodeError):
            continue

    if not report_ids:
        raise RuntimeError(
            "Existing reports have no usable alert IDs; "
            "refusing to guess a starting position."
        )

    last_matching_offset = None

    with ALERT_FILE.open("rb") as log:
        stat = ALERT_FILE.stat()

        while True:
            line = log.readline()
            if not line:
                break

            if not line.endswith(b"\n"):
                break

            try:
                alert = json.loads(line.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                continue

            if (
                isinstance(alert, dict)
                and alert.get("id") is not None
                and str(alert["id"]) in report_ids
            ):
                last_matching_offset = log.tell()

    if last_matching_offset is None:
        raise RuntimeError(
            "Could not find a saved report's alert in the current Wazuh "
            "log. Refusing to skip an unknown backlog."
        )

    return stat.st_ino, last_matching_offset


def get_metadata(connection, key):
    row = connection.execute(
        "SELECT value FROM metadata WHERE key = ?", (key,)
    ).fetchone()
    return row["value"] if row else None


def set_metadata(connection, key, value):
    connection.execute(
        """INSERT INTO metadata(key, value) VALUES (?, ?)
           ON CONFLICT(key) DO UPDATE SET value = excluded.value""",
        (key, str(value)),
    )


def initialize_database(connection):
    """Initialize the cursor once, resuming from the last saved report."""
    seed_processed_reports(connection)

    if get_metadata(connection, "initialized") == "yes":
        return

    inode, offset = find_bootstrap_cursor()

    with connection:
        set_metadata(connection, "inode", inode)
        set_metadata(connection, "offset", offset)
        set_metadata(connection, "initialized", "yes")

    print(
        f"Persistent queue initialized at alert-log offset {offset}.",
        flush=True,
    )


def ingest_new_alerts(connection):
    """Durably queue complete new alert records before processing them."""
    try:
        stat = ALERT_FILE.stat()
    except OSError as error:
        print(f"Cannot stat Wazuh alert log: {error}", flush=True)
        return

    current_inode = str(stat.st_ino)
    stored_inode = get_metadata(connection, "inode")
    try:
        offset = int(get_metadata(connection, "offset") or 0)
    except ValueError:
        offset = 0

    if stored_inode != current_inode:
        print("Wazuh alert log changed; reading the new file.", flush=True)
        offset = 0
    elif stat.st_size < offset:
        print("Wazuh alert log was truncated; restarting its read position.", flush=True)
        offset = 0

    new_count = 0
    new_offset = offset

    with ALERT_FILE.open("rb") as log:
        log.seek(offset)

        while True:
            line_start = log.tell()
            line = log.readline()

            if not line:
                break

            if not line.endswith(b"\n"):
                # Wait for a complete JSON record.
                log.seek(line_start)
                break

            new_offset = log.tell()

            try:
                alert = json.loads(line.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                print("Skipping malformed Wazuh alert record.", flush=True)
                continue

            if not isinstance(alert, dict):
                continue

            alert_id = alert_id_for(alert)

            if connection.execute(
                "SELECT 1 FROM processed_ids WHERE alert_id = ?",
                (alert_id,),
            ).fetchone():
                continue

            rule = alert.get("rule", {})
            agent = alert.get("agent", {})

            try:
                level = int(rule.get("level", 0))
            except (TypeError, ValueError):
                level = 0

            connection.execute(
                """INSERT OR IGNORE INTO pending_alerts
                   (alert_id, alert_json, alert_timestamp, agent,
                    rule_id, rule_level, priority, queued_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    alert_id,
                    json.dumps(alert, ensure_ascii=False),
                    str(alert.get("timestamp", "")),
                    str(agent.get("name", "unknown")),
                    str(rule.get("id", "unknown")),
                    level,
                    alert_priority(alert),
                    datetime.now().astimezone().isoformat(),
                ),
            )
            if connection.execute("SELECT changes()").fetchone()[0]:
                new_count += 1

    with connection:
        set_metadata(connection, "inode", current_inode)
        set_metadata(connection, "offset", new_offset)

    if new_count:
        pending_count = connection.execute(
            "SELECT COUNT(*) FROM pending_alerts"
        ).fetchone()[0]
        print(
            f"Queued {new_count} new alert(s). "
            f"Pending queue: {pending_count}.",
            flush=True,
        )


def next_pending_alert(connection):
    return connection.execute("""
        SELECT * FROM pending_alerts
        ORDER BY priority DESC, alert_timestamp ASC, rowid ASC
        LIMIT 1
    """).fetchone()


def mark_processed(connection, alert_id, report_path):
    with connection:
        connection.execute(
            """INSERT OR REPLACE INTO processed_ids
               (alert_id, report_path, processed_at)
               VALUES (?, ?, ?)""",
            (
                alert_id,
                str(report_path),
                datetime.now().astimezone().isoformat(),
            ),
        )
        connection.execute(
            "DELETE FROM pending_alerts WHERE alert_id = ?",
            (alert_id,),
        )


def monitor_alerts():
    """Ingest alerts persistently and process the most important first."""
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    connection = connect_database()

    try:
        initialize_database(connection)
    except Exception:
        connection.close()
        raise

    print("=== Wazuh AI Analyst: Persistent Priority Queue ===", flush=True)
    print(f"Watching: {ALERT_FILE}", flush=True)
    print(f"Queue database: {STATE_DB}", flush=True)
    print("All queued alerts are retained until their report is saved.", flush=True)

    try:
        while True:
            try:
                ingest_new_alerts(connection)
            except (OSError, sqlite3.Error) as error:
                print(f"Queue ingestion error: {error}", flush=True)
                time.sleep(RETRY_SAVE_DELAY)
                continue

            item = next_pending_alert(connection)

            if item is None:
                time.sleep(POLL_INTERVAL)
                continue

            alert_id = item["alert_id"]
            try:
                raw_alert = json.loads(item["alert_json"])
                report_path = process_alert(raw_alert)
            except Exception as error:
                print(
                    f"Unexpected processing error for alert {alert_id}: {error}. "
                    f"It remains queued.",
                    flush=True,
                )
                time.sleep(RETRY_SAVE_DELAY)
                continue

            if report_path is None:
                print(
                    f"Alert {alert_id} remains queued because its report "
                    "could not be saved.",
                    flush=True,
                )
                time.sleep(RETRY_SAVE_DELAY)
                continue

            mark_processed(connection, alert_id, report_path)
            remaining = connection.execute(
                "SELECT COUNT(*) FROM pending_alerts"
            ).fetchone()[0]
            print(
                f"Alert {alert_id} recorded. Pending queue: {remaining}.",
                flush=True,
            )

    finally:
        connection.close()


if __name__ == "__main__":
    monitor_alerts()

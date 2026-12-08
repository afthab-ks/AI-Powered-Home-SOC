import json
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

REPORT_DIR = Path.home() / "wazuh-ai-analyst" / "reports"
HOST = "127.0.0.1"
PORT = 8088
MAX_REPORTS = 600


def load_reports():
    reports = []

    files = sorted(
        REPORT_DIR.glob("*.json"),
        key=lambda path: path.stat().st_mtime,
        reverse=True,
    )

    for path in files[:MAX_REPORTS]:
        try:
            with path.open("r", encoding="utf-8") as file:
                report = json.load(file)
        except (OSError, json.JSONDecodeError):
            continue

        alert = report.get("prepared_alert") or {}
        analysis = report.get("ai_analysis") or {}

        if not isinstance(alert, dict):
            alert = {}
        if not isinstance(analysis, dict):
            analysis = {}

        actions = analysis.get("recommended_actions") or []
        if isinstance(actions, list):
            actions = " | ".join(str(action) for action in actions)
        else:
            actions = str(actions)

        reports.append({
            "timestamp": alert.get("timestamp", ""),
            "report_created_at": report.get("report_created_at", ""),
            "agent": alert.get("agent", ""),
            "rule_id": alert.get("rule_id", ""),
            "rule_level": alert.get("rule_level", ""),
            "description": alert.get("description", ""),
            "source_user": alert.get("source_user", ""),
            "destination_user": alert.get("destination_user", ""),
            "command": alert.get("command", ""),
            "ai_analysis_status": report.get("ai_analysis_status", "unknown"),
            "risk": analysis.get("risk", ""),
            "summary": analysis.get("summary", ""),
            "recommended_actions": actions,
            "report_file": path.name,
        })

    return reports


class ReportHandler(BaseHTTPRequestHandler):
    def send_json(self, status, data):
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")

        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/health":
            self.send_json(200, {"status": "ok"})
        elif self.path == "/api/reports":
            self.send_json(200, load_reports())
        else:
            self.send_json(404, {"error": "Not found"})

    def log_message(self, format_string, *args):
        print("%s - %s" % (self.address_string(), format_string % args))


if __name__ == "__main__":
    if not REPORT_DIR.is_dir():
        raise SystemExit(f"Report directory does not exist: {REPORT_DIR}")

    print(f"Reading reports from: {REPORT_DIR}")
    print(f"Listening on http://{HOST}:{PORT}")
    print("Endpoints: /health and /api/reports")
    ThreadingHTTPServer((HOST, PORT), ReportHandler).serve_forever()

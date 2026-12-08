import json
import os
import time
import random
import io
import re
import urllib.request
import urllib.error
from pathlib import Path
from sanitizer import sanitize_for_gemini
MODEL = "gemini-flash-lite-latest"
API_KEY = os.environ.get("GEMINI_API_KEY")


def load_alert(filename):
    """Load a Wazuh alert from a JSON file."""
    with open(filename, "r", encoding="utf-8") as file:
        return json.load(file)



def load_latest_wazuh_alert(filename):
    """Read the latest valid alert from Wazuh's JSON-lines log."""
    latest = None

    with open(filename, "r", encoding="utf-8") as file:
        for line in file:
            if not line.strip():
                continue

            try:
                candidate = json.loads(line)
            except json.JSONDecodeError:
                continue

            if isinstance(candidate, dict):
                latest = candidate

    if latest is None:
        raise ValueError("No valid Wazuh alert records were found.")

    return latest


def prepare_alert(alert):
    """Extract useful, evidence-based information from a Wazuh alert."""
    agent = alert.get("agent") or {}
    rule = alert.get("rule") or {}
    decoder = alert.get("decoder") or {}
    syscheck = alert.get("syscheck") or {}
    data = alert.get("data") or {}

    if not isinstance(data, dict):
        data = {}

    return {
        "timestamp": alert.get("timestamp", "Unknown"),
        "agent": agent.get("name", "Unknown"),
        "rule_id": rule.get("id", "Unknown"),
        "rule_level": rule.get("level", "Unknown"),
        "description": rule.get("description", "Unknown"),
        "groups": rule.get("groups", []),
        "decoder": decoder.get("name", "Unknown"),

        # Authentication and sudo information
        "source_user": data.get("srcuser", "Unknown"),
        "destination_user": data.get("dstuser", "Unknown"),
        "uid": data.get("uid", "Unknown"),
        "command": data.get("command", "Unknown"),
        "terminal": data.get("tty", "Unknown"),
        "working_directory": data.get("pwd", "Unknown"),
        "source_ip": (
            data.get("srcip")
            or data.get("src_ip")
            or "Unknown"
        ),

        # File-integrity monitoring information
        "event": (
            syscheck.get("event")
            or data.get("event")
            or "Unknown"
        ),
        "file_path": (
            syscheck.get("path")
            or data.get("path")
            or data.get("file")
            or "Unknown"
        ),
    }


def investigate_alert(alert):
    """Generate preliminary findings from the available evidence."""
    evidence = []
    missing_information = []

    def available(value):
        return value not in (None, "", "Unknown")

    # General alert evidence
    for field, label in [
        ("agent", "Reporting endpoint"),
        ("description", "Alert description"),
        ("rule_id", "Wazuh rule ID"),
        ("rule_level", "Wazuh rule level"),
        ("decoder", "Event decoder"),
    ]:
        value = alert.get(field)
        if available(value):
            evidence.append(f"{label}: {value}")

    # Authentication and command evidence
    for field, label in [
        ("source_user", "Initiating user"),
        ("destination_user", "Target account"),
        ("uid", "User ID"),
        ("command", "Command"),
        ("terminal", "Terminal"),
        ("working_directory", "Working directory"),
        ("source_ip", "Source IP"),
    ]:
        value = alert.get(field)
        if available(value):
            evidence.append(f"{label}: {value}")

    # File-integrity evidence
    groups = alert.get("groups") or []
    if not isinstance(groups, list):
        groups = []

    is_file_alert = (
        "syscheck" in groups
        or available(alert.get("event"))
        or available(alert.get("file_path"))
    )

    if is_file_alert:
        if available(alert.get("event")):
            evidence.append(f"File event: {alert['event']}")
        else:
            missing_information.append("The exact file event is unknown.")

        if available(alert.get("file_path")):
            evidence.append(f"Affected file: {alert['file_path']}")
        else:
            missing_information.append("The affected file path is unknown.")

    # Make missing-information questions relevant to the alert type.
    decoder = str(alert.get("decoder", "")).lower()
    description = str(alert.get("description", "")).lower()
    is_sudo_alert = (
        "sudo" in groups
        or decoder == "sudo"
        or "sudo" in description
    )

    if is_sudo_alert:
        if not available(alert.get("source_user")):
            missing_information.append(
                "The initiating user was not included in the alert."
            )
        if not available(alert.get("command")):
            missing_information.append(
                "The executed command was not included in the alert."
            )
        if not available(alert.get("terminal")):
            missing_information.append(
                "The terminal or session information is unavailable."
            )
        if not available(alert.get("working_directory")):
            missing_information.append(
                "The working directory is unavailable."
            )

    if not available(alert.get("source_ip")):
        missing_information.append(
            "A source IP was not included in the available alert fields."
        )

    missing_information.append(
        "Check related events around the alert timestamp for additional context."
    )

    return {
        "evidence": evidence,
        "missing_information": missing_information,
    }


def ask_gemini(alert, initial_findings):
    """Send the alert and initial findings to Gemini."""
    # Create sanitised copies for external AI analysis.
    safe_alert, safe_findings = sanitize_for_gemini(
        alert, initial_findings
    )
    prompt = f"""
You are a cautious cybersecurity SOC analyst.

Analyse the following Wazuh alert and preliminary findings.

ALERT:
{json.dumps(safe_alert, indent=2)}

PRELIMINARY FINDINGS:
{json.dumps(safe_findings, indent=2)}

Return a JSON object containing:
- summary: a simple explanation of the event
- risk: Low, Medium, High, or Unknown
- evidence: a list of facts supported by the supplied information
- missing_information: a list of information needed to investigate further
- recommended_actions: a list of safe investigation steps

Rules:
- A file modification alone does not prove malicious activity.
- Do not invent a user, process, attacker, or file contents.
- Wazuh rule level alone does not determine the actual security risk.
- Distinguish observed facts from assumptions.
- If evidence is insufficient, explain the uncertainty.
- Recommend investigation, not automatic blocking or deletion.
"""

    payload = {
        "contents": [{
            "parts": [{
                "text": prompt
            }]
        }],
        "generationConfig": {
            "responseMimeType": "application/json"
        }
    }

    url = (
        "https://generativelanguage.googleapis.com/v1beta/"
        f"models/{MODEL}:generateContent"
    )

    request = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "x-goog-api-key": API_KEY
        },
        method="POST"
    )

    # Pace requests to reduce free-tier rate-limit failures.
    request_interval = 5.0
    max_attempts = 4
    retryable_http_codes = {408, 429, 500, 502, 503, 504}

    for attempt in range(1, max_attempts + 1):
        # This monitor processes alerts sequentially.
        time.sleep(request_interval)

        try:
            with urllib.request.urlopen(request, timeout=60) as response:
                result = json.loads(response.read().decode("utf-8"))
            break

        except urllib.error.HTTPError as error:
            if error.code not in retryable_http_codes or attempt == max_attempts:
                raise

            if error.code == 429:
                # Prefer the server's retry delay or Gemini's response-body hint.
                header_delay = 0.0
                try:
                    header_delay = max(
                        0.0, float(error.headers.get("Retry-After", "0"))
                    )
                except (TypeError, ValueError, AttributeError):
                    pass

                body_delay = 0.0
                try:
                    error_body = error.read()
                    error.fp = io.BytesIO(error_body)
                    match = re.search(
                        r"Please retry in\s+(\d+(?:\.\d+)?)s",
                        error_body.decode("utf-8", errors="replace"),
                        re.IGNORECASE,
                    )
                    if match:
                        body_delay = float(match.group(1))
                except (OSError, AttributeError, ValueError):
                    pass

                advised_delay = max(header_delay, body_delay)
                if advised_delay > 0:
                    delay = advised_delay + 1.0 + random.uniform(0, 0.5)
                else:
                    # Conservative fallback if the response has no usable hint.
                    delay = 20.0 + random.uniform(0, 0.5)
            else:
                delay = min(2 ** (attempt - 1), 8) + random.uniform(0, 0.5)

            print(
                f"Gemini returned HTTP {error.code}; retrying "
                f"({attempt + 1}/{max_attempts}) in {delay:.1f}s.",
                flush=True,
            )
            time.sleep(delay)

        except (urllib.error.URLError, TimeoutError) as error:
            if attempt == max_attempts:
                raise

            delay = min(2 ** (attempt - 1), 8) + random.uniform(0, 0.5)
            print(
                f"Temporary Gemini connection failure ({error}); retrying "
                f"({attempt + 1}/{max_attempts}) in {delay:.1f}s.",
                flush=True,
            )
            time.sleep(delay)

    text = result["candidates"][0]["content"]["parts"][0]["text"]

    # Make sure Gemini returned valid JSON.
    return json.loads(text)


def main():
    alert_file = Path("/var/ossec/logs/alerts/alerts.json")

    try:
        raw_alert = load_latest_wazuh_alert(alert_file)
    except (OSError, ValueError) as error:
        print(f"Could not load Wazuh alert: {error}")
        return

    alert = prepare_alert(raw_alert)
    initial_findings = investigate_alert(alert)

    print("\n=== Wazuh AI Analyst ===")
    print("\n1. ALERT DETAILS")
    print(json.dumps(alert, indent=2))

    print("\n2. INITIAL INVESTIGATION")
    print(json.dumps(initial_findings, indent=2))

    if not API_KEY:
        print("\nGemini analysis skipped: API key is not loaded.")
        return

    print(f"\n3. AI ANALYSIS ({MODEL})")
    print("Sending alert to Gemini...")

    try:
        analysis = ask_gemini(alert, initial_findings)
        print(json.dumps(analysis, indent=2))

    except urllib.error.HTTPError as error:
        print(f"Gemini API returned HTTP {error.code}.")
        print(error.read().decode("utf-8"))

    except urllib.error.URLError as error:
        print(f"Could not connect to Gemini: {error.reason}")

    except (KeyError, IndexError, json.JSONDecodeError) as error:
        print(f"Could not interpret Gemini's response: {error}")

    except TimeoutError:
        print("Gemini request timed out. Try again later.")

    print("\nNote: AI analysis is advisory. Verify findings against real logs.")


if __name__ == "__main__":
    main()

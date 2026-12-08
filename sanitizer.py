import ipaddress
import re

SENSITIVE_FIELDS = {
    "agent": "[HOST]",
    "hostname": "[HOST]",
    "host": "[HOST]",
    "computer": "[HOST]",

    "source_user": "[USER]",
    "destination_user": "[USER]",
    "srcuser": "[USER]",
    "dstuser": "[USER]",
    "username": "[USER]",
    "user": "[USER]",

    "uid": "[USER_ID]",
    "user_id": "[USER_ID]",

    "source_ip": "[IP]",
    "destination_ip": "[IP]",
    "srcip": "[IP]",
    "dstip": "[IP]",
    "src_ip": "[IP]",
    "dst_ip": "[IP]",
    "ip": "[IP]",

    "working_directory": "[PATH]",
    "file_path": "[PATH]",
    "path": "[PATH]",
    "pwd": "[PATH]",
}

IPV4_PATTERN = re.compile(
    r"(?<![\d.])(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
    r"(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}"
    r"(?!\d|\.\d)"
)

IPV6_PATTERN = re.compile(
    r"(?<![0-9A-Fa-f:])"
    r"(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}"
    r"(?![0-9A-Fa-f:])"
)

UNIX_PATH_PATTERN = re.compile(
    r"(?<![A-Za-z0-9:/])"
    r"(?:~|/)(?:[A-Za-z0-9._-]+/)*[A-Za-z0-9._-]+/?"
)

WINDOWS_PATH_PATTERN = re.compile(
    r"\b[A-Za-z]:\\(?:[^\s\\\"'<>|]+\\)*[^\s\"'<>|]+"
)


def _collect_sensitive_values(data, collected):
    """Collect known private values so they can also be removed from text."""
    if isinstance(data, dict):
        for key, value in data.items():
            token = SENSITIVE_FIELDS.get(str(key).lower())

            if token and isinstance(value, (str, int, float)):
                text = str(value).strip()

                if text and text.lower() not in {
                    "unknown", "none", "null"
                }:
                    collected.append((text, token))

            _collect_sensitive_values(value, collected)

    elif isinstance(data, list):
        for item in data:
            _collect_sensitive_values(item, collected)


def _redact_ipv6(match):
    candidate = match.group(0)

    try:
        ipaddress.ip_address(candidate)
        return "[IP]"
    except ValueError:
        return candidate


def _sanitize_text(text, known_values):
    """Remove paths first, then IP addresses and known identifiers."""

    # Replace complete paths before masking usernames.
    text = WINDOWS_PATH_PATTERN.sub("[PATH]", text)
    text = UNIX_PATH_PATTERN.sub("[PATH]", text)

    # Replace IP addresses.
    text = IPV4_PATTERN.sub("[IP]", text)
    text = IPV6_PATTERN.sub(_redact_ipv6, text)

    # Replace other known sensitive values.
    for value, token in sorted(
        known_values, key=lambda item: len(item[0]), reverse=True
    ):
        if len(value) < 3:
            continue

        pattern = (
            re.escape(value)
            if value.startswith("/") or "\\" in value
            else (
                rf"(?<![A-Za-z0-9_.-]){re.escape(value)}"
                rf"(?![A-Za-z0-9_.-])"
            )
        )

        text = re.sub(pattern, token, text, flags=re.IGNORECASE)

    return text

def _sanitize_value(data, known_values):
    """Create a sanitised copy without modifying the original data."""

    if isinstance(data, dict):
        result = {}

        for key, value in data.items():
            token = SENSITIVE_FIELDS.get(str(key).lower())

            if token and value not in (None, "", "Unknown"):
                result[key] = token
            else:
                result[key] = _sanitize_value(value, known_values)

        return result

    if isinstance(data, list):
        return [
            _sanitize_value(item, known_values)
            for item in data
        ]

    if isinstance(data, str):
        return _sanitize_text(data, known_values)

    return data


def sanitize_for_gemini(alert, initial_findings):
    """Return sanitised copies of the alert and investigation findings."""

    known_values = []

    _collect_sensitive_values(alert, known_values)
    _collect_sensitive_values(initial_findings, known_values)

    safe_alert = _sanitize_value(alert, known_values)
    safe_findings = _sanitize_value(initial_findings, known_values)

    return safe_alert, safe_findings

import json
import os
import urllib.request
import urllib.error
from pathlib import Path

MODEL = "gemini-flash-lite-latest"
API_KEY = os.environ.get("GEMINI_API_KEY")

if not API_KEY:
    print("Error: Gemini API key is not loaded.")
    print("Load /etc/wazuh-gemini.env and try again.")
    raise SystemExit(1)

# Load our fictional Wazuh test alert.
alert_file = Path(__file__).parent / "sample_alert.json"

try:
    with open(alert_file, "r", encoding="utf-8") as file:
        alert = json.load(file)
except (OSError, json.JSONDecodeError) as error:
    print(f"Could not read the sample alert: {error}")
    raise SystemExit(1)

# Ask Gemini to analyse the evidence conservatively.
prompt = f"""
You are a cautious cybersecurity SOC analyst.

Analyse this Wazuh alert:

{json.dumps(alert, indent=2)}

Return one valid JSON object with these fields:
- summary: a simple explanation of the event
- risk: Low, Medium, High, or Unknown
- evidence: a list of facts supported by the alert
- missing_information: a list of facts needed for better investigation
- recommended_actions: a list of safe next steps

Important rules:
- A file modification alone does not prove malicious activity.
- Do not invent a username, process, file contents, or attacker.
- Treat the Wazuh rule level as alert metadata, not proof of risk.
- Explain uncertainty when there is not enough evidence.
- Do not recommend automatic blocking or destructive actions.
"""

payload = {
    "contents": [
        {
            "parts": [
                {"text": prompt}
            ]
        }
    ],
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

print("Sending the sample Wazuh alert to Gemini...")

try:
    with urllib.request.urlopen(request, timeout=60) as response:
        result = json.loads(response.read().decode("utf-8"))

    text = result["candidates"][0]["content"]["parts"][0]["text"]

    # Validate and neatly display Gemini's JSON analysis.
    analysis = json.loads(text)

    print("\n=== Gemini AI Analyst ===")
    print(json.dumps(analysis, indent=2))

except urllib.error.HTTPError as error:
    print(f"Gemini API returned HTTP {error.code}.")
    print(error.read().decode("utf-8"))

except urllib.error.URLError as error:
    print(f"Could not reach Gemini: {error.reason}")

except (KeyError, IndexError, json.JSONDecodeError) as error:
    print(f"Could not interpret the Gemini response: {error}")

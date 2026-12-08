# AI-Powered Home SOC

An AI-assisted Security Operations Center (SOC) project built for a home lab using **Wazuh, Python, SQLite, and Google Gemini**.

The project automates parts of the security alert-triage process by collecting Wazuh alerts, prioritising them, preparing investigation context, and using Gemini to generate analysis and incident reports.

> **Important:** Wazuh generates the security alerts. Gemini assists with analysing them; it does not replace the detection engine or a human security analyst.

## Project Overview

Security monitoring systems can generate many alerts. Understanding and investigating each alert takes time.

This project explores how Python automation and generative AI can assist with initial alert triage.

### Main Features

- Monitors Wazuh security alert logs.
- Extracts relevant information from alerts.
- Sanitises common sensitive identifiers before sending alert context to Gemini.
- Prioritises alerts using configured severity logic.
- Maintains a persistent processing queue using SQLite.
- Uses Google Gemini for AI-assisted alert analysis.
- Generates structured JSON incident reports.
- Provides a local HTTP API to retrieve reports.

## Architecture

```mermaid
flowchart TD
    A["Wazuh Manager"] --> B["Wazuh Alert Log"]
    B --> C["Python Monitoring"]
    C --> D[("SQLite Queue")]
    D --> E["Alert Prioritisation"]
    E --> F["Initial Investigation"]
    F --> G["Google Gemini API"]
    G --> H["JSON Incident Reports"]
    H --> I["Local Report API"]
    I --> J["Health Endpoint"]
    I --> K["Reports Endpoint"]
```

## Alert Processing Workflow

1. **Detection:** Wazuh generates security alerts.
2. **Collection:** Python monitoring scripts read new alerts.
3. **Prioritisation:** The priority monitor processes alerts according to configured severity logic.
4. **Investigation:** The analyst module extracts relevant alert details and prepares investigation context.
5. **AI Analysis:** The prepared context is sent to Google Gemini.
6. **Reporting:** The system saves structured JSON incident reports.
7. **Access:** The local HTTP API provides access to the generated reports.

## Technologies Used

| Technology | Purpose |
|---|---|
| Wazuh | Security monitoring and alert generation |
| Python | Alert processing and automation |
| SQLite | Persistent queue and processing state |
| Google Gemini API | AI-assisted alert analysis |
| JSON | Incident report storage |
| HTTP Server | Local report API |

## Project Structure

| File | Description |
|---|---|
| `analyst.py` | Alert preparation, initial investigation, and Gemini analysis |
| `sanitizer.py` | Masks common sensitive information before external AI analysis |
| `tests/test_sanitizer.py` | Automated unit tests for sanitisation behaviour |
| `monitor.py` | Basic Wazuh alert monitoring |
| `monitor_priority.py` | Priority-based monitoring with a persistent SQLite queue |
| `report_api.py` | Local API for retrieving incident reports |
| `gemini_test.py` | Gemini API test script |
| `.env.example` | Example API-key configuration |
| `requirements.txt` | Python dependency information |
| `.gitignore` | Excludes local and sensitive files from Git |

## Requirements

- Linux environment with access to Wazuh alert logs.
- Python 3.
- Google Gemini API key.
- Network connectivity for Gemini API requests.

The current Python scripts use standard-library modules and do not require additional packages according to the current dependency review.

## Configuration

### 1. Set your Gemini API key

Set the API key as an environment variable:

```bash
read -rsp "Enter Gemini API key: " GEMINI_API_KEY
echo
export GEMINI_API_KEY
```

The key is entered without being displayed in the terminal.

### 2. Review environment-specific paths

The scripts currently contain paths configured for the original home-lab environment.

In particular, the report API uses:

`~/wazuh-ai-analyst/reports/`

Review the paths in the scripts and adjust them to match your environment before running the project.

### 3. Start priority-based monitoring

```bash
python3 monitor_priority.py
```

The basic monitoring implementation can alternatively be run using:

```bash
python3 monitor.py
```

**Run only one monitoring script at a time**, since both monitor the Wazuh alert log.

### 4. Start the report API

Open a separate terminal:

```bash
python3 report_api.py
```

The API listens locally on port `8088` by default.

Available endpoints:

| Endpoint | Purpose |
|---|---|
| `/health` | Check API health |
| `/api/reports` | Retrieve saved incident reports |

Test the health endpoint:

```bash
curl http://127.0.0.1:8088/health
```

Retrieve reports:

```bash
curl http://127.0.0.1:8088/api/reports
```

## Security and Privacy

- Never upload real API keys, credentials, databases, or private alert logs.
- `sanitizer.py` applies basic field-based and pattern-based masking to common identifiers before Gemini analysis.
- Sanitisation does not guarantee complete anonymity. Passwords, API tokens, email addresses, and other unrecognised secrets may remain in free-form text.
- Wazuh alerts may contain usernames, IP

## Automated Tests

The project includes automated unit tests for the sanitisation layer.

Tests cover sensitive field masking, IP addresses with punctuation, identifiers in investigation findings, file paths, preservation of original input data, and retention of security context.

Run the tests from the project root:

```bash
python3 -m unittest discover -s tests -v
```

These tests use synthetic data and do not call the Gemini API.

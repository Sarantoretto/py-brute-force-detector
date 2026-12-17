# py-brute-force-detector

A lightweight Python security utility and interactive web dashboard that parses SSH authentication logs, detects brute-force login bursts using a sliding time window, flags high-risk source IPs, and exports incident summaries to CSV.

## Features
- **Python Log Analyzer (`analyzer.py`):** Parses SSH `sshd` authentication events with regular expressions, tracks failed vs. accepted logins per source IP, and flags `HIGH` / `CRITICAL` incidents.
- **Sliding-Window Detection:** Identifies concentrated failed-login bursts within a configurable time window and escalates severity if a flagged IP also achieves a successful login.
- **Sample Log Generator (`generate-sample-logs.py`):** Creates a realistic `auth.log` mixing routine traffic with simulated brute-force activity for safe local testing.
- **Interactive Web Dashboard (`index.html`):** Standalone dark-mode SOC interface with KPI summary cards, a failed vs. accepted login bar chart, a flagged incidents table, a searchable/filterable raw log console, `.log`/`.txt` upload support, and one-click `incident_report.csv` export.
- **CSV Incident Reporting:** Outputs structured findings (`source_ip`, `severity`, `max_failures_in_window`, `total_failed_attempts`, `successful_logins`, `targeted_users`, `window_start`, `window_end`) to `incident_report.csv`.

## Project Structure
```text
py-brute-force-detector/
├── generate-sample-logs.py   # Generates simulated SSH authentication logs in auth.log
├── analyzer.py               # Parses logs, detects brute-force bursts, exports CSV
├── index.html                # Standalone dark-mode web dashboard
├── auth.log                  # Sample SSH log file
└── incident_report.csv       # Exported incident summary

```

## Usage

### 1. Run the Python CLI Tool

Generate sample logs and run the analyzer:

```bash
py generate-sample-logs.py
py analyzer.py

```

*(On macOS/Linux, use `python3` instead of `py`.)*

### 2. Launch the Web Dashboard

Double-click `index.html` (or open it in any browser) to explore preloaded sample logs, adjust detection thresholds in real time, upload your own `.log` or `.txt` file, and export `incident_report.csv`.

## Planned Improvements

* Add CLI arguments (`argparse`) for custom thresholds, time windows, and input/output file paths.
* Integrate webhook alerts (Discord/Slack/Telegram) for real-time notifications.
* Add IP reputation lookups (e.g., AbuseIPDB API) and support for additional log formats.

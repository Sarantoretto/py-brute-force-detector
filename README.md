# Mini-SOC: SSH Log Analyzer & Brute-Force Detector

A Python utility that parses SSH authentication logs, detects brute-force login bursts within a sliding time window, flags high-risk source IPs, and exports an incident summary to CSV.

## Features
- Parses SSH `sshd` authentication events with regular expressions.
- Tracks failed vs. accepted logins by source IP.
- Escalates severity when a flagged IP also has accepted logins.
- Outputs a structured `incident_report.csv` file.

## Usage
1. Generate sample logs:
   `python generate_sample_logs.py`
2. Run the analyzer:
   `python analyzer.py`
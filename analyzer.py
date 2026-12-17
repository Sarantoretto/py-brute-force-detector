import csv
import re
from collections import defaultdict
from datetime import datetime

LOG_PATTERN = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+\S+\s+sshd\[\d+\]:\s+(?P<message>.+)$"
)
FAILED_PATTERN = re.compile(
    r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)"
)
ACCEPTED_PATTERN = re.compile(
    r"Accepted password for (?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)"
)


def parse_timestamp(month_str: str, day_str: str, time_str: str, year: int = 2026) -> datetime:
    return datetime.strptime(f"{year} {month_str} {int(day_str):02d} {time_str}", "%Y %b %d %H:%M:%S")


def analyze_logs(
    log_file: str = "auth.log",
    report_file: str = "incident_report.csv",
    threshold: int = 5,
    window_seconds: int = 120,
):
    failed_by_ip = defaultdict(list)
    accepted_by_ip = defaultdict(list)

    with open(log_file, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            match = LOG_PATTERN.match(line)
            if not match:
                continue

            ts = parse_timestamp(match.group("month"), match.group("day"), match.group("time"))
            msg = match.group("message")

            fail_match = FAILED_PATTERN.search(msg)
            if fail_match:
                failed_by_ip[fail_match.group("ip")].append((ts, fail_match.group("user")))
                continue

            acc_match = ACCEPTED_PATTERN.search(msg)
            if acc_match:
                accepted_by_ip[acc_match.group("ip")].append((ts, acc_match.group("user")))

    incidents = []
    print("\n=== MINI-SOC LOG ANALYSIS REPORT ===\n")

    for ip, attempts in failed_by_ip.items():
        attempts.sort(key=lambda x: x[0])
        total_fails = len(attempts)

        max_in_window = 0
        window_start_ts = attempts[0][0]
        window_end_ts = attempts[-1][0]

        for i in range(len(attempts)):
            start_t = attempts[i][0]
            count = 0
            end_t = start_t
            for j in range(i, len(attempts)):
                if (attempts[j][0] - start_t).total_seconds() <= window_seconds:
                    count += 1
                    end_t = attempts[j][0]
                else:
                    break
            if count > max_in_window:
                max_in_window = count
                window_start_ts = start_t
                window_end_ts = end_t

        users_targeted = sorted({u for _, u in attempts})
        successful_logins = len(accepted_by_ip.get(ip, []))

        if max_in_window >= threshold:
            severity = "CRITICAL" if successful_logins > 0 else "HIGH"
            print(
                f"[{severity}] Brute-force detected from {ip} | "
                f"{max_in_window} failures in <={window_seconds}s ({total_fails} total) | "
                f"Users: {', '.join(users_targeted)} | Accepted after/with fails: {successful_logins}"
            )
            incidents.append(
                {
                    "source_ip": ip,
                    "severity": severity,
                    "max_failures_in_window": max_in_window,
                    "total_failed_attempts": total_fails,
                    "successful_logins": successful_logins,
                    "targeted_users": ", ".join(users_targeted),
                    "window_start": window_start_ts.isoformat(sep=" "),
                    "window_end": window_end_ts.isoformat(sep=" "),
                }
            )
        else:
            print(f"[INFO] {ip} — {total_fails} failed attempt(s) (below threshold)")

    with open(report_file, "w", newline="", encoding="utf-8") as csvfile:
        fieldnames = [
            "source_ip",
            "severity",
            "max_failures_in_window",
            "total_failed_attempts",
            "successful_logins",
            "targeted_users",
            "window_start",
            "window_end",
        ]
        writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(incidents)

    print(f"\n[+] Saved {len(incidents)} flagged incident(s) to '{report_file}'")


if __name__ == "__main__":
    analyze_logs()

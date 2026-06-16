from collections import defaultdict
from datetime import datetime, timedelta

# Thresholds
FAILED_LOGIN_THRESHOLD = 5    # failures within window = brute force
TIME_WINDOW_MINUTES    = 2    # rolling window in minutes
LOCKOUT_THRESHOLD      = 20   # very aggressive — likely automated


def detect(events):
    """
    events: list of dicts from the DB/parser
    Returns list of alert dicts.
    """
    alerts = []
    # Group failed logins by source IP
    failures = defaultdict(list)

    for e in events:
        if e["action"] == "failed_login":
            failures[e["source_ip"]].append(e["timestamp"])

    for ip, timestamps in failures.items():
        # Sort and look for bursts within TIME_WINDOW_MINUTES
        times = sorted([datetime.fromisoformat(t) for t in timestamps])
        window_start = 0

        for i, t in enumerate(times):
            # Drop events outside the window
            while (t - times[window_start]) > timedelta(minutes=TIME_WINDOW_MINUTES):
                window_start += 1
            burst = i - window_start + 1

            if burst >= LOCKOUT_THRESHOLD:
                alerts.append({
                    "timestamp":   t.isoformat(),
                    "alert_type":  "brute_force",
                    "severity":    "HIGH",
                    "source_ip":   ip,
                    "description": (
                        f"Aggressive brute force: {burst} failed logins from {ip} "
                        f"within {TIME_WINDOW_MINUTES} minutes"
                    )
                })
                break  # one alert per IP per run
            elif burst >= FAILED_LOGIN_THRESHOLD:
                alerts.append({
                    "timestamp":   t.isoformat(),
                    "alert_type":  "brute_force",
                    "severity":    "MEDIUM",
                    "source_ip":   ip,
                    "description": (
                        f"Brute force detected: {burst} failed logins from {ip} "
                        f"within {TIME_WINDOW_MINUTES} minutes"
                    )
                })
                break

    return alerts
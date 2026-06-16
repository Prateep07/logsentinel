from collections import Counter
from datetime import datetime

# Off-hours: logins between midnight and 6am are suspicious
OFF_HOURS_START = 0
OFF_HOURS_END   = 6

# New IP: if an IP has never appeared before in successful logins
# (tracked across the session — in prod this would use a DB baseline)
known_ips = set()


def detect(events):
    alerts = []
    ip_counts = Counter()

    for e in events:
        action = e.get("action", "")
        ts     = e.get("timestamp", "")

        # ── Off-hours login ───────────────────────────────────
        if action == "successful_login" and ts:
            try:
                hour = datetime.fromisoformat(ts).hour
                if OFF_HOURS_START <= hour < OFF_HOURS_END:
                    alerts.append({
                        "timestamp":   ts,
                        "alert_type":  "anomaly",
                        "severity":    "MEDIUM",
                        "source_ip":   e["source_ip"],
                        "description": (
                            f"Off-hours login: {e['user']} logged in at "
                            f"{datetime.fromisoformat(ts).strftime('%H:%M')} "
                            f"from {e['source_ip']}"
                        )
                    })
            except (ValueError, TypeError):
                pass

        # ── New IP for successful login ────────────────────────
        if action == "successful_login":
            ip = e["source_ip"]
            if ip and ip not in known_ips:
                known_ips.add(ip)
                alerts.append({
                    "timestamp":   ts,
                    "alert_type":  "anomaly",
                    "severity":    "LOW",
                    "source_ip":   ip,
                    "description": (
                        f"First-seen IP: {ip} successfully authenticated "
                        f"as {e['user']} — not seen in baseline"
                    )
                })

        # ── OOM / segfault spike ──────────────────────────────
        if action.startswith("oom_kill") or action.startswith("segfault"):
            ip_counts[action.split(":")[0]] += 1

    for event_type, count in ip_counts.items():
        if count >= 3:
            alerts.append({
                "timestamp":   datetime.now().isoformat(),
                "alert_type":  "anomaly",
                "severity":    "MEDIUM",
                "source_ip":   "localhost",
                "description": (
                    f"System anomaly: {count} {event_type} events detected — "
                    f"possible memory pressure or exploit attempt"
                )
            })

    return alerts
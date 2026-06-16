"""
Core analysis engine — parses logs, stores events, runs detectors.
"""
import sqlite3
from datetime import datetime
from utils.db import get_conn, init_db
from utils.parser import parse_line
from detectors import brute_force, port_scan, privilege_esc, anomaly

LOG_FILES = {
    "auth":     "sample_logs/auth.log",
    "firewall": "sample_logs/firewall.log",
    "syslog":   "sample_logs/syslog.log",
}


def ingest_logs():
    """Parse all log files and insert events into DB."""
    conn   = get_conn()
    c      = conn.cursor()
    total  = 0

    # Clear old events for fresh run
    c.execute("DELETE FROM log_events")
    c.execute("DELETE FROM alerts")

    for log_type, path in LOG_FILES.items():
        try:
            with open(path) as f:
                for line in f:
                    events = parse_line(line, log_type)
                    for e in events:
                        c.execute("""
                            INSERT INTO log_events
                              (timestamp, log_type, source_ip, user, action, raw)
                            VALUES (?,?,?,?,?,?)
                        """, (e["timestamp"], e["log_type"], e["source_ip"],
                              e["user"], e["action"], e["raw"]))
                        total += 1
        except FileNotFoundError:
            print(f"[!] {path} not found — skipping")

    conn.commit()
    print(f"[+] Ingested {total} events")
    return total


def run_detectors():
    """Load events from DB and run all detectors."""
    conn   = get_conn()
    rows   = conn.execute("SELECT * FROM log_events").fetchall()
    events = [dict(r) for r in rows]

    all_alerts = []
    all_alerts += brute_force.detect(events)
    all_alerts += port_scan.detect(events)
    all_alerts += privilege_esc.detect(events)
    all_alerts += anomaly.detect(events)

    # Deduplicate by description
    seen = set()
    unique = []
    for a in all_alerts:
        key = (a["alert_type"], a["source_ip"], a["description"][:60])
        if key not in seen:
            seen.add(key)
            unique.append(a)

    # Store alerts
    c = conn.cursor()
    for a in unique:
        c.execute("""
            INSERT INTO alerts
              (timestamp, alert_type, severity, source_ip, description)
            VALUES (?,?,?,?,?)
        """, (a["timestamp"], a["alert_type"], a["severity"],
              a["source_ip"], a["description"]))
    conn.commit()

    print(f"[+] {len(unique)} alerts generated")
    return unique


def get_stats():
    """Return summary stats for the dashboard."""
    conn = get_conn()

    total_events = conn.execute("SELECT COUNT(*) FROM log_events").fetchone()[0]
    total_alerts = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
    high_alerts  = conn.execute(
        "SELECT COUNT(*) FROM alerts WHERE severity='HIGH'"
    ).fetchone()[0]

    events_by_type = conn.execute("""
        SELECT log_type, COUNT(*) as cnt
        FROM log_events GROUP BY log_type
    """).fetchall()

    alerts_by_type = conn.execute("""
        SELECT alert_type, COUNT(*) as cnt
        FROM alerts GROUP BY alert_type
    """).fetchall()

    top_ips = conn.execute("""
        SELECT source_ip, COUNT(*) as cnt
        FROM log_events
        WHERE action='failed_login'
        GROUP BY source_ip
        ORDER BY cnt DESC LIMIT 10
    """).fetchall()

    timeline = conn.execute("""
        SELECT substr(timestamp,1,16) as minute, COUNT(*) as cnt
        FROM log_events
        GROUP BY minute
        ORDER BY minute
    """).fetchall()

    return {
        "total_events":    total_events,
        "total_alerts":    total_alerts,
        "high_alerts":     high_alerts,
        "events_by_type":  [dict(r) for r in events_by_type],
        "alerts_by_type":  [dict(r) for r in alerts_by_type],
        "top_ips":         [dict(r) for r in top_ips],
        "timeline":        [dict(r) for r in timeline],
    }


def get_all_alerts():
    conn = get_conn()
    rows = conn.execute(
        "SELECT * FROM alerts ORDER BY severity DESC, created_at DESC"
    ).fetchall()
    return [dict(r) for r in rows]


def get_all_events(limit=500):
    conn = get_conn()
    rows = conn.execute(
        "SELECT * FROM log_events ORDER BY timestamp DESC LIMIT ?", (limit,)
    ).fetchall()
    return [dict(r) for r in rows]


if __name__ == "__main__":
    init_db()
    ingest_logs()
    run_detectors()
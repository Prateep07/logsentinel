"""
Live log watcher — tails log files and ingests new lines in real time.
Run this in a separate terminal alongside streamlit run app.py
"""
import time
import os
from utils.db import init_db, get_conn
from utils.parser import parse_line
from analyzer import run_detectors

LOG_FILES = {
    "auth":     "sample_logs/auth.log",
    "firewall": "sample_logs/firewall.log",
    "syslog":   "sample_logs/syslog.log",
}

POLL_INTERVAL = 2  # seconds between checks


def tail_file(path, last_pos):
    """Read only new lines since last_pos. Returns (new_lines, new_pos)."""
    try:
        with open(path) as f:
            f.seek(last_pos)
            new_lines = f.readlines()
            new_pos   = f.tell()
        return new_lines, new_pos
    except FileNotFoundError:
        return [], last_pos


def ingest_new_lines(log_type, lines):
    """Parse and insert only new log lines."""
    conn  = get_conn()
    c     = conn.cursor()
    count = 0
    for line in lines:
        events = parse_line(line, log_type)
        for e in events:
            c.execute("""
                INSERT INTO log_events
                  (timestamp, log_type, source_ip, user, action, raw)
                VALUES (?,?,?,?,?,?)
            """, (e["timestamp"], e["log_type"], e["source_ip"],
                  e["user"], e["action"], e["raw"]))
            count += 1
    conn.commit()
    return count


def watch():
    init_db()
    # Track file positions
    positions = {log_type: 0 for log_type in LOG_FILES}

    # Start from end of existing files (don't re-ingest old lines)
    for log_type, path in LOG_FILES.items():
        if os.path.exists(path):
            positions[log_type] = os.path.getsize(path)
            print(f"[+] Watching {path} from byte {positions[log_type]}")

    print(f"\n[*] Live watching started. Poll interval: {POLL_INTERVAL}s")
    print("[*] Run 'python generator.py' in another terminal to simulate new attacks\n")

    while True:
        new_total = 0
        for log_type, path in LOG_FILES.items():
            new_lines, new_pos = tail_file(path, positions[log_type])
            if new_lines:
                count = ingest_new_lines(log_type, new_lines)
                positions[log_type] = new_pos
                if count:
                    print(f"[+] {count} new events from {path}")
                    new_total += count

        if new_total:
            # Re-run detectors on full event set
            alerts = run_detectors()
            print(f"[!] {len(alerts)} alerts updated\n")

        time.sleep(POLL_INTERVAL)


if __name__ == "__main__":
    watch()
import sqlite3
import os

DB_PATH = "logsentinel.db"

def get_conn():
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_conn()
    c = conn.cursor()

    c.execute("""
        CREATE TABLE IF NOT EXISTS log_events (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp   TEXT,
            log_type    TEXT,   -- auth / firewall / syslog
            source_ip   TEXT,
            user        TEXT,
            action      TEXT,
            raw         TEXT,
            ingested_at TEXT DEFAULT (datetime('now'))
        )
    """)

    c.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp   TEXT,
            alert_type  TEXT,   -- brute_force / port_scan / priv_esc / anomaly
            severity    TEXT,   -- HIGH / MEDIUM / LOW
            source_ip   TEXT,
            description TEXT,
            created_at  TEXT DEFAULT (datetime('now'))
        )
    """)

    conn.commit()
    conn.close()
    print("[+] Database initialised")

if __name__ == "__main__":
    init_db()
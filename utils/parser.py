import re
from datetime import datetime

# ── Auth log patterns (/var/log/auth.log) ─────────────────────
# Failed password for invalid user bob from 192.168.1.5 port 22 ssh2
AUTH_FAILED  = re.compile(
    r"(?P<month>\w+)\s+(?P<day>\d+)\s+(?P<time>[\d:]+).*?"
    r"Failed password for (?:invalid user )?(?P<user>\S+) "
    r"from (?P<ip>[\d.]+)"
)
# Accepted password for alice from 10.0.0.1 port 22 ssh2
AUTH_SUCCESS = re.compile(
    r"(?P<month>\w+)\s+(?P<day>\d+)\s+(?P<time>[\d:]+).*?"
    r"Accepted (?:password|publickey) for (?P<user>\S+) "
    r"from (?P<ip>[\d.]+)"
)
# sudo: alice : TTY=pts/0 ; PWD=/root ; USER=root ; COMMAND=/bin/bash
AUTH_SUDO    = re.compile(
    r"(?P<month>\w+)\s+(?P<day>\d+)\s+(?P<time>[\d:]+).*?"
    r"sudo:.*?(?P<user>\S+)\s*:.*?USER=(?P<target_user>\S+)"
    r".*?COMMAND=(?P<command>.+)"
)

# ── Firewall log patterns ──────────────────────────────────────
# [UFW BLOCK] IN=eth0 OUT= SRC=1.2.3.4 DST=10.0.0.1 ... DPT=22
FW_BLOCK = re.compile(
    r"(?P<month>\w+)\s+(?P<day>\d+)\s+(?P<time>[\d:]+).*?"
    r"\[UFW (?P<action>BLOCK|ALLOW)\].*?"
    r"SRC=(?P<src>[\d.]+).*?DST=(?P<dst>[\d.]+).*?"
    r"(?:DPT=(?P<dpt>\d+))?"
)

# ── Syslog patterns ───────────────────────────────────────────
# kernel: segfault / OOM killer / service crash
SYS_OOM  = re.compile(
    r"(?P<month>\w+)\s+(?P<day>\d+)\s+(?P<time>[\d:]+).*?"
    r"Out of memory: Kill process (?P<pid>\d+) \((?P<proc>[^)]+)\)"
)
SYS_SEG  = re.compile(
    r"(?P<month>\w+)\s+(?P<day>\d+)\s+(?P<time>[\d:]+).*?"
    r"(?P<proc>\w+)\[(?P<pid>\d+)\]: segfault"
)
SYS_CRON = re.compile(
    r"(?P<month>\w+)\s+(?P<day>\d+)\s+(?P<time>[\d:]+).*?"
    r"CRON.*?CMD\s+\((?P<command>.+)\)"
)


def _ts(month, day, time_str):
    """Build a normalised timestamp string."""
    year = datetime.now().year
    try:
        return datetime.strptime(
            f"{year} {month} {day} {time_str}", "%Y %b %d %H:%M:%S"
        ).isoformat()
    except ValueError:
        return datetime.now().isoformat()


def parse_auth_line(line):
    """Return list of dicts for a single auth.log line."""
    events = []

    m = AUTH_FAILED.search(line)
    if m:
        events.append({
            "timestamp": _ts(m["month"], m["day"], m["time"]),
            "log_type":  "auth",
            "source_ip": m["ip"],
            "user":      m["user"],
            "action":    "failed_login",
            "raw":       line.strip()
        })
        return events

    m = AUTH_SUCCESS.search(line)
    if m:
        events.append({
            "timestamp": _ts(m["month"], m["day"], m["time"]),
            "log_type":  "auth",
            "source_ip": m["ip"],
            "user":      m["user"],
            "action":    "successful_login",
            "raw":       line.strip()
        })
        return events

    m = AUTH_SUDO.search(line)
    if m:
        events.append({
            "timestamp": _ts(m["month"], m["day"], m["time"]),
            "log_type":  "auth",
            "source_ip": "localhost",
            "user":      m["user"],
            "action":    f"sudo:{m['command'].strip()}",
            "raw":       line.strip()
        })
        return events

    return events


def parse_firewall_line(line):
    m = FW_BLOCK.search(line)
    if m:
        return [{
            "timestamp": _ts(m["month"], m["day"], m["time"]),
            "log_type":  "firewall",
            "source_ip": m["src"],
            "user":      "",
            "action":    f"fw_{m['action'].lower()}:port={m['dpt'] or '?'}",
            "raw":       line.strip()
        }]
    return []


def parse_syslog_line(line):
    m = SYS_OOM.search(line)
    if m:
        return [{
            "timestamp": _ts(m["month"], m["day"], m["time"]),
            "log_type":  "syslog",
            "source_ip": "localhost",
            "user":      "",
            "action":    f"oom_kill:{m['proc']}",
            "raw":       line.strip()
        }]

    m = SYS_SEG.search(line)
    if m:
        return [{
            "timestamp": _ts(m["month"], m["day"], m["time"]),
            "log_type":  "syslog",
            "source_ip": "localhost",
            "user":      "",
            "action":    f"segfault:{m['proc']}",
            "raw":       line.strip()
        }]

    m = SYS_CRON.search(line)
    if m:
        return [{
            "timestamp": _ts(m["month"], m["day"], m["time"]),
            "log_type":  "syslog",
            "source_ip": "localhost",
            "user":      "",
            "action":    f"cron:{m['command'].strip()}",
            "raw":       line.strip()
        }]

    return []


def parse_line(line, log_type):
    if log_type == "auth":
        return parse_auth_line(line)
    elif log_type == "firewall":
        return parse_firewall_line(line)
    elif log_type == "syslog":
        return parse_syslog_line(line)
    return []
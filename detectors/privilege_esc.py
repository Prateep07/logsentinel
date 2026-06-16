SENSITIVE_COMMANDS = [
    "/bin/bash", "/bin/sh", "/usr/bin/python",
    "chmod 777", "chmod +s", "chown root",
    "passwd", "visudo", "/etc/shadow",
    "nc ", "netcat", "wget", "curl",
    "base64", "xxd", "/tmp/"
]

SENSITIVE_USERS = ["root", "admin", "sudo"]


def detect(events):
    alerts = []

    for e in events:
        action = e.get("action", "")

        # sudo to root
        if action.startswith("sudo:"):
            command = action[5:]
            severity = "MEDIUM"
            description = f"Sudo command by {e['user']}: {command}"

            # Escalate if command is suspicious
            if any(s in command for s in SENSITIVE_COMMANDS):
                severity = "HIGH"
                description = (
                    f"Suspicious privilege escalation: {e['user']} ran "
                    f"'{command}' via sudo"
                )

            alerts.append({
                "timestamp":   e["timestamp"],
                "alert_type":  "priv_esc",
                "severity":    severity,
                "source_ip":   e["source_ip"],
                "description": description
            })

        # Successful login as root
        if action == "successful_login" and e.get("user") in SENSITIVE_USERS:
            alerts.append({
                "timestamp":   e["timestamp"],
                "alert_type":  "priv_esc",
                "severity":    "HIGH",
                "source_ip":   e["source_ip"],
                "description": (
                    f"Direct root login from {e['source_ip']} — "
                    f"root should use key-based auth only"
                )
            })

    return alerts
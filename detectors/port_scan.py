from collections import defaultdict
from datetime import datetime, timedelta

PORT_SCAN_THRESHOLD = 10   # distinct ports hit within window = port scan
TIME_WINDOW_MINUTES = 3


def detect(events):
    alerts = []
    # Track distinct destination ports per source IP from firewall blocks
    port_hits = defaultdict(lambda: defaultdict(set))  # ip -> minute_bucket -> ports

    for e in events:
        if e["log_type"] == "firewall" and "fw_block" in e["action"]:
            ip = e["source_ip"]
            try:
                port = e["action"].split("port=")[1]
            except IndexError:
                continue
            ts = datetime.fromisoformat(e["timestamp"])
            bucket = ts.strftime("%Y-%m-%d %H:%M")
            port_hits[ip][bucket].add(port)

    for ip, buckets in port_hits.items():
        # Flatten ports over rolling window
        all_times = sorted(buckets.keys())
        for i, bucket in enumerate(all_times):
            # Collect all ports within window
            window_ports = set()
            t_bucket = datetime.strptime(bucket, "%Y-%m-%d %H:%M")
            for b in all_times:
                t_b = datetime.strptime(b, "%Y-%m-%d %H:%M")
                if abs((t_b - t_bucket).total_seconds()) <= TIME_WINDOW_MINUTES * 60:
                    window_ports |= buckets[b]

            if len(window_ports) >= PORT_SCAN_THRESHOLD:
                alerts.append({
                    "timestamp":   bucket + ":00",
                    "alert_type":  "port_scan",
                    "severity":    "HIGH",
                    "source_ip":   ip,
                    "description": (
                        f"Port scan detected: {ip} hit {len(window_ports)} distinct ports "
                        f"within {TIME_WINDOW_MINUTES} minutes "
                        f"(ports: {', '.join(sorted(window_ports)[:10])}...)"
                    )
                })
                break

    return alerts
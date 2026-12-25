import json
import ipaddress

from pathlib import Path
from datetime import datetime

from .connection_collector import collect_connections


BASE_DIR = Path(__file__).resolve().parent.parent

CONFIG_FILE = BASE_DIR / "config" / "network_rules.json"


def load_rules():

    with CONFIG_FILE.open(
        "r",
        encoding="utf-8"
    ) as file:

        return json.load(file)


class ConnectionDetector:

    def __init__(self):

        self.rules = load_rules()

        self.blocked_ips = {
            ipaddress.ip_address(ip)
            for ip in self.rules["blocked_ips"]
        }

        self.allowed_ips = {
            ipaddress.ip_address(ip)
            for ip in self.rules["allowed_ips"]
        }

        self.monitored_ports = {
            int(port): service
            for port, service in
            self.rules["monitored_remote_ports"].items()
        }

    def detect(self, connections):

        alerts = []

        timestamp = datetime.now().astimezone().isoformat(
            timespec="seconds"
        )

        for connection in connections:

            remote_ip = connection.get("remote_ip")
            remote_port = connection.get("remote_port")
            local_ip = connection.get("local_ip")
            local_port = connection.get("local_port")
            protocol = connection.get("protocol")
            status = connection.get("status")
            pid = connection.get("pid")

            process = connection.get(
                "process_name", "Unknown"
            )

            username = connection.get(
                "username", "Unknown"
            )

            if not remote_ip or remote_port is None:
                continue

            try:

                ip = ipaddress.ip_address(remote_ip)

            except ValueError:
                continue

            if (
                isinstance(ip, ipaddress.IPv6Address)
                and ip.ipv4_mapped
            ):
                ip = ip.ipv4_mapped

            event = None
            severity = None
            details = None

            # Rule 1: Blocklisted remote IP

            if ip in self.blocked_ips:

                event = "Connection to Blocklisted IP"

                severity = "HIGH"

                details = (
                    f"Remote address: {ip} | "
                    f"Port: {remote_port}"
                )

            elif ip in self.allowed_ips:
                continue

            elif (
                self.rules["ignore_loopback"]
                and ip.is_loopback
            ):
                continue

            # Rule 2: Monitored TCP remote port

            elif (
                protocol == "TCP"
                and remote_port in self.monitored_ports
            ):

                service = self.monitored_ports[remote_port]

                if (
                    status == "SYN_SENT"
                    and self.rules["monitor_syn_sent"]
                ):

                    event = (
                        "Outbound Attempt to Monitored Port"
                    )

                    severity = "MEDIUM"

                elif (
                    status == "ESTABLISHED"
                    and self.rules["monitor_established"]
                ):

                    event = (
                        "Connection with Monitored Remote Port"
                    )

                    severity = "MEDIUM"

                if event:

                    details = (
                        f"Service: {service} | "
                        f"Remote port: {remote_port} | "
                        f"Status: {status}"
                    )

            if event:

                alerts.append({
                    "event": event,
                    "source": (
                        f"{process} | {ip}:{remote_port}"
                    ),
                    "pid": pid,
                    "process": process,
                    "username": username,
                    "local_ip": local_ip,
                    "local_port": local_port,
                    "remote_ip": str(ip),
                    "remote_port": remote_port,
                    "protocol": protocol,
                    "status": status,
                    "severity": severity,
                    "details": details,
                    "count": 1,
                    "time": timestamp
                })

        return alerts


def main():

    print("[+] ThreadWatch Network Connection Detector")

    try:

        detector = ConnectionDetector()

        connections = collect_connections()

        print(
            "[+] Connections collected:",
            len(connections)
        )

        print(
            "[+] Monitored remote ports:",
            len(detector.monitored_ports)
        )

        print(
            "[+] Blocklisted IPs:",
            len(detector.blocked_ips)
        )

        print(
            "[+] Allowlisted IPs:",
            len(detector.allowed_ips)
        )

        print("[+] Analyzing network connections\n")

        alerts = detector.detect(connections)

        if not alerts:

            print(
                "[OK] No configured network rules matched."
            )

            return

        for alert in alerts:

            print(
                f"[{alert['severity']}] "
                f"{alert['event']}"
            )

            print("Process:", alert["process"])
            print("PID:", alert["pid"])
            print("Username:", alert["username"])
            print("Remote IP:", alert["remote_ip"])
            print("Remote port:", alert["remote_port"])
            print("Protocol:", alert["protocol"])
            print("Status:", alert["status"])
            print("Details:", alert["details"])
            print("Time:", alert["time"])

            print("-" * 60)

        print("[+] Total alerts:", len(alerts))

    except (OSError, ValueError, KeyError) as error:

        print(
            "[ERROR] Network detection failed:",
            error
        )


if __name__ == "__main__":
    main()

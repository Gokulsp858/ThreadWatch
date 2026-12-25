import ipaddress
import psutil

from datetime import datetime

from .process_collector import collect_processes
from .connection_collector import collect_connections
from .connection_detector import ConnectionDetector
from .process_detector import SUSPICIOUS_PATHS


class ProcessNetworkDetector:

    def __init__(self):

        self.network_detector = ConnectionDetector()

    def detect(self, processes, connections):

        alerts = []

        timestamp = datetime.now().astimezone().isoformat(
            timespec="seconds"
        )

        process_map = {
            (p["pid"], p["create_time"]): p
            for p in processes
            if p.get("pid") is not None
            and p.get("create_time") is not None
        }

        for connection in connections:

            pid = connection.get("pid")
            created = connection.get("create_time")

            if pid is None or created is None:
                continue

            process = process_map.get((pid, created))

            if not process:
                continue

            name = process.get("name") or "Unknown"
            username = process.get("username") or "Unknown"
            executable = process.get("exe") or ""

            # Avoid correlating conflicting executable records

            connection_exe = connection.get("executable")

            if (
                executable
                and connection_exe
                and executable != connection_exe
            ):
                continue

            protocol = connection.get("protocol")
            local_ip = connection.get("local_ip")
            local_port = connection.get("local_port")
            remote_ip = connection.get("remote_ip")
            remote_port = connection.get("remote_port")
            status = connection.get("status")

            suspicious_path = executable.startswith(
                SUSPICIOUS_PATHS
            )

            is_root = username == "root"

            is_listener = (
                protocol == "TCP"
                and status == "LISTEN"
            )

            is_connection = (
                remote_ip is not None
                and remote_port is not None
                and (
                    (
                        protocol == "TCP"
                        and status in (
                            "ESTABLISHED",
                            "SYN_SENT"
                        )
                    )
                    or protocol == "UDP"
                )
            )

            if not is_listener and not is_connection:
                continue

            ip = None

            if is_connection:

                try:

                    ip = ipaddress.ip_address(remote_ip)

                    if (
                        isinstance(ip, ipaddress.IPv6Address)
                        and ip.ipv4_mapped
                    ):
                        ip = ip.ipv4_mapped

                except ValueError:
                    continue

            event = None
            severity = None
            details = None

            # Rule 1: Blocklisted remote IP

            if (
                ip is not None
                and ip in self.network_detector.blocked_ips
            ):

                event = "Process Connected to Blocklisted IP"
                severity = "HIGH"

                details = (
                    f"Remote IP: {ip} | "
                    f"Port: {remote_port} | "
                    f"Executable: {executable}"
                )

            # Rule 2: Root-owned suspicious executable

            elif suspicious_path and is_root:

                event = "Suspicious Root Process Network Activity"
                severity = "HIGH"

                details = (
                    f"Executable: {executable} | "
                    f"Status: {status}"
                )

            # Rule 3: Suspicious listening process

            elif suspicious_path and is_listener:

                event = "Suspicious Process Listening on Port"
                severity = "HIGH"

                details = (
                    f"Listening address: {local_ip} | "
                    f"Port: {local_port} | "
                    f"Executable: {executable}"
                )

            # Rule 4: Suspicious non-loopback connection

            elif (
                suspicious_path
                and ip is not None
                and not ip.is_loopback
            ):

                event = "Suspicious Process Network Connection"
                severity = "HIGH"

                details = (
                    f"Remote address: {ip} | "
                    f"Port: {remote_port} | "
                    f"Executable: {executable}"
                )

            # Rule 5: Suspicious loopback connection

            elif (
                suspicious_path
                and ip is not None
                and ip.is_loopback
            ):

                event = "Suspicious Process Loopback Activity"
                severity = "MEDIUM"

                details = (
                    f"Loopback address: {ip} | "
                    f"Port: {remote_port} | "
                    f"Executable: {executable}"
                )

            if event:

                endpoint = (
                    f"{local_ip}:{local_port}"
                    if is_listener
                    else f"{remote_ip}:{remote_port}"
                )

                alerts.append({
                    "event": event,
                    "source": (
                        f"{name} | PID {pid} | "
                        f"{username} | {endpoint}"
                    ),
                    "pid": pid,
                    "create_time": created,
                    "process": name,
                    "username": username,
                    "executable": executable,
                    "protocol": protocol,
                    "local_ip": local_ip,
                    "local_port": local_port,
                    "remote_ip": remote_ip,
                    "remote_port": remote_port,
                    "status": status,
                    "severity": severity,
                    "details": details,
                    "count": 1,
                    "time": timestamp
                })

        return alerts


def main():

    print("[+] ThreadWatch Process Network Detector")
    print("[+] Collecting running processes")
    print("[+] Collecting network connections")
    print()

    try:

        detector = ProcessNetworkDetector()

        processes = collect_processes()
        connections = collect_connections()

        print(
            "[+] Running processes:",
            len(processes)
        )

        print(
            "[+] Network connections:",
            len(connections)
        )

        print(
            "[+] Suspicious paths:",
            len(SUSPICIOUS_PATHS)
        )

        print(
            "[+] Blocklisted IPs:",
            len(detector.network_detector.blocked_ips)
        )

        print("[+] Correlating process network activity\n")

        alerts = detector.detect(
            processes,
            connections
        )

        if not alerts:

            print(
                "[OK] No correlated suspicious "
                "network activity detected."
            )

            return

        for alert in alerts:

            print(
                f"[{alert['severity']}] "
                f"{alert['event']}"
            )

            print("Process:", alert["process"])
            print("PID:", alert["pid"])
            print("User:", alert["username"])
            print("Executable:", alert["executable"])
            print("Protocol:", alert["protocol"])
            print("Local IP:", alert["local_ip"])
            print("Local port:", alert["local_port"])
            print("Remote IP:", alert["remote_ip"])
            print("Remote port:", alert["remote_port"])
            print("Status:", alert["status"])
            print("Details:", alert["details"])
            print("Time:", alert["time"])

            print("-" * 60)

        print("[+] Total correlated alerts:", len(alerts))

    except (OSError, ValueError, KeyError, psutil.Error) as error:

        print(
            "[ERROR] Process network detection failed:",
            error
        )


if __name__ == "__main__":
    main()

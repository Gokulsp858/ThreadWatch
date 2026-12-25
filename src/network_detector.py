from pathlib import Path
from collections import defaultdict, deque
from datetime import datetime

from scapy.all import rdpcap, IP, TCP

from .database import init_db, save_alerts, get_alerts

BASE_DIR = Path(__file__).resolve().parent.parent

PCAP_FILE = BASE_DIR / "logs" / "network_capture.pcap"

PORT_THRESHOLD = 20
WINDOW_SECONDS = 300


def detect_port_scans():

    print("[+] Starting Network Security Analysis")
    print("[+] Detection window: 5 minutes")
    print("[+] Port threshold:", PORT_THRESHOLD)

    if not PCAP_FILE.exists():
        print("[-] PCAP file not found:", PCAP_FILE)
        return

    init_db()

    packets = rdpcap(str(PCAP_FILE))

    traffic = defaultdict(deque)
    detected = {}

    print("[+] Total packets:", len(packets))

    for packet in sorted(packets, key=lambda p: p.time):

        if IP not in packet or TCP not in packet:
            continue

        flags = int(packet[TCP].flags)

        is_syn = bool(flags & 0x02)
        is_ack = bool(flags & 0x10)

        if not is_syn or is_ack:
            continue

        source_ip = packet[IP].src
        destination_ip = packet[IP].dst
        destination_port = packet[TCP].dport

        timestamp = float(packet.time)

        key = (source_ip, destination_ip)

        window = traffic[key]

        window.append((timestamp, destination_port))

        # Remove packets older than five minutes
        while window and timestamp - window[0][0] > WINDOW_SECONDS:
            window.popleft()

        # Count unique destination ports
        unique_ports = {port for _, port in window}

        port_count = len(unique_ports)

        if port_count >= PORT_THRESHOLD:

            previous = detected.get(key)

            if previous is None or port_count >= previous["count"]:

                detected[key] = {
                    "event": (
                        "Possible TCP Port Scan against "
                        + destination_ip
                    ),
                    "source": source_ip,
                    "severity": "HIGH",
                    "count": port_count,
                    "time": datetime.fromtimestamp(
                        timestamp
                    ).astimezone().isoformat(
                        timespec="seconds"
                    )
                }

    existing_alerts = {
        (alert["event"], alert["source"]): alert
        for alert in get_alerts()
    }

    for key, alert in detected.items():

        print("\n[HIGH] Possible Port Scan Detected!")
        print("Source:", key[0])
        print("Target:", key[1])
        print("Unique ports:", alert["count"])
        print("Detection time:", alert["time"])

        existing = existing_alerts.get(
            (alert["event"], alert["source"])
        )

        if existing:

            previous_time = datetime.fromisoformat(
                existing["last_seen"]
            ).timestamp()

            current_time = datetime.fromisoformat(
                alert["time"]
            ).timestamp()

            if current_time <= previous_time:
                print("[INFO] Existing or older alert skipped")
                continue

        save_alerts([alert])

        print("[+] Network alert saved to SQLite")

    if not detected:
        print("[INFO] No port scan threshold reached")

    print("\n[+] Network analysis completed")


if __name__ == "__main__":
    detect_port_scans()

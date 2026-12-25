
from collections import defaultdict, deque
from datetime import datetime
from threading import Lock
from time import time, sleep

from scapy.all import AsyncSniffer, IP, TCP

from .database import init_db, save_alerts

INTERFACE = "eth1"
PORT_THRESHOLD = 20
WINDOW_SECONDS = 300
UPDATE_INTERVAL = 5

traffic = defaultdict(deque)
active_incidents = set()
pending_alerts = {}
lock = Lock()


def analyze_packet(packet):

    if IP not in packet or TCP not in packet:
        return

    flags = int(packet[TCP].flags)

    is_syn = bool(flags & 0x02)
    is_ack = bool(flags & 0x10)

    if not is_syn or is_ack:
        return

    source_ip = packet[IP].src
    destination_ip = packet[IP].dst
    destination_port = packet[TCP].dport

    timestamp = float(packet.time)
    key = (source_ip, destination_ip)

    with lock:

        window = traffic[key]

        while window and timestamp - window[0][0] > WINDOW_SECONDS:
            window.popleft()

        if len({port for _, port in window}) < PORT_THRESHOLD:
            active_incidents.discard(key)

        window.append((timestamp, destination_port))

        unique_ports = {port for _, port in window}
        port_count = len(unique_ports)

        if port_count < PORT_THRESHOLD:
            return

        alert = {
            "event": "Possible TCP Port Scan against " + destination_ip,
            "source": source_ip,
            "severity": "HIGH",
            "count": port_count,
            "time": datetime.fromtimestamp(
                timestamp
            ).astimezone().isoformat(timespec="seconds")
        }

        is_new = key not in active_incidents

        if is_new:
            active_incidents.add(key)

        previous = pending_alerts.get(key)

        pending_alerts[key] = (
            alert,
            is_new or (previous is not None and previous[1])
        )


def flush_alerts(last_saved, force=False):

    now = time()
    ready = {}

    with lock:

        for key, (alert, is_new) in list(pending_alerts.items()):

            if (
                force
                or is_new
                or now - last_saved.get(key, 0) >= UPDATE_INTERVAL
            ):
                ready[key] = pending_alerts.pop(key)

    if not ready:
        return

    try:
        save_alerts([alert for alert, _ in ready.values()])

    except Exception as error:

        with lock:
            for key, value in ready.items():
                pending_alerts.setdefault(key, value)

        print("[ERROR] Database update failed:", error)
        return

    for key, (alert, is_new) in ready.items():

        last_saved[key] = now

        label = "HIGH" if is_new else "UPDATE"

        print(
            f"[{label}] Possible TCP Port Scan | "
            f"Source: {key[0]} | "
            f"Target: {key[1]} | "
            f"Ports: {alert['count']}",
            flush=True
        )


def cleanup_traffic(last_saved):

    now = time()

    with lock:

        for key in list(traffic):

            window = traffic[key]

            while window and now - window[0][0] > WINDOW_SECONDS:
                window.popleft()

            if len({port for _, port in window}) < PORT_THRESHOLD:
                active_incidents.discard(key)

            if not window:
                del traffic[key]

                if key not in pending_alerts:
                    last_saved.pop(key, None)


def start_monitor():

    init_db()

    last_saved = {}

    print("[+] Mini SOC Network Monitor Started")
    print("[+] Monitoring interface:", INTERFACE)
    print("[+] Port threshold:", PORT_THRESHOLD)
    print("[+] Detection window: 5 minutes")
    print("[+] Database update interval: 5 seconds")
    print("[+] Alert throttling enabled")
    print("[+] Waiting for network traffic...")
    print("[+] Press Ctrl+C to stop\n")

    sniffer = AsyncSniffer(
        iface=INTERFACE,
        filter="ip and tcp",
        prn=analyze_packet,
        store=False
    )

    sniffer.start()

    try:

        while True:

            flush_alerts(last_saved)
            cleanup_traffic(last_saved)
            sleep(0.2)

    except KeyboardInterrupt:

        print("\n[+] Stopping network monitor...")

    finally:

        if sniffer.running:
            sniffer.stop()

        flush_alerts(last_saved, force=True)

        print("[+] Network monitor stopped")


if __name__ == "__main__":
    start_monitor()

import ipaddress
import psutil

from .connection_collector import collect_connections


def classify_address(address):

    if not address:
        return "UNKNOWN"

    try:

        ip = ipaddress.ip_address(address)

        if (
            isinstance(ip, ipaddress.IPv6Address)
            and ip.ipv4_mapped
        ):
            ip = ip.ipv4_mapped

        if ip.is_unspecified:
            return "ALL_INTERFACES"

        if ip.is_loopback:
            return "LOOPBACK"

        if ip.is_link_local:
            return "LINK_LOCAL"

        if ip.is_private:
            return "PRIVATE"

        if ip.is_global:
            return "PUBLIC"

        return "OTHER"

    except ValueError:

        return "UNKNOWN"


def collect_listening_ports():

    connections = collect_connections()

    listeners = []

    for connection in connections:

        if connection.get("protocol") != "TCP":
            continue

        if connection.get("status") != "LISTEN":
            continue

        local_ip = connection.get("local_ip")
        local_port = connection.get("local_port")

        if not local_ip or local_port is None:
            continue

        scope = classify_address(local_ip)

        listener = {
            "time": connection.get("time"),
            "pid": connection.get("pid"),
            "process_name": connection.get(
                "process_name", "Unknown"
            ),
            "username": connection.get(
                "username", "Unknown"
            ),
            "executable": connection.get("executable"),
            "create_time": connection.get("create_time"),
            "protocol": connection.get("protocol"),
            "family": connection.get("family"),
            "local_ip": local_ip,
            "local_port": local_port,
            "status": connection.get("status"),
            "scope": scope
        }

        listeners.append(listener)

    listeners.sort(
        key=lambda item: (
            item["local_port"],
            item["local_ip"]
        )
    )

    return listeners


def main():

    print("[+] ThreadWatch Listening Port Collector")
    print("[+] Protocol: TCP")
    print("[+] Collecting listening sockets\n")

    try:

        listeners = collect_listening_ports()

        loopback_count = 0
        wildcard_count = 0
        private_count = 0
        public_count = 0
        other_count = 0

        for listener in listeners:

            scope = listener["scope"]

            if scope == "LOOPBACK":
                loopback_count += 1

            elif scope == "ALL_INTERFACES":
                wildcard_count += 1

            elif scope == "PRIVATE":
                private_count += 1

            elif scope == "PUBLIC":
                public_count += 1

            else:
                other_count += 1

            print("Process:", listener["process_name"])
            print("PID:", listener["pid"])
            print("Username:", listener["username"])
            print("Executable:", listener["executable"])
            print("Protocol:", listener["protocol"])
            print("Address family:", listener["family"])
            print("Local IP:", listener["local_ip"])
            print("Listening port:", listener["local_port"])
            print("Status:", listener["status"])
            print("Scope:", listener["scope"])

            print("-" * 60)

        print("[+] Total listening sockets:", len(listeners))
        print("[+] Loopback listeners:", loopback_count)
        print("[+] All-interface listeners:", wildcard_count)
        print("[+] Private address listeners:", private_count)
        print("[+] Public address listeners:", public_count)
        print("[+] Other listeners:", other_count)

    except (psutil.Error, OSError) as error:

        print(
            "[ERROR] Listening port collection failed:",
            error
        )


if __name__ == "__main__":
    main()

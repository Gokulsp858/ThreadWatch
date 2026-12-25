import socket
import psutil

from datetime import datetime


def get_process_info(pid):

    default_info = {
        "process_name": "Unknown",
        "username": "Unknown",
        "executable": None,
        "create_time": None
    }

    if pid is None:
        return default_info

    try:

        process = psutil.Process(pid)

        info = process.as_dict(
            attrs=[
                "name",
                "username",
                "exe",
                "create_time"
            ],
            ad_value=None
        )

        return {
            "process_name": info["name"] or "Unknown",
            "username": info["username"] or "Unknown",
            "executable": info["exe"],
            "create_time": info["create_time"]
        }

    except (
        psutil.NoSuchProcess,
        psutil.AccessDenied,
        psutil.ZombieProcess
    ):
        return default_info


def collect_connections():

    connections = []

    process_cache = {}

    timestamp = datetime.now().astimezone().isoformat(
        timespec="seconds"
    )

    network_connections = psutil.net_connections(
        kind="inet"
    )

    for connection in network_connections:

        pid = connection.pid

        if connection.type == socket.SOCK_STREAM:

            protocol = "TCP"

        elif connection.type == socket.SOCK_DGRAM:

            protocol = "UDP"

        else:
            continue

        if connection.family == socket.AF_INET:

            family = "IPv4"

        elif connection.family == socket.AF_INET6:

            family = "IPv6"

        else:
            continue

        local_ip = (
            connection.laddr.ip
            if connection.laddr else None
        )

        local_port = (
            connection.laddr.port
            if connection.laddr else None
        )

        remote_ip = (
            connection.raddr.ip
            if connection.raddr else None
        )

        remote_port = (
            connection.raddr.port
            if connection.raddr else None
        )

        if pid not in process_cache:

            process_cache[pid] = get_process_info(pid)

        process_info = process_cache[pid]

        record = {
            "time": timestamp,
            "pid": pid,
            "process_name": process_info["process_name"],
            "username": process_info["username"],
            "executable": process_info["executable"],
            "create_time": process_info["create_time"],
            "protocol": protocol,
            "family": family,
            "local_ip": local_ip,
            "local_port": local_port,
            "remote_ip": remote_ip,
            "remote_port": remote_port,
            "status": connection.status
        }

        connections.append(record)

    return connections


def main():

    print("[+] ThreadWatch Network Connection Collector")
    print("[+] Collecting local network connections")
    print()

    try:

        connections = collect_connections()

        tcp_count = 0
        udp_count = 0
        listening_count = 0
        established_count = 0

        for connection in connections:

            if connection["protocol"] == "TCP":
                tcp_count += 1

            if connection["protocol"] == "UDP":
                udp_count += 1

            if connection["status"] == "LISTEN":
                listening_count += 1

            if connection["status"] == "ESTABLISHED":
                established_count += 1

        for connection in connections[:15]:

            print("PID:", connection["pid"])

            print(
                "Process:",
                connection["process_name"]
            )

            print(
                "Username:",
                connection["username"]
            )

            print(
                "Protocol:",
                connection["protocol"]
            )

            print(
                "Address family:",
                connection["family"]
            )

            print(
                "Local IP:",
                connection["local_ip"]
            )

            print(
                "Local port:",
                connection["local_port"]
            )

            print(
                "Remote IP:",
                connection["remote_ip"]
            )

            print(
                "Remote port:",
                connection["remote_port"]
            )

            print(
                "Status:",
                connection["status"]
            )

            print("-" * 60)

        print("[+] Total connections:", len(connections))
        print("[+] TCP connections:", tcp_count)
        print("[+] UDP sockets:", udp_count)
        print("[+] Listening sockets:", listening_count)
        print("[+] Established connections:", established_count)

    except psutil.AccessDenied:

        print("[ERROR] Network information access denied")

    except OSError as error:

        print("[ERROR] Connection collection failed:", error)


if __name__ == "__main__":
    main()

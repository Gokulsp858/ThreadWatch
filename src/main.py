import argparse
import fcntl
import json
import os
import signal
import socket
import subprocess
import sys
import time

from pathlib import Path
from urllib.request import build_opener, ProxyHandler


ROOT = Path(__file__).resolve().parent.parent

LOG = ROOT / "logs" / "services"

URL = "http://127.0.0.1:5001"


SERVICES = (
    "app",
    "monitor",
    "fim_monitor",
    "cpu_monitor",
    "memory_monitor",
    "process_monitor",
    "privilege_monitor",
    "root_session_monitor",
    "account_monitor",
    "group_monitor",
    "sudoers_monitor",
    "connection_monitor",
    "listening_port_monitor",
    "process_network_monitor"
)


http = build_opener(ProxyHandler({}))

stopping = False


def stop_requested(*args):

    global stopping

    stopping = True


def ready():

    try:

        with http.open(
            URL + "/api/alerts",
            timeout=1
        ) as response:

            data = json.load(response)

            return (
                isinstance(data, dict)
                and isinstance(data.get("alerts"), list)
            )

    except (OSError, ValueError):

        return False


def launch(name):

    log_file = LOG / (name + ".log")

    with log_file.open("ab") as output:

        proc = subprocess.Popen(
            [
                sys.executable,
                "-u",
                "-m",
                "src." + name
            ],
            cwd=ROOT,
            stdout=output,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            start_new_session=True
        )

    print(
        f"[STARTED] {name} | PID: {proc.pid}",
        flush=True
    )

    return proc


def shutdown(children):

    print(
        "\n[+] Stopping managed services...",
        flush=True
    )

    signals = [
        (signal.SIGINT, 5),
        (signal.SIGTERM, 2),
        (signal.SIGKILL, 1)
    ]

    for sig, seconds in signals:

        live = [
            p for p in children.values()
            if p.poll() is None
        ]

        if not live:
            break

        for proc in live:

            try:

                os.killpg(proc.pid, sig)

            except ProcessLookupError:

                pass

        deadline = time.monotonic() + seconds

        for proc in live:

            try:

                proc.wait(
                    timeout=max(
                        0,
                        deadline - time.monotonic()
                    )
                )

            except subprocess.TimeoutExpired:

                pass

    print("[+] ThreadWatch shutdown completed")


def supervise():

    children = {}
    retries = {}
    due = {}

    failures = 0

    try:

        # Start Flask dashboard first

        children["app"] = launch("app")

        deadline = time.monotonic() + 15

        while not stopping:

            if (
                children["app"].poll() is not None
                or time.monotonic() > deadline
            ):

                raise SystemExit(
                    "Dashboard startup failed. "
                    "Check logs/services/app.log"
                )

            if ready():
                break

            time.sleep(0.3)

        if stopping:
            return

        print(
            "[+] Dashboard ready:",
            URL,
            flush=True
        )

        # Start remaining monitoring modules

        for name in SERVICES[1:]:

            if stopping:
                return

            children[name] = launch(name)

        print()
        print("[+] ThreadWatch services launched")
        print("[+] Health check interval: 15 seconds")
        print("[+] Automatic restart enabled")
        print("[+] Press Ctrl+C to stop\n")

        next_check = time.monotonic() + 15

        while not stopping:

            now = time.monotonic()

            # Monitor child processes

            for name, proc in list(children.items()):

                code = proc.poll()

                if code is None:
                    continue

                if name not in due:

                    attempts = retries.get(name, 0)

                    print(
                        f"[ERROR] {name} exited "
                        f"with code {code}",
                        flush=True
                    )

                    print(
                        f"[LOG] {LOG}/{name}.log",
                        flush=True
                    )

                    if attempts >= 3:

                        raise SystemExit(
                            f"{name} exhausted its "
                            "restart limit."
                        )

                    due[name] = now + 2 ** (attempts + 1)

                if now >= due[name] and not stopping:

                    retries[name] = retries.get(name, 0) + 1

                    print(
                        f"[RESTART] {name} | "
                        f"Attempt: {retries[name]}",
                        flush=True
                    )

                    del due[name]

                    children[name] = launch(name)

            # Dashboard and process health check

            if now >= next_check:

                ok = ready()

                failures = 0 if ok else failures + 1

                live = sum(
                    p.poll() is None
                    for p in children.values()
                )

                api_status = "OK" if ok else "UNAVAILABLE"

                print(
                    f"[HEALTH] Processes alive: "
                    f"{live}/{len(children)} | "
                    f"API: {api_status}",
                    flush=True
                )

                if failures >= 3:

                    raise SystemExit(
                        "API failed three health checks. "
                        "Inspect app.log."
                    )

                next_check = now + 15

            time.sleep(0.5)

    finally:

        shutdown(children)


def main():

    parser = argparse.ArgumentParser(
        description="ThreadWatch Centralized Manager"
    )

    parser.add_argument(
        "--check",
        action="store_true",
        help="Check configuration without starting services"
    )

    args = parser.parse_args()

    if os.geteuid() == 0:

        raise SystemExit(
            "Run as your normal Kali user without sudo."
        )

    os.umask(0o077)

    LOG.mkdir(
        parents=True,
        exist_ok=True
    )

    print("=" * 60)
    print("           THREADWATCH SECURITY OPERATIONS")
    print("            Centralized Monitoring Manager")
    print("=" * 60)
    print()

    # Prevent duplicate manager instances

    with (LOG / "manager.lock").open("a") as lock:

        try:

            fcntl.flock(
                lock,
                fcntl.LOCK_EX | fcntl.LOCK_NB
            )

        except BlockingIOError:

            raise SystemExit(
                "[ERROR] ThreadWatch manager already running."
            )

        # Verify Python modules

        for name in SERVICES:

            path = ROOT / "src" / (name + ".py")

            if not path.is_file():

                raise SystemExit(
                    f"[ERROR] Missing module: {path}"
                )

            compile(
                path.read_bytes(),
                str(path),
                "exec"
            )

            print(f"[OK] {name}.py")

        # Verify configuration and baseline files

        json_files = (
            "config/network_rules",
            "config/privilege_rules",
            "baselines/account_baseline",
            "baselines/group_baseline",
            "baselines/sudoers_baseline",
            "baselines/listening_ports_baseline"
        )

        for name in json_files:

            path = ROOT / (name + ".json")

            try:

                json.loads(
                    path.read_text(encoding="utf-8")
                )

                print(f"[OK] {name}.json")

            except (OSError, ValueError) as error:

                raise SystemExit(
                    f"[ERROR] Check {path}: {error}"
                )

        # Verify Flask port availability

        try:

            with socket.socket() as sock:

                sock.setsockopt(
                    socket.SOL_SOCKET,
                    socket.SO_REUSEADDR,
                    1
                )

                sock.bind(("127.0.0.1", 5001))

        except OSError as error:

            raise SystemExit(
                f"[ERROR] Cannot bind port 5001: {error}. "
                "Stop standalone Flask first."
            )

        print()
        print("[PASS] Preflight checks completed")
        print("[+] Python modules:", len(SERVICES))
        print("[+] JSON files:", len(json_files))
        print("[+] Dashboard port: 5001")
        print("[+] Service logs:", LOG)
        print("[INFO] Scapy packet capture disabled")
        print()

        if args.check:
            return

        signal.signal(
            signal.SIGINT,
            stop_requested
        )

        signal.signal(
            signal.SIGTERM,
            stop_requested
        )

        supervise()


if __name__ == "__main__":
    main()

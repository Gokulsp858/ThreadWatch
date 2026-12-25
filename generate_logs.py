
from datetime import datetime, timedelta
from pathlib import Path

log_file = Path("logs/sample_auth.log")
now = datetime.now()

events = [
    ("Failed password for invalid user admin from 192.168.56.20 port 50101 ssh2", 60),
    ("Failed password for invalid user admin from 192.168.56.20 port 50102 ssh2", 50),
    ("Failed password for invalid user root from 192.168.56.20 port 50103 ssh2", 40),
    ("Accepted password for kali from 192.168.56.20 port 50104 ssh2", 30),

    ("Failed password for test from 192.168.56.21 port 50105 ssh2", 20),
    ("Failed password for test from 192.168.56.21 port 50106 ssh2", 15),

    ("Failed password for admin from 192.168.56.22 port 50107 ssh2", 10)
]

lines = []

for message, seconds_ago in events:
    timestamp = now - timedelta(seconds=seconds_ago)

    line = (
        f"{timestamp.strftime('%b %d %H:%M:%S')} "
        f"kali sshd[1201]: {message}"
    )

    lines.append(line)

log_file.write_text("\n".join(lines) + "\n")

print("Test authentication logs generated successfully!")
print(f"Total events: {len(lines)}")


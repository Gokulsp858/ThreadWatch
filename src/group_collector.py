from pathlib import Path


GROUP_FILE = Path("/etc/group")
PASSWD_FILE = Path("/etc/passwd")


PRIVILEGED_GROUPS = {
    "sudo": "HIGH",
    "root": "HIGH",
    "adm": "MEDIUM",
    "docker": "HIGH",
    "shadow": "HIGH",
    "disk": "HIGH",
    "wireshark": "MEDIUM",
    "lxd": "HIGH",
    "libvirt": "MEDIUM",
    "wheel": "HIGH"
}


def collect_primary_members():

    primary_members = {}

    with PASSWD_FILE.open(
        "r",
        encoding="utf-8"
    ) as file:

        for line in file:

            line = line.strip()

            if not line or line.startswith("#"):
                continue

            fields = line.split(":")

            if len(fields) != 7:
                raise ValueError("Invalid passwd record")

            username = fields[0]
            gid = int(fields[3])

            primary_members.setdefault(
                gid, set()
            ).add(username)

    if not primary_members:
        raise ValueError("Empty account information")

    return primary_members


def collect_groups():

    groups = {}

    primary_members = collect_primary_members()

    with GROUP_FILE.open(
        "r",
        encoding="utf-8"
    ) as file:

        for line in file:

            line = line.strip()

            if not line or line.startswith("#"):
                continue

            fields = line.split(":")

            if len(fields) != 4:
                raise ValueError("Invalid group record")

            group_name = fields[0]
            gid = int(fields[2])

            if group_name in groups:

                raise ValueError(
                    f"Duplicate group: {group_name}"
                )

            supplementary = {
                member.strip()
                for member in fields[3].split(",")
                if member.strip()
            }

            primary = primary_members.get(
                gid, set()
            )

            all_members = primary | supplementary

            groups[group_name] = {
                "name": group_name,
                "gid": gid,
                "primary_members": sorted(primary),
                "supplementary_members": sorted(
                    supplementary
                ),
                "members": sorted(all_members),
                "privileged": (
                    group_name in PRIVILEGED_GROUPS
                ),
                "severity": PRIVILEGED_GROUPS.get(
                    group_name, "INFO"
                )
            }

    if not groups:

        raise ValueError(
            "No groups collected"
        )

    return groups


def main():

    print("[+] ThreadWatch Group Collector")
    print("[+] Source: /etc/group and /etc/passwd")
    print()

    try:

        groups = collect_groups()

        monitored_count = 0

        for name in PRIVILEGED_GROUPS:

            if name not in groups:

                print(
                    f"[INFO] Group '{name}' not present"
                )

                continue

            group = groups[name]

            monitored_count += 1

            print("Group:", group["name"])
            print("GID:", group["gid"])

            print(
                "Primary members:",
                group["primary_members"]
            )

            print(
                "Supplementary members:",
                group["supplementary_members"]
            )

            print(
                "All members:",
                group["members"]
            )

            print(
                "Severity:",
                group["severity"]
            )

            print("-" * 50)

        print("[+] Total groups:", len(groups))

        print(
            "[+] Sensitive groups present:",
            monitored_count
        )

        print(
            "[+] Sensitive groups configured:",
            len(PRIVILEGED_GROUPS)
        )

    except (OSError, ValueError) as error:

        print(
            "[ERROR] Group collection failed:",
            error
        )


if __name__ == "__main__":
    main()

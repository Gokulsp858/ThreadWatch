from pathlib import Path


PASSWD_FILE = Path("/etc/passwd")
LOGIN_DEFS = Path("/etc/login.defs")


def get_uid_range():

    uid_min = 1000
    uid_max = 60000

    with LOGIN_DEFS.open(
        "r",
        encoding="utf-8"
    ) as file:

        for line in file:

            line = line.strip()

            if not line or line.startswith("#"):
                continue

            parts = line.split()

            if len(parts) < 2:
                continue

            if parts[0] == "UID_MIN":
                uid_min = int(parts[1])

            elif parts[0] == "UID_MAX":
                uid_max = int(parts[1])

    return uid_min, uid_max


def classify_account(uid, uid_min, uid_max):

    if uid == 0:
        return "PRIVILEGED"

    if uid_min <= uid <= uid_max:
        return "REGULAR"

    return "SYSTEM_OR_OTHER"


def collect_accounts():

    accounts = {}

    uid_min, uid_max = get_uid_range()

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
                raise ValueError(
                    "Invalid account record detected"
                )

            username = fields[0]
            uid = int(fields[2])
            gid = int(fields[3])
            home = fields[5]
            shell = fields[6]

            if username in accounts:
                raise ValueError(
                    f"Duplicate username: {username}"
                )

            account_type = classify_account(
                uid,
                uid_min,
                uid_max
            )

            accounts[username] = {
                "username": username,
                "uid": uid,
                "gid": gid,
                "home": home,
                "shell": shell,
                "account_type": account_type
            }

    if not accounts:

        raise ValueError(
            "Account collection returned no records"
        )

    return accounts


def main():

    print("[+] ThreadWatch Account Collector")
    print("[+] Data source: /etc/passwd")
    print()

    try:

        accounts = collect_accounts()

        regular_count = 0
        system_count = 0
        privileged_count = 0

        for username, account in accounts.items():

            account_type = account["account_type"]

            if account_type == "REGULAR":

                regular_count += 1

            elif account_type == "PRIVILEGED":

                privileged_count += 1

            else:

                system_count += 1
                continue

            print("Username:", username)
            print("UID:", account["uid"])
            print("GID:", account["gid"])
            print("Home:", account["home"])
            print("Shell:", account["shell"])
            print("Type:", account_type)
            print("-" * 50)

        print("[+] Total accounts:", len(accounts))
        print("[+] Regular accounts:", regular_count)
        print("[+] System/other accounts:", system_count)
        print("[+] UID 0 accounts:", privileged_count)

    except (OSError, ValueError) as error:

        print("[ERROR] Account collection failed:", error)


if __name__ == "__main__":
    main()

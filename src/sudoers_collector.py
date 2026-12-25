import stat

from pathlib import Path
from datetime import datetime


SUDOERS_FILE = Path("/etc/sudoers")

SUDOERS_DIR = Path("/etc/sudoers.d")


def collect_file_metadata(path):

    file_stat = path.lstat()

    if stat.S_ISLNK(file_stat.st_mode):
        file_type = "SYMLINK"

    elif stat.S_ISREG(file_stat.st_mode):
        file_type = "REGULAR"

    elif stat.S_ISDIR(file_stat.st_mode):
        file_type = "DIRECTORY"

    else:
        file_type = "OTHER"

    return {
        "path": str(path),
        "name": path.name,
        "type": file_type,
        "uid": file_stat.st_uid,
        "gid": file_stat.st_gid,
        "permissions": format(
            stat.S_IMODE(file_stat.st_mode),
            "04o"
        ),
        "size": file_stat.st_size,
        "inode": file_stat.st_ino,
        "device": file_stat.st_dev,
        "mtime_ns": file_stat.st_mtime_ns,
        "ctime_ns": file_stat.st_ctime_ns,
        "modified": datetime.fromtimestamp(
            file_stat.st_mtime
        ).astimezone().isoformat(
            timespec="seconds"
        )
    }


def collect_sudoers():

    files = {}

    # Collect main sudoers file metadata

    try:

        files[str(SUDOERS_FILE)] = (
            collect_file_metadata(SUDOERS_FILE)
        )

    except FileNotFoundError:

        pass

    # Collect configuration directory metadata

    try:

        directory_info = collect_file_metadata(
            SUDOERS_DIR
        )

    except FileNotFoundError:

        return files

    files[str(SUDOERS_DIR)] = directory_info

    # Avoid following symbolic links

    if directory_info["type"] != "DIRECTORY":

        return files

    # Collect individual configuration entries

    for path in sorted(SUDOERS_DIR.iterdir()):

        files[str(path)] = collect_file_metadata(path)

    return files


def main():

    print("[+] ThreadWatch Sudoers Collector")
    print("[+] Monitoring mode: Metadata")
    print("[+] Read-only collection")
    print()

    try:

        files = collect_sudoers()

        if not files:

            print("[WARNING] No sudoers paths found")
            return

        for path, info in files.items():

            print("Path:", path)
            print("Type:", info["type"])
            print("Owner UID:", info["uid"])
            print("Group GID:", info["gid"])
            print("Permissions:", info["permissions"])
            print("Size:", info["size"], "bytes")
            print("Inode:", info["inode"])
            print("Modified:", info["modified"])

            print("-" * 60)

        regular_files = sum(
            1 for info in files.values()
            if info["type"] == "REGULAR"
        )

        print("[+] Total monitored paths:", len(files))

        print(
            "[+] Regular configuration files:",
            regular_files
        )

    except PermissionError as error:

        print("[ERROR] Metadata access denied:", error)

    except OSError as error:

        print("[ERROR] Collection failed:", error)


if __name__ == "__main__":
    main()

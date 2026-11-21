#!/usr/bin/env python3

import json
import re
import sys
import time
import select
from collections import defaultdict

OUTPUT_FILE = "/var/lib/wazuh/audit-for-manager.json"

WAIT_TIME = 1.0

TARGET_PATHS = {
    "/etc/passwd",
    "/etc/shadow",
    "/etc/group",
    "/etc/sudoers",
}

SERIAL_RE = re.compile(
    r'msg=audit\(([0-9.]+):(\d+)\)'
)

TYPE_RE = re.compile(
    r'^type=([A-Z_]+)'
)

FIELD_RE = re.compile(
    r'(\w+)=(".*?"|\S+)'
)

activity = {
    "records": defaultdict(list),
    "last_seen": 0
}

def parse_fields(line):
    fields = {}

    for key, value in FIELD_RE.findall(line):
        value = value.strip('"')
        fields[key] = value

    return fields

def add_record(record_type, fields):
    activity["records"][record_type].append(fields)
    activity["last_seen"] = time.monotonic()

def build_commandline(records):
    args = []

    for record in records:
        numbered_args = []

        for key, value in record.items():

            if (
                key.startswith("a")
                and key[1:].isdigit()
            ):
                numbered_args.append(
                    (int(key[1:]), value)
                )

        numbered_args.sort()

        for _, value in numbered_args:
            args.append(value)

    if not args:
        return None

    return " ".join(args)

def normalize_activity(log_file):

    records = activity["records"]

    if not records:
        return

    record_types = [
        record_type.lower()
        for record_type in records.keys()
    ]

    output = {
        "type": ",".join(record_types)
    }

    syscall_records = records.get("SYSCALL")

    if syscall_records:
        syscall = syscall_records[0]
        output.update(syscall)

    cwd_records = records.get("CWD")

    if cwd_records:
        cwd = cwd_records[0].get("cwd")

        if cwd:
            output["cwd"] = cwd

    execve_records = records.get("EXECVE")

    if execve_records:
        commandline = build_commandline(
            execve_records
        )

        if commandline:
            output["commandline"] = commandline

    paths = []

    for path_record in records.get("PATH", []):
        name = path_record.get("name")

        if name not in TARGET_PATHS:
            continue

        path = {
            "name": name,
            "inode": path_record.get("inode"),
            "mode": path_record.get("mode"),
            "nametype": path_record.get("nametype")
        }

        path = {
            key: value
            for key, value in path.items()
            if value is not None
        }

        paths.append(path)

    if paths:
        output["paths"] = paths

    proctitle_records = records.get("PROCTITLE")

    if proctitle_records:
        proctitle = proctitle_records[0].get(
            "proctitle"
        )

        if proctitle:
            output["proctitle"] = proctitle

    if not paths:
        return

    log_file.write(
        json.dumps(
            output,
            separators=(",", ":")
        ) + "\n"
    )

    log_file.flush()

def clear_activity():
    activity["records"].clear()
    activity["last_seen"] = 0

def main():
    with open(
        OUTPUT_FILE,
        "a",
        buffering=1
    ) as log_file:

        while True:

            if activity["records"]:
                elapsed = (
                    time.monotonic()
                    - activity["last_seen"]
                )

                if elapsed >= WAIT_TIME:
                    normalize_activity(
                        log_file
                    )

                    clear_activity()

            readable, _, _ = select.select(
                [sys.stdin],
                [],
                [],
                0.1
            )

            if not readable:
                continue

            line = sys.stdin.readline()

            if not line:
                if activity["records"]:

                    normalize_activity(
                        log_file
                    )

                    clear_activity()
                break

            line = line.strip()

            if not line:
                continue

            serial_match = SERIAL_RE.search(line)

            if not serial_match:
                continue

            type_match = TYPE_RE.search(line)

            if not type_match:
                continue

            record_type = type_match.group(1)

            fields = parse_fields(line)

            add_record(
                record_type,
                fields
            )


if __name__ == "__main__":
    main()

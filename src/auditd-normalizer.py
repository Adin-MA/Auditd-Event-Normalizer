
#!/usr/bin/env python3

import json
import re
import sys
import time
import select
import os

from datetime import datetime, timezone
from collections import defaultdict

OUTPUT_FILE = "/var/lib/wazuh/audit-for-manager.json"

EVENT_TIMEOUT = 1.0

# Files/directories whose Auditd events should be retained and enriched.
TARGET_PATHS = {
    # Account databases
    "/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow",
    # Privilege and authentication configuration
    "/etc/sudoers", "/etc/sudoers.d", "/etc/ssh", "/etc/pam.d", "/etc/security",
    # Persistence locations
    "/etc/cron.d", "/etc/cron.daily", "/etc/cron.hourly",
    "/etc/cron.weekly", "/etc/cron.monthly", "/etc/crontab",
    "/var/spool/cron/crontabs", "/etc/systemd/system",
    "/usr/lib/systemd/system",
    "/home/ubuntu/.ssh",
    # Audit configuration
    "/etc/audit",
    # Firewall configuration
    "/etc/ufw", "/etc/nftables.conf", "/etc/iptables",
}

# Selected command-execution events without PATH records.
AUDIT_KEYS = {
    "defense_evasion_audit_tool",
    "defense_evasion_service_tool",
    "firewall_command",
}

ACCOUNT_EVENT_TYPES = {
    "ADD_USER",
    "DEL_USER",
    "ADD_GROUP",
    "DEL_GROUP",
}

SERIAL_RE = re.compile(
    r'msg=audit\(([0-9.]+):(\d+)\)'
)

TYPE_RE = re.compile(
    r'^type=([A-Z_]+)'
)

FIELD_RE = re.compile(
    r'''(\w+)=("(?:\\.|[^"])*"|'(?:\\.|[^'])*'|\S+)'''
)


def parse_fields(line):
    fields = {}

    for key, value in FIELD_RE.findall(line):
        if (
            len(value) >= 2
            and value[0] == value[-1]
            and value[0] in ("'", '"')
        ):
            value = value[1:-1]

        fields[key] = value

    return fields


def is_target_path(name):
    if not name or name == "(null)":
        return False

    for target in TARGET_PATHS:
        if name == target:
            return True
        if name.startswith(target.rstrip("/") + "/"):
            return True
        if name.startswith(target + "+"):
            return True

    return False


def get_event_keys(records):
    keys = set()
    for record_list in records.values():
        for record in record_list:
            value = record.get("key")
            if value:
                keys.update(
                    part.strip()
                    for part in value.split(",")
                    if part.strip()
                )
    return keys


def decode_proctitle(value):
    if not value:
        return None

    try:
        decoded = bytes.fromhex(value)

        return " ".join(
            part.decode("utf-8", errors="replace")
            for part in decoded.split(b"\x00")
            if part
        )

    except ValueError:
        return None


def build_commandline(records):
    args = {}

    for record in records:
        for key, value in record.items():
            if re.fullmatch(r"a\d+", key):
                args[int(key[1:])] = value

    if not args:
        return None

    return " ".join(
        args[index]
        for index in sorted(args)
    )


def get_timestamp(timestamp):
    try:
        epoch = float(timestamp)

        readable = datetime.fromtimestamp(
            epoch,
            timezone.utc
        ).astimezone().isoformat(
            timespec="milliseconds"
        )

        return epoch, readable

    except (ValueError, OverflowError, OSError):
        return None, None


def classify_activity(records, paths, syscall):
    record_types = set(records.keys())
    event_keys = get_event_keys(records)

    account_types = record_types & ACCOUNT_EVENT_TYPES
    if account_types:
        event_type = sorted(account_types)[0]
        descriptions = {
            "ADD_USER": ("account_management", "user_created",
                         "A local user account was created"),
            "DEL_USER": ("account_management", "user_deleted",
                         "A local user account was deleted"),
            "ADD_GROUP": ("account_management", "group_created",
                          "A local group was created"),
            "DEL_GROUP": ("account_management", "group_deleted",
                          "A local group was deleted"),
        }
        category, action, description = descriptions[event_type]
        return {
            "category": category,
            "action": action,
            "description": description
        }

    path_names = [path.get("name", "") for path in paths]

    def touches(targets):
        return any(
            name == target or name.startswith(target.rstrip("/") + "/")
            for name in path_names
            for target in targets
        )

    if "defense_evasion_audit_tool" in event_keys:
        return {
            "category": "defense_evasion",
            "action": "audit_tool_execution",
            "description": "An audit management tool was executed"
        }

    if "defense_evasion_service_tool" in event_keys:
        return {
            "category": "defense_evasion",
            "action": "service_management_execution",
            "description": "The system service management tool was executed"
        }

    if "firewall_command" in event_keys:
        return {
            "category": "firewall",
            "action": "firewall_tool_execution",
            "description": "A firewall management tool was executed"
        }

    if touches({"/etc/audit"}):
        return {
            "category": "defense_evasion",
            "action": "audit_configuration_change",
            "description": "Audit configuration files were accessed or modified"
        }

    if touches({
        "/etc/cron.d", "/etc/cron.daily", "/etc/cron.hourly",
        "/etc/cron.weekly", "/etc/cron.monthly", "/etc/crontab",
        "/var/spool/cron/crontabs", "/etc/systemd/system",
        "/usr/lib/systemd/system", "/home/ubuntu/.ssh/authorized_keys",
    }):
        return {
            "category": "persistence",
            "action": "persistence_configuration_change",
            "description": "A scheduled task, service, or SSH key configuration was accessed or modified"
        }

    if touches({"/etc/ufw", "/etc/nftables.conf", "/etc/iptables"}):
        return {
            "category": "firewall",
            "action": "firewall_configuration_change",
            "description": "Firewall configuration files were accessed or modified"
        }

    account_files = {
        "/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow",
        "/etc/sudoers",
    }
    if any(
        name in account_files
        or name.startswith("/etc/sudoers.d/")
        or name.startswith("/etc/pam.d/")
        or name.startswith("/etc/security/")
        for name in path_names
    ) and syscall in {"open", "openat", "openat2"}:
        return {
            "category": "account_management",
            "action": "account_database_access",
            "description": "A process accessed a local account or privilege database"
        }

    if syscall in {
        "chmod", "fchmod", "fchmodat",
        "chown", "fchown", "fchownat",
    }:
        return {
            "category": "file_integrity",
            "action": "file_metadata_change",
            "description": "A process changed file permissions or ownership"
        }

    if syscall in {"rename", "renameat", "renameat2"}:
        return {
            "category": "file_integrity",
            "action": "file_replacement_or_rename",
            "description": "A process renamed or replaced a monitored file"
        }

    if syscall in {"unlink", "unlinkat", "rmdir"}:
        return {
            "category": "file_integrity",
            "action": "file_removal",
            "description": "A process removed a monitored filesystem object"
        }

    return {
        "category": "file_integrity",
        "action": "monitored_file_activity",
        "description": "A process performed an operation involving a monitored file"
    }


def normalize_activity(event, log_file):
    records = event["records"]

    record_types = list(records.keys())

    syscall_records = records.get("SYSCALL", [])
    path_records = records.get("PATH", [])

    paths = []

    for record in path_records:
        name = record.get("name")

        if not is_target_path(name):
            continue

        paths.append(record.copy())

    # Only retain events relevant to the configured scope.
    has_account_event = bool(
        set(record_types) & ACCOUNT_EVENT_TYPES
    )

    event_keys = get_event_keys(records)
    has_selected_command_event = bool(event_keys & AUDIT_KEYS)

    if not paths and not has_account_event and not has_selected_command_event:
        return

    output = {
        "type": ",".join(
            record_type.lower()
            for record_type in record_types
        ),
        "record_types": record_types,
        "event_id": event["serial"],
        "msg": (
            f"audit({event['timestamp']}:{event['serial']}):"
        )
    }

    epoch, readable_timestamp = get_timestamp(
        event["timestamp"]
    )

    if epoch is not None:
        output["timestamp_epoch"] = epoch

    if readable_timestamp:
        output["timestamp"] = readable_timestamp

    if event_keys:
        output["audit_keys"] = sorted(event_keys)

    # Main syscall information
    if syscall_records:
        syscall = syscall_records[0]

        output.update(syscall)

        syscall_name = syscall.get("SYSCALL")

    else:
        syscall_name = None

        # Preserve fields from standalone account events.
        for record_type in ACCOUNT_EVENT_TYPES:
            if records.get(record_type):
                output.update(
                    records[record_type][0]
                )
                break

    # Current working directory
    cwd_records = records.get("CWD", [])

    if cwd_records:
        cwd = cwd_records[0].get("cwd")

        if cwd:
            output["cwd"] = cwd

    # Relevant filesystem paths
    if paths:
        output["paths"] = paths

    # Process arguments
    execve_records = records.get("EXECVE", [])

    if execve_records:
        commandline = build_commandline(
            execve_records
        )

        if commandline:
            output["commandline"] = commandline

    # 
    proctitle_records = records.get("PROCTITLE", [])

    if proctitle_records:
        proctitle_hex = proctitle_records[0].get(
            "proctitle"
        )

        if proctitle_hex:
            output["proctitle_hex"] = proctitle_hex

            decoded = decode_proctitle(
                proctitle_hex
            )

            if decoded:
                output["proctitle"] = decoded

                if "commandline" not in output:
                    output["commandline"] = decoded

    # Activity classification
    output["activity"] = classify_activity(
        records,
        paths,
        syscall_name
    )

    # Write JSON event
    log_file.write(
        json.dumps(
            output,
            separators=(",", ":")
        ) + "\n"
    )

    log_file.flush()


def create_event(timestamp, serial):
    return {
        "timestamp": timestamp,
        "serial": serial,
        "records": defaultdict(list),
        "last_seen": time.monotonic()
    }


def add_record(events, line):
    serial_match = SERIAL_RE.search(line)
    type_match = TYPE_RE.search(line)

    if not serial_match or not type_match:
        return

    timestamp, serial = serial_match.groups()

    event_key = (timestamp, serial)

    if event_key not in events:
        events[event_key] = create_event(
            timestamp,
            serial
        )

    event = events[event_key]

    record_type = type_match.group(1)
    fields = parse_fields(line)

    event["records"][record_type].append(fields)
    event["last_seen"] = time.monotonic()


def flush_events(events, log_file, force=False):
    current_time = time.monotonic()

    expired = []

    for event_key, event in events.items():
        elapsed = (
            current_time - event["last_seen"]
        )

        if force or elapsed >= EVENT_TIMEOUT:
            normalize_activity(
                event,
                log_file
            )

            expired.append(event_key)

    for event_key in expired:
        del events[event_key]


def main():
    events = {}

    with open(
        OUTPUT_FILE,
        "a",
        buffering=1
    ) as log_file:

        stdin_fd = sys.stdin.fileno()
        buffer = b""

        while True:
            readable, _, _ = select.select(
                [stdin_fd],
                [],
                [],
                0.1
            )

            if readable:
                chunk = os.read(
                    stdin_fd,
                    4096
                )

                if not chunk:
                    break

                buffer += chunk

                while b"\n" in buffer:
                    raw_line, buffer = buffer.split(
                        b"\n",
                        1
                    )

                    line = raw_line.decode(
                        "utf-8",
                        errors="replace"
                    ).strip()

                    if line:
                        add_record(events, line)

            flush_events(
                events,
                log_file
            )

        # Process any remaining input
        if buffer.strip():
            line = buffer.decode(
                "utf-8",
                errors="replace"
            ).strip()

            if line:
                add_record(events, line)

        # Flush remaining events at EOF
        flush_events(
            events,
            log_file,
            force=True
        )


if __name__ == "__main__":
    main()

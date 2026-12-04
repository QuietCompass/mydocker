"""Join the original control pipes, command stdio, and live FD inventories of an accepted soak."""

import argparse
import hashlib
import json
from pathlib import Path
import stat
import tarfile


def require(condition, message):
    if not condition:
        raise ValueError(message)


def stdio(readback, side):
    rows = readback[side]["descriptors"]
    slots = {row["number"]: row for row in rows}
    require(len(slots) == len(rows) and {0, 1, 2} <= slots.keys(), "missing or duplicate descriptor slot")
    pipes = []
    for slot in range(3):
        row = slots[slot]
        require(stat.S_ISFIFO(row["mode"]) and row["kind"] == "pipe", "stdio is not a pipe")
        pipes.append((row["device"], row["inode"]))
    require(len(set(pipes)) == 3, "distinct protocol streams must have distinct pipe objects")
    return pipes


def holder(proc, expected, *, complete=True):
    """Count identified pipe objects, requiring every listed FD for absence or exact inventory claims."""
    keys = [(fd["dev"], fd["inode"]) for fd in proc["open_fd_objects"]]
    require(len(keys) <= proc["fds"], "more descriptor identities than enumerated slots")
    if complete:
        require(len(keys) == proc["fds"], "incomplete descriptor inventory")
    return [keys.count(obj) for obj in expected]


def identity(proc):
    return tuple(proc[key] for key in ("guest_pid", "start_ticks", "pid_namespace", "executable"))


def audit(archive, index, role):
    rows = [row for row in index["gates"] if row["directory"] == role]
    require(len(rows) == 1, "the native index must name the role exactly once")
    accepted = rows[0]
    require(accepted["guest_passed"] and accepted["native_exit"] == accepted["driver_exit"] == 0 and accepted["vm_closed"], "soak did not complete")
    with archive.open("rb") as handle:
        digest = hashlib.file_digest(handle, "sha256").hexdigest()
    require(digest == accepted["archive_sha256"], "guest archive digest mismatch")
    with tarfile.open(archive) as guest:
        names = guest.getnames()
        require(len(names) == len(set(names)), "duplicate archive members")

        def read(name):
            return json.load(guest.extractfile("m5e/evidence/" + name + ".json"))

        gate = read("result")
        e_readback = read("security-readback")
        c_readback = read("command-security-readback")
        cohort = {"candidate": index["production_candidate"], "boot_id": accepted["boot_id"], "vm_uuid": gate["vm_uuid"]}
        for evidence in (gate, e_readback, c_readback):
            require(all(evidence[k] == v for k, v in cohort.items()), "source or guest identity mismatch")
        require(gate["gate"] == "public-executor-stream-soak-v1" and gate["passed"], "unexpected guest scenario")
        e_pipes = stdio(e_readback, "before")
        c_pipes = stdio(c_readback, "before")
        require(e_pipes == stdio(e_readback, "after") and c_pipes == stdio(c_readback, "after"), "stdio identity changed")
        require(set(e_pipes).isdisjoint(c_pipes), "command and executor stdio alias")
        require(all(len(c_readback[side]["descriptors"]) == 3 for side in ("before", "after")), "unexpected fixed command fd")
        command = c_readback["before"]["process"]
        require(identity(command) == identity(c_readback["after"]["process"]), "command birth identity changed")
        require(holder(command, c_pipes) == [1, 1, 1], "command inventory differs from numbered slots")
        base = read("pressure-00-baseline")
        samples = [("baseline", 0, "pressure-00-baseline", base)]
        for rnd in range(1, 9):
            name = f"pressure-{rnd:02d}-paused"
            samples.append(("active", rnd, name, read(name)))
            for window in range(1, 10):
                name = f"soak-{rnd:02d}-{window:02d}"
                samples.append(("active", rnd, name, read(name)["pressure"]))
            name = f"pressure-{rnd:02d}-clean"
            samples.append(("clean", rnd, name, read(name)))
        expected_processes = {name: identity(base[name]) for name in ("executor", "wrapper")}
        for side in ("before", "after"):
            fields = dict(line.split(":", 1) for line in e_readback[side]["status_raw"].splitlines() if ":" in line)
            require(int(fields["Pid"]) == base["executor"]["guest_pid"] and int(fields["PPid"]) == base["wrapper"]["guest_pid"], "executor readback belongs to another process")
        first_active = 0
        incomplete = []
        for phase, rnd, member, sample in samples:
            for name in expected_processes:
                process = sample[name]
                require(identity(process) == expected_processes[name], f"{name} process replaced")
                # In an active window an unrelated FD may close between ReadDir and stat.
                # Positive pipe identities survive that race. Claims of absence still require a complete inventory.
                counts = holder(process, e_pipes, complete=phase != "active" or rnd == 1)
                require(counts == [1, 1, 1], f"{name} lacks an unambiguous observation for each original pipe")
                observed = len(process["open_fd_objects"])
                if observed < process["fds"]:
                    incomplete.append({"member": member, "process": name, "guest_pid": process["guest_pid"],
                                       "enumerated_fds": process["fds"], "identified_fds": observed,
                                       "observed_original_pipe_counts": counts})
            require(sample["attempt_cgroup"] == base["attempt_cgroup"], "original attempt group replaced")
            if rnd == 1 and phase == "active":
                members = [pid for pids in sample["child_groups"].values() for pid in pids]
                require(members == [command["guest_pid"]], "first command group membership differs")
                require(holder(sample["executor"], c_pipes) == [0, 0, 0], "command pipe found in application")
                require(holder(sample["wrapper"], c_pipes)[1:] == [1, 1], "wrapper does not hold command output pipes")
                first_active += 1
            if rnd == 1 and phase == "clean":
                require(not sample["child_groups"], "first command subgroup remains")
                for name in expected_processes:
                    require(holder(sample[name], c_pipes) == [0, 0, 0], "first command stdio retained after cleanup")
        return {**cohort, "role": role, "archive_sha256": digest, "executor_stdio_dev_inode": e_pipes,
                "first_command_stdio_dev_inode": c_pipes, "executor_wrapper_samples": len(samples),
                "first_command_active_samples": first_active, "cleanup_checkpoints": 8,
                "complete_process_inventories": len(samples) * len(expected_processes) - len(incomplete),
                "partial_process_inventories": incomplete,
                "claim": "Every sample identified the three original Executor control/log pipe objects in both named processes. The first command used separate stdio, with stdout/stderr held by the wrapper and none of its stdio held by the Executor in its ten complete active samples. After its cleanup both complete inventories excluded its stdio.",
                "scope": "These inventories cover the two named processes and the first command's three numbered descriptors. They do not enumerate every kernel reference or every peer."}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("native_index", type=Path)
    parser.add_argument("role_directory", type=Path)
    args = parser.parse_args()
    role = "/".join(args.role_directory.resolve().parts[-2:])
    result = audit(args.role_directory / "evidence.tar.gz", json.loads(args.native_index.read_bytes()), role)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()

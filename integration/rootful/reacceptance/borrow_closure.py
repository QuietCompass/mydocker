"""Match numeric pidfd_getfd and close records for one observed runtime process."""
import argparse
import hashlib
import json
from pathlib import Path


ARG_COUNTS = {
    "pidfd_getfd": 3, "close": 1, "close_range": 3, "dup": 1, "dup2": 2,
    "dup3": 3, "fcntl": 2, "unshare": 1, "clone": 1, "clone3": 0,
    "fork": 0, "vfork": 0, "execve": 0, "execveat": 0,
}
CLONE_FILES = 0x400
CLONE_THREAD = 0x10000
F_DUPFD_COMMANDS = (0, 1030)  # F_DUPFD and F_DUPFD_CLOEXEC on Linux amd64.


def natural(value):
    return type(value) is int and 0 <= value < 2**64


def calls_from_records(scope, events):
    """Recover ordered entry/return intervals without inventing missing syscall edges."""
    if (scope.get("schema") != 1 or scope.get("vcpu") != 1
            or scope.get("original_verified") is not True or not natural(scope.get("tgid"))
            or scope["tgid"] == 0 or not natural(scope.get("lost"))
            or not natural(scope.get("recorded")) or scope["recorded"] != len(events)):
        raise ValueError("invalid owner identity or observation bounds")
    calls = []
    pending = {}
    for seq, event in enumerate(events, 1):
        call, tid, phase = event["call"], event["tid"], event["phase"]
        if (call not in ARG_COUNTS or event["seq"] != seq or event["tgid"] != scope["tgid"]
                or not natural(tid) or tid == 0):
            raise ValueError("mixed owner, invalid sequence, TID, or interface")
        if phase == "enter":
            args = event["args"]
            if (tid in pending or len(args) != ARG_COUNTS[call]
                    or any(not natural(arg) for arg in args)):
                raise ValueError("invalid or overlapping syscall entry")
            item = dict(call=call, tid=tid, args=args, start=seq, end=len(events)+1, rc=None)
            calls.append(item)
            pending[tid] = item
        elif phase == "exit":
            rc = event["return"]
            if type(rc) is not int or not -(2**63) <= rc < 2**63:
                raise ValueError("invalid syscall return")
            item = pending.pop(tid, None)
            if item is None:
                item = dict(call=call, tid=tid, args=None, start=0)
                calls.append(item)
            if item["call"] != call:
                raise ValueError("exit belongs to a different syscall")
            item.update(end=seq, rc=rc)
        else:
            raise ValueError("unknown syscall phase")
    return calls


def possible_table_change(item):
    """Flag operations whose result could change the monitored table's membership."""
    name, args, rc = item["call"], item["args"], item["rc"]
    if rc is not None and rc < 0:
        return False
    if name in ("clone3", "execve", "execveat"):
        return True
    if name == "clone":
        # A shared table outside the group or a separate one inside it breaks
        # the census invariant. Ordinary threads and independent children preserve it.
        return args is None or bool(args[0] & CLONE_FILES) != bool(args[0] & CLONE_THREAD)
    if name == "unshare":
        return args is None or args[0] & CLONE_FILES != 0
    return name == "close_range" and (args is None or args[2] & 2 != 0)


def touches_slot(item, fd):
    """Include explicit overwrites and positive evidence that a number was reallocated."""
    name, args, rc = item["call"], item["args"], item["rc"]
    if name == "close":
        return args is None or args[0] == fd
    if name == "close_range":
        return args is None or args[0] <= fd <= args[1]
    if name in ("dup2", "dup3"):
        return args is None or (args[0] != args[1] and args[1] == fd)
    if name in ("dup", "pidfd_getfd"):
        return rc in (None, fd)
    return name == "fcntl" and (args is None or args[1] in F_DUPFD_COMMANDS) and rc in (None, fd)


def table_baselines(scope):
    """Validate the ordered, quiescent all-task table censuses from this observer."""
    latest = scope.get("private_table_at_seq")
    if latest is not None and (not natural(latest) or latest > scope["recorded"] + scope["lost"]):
        raise ValueError("invalid table census sequence")
    if "private_table_samples" not in scope:
        return [] if latest is None else [latest]
    samples = scope["private_table_samples"]
    if (not isinstance(samples, list) or not samples or samples[-1] != latest
            or any(not natural(seq) for seq in samples)
            or any(a >= b for a, b in zip(samples, samples[1:]))):
        raise ValueError("invalid table census sequence")
    return samples


def analyze(scope, events):
    """Classify each original FD generation within this process and this observation window."""
    calls = calls_from_records(scope, events)
    baselines = table_baselines(scope)
    first_seen = {}
    for event in events:
        first_seen.setdefault(event["tid"], event["seq"])
    changes = [item for item in calls if possible_table_change(item)]
    attempts = [item for item in calls if item["call"] == "pidfd_getfd" and item["start"]]
    rows = []
    for generation, original in enumerate(attempts, 1):
        fd = original["rc"]
        row = dict(acquisition=generation, acquire_enter=original["start"], acquire_exit=None,
                   close_enter=None, close_exit=None, state="unknown", reason="missing acquisition return")
        rows.append(row)
        if fd is None:
            continue
        row.update(acquire_exit=original["end"], returned_fd=fd)
        if fd < 0:
            row.update(state="acquisition_failed", reason="kernel returned an error")
            continue
        if scope["lost"]:
            row["reason"] = "event loss"
            continue
        candidates = sorted((item for item in calls if item is not original
                             and item["end"] >= original["start"] and touches_slot(item, fd)),
                            key=lambda item: (item["start"], item["end"]))
        if not candidates:
            row["reason"] = "no matching close observed"
            continue
        close = candidates[0]
        if (close["call"] != "close" or close["args"] is None
                or close["start"] <= original["end"] or close["rc"] != 0):
            row["reason"] = "ambiguous slot operation or missing successful close"
            continue
        if any(item["start"] <= close["end"] for item in candidates[1:]):
            row["reason"] = "overlapping operation on the same slot"
            continue
        # An exec before acquisition establishes a fresh file table. An
        # unknown clone/share after the last such boundary may still be live.
        latest_exec = max((item["end"] for item in changes
                           if item["call"] in ("execve", "execveat") and item["rc"] == 0
                           and item["end"] < original["start"]), default=-1)
        row.update(observed_close_enter=close["start"], observed_close_exit=close["end"],
                   observed_close_return=0)
        initial = max((seq for seq in baselines if seq < original["start"]), default=-1)
        established = max(initial, latest_exec)
        if scope.get("pid_wrap_excluded") is not True or established < 0:
            row["reason"] = "original numeric PID or initial private file table not established"
            continue
        if any(item["end"] > established and item["start"] <= close["end"]
               for item in changes):
            row["reason"] = "file table sharing or exec is uncertain"
            continue
        if close["tid"] == original["tid"]:
            row.update(state="observed_same_thread_close", reason="same returned slot and thread")
        elif ("private_table_samples" not in scope or initial < latest_exec
              or max(first_seen[original["tid"]], first_seen[close["tid"]]) > initial):
            row["reason"] = "different threads without a common all-task table census"
            continue
        else:
            row.update(state="observed_shared_table_close", reason="different threads in the verified shared table")
        row.update(table_established_at=established, close_enter=close["start"],
                   close_exit=close["end"], close_return=0)
    return {"schema": 1, "lost": scope["lost"], "acquisitions": rows,
            "unmatched_initial_returns": sum(item["start"] == 0 for item in calls),
            "unfinished_calls": sum(item["rc"] is None for item in calls),
            "scope": "Original returned slots in the selected shim only. External handles and the last reference to any object are outside this observation."}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scope", type=Path)
    parser.add_argument("events", type=Path)
    parser.add_argument("--check", type=Path, metavar="SUMMARY",
                        help="verify original hashes and the published register against a saved summary")
    options = parser.parse_args()
    scope, events = options.scope.read_bytes(), options.events.read_bytes()
    register = analyze(json.loads(scope), json.loads(events))
    if options.check:
        summary = json.loads(options.check.read_bytes())
        hashes = summary["originals_sha256"]
        if (hashes["borrow-scope.json"] != hashlib.sha256(scope).hexdigest()
                or hashes["borrow-events.json"] != hashlib.sha256(events).hexdigest()
                or summary["register"] != register):
            parser.exit(1, "Hash or register mismatch.\n")
    print(json.dumps(register, indent=2))


if __name__ == "__main__":
    main()

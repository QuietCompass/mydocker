"""Replay the original Stream slot register and independently identify ordinary thread births."""
import argparse
from collections import defaultdict
import hashlib
import importlib.util
import json
from pathlib import Path

# Isolated Python (-I) excludes the script directory from the module search path.
spec = importlib.util.spec_from_file_location("borrow_closure", Path(__file__).with_name("borrow_closure.py"))
closure = importlib.util.module_from_spec(spec)
spec.loader.exec_module(closure)

FORK_FIELDS = {"raw_seq", "after_syscalls", "tgid", "parent_tid", "child_tid"}


def fork_records(scope, syscall_count):
    """Validate the two record counts, the kernel sequence and its projection onto syscall records."""
    if scope.get("fork_tracepoint") != "sched/sched_process_fork.parent_pid,child_pid":
        raise ValueError("missing the scoped sched_process_fork tracepoint")
    records = scope["forks"]
    total = scope["kernel_records"]
    if not isinstance(records, list) or not closure.natural(total) or total != syscall_count + len(records):
        raise ValueError("kernel and syscall record counts disagree")
    children = set()
    last = 0
    for index, record in enumerate(records, 1):
        if set(record) != FORK_FIELDS or any(not closure.natural(value) for value in record.values()):
            raise ValueError("invalid fork record")
        parent, child = record["parent_tid"], record["child_tid"]
        seq = record["raw_seq"]
        if (record["tgid"] != scope["tgid"] or not parent or not child or parent == child or child in children
                or not last < seq <= total or record["after_syscalls"] != seq - index):
            raise ValueError("ambiguous task identity or fork position")
        children.add(child)
        last = seq
    samples = scope["private_table_raw_samples"]
    if (not isinstance(samples, list) or any(not closure.natural(point) or point > total for point in samples)
            or any(a >= b for a, b in zip(samples, samples[1:]))):
        raise ValueError("invalid kernel census sequence")
    projected = [point - sum(rec["raw_seq"] <= point for rec in records) for point in samples]
    if sorted(set(projected)) != closure.table_baselines(scope):
        raise ValueError("kernel and syscall census positions disagree")
    return records


def confirmed_forks(scope, events):
    """Associate the parent's ordinary clone with the child's first return using kernel-observed TIDs."""
    if scope["lost"] or scope.get("original_exited") is not True or scope.get("pid_wrap_excluded") is not True:
        return []
    forks = fork_records(scope, len(events))
    calls = closure.calls_from_records(scope, events)
    by_parent = defaultdict(list)
    for call in calls:
        if (call["call"] == "clone" and call["start"] and call["rc"] is not None and call["rc"] > 0
                and call["args"][0] & closure.CLONE_FILES and call["args"][0] & closure.CLONE_THREAD):
            by_parent[call["tid"]].append(call)
    first = {}
    for event in events:
        first.setdefault(event["tid"], event)
    result = []
    for fork in forks:
        parent, child, pos = fork["parent_tid"], fork["child_tid"], fork["after_syscalls"]
        candidates = [call for call in by_parent[parent] if call["start"] <= pos < call["end"]]
        if len(candidates) != 1:
            continue
        call, = candidates
        if sum(f["parent_tid"] == parent and call["start"] <= f["after_syscalls"] < call["end"] for f in forks) != 1:
            continue
        event = first.get(child)
        if (event is None or event["seq"] <= pos or event["call"] != "clone"
                or event["phase"] != "exit" or event["return"] != 0):
            continue
        # The positive parent return may use the caller's nested PID namespace.
        # Identity for both ends comes from the kernel tracepoint in the observer's namespace.
        result.append(dict(parent_tid=parent, child_tid=child, parent_enter=call["start"], parent_exit=call["end"],
                           flags=call["args"][0], parent_return=call["rc"], fork_raw_seq=fork["raw_seq"],
                           after_syscalls=pos, child_first_exit=event["seq"]))
    return result


def replay(scope, events):
    """Preserve the original slot analyzer's verdicts and return independently observed fork evidence."""
    register = closure.analyze(scope, events)
    return {"observed_acquisitions": register["acquisitions"], "confirmed_kernel_forks": confirmed_forks(scope, events)}


def check_receipt(result, scope, scope_bytes, event_bytes, receipt):
    """Compare the two original hashes, their window and every published slot and lineage row."""
    expected = {
        "node-audit/borrow-scope.json": hashlib.sha256(scope_bytes).hexdigest(),
        "node-audit/borrow-events.json": hashlib.sha256(event_bytes).hexdigest(),
    }
    if any(receipt["originals_sha256"].get(name) != sha for name, sha in expected.items()):
        raise ValueError("original hash mismatch")
    fields = dict(kernel_events=scope["kernel_records"], syscall_records=scope["recorded"],
                  lost=scope["lost"], original_exited=scope["original_exited"], **result)
    if any(receipt.get(key) != value for key, value in fields.items()):
        raise ValueError("published window, slot or fork evidence differs")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scope", type=Path)
    parser.add_argument("events", type=Path)
    parser.add_argument("--check", type=Path, metavar="RESULT", help="check the two raw files against the published receipt")
    args = parser.parse_args()
    scope_bytes, event_bytes = args.scope.read_bytes(), args.events.read_bytes()
    scope, events = json.loads(scope_bytes), json.loads(event_bytes)
    try:
        result = replay(scope, events)
        if args.check:
            check_receipt(result, scope, scope_bytes, event_bytes, json.loads(args.check.read_bytes()))
    except (KeyError, TypeError, ValueError) as exc:
        parser.exit(1, f"Cannot verify Stream evidence: {exc}\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()

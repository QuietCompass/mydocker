"""Bind public executor and command observations to the frozen Create-time policy.

Usage: python3 executor_policy_binding.py NATIVE_INDEX ROLE EVIDENCE_TAR_GZ
The Go resolver runs offline in this repository and never installs a profile.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tarfile


ROOT = Path(__file__).resolve().parents[3]
GUEST = "m5e/evidence/"
HARNESS = "opt/m5-public-executor/evidence/"
RESOLVER = "./integration/rootful/reacceptance/testdata/resolve_policy"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def check(condition, message):
    if not condition:
        raise ValueError(message)


def unique(items, message):
    items = list(items)
    check(len(items) == 1, message)
    return items[0]


def read_members(path, members):
    data = {}
    with tarfile.open(path, "r:gz") as archive:
        for item in archive:
            if item.name in members:
                check(item.isfile() and item.name not in data, "non-regular or duplicate " + item.name)
                data[item.name] = archive.extractfile(item).read()
    check(set(data) == members, "missing requested archive member")
    return data


def verify_source(before, after):
    check(before == after, "guest source changed during the native run")
    # Include the whole internal tree so newly added code cannot silently enter
    # the policy resolver through dependencies, build tags, embedded data or assembly.
    production = {name: value for name, value in before.items()
                  if name.startswith("internal/") or name in ("go.mod", "go.sum")}
    current = {p.relative_to(ROOT).as_posix() for p in (ROOT / "internal").rglob("*") if p.is_file()}
    check(current | {"go.mod", "go.sum"} == set(production), "internal source file set changed")
    for name, expected in production.items():
        check(digest((ROOT / name).read_bytes()) == expected, "source no longer matches guest: " + name)
    return len(production)


def resolve(binding, spec, scope):
    env = dict(os.environ, GOWORK="off", GOTOOLCHAIN="local", GOPROXY="off", GOMAXPROCS="1",
               GOFLAGS="-mod=readonly -p=1 -buildvcs=false")
    selectors = {"Scope": scope, "UID": binding["uid"], "GID": binding["gid"],
                 "Filters": binding["filter_family"], "Rootfs": spec["rootfs_view"]["profile"],
                 "Guard": spec["limits"]["storage"]["execution_guard"]}
    result = subprocess.run(["go", "run", RESOLVER], cwd=ROOT, env=env, check=True,
                            input=json.dumps(selectors).encode(), stdout=subprocess.PIPE)
    return json.loads(result.stdout)


def verify_policy(resolved, executor, command, receipt, rootfs, scope):
    policy = resolved["AppArmor"]
    attributes = receipt["attributes"]
    check((executor["actor_birth_sha256"], executor["actor_incarnation"]) ==
          (attributes["actor_birth_sha256"], attributes["actor_incarnation"]), "actor ownership mismatch")
    namespace = "mydocker-" + digest((attributes["actor_incarnation"] + "\0" +
                                      attributes["actor_birth_sha256"]).encode())
    check(digest(policy["source"].encode()) == policy["source_sha256"], "resolved policy hash mismatch")
    roles = {"executor": policy["executor_profile"], "command": policy["command_profile"]}
    # Preserve each generated profile's raw bytes, including its header and closing newline.
    source = policy["source"]
    profiles = list(re.finditer(r'^profile "([^"\n]+)" flags=\(mediate_deleted\) \{\n.*?^\}\n', source, re.M | re.S))
    check(len(profiles) == len(re.findall(r"^profile ", source, re.M)) == 2 and
          {part.group(1) for part in profiles} == set(roles.values()), "unexpected AppArmor profile structure")
    body = {part.group(1): part.group() for part in profiles}
    command_lines = [s.strip() for s in body[roles["command"]].splitlines()[1:-1] if s.strip()]
    control = resolved["ControlRoot"]
    target_source = "internal/slim/storage_actor_pivot_mounts_linux_amd64.go"
    target = unique(re.findall(r'^const storageActorOldRootTarget = "([^"\n]+)"$',
                               (ROOT / target_source).read_text(), re.M), "missing registered oldroot target")
    check(control == "/run/mydocker-executor/control" and Path(target).parent.as_posix() == control and
          Path(target).name == "oldroot", "production pivot target and policy directory disagree")
    denial = "deny " + control + "{,/**} rwklmx,"
    control_profiles = {}
    for role, name in roles.items():
        rule = unique((line for line in body[name].splitlines() if line.strip() == denial),
                      "missing or duplicate protected control rule in " + role)
        control_profiles[role] = {"profile": name, "profile_source_sha256": digest(body[name].encode()),
                                  "profile_source_bytes": len(body[name].encode()), "deny_rule_raw": rule}
    unix_rules = [s for s in command_lines if s.startswith("unix")]
    check(unix_rules == ["unix (create,bind,listen,shutdown,getattr,setattr,getopt,setopt),"],
          "unexpected Unix communication policy")
    required = {"deny /run/mydocker-executor/control{,/**} rwklmx,",
                "deny /run/mydocker-executor{,/**} rwklmx,", "deny /proc/[0-9]*/** rwklmx,",
                "deny ptrace (read,trace),", 'deny signal (send) peer="' + policy["executor_profile"] + '",'}
    check(required.issubset(command_lines), "required command deny rules absent")
    stack = resolved["FilterStack"]
    views = ((executor, policy["executor_profile"], stack[:2]), (command, policy["command_label"], stack))
    for evidence, suffix, expected_stack in views:
        check(evidence["expected_policy_source_sha256"] == policy["source_sha256"] and
              evidence["intended_seccomp_stack"] == expected_stack, "launch policy digest mismatch")
        check((evidence["uid"], evidence["gid"]) == (policy["uid"], policy["gid"]), "credential mismatch")
        for sample in (evidence["before"], evidence["after"]):
            check(sample["label_raw"].strip() == ":" + namespace + ":" + suffix + " (enforce)",
                  "kernel label differs from owner-scoped policy")
            counts = re.findall(r"^Seccomp_filters:\s+(\d+)\s*$", sample["status_raw"], re.M)
            check(counts == [str(len(expected_stack))], "kernel filter count mismatch")
            check(sample["namespaces"]["mnt"]["inode"] == rootfs["mount_namespace_inode"],
                  "kernel mount namespace differs from the persisted rootfs view")
    return {"scope": scope, "namespace": namespace, "source_sha256": policy["source_sha256"],
            "policy_feature_abi": policy["policy_feature_abi"],
            "policy_feature_sha256": policy["policy_feature_sha256"], "intended_seccomp_stack": stack,
            "protected_control": {"directory": control, "retained_oldroot_target": target,
                                  "pivot_target_source": target_source, "profiles": control_profiles},
            "command_unix_rules": unix_rules, "command_explicit_denials_checked": sorted(required),
            "originals_with_two_enforcing_readbacks": ["executor", "command"]}


def verify_device_view(resolved, rootfs, command):
    plan = resolved["Rootfs"]
    check(resolved["RootfsSHA256"] == rootfs["plan_sha256"] and
          rootfs["ptmx_link_target"] == plan["ptmx_link_target"], "rootfs view differs from resolved plan")
    dev, pts, ptmx, mount = (rootfs[k] for k in ("dev", "devpts", "ptmx", "mount"))
    check(dev["filesystem_magic"] == 0x01021994 and pts["filesystem_magic"] == ptmx["filesystem_magic"] == 0x1cd1,
          "unexpected private device filesystem")
    check(mount["mount_id"] == pts["mount_id"] == ptmx["mount_id"] and mount["parent_mount_id"] == dev["mount_id"],
          "unexpected parent-child mount identity")
    check((ptmx["rdevice_major"], ptmx["rdevice_minor"]) == (5, 2), "unexpected ptmx device")
    check((mount["target"], mount["source"], mount["filesystem"], mount["root"]) ==
          (plan["mount_target"], plan["mount_source"], plan["filesystem"], "/"), "devpts source or target changed")
    options = set(mount["mount_options"])
    for option, requested in (("nosuid", plan["mount_nosuid"]), ("noexec", plan["mount_noexec"]),
                              ("nodev", plan["mount_nodev"]), ("relatime", plan["mount_relatime"])):
        check((option in options) == requested, "devpts option mismatch: " + option)
    check(set(mount["super_options"]) == {"rw", "mode=%o" % plan["slave_mode"],
          "ptmxmode=%o" % plan["ptmx_mode"], "max=%d" % plan["pty_limit"]}, "devpts super options differ")
    for sample in (command["before"], command["after"]):
        check(sample["private_devices"] == {"dev": dev, "dev/pts": pts, "dev/pts/ptmx": ptmx},
              "command device object differs from runtime rootfs receipt")
    return {"plan_sha256": rootfs["plan_sha256"], "mount_namespace_inode": rootfs["mount_namespace_inode"],
            "dev_mount_id": dev["mount_id"], "devpts_mount": mount, "ptmx_link_target": rootfs["ptmx_link_target"]}


def verify(index_path, role, archive):
    index = json.loads(index_path.read_bytes())
    entry = unique((r for r in index["gates"] if r["directory"] == role), "role must occur once in native index")
    archive_hash = digest(archive.read_bytes())
    check(entry["archive_sha256"] == archive_hash and entry["native_exit"] == entry["driver_exit"] == 0 and
          entry["vm_closed"] and entry["guest_passed"], "archive not tied to a successful closed role")
    names = ("result", "created-state", "stream-stress-live-summary", "security-readback",
             "command-security-readback", "present", "absent")
    members = {GUEST + n + ".json" for n in names} | {HARNESS + "source-" + v + ".json" for v in ("before", "after")}
    data = read_members(archive, members)
    files = verify_source(*(json.loads(data[HARNESS + "source-" + v + ".json"]) for v in ("before", "after")))
    gate, state, summary, executor, command, present, absent = (json.loads(data[GUEST + n + ".json"]) for n in names)
    check(gate["candidate"] == index["production_candidate"] and entry["boot_id"] == gate["boot_id"] and
          gate["passed"] and gate["gate"] == entry["native_gate"], "guest and index disagree")
    for key in ("candidate", "boot_id", "vm_uuid"):
        check(gate[key] == executor[key] == command[key], "run identity mismatch: " + key)
    runtime = summary["runtime"]
    check(runtime["state"] == "running", "runtime was not running")
    attempt = unique((v for v in state["payload"]["container_attempts"]
                      if v["container_attempt"]["attempt"]["id"] == runtime["attempt_id"]), "original Attempt missing")
    container = attempt["container_attempt"]["container"]
    check(container["id"] == summary["container"]["id"] == runtime["container_id"] and
          container["sandbox_id"] == runtime["sandbox_id"], "container identity mismatch")
    receipt = unique((r for r in attempt["host_resources"] if r["kind"] == "rootfs_mount"), "rootfs receipt missing")
    attributes = receipt["attributes"]
    check(receipt["adopted"] and receipt["owner"] == runtime["owner"] == executor["owner"] == command["owner"] and
          attributes["rootfs_evidence_sha256"] == runtime["rootfs"]["evidence_sha256"], "unbound rootfs receipt")
    check(present["rootfs_mount"] == {"presence": "present", "verified": True, "evidence_sha256": receipt["evidence_sha256"]}
          and absent["rootfs_mount"] == {"presence": "absent", "verified": True}, "rootfs receipt lifecycle mismatch")
    scope = attributes["wrapper_evidence_sha256"]
    check(scope == runtime["wrapper_evidence_sha256"] == executor["wrapper_evidence_sha256"], "wrapper scope mismatch")
    binding = attempt["executor_binding"]
    check(binding["executable_sha256"] == executor["executable_sha256"], "executor executable changed")
    resolved = resolve(binding, container["spec"], scope)
    rootfs = runtime["rootfs"]["rootfs_view"]
    return {"candidate": gate["candidate"], "role": role, "boot_id": gate["boot_id"], "vm_uuid": gate["vm_uuid"],
            "archive_sha256": archive_hash, "members_sha256": {n: digest(data[n]) for n in sorted(data)},
            "matching_internal_and_module_files": files, "rootfs_receipt_sha256": receipt["evidence_sha256"],
            "policy": verify_policy(resolved, executor, command, receipt, rootfs, scope),
            "devices": verify_device_view(resolved, rootfs, command),
            "assurance": {"kernel_profile_binary_recovered_from_archive": False,
                          "seccomp_instruction_bytes_recovered_from_kernel": False,
                          "all_descendants_fd_provenance_established": False,
                          "closed_reference_domain": False, "hostile_workload_ready": False}}


if __name__ == "__main__":
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("native_index", type=Path)
    args.add_argument("role")
    args.add_argument("archive", type=Path)
    opts = args.parse_args()
    print(json.dumps(verify(opts.native_index, opts.role, opts.archive), indent=2, sort_keys=True))

"""Read-only evidence for the fixed public OCI two-boot Workspace fixture."""
import array
import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def token(source):
    value = source["owner"]["token"]
    require(isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value), "Workspace create token")
    return value


def bindings(state, publication, application, fs_uuid, boot):
    """Bind one live signed lease to its original durable quota reservation and child."""
    payload = state["payload"]
    w, = payload["workspaces"]
    lease, = payload["workspace_attachments"]
    pair, = payload["container_attempts"]
    source = publication["source"]
    owner = source["owner"]
    quota = publication["quota"]
    reservation = quota["reservation"]
    intent = reservation["intent"]
    app = application["owner"]
    require(len(pair["host_resources"]) == 11 and w["source"] == lease["source"] == source, "original source or receipts")
    require(w["workspace"]["phase"] == "ready" and w["owner"] == owner and source["schema_version"] == 2, "Workspace source")
    require((lease["workspace_id"], lease["sandbox_id"], lease["container_id"], lease["attempt_id"],
             lease["target"], lease["mode"], lease["state"]) ==
            ("smoke-workspace", "smoke-sandbox", "smoke-container", "smoke-attempt", "/workspace", "rw", "attached"),
            "active RW lease")
    require(owner["operation_id"] == "op-smoke-workspace" and lease["owner"]["operation_id"] == "op-smoke-create" and
            owner["target"] == {"kind": "workspace", "id": lease["workspace_id"]} and
            source["workspace_id"] == w["workspace"]["id"] == lease["workspace_id"], "original public owners")
    require(lease["effects_started"] and "release" not in lease and
            set(lease["kernel"]) == {"schema_version", "pin_intent", "mount_intent"}, "release or missing kernel intent")
    for field, kind in (("pin", "workspace_namespace_pin"), ("mount", "workspace_mount")):
        r = lease[field]
        require(r["kind"] == kind and r["owner"] == lease["owner"] and
                r["attributes"]["attempt_id"] == lease["attempt_id"], "original attachment receipt")
    require(lease["pin"]["attributes"]["workspace_binding_sha256"] == lease["mount"]["attributes"]["workspace_binding_sha256"], "pin/mount binding")
    require(source["filesystem_type"] == "ext4" and source["filesystem_uuid"] == reservation["root"]["filesystem_uuid"] ==
            fs_uuid.replace("-", "") and reservation["epoch"]["boot_id"] == boot, "original filesystem and boot")
    require(source["uid"] == source["gid"] == 26000 and intent["owner_token"] == token(source) and
            intent["target"] == owner["target"] and intent["operation_id"] == owner["operation_id"] and
            intent["sandbox_id"] == lease["sandbox_id"] and intent["attempt_id"] == "", "quota owner")
    require(publication["request"]["owner"] == owner and publication["request"]["workspace_id"] == lease["workspace_id"] and
            quota["binding"]["parent"] == source["parent"] and
            quota["binding"]["leaves"][0]["identity"] == source["data"] and reservation["project_id"] == 50010, "original quota project")
    compact = json.dumps({"request": publication["request"], "authority": quota}, separators=(",", ":")).encode()
    require(source["quota_sha256"] == sha(compact), "quota commitment")
    require(app["sandbox_id"] == lease["sandbox_id"] and app["attempt_id"] == lease["attempt_id"] and
            re.fullmatch("[0-9a-f]{48}", app["incarnation"]), "original application")
    return source, reservation["project_id"], ("public Workspace I/O " + app["incarnation"] + "\n").encode()


def capture(quota_root, source):
    """Open only fixed children relative to verified directory FDs. Read xattrs and bytes without replay."""
    with contextlib.ExitStack() as handles:
        def open_fd(name, parent=None, directory=True):
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
            fd = os.open(name, flags | (os.O_DIRECTORY if directory else 0), dir_fd=parent)
            handles.callback(os.close, fd)
            return fd

        def identity(fd):
            st = os.fstat(fd)
            require(st.st_dev == device, "different device")
            version = array.array("l", [0])
            fcntl.ioctl(fd, 0x80087601, version, True)  # FS_IOC_GETVERSION
            fsx = bytearray(28)
            fcntl.ioctl(fd, 0x801c581f, fsx, True)  # FS_IOC_FSGETXATTR
            return dict(inode=st.st_ino, generation=version[0] & 0xffffffff, mode=st.st_mode,
                        uid=st.st_uid, gid=st.st_gid, project_id=struct.unpack_from("=I", fsx, 12)[0])

        def regular(fd, cap, uid):
            st = os.fstat(fd)
            require(stat.S_ISREG(st.st_mode) and st.st_dev == device and st.st_uid == uid and
                    st.st_nlink == 1 and 0 < st.st_size <= cap, "unexpected file")
            data = os.read(fd, cap + 1)
            require(len(data) == st.st_size, "file changed")
            return data

        q = open_fd(quota_root)
        device = os.fstat(q).st_dev
        base = open_fd("held-workspaces", q)
        original = token(source)
        parent = open_fd("quota-data-" + original, base)
        data = open_fd("data", parent)
        marker = open_fd("executor-io-readback", data, False)
        history = open_fd("quota-history-" + original, base)
        files = sorted(os.listdir(history))
        require(len(files) <= 32 and "ready.json" in files and not {"release.json", "retired.json"} & set(files),
                "unexpected quota history")
        ready = regular(open_fd("ready.json", history, False), 65536, 0)
        return {"identities": {k: identity(fd) for k, fd in (("storage_root", base), ("parent", parent), ("data", data), ("marker", marker))},
                "history_files": files, "ready_sha256": sha(ready), "marker": regular(marker, 256, 26000).decode("ascii")}


def validate_files(facts, source, project, marker, native_marker, raw_publication):
    """Check disk witnesses against native Go observations without comparing per-boot mount IDs."""
    require(facts["ready_sha256"] == sha(raw_publication) and facts["marker"].encode() == marker and
            native_marker["sha256"] == sha(marker) and native_marker["bytes"] == len(marker) and native_marker["source"] == source, "retained bytes")
    for name in ("storage_root", "parent", "data"):
        observed = facts["identities"][name]
        require(source[name] == {k: observed[k] for k in ("inode", "generation")} and
                stat.S_ISDIR(observed["mode"]), "original directory " + name)
    data, leaf = facts["identities"]["data"], facts["identities"]["marker"]
    require(data["project_id"] == leaf["project_id"] == project and data["uid"] == data["gid"] == 26000 and
            leaf["mode"] == stat.S_IFREG | 0o600 and leaf["uid"] == leaf["gid"] == 26000 and
            all(native_marker["file"][k] == leaf[k] for k in ("inode", "uid", "gid", "mode")), "original marker identity")


def observe(state_raw, raw_publication, ready, marker, fs_uuid, boot, quota_root=Path("/m5q")):
    """Capture the original on either boot and preserve its stable facts for a host-side comparison."""
    source, project, payload = bindings(json.loads(state_raw), json.loads(raw_publication), ready, fs_uuid, boot)
    facts = capture(quota_root, source)
    validate_files(facts, source, project, payload, marker, raw_publication)
    return {"state_sha256": sha(state_raw), "files": facts}

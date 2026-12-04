"""Ordinary offline tests for retained Workspace identity on two boots."""
import copy
import json
import unittest
from unittest.mock import patch

import active_workspace_boot as proof


def fixtures():
    fs = "01234567-89ab-4def-8abc-0123456789ab"
    boot = "01234567-89ab-4def-8abc-0123456789ac"
    owner = {"token": "a"*64, "target": {"kind": "workspace", "id": "smoke-workspace"}, "operation_id": "op-smoke-workspace"}
    start = {"operation_id": "op-smoke-create"}
    ids = {name: {"inode": i+2, "generation": i+3} for i, name in enumerate(("storage_root", "parent", "data"))}
    request = {"owner": owner, "workspace_id": "smoke-workspace"}
    source = dict(ids, schema_version=2, owner=owner, workspace_id="smoke-workspace", uid=26000, gid=26000,
                  filesystem_uuid=fs.replace("-", ""), filesystem_type="ext4")
    reservation = {"project_id": 50010, "root": {"filesystem_uuid": source["filesystem_uuid"]}, "epoch": {"boot_id": boot},
                   "intent": dict(owner_token=owner["token"], target=owner["target"], operation_id=owner["operation_id"],
                                  sandbox_id="smoke-sandbox", attempt_id="")}
    quota = {"reservation": reservation, "binding": {"parent": ids["parent"], "leaves": [{"identity": ids["data"]}]}}
    source["quota_sha256"] = proof.sha(json.dumps({"request": request, "authority": quota}, separators=(",", ":")).encode())
    pub = dict(source=source, quota=quota, request=request)
    lease = dict(workspace_id="smoke-workspace", sandbox_id="smoke-sandbox", attempt_id="smoke-attempt", container_id="smoke-container",
                 target="/workspace", mode="rw", state="attached", owner=start, source=source, effects_started=True,
                 kernel={"schema_version": 1, "mount_intent": {}, "pin_intent": {}})
    for field, kind in (("pin", "workspace_namespace_pin"), ("mount", "workspace_mount")):
        lease[field] = dict(kind=kind, owner=start, attributes=dict(attempt_id="smoke-attempt", workspace_binding_sha256="a"*64))
    state = {"payload": {"workspaces": [dict(source=source, workspace={"phase": "ready", "id": "smoke-workspace"}, owner=owner)],
                         "workspace_attachments": [lease], "container_attempts": [{"host_resources": list(range(11))}]}}
    ready = {"owner": {"attempt_id": "smoke-attempt", "sandbox_id": "smoke-sandbox", "incarnation": "ad"*24}}
    data = "public Workspace I/O " + ready["owner"]["incarnation"] + "\n"
    physical = {k: dict(v, mode=0o40700, uid=26000 if k == "data" else 0, gid=26000 if k == "data" else 0,
                        project_id=50010 if k == "data" else 0) for k, v in ids.items()}
    leaf = dict(inode=98, generation=7, mode=0o100600, uid=26000, gid=26000, project_id=50010)
    marker = dict(sha256=proof.sha(data.encode()), bytes=len(data), source=source, file=leaf.copy())
    physical["marker"] = leaf
    facts = dict(identities=physical, ready_sha256=proof.sha(json.dumps(pub).encode()), marker=data, history_files=["ready.json"])
    return state, pub, ready, marker, fs, boot, facts


class RetainedWorkspaceTests(unittest.TestCase):
    def test_original_and_changed_evidence(self):
        for case in ("valid", "released", "boot", "quota", "incarnation", "source", "project", "marker", "file-generation", "filesystem", "owner", "missing-pin"):
            with self.subTest(case=case):
                state, pub, ready, marker, fs, boot, observed = copy.deepcopy(fixtures())
                lease = state["payload"]["workspace_attachments"][0]
                if case == "released": lease["kernel"]["cleanup_intent"] = {}
                if case == "boot": boot = "another"
                if case == "quota": pub["source"]["quota_sha256"] = "0"*64
                if case == "incarnation": ready["owner"]["incarnation"] = "aa"*24
                if case == "source": observed["identities"]["data"]["generation"] += 1
                if case == "project": observed["identities"]["marker"]["project_id"] += 1
                if case == "marker": observed["marker"] += "!"
                if case == "filesystem": fs = "different"
                if case == "owner": lease["mount"]["owner"] = {}
                if case == "missing-pin": del lease["pin"]
                if case == "file-generation": observed["identities"]["marker"]["generation"] += 1
                with patch.object(proof, "capture", return_value=observed):
                    def sample():
                        return proof.observe(json.dumps(state).encode(), json.dumps(pub).encode(), ready, marker, fs, boot)
                    if case == "valid":
                        self.assertEqual(sample()["files"], observed)
                    elif case == "file-generation":
                        self.assertNotEqual(sample()["files"], fixtures()[-1])
                    else:
                        with self.assertRaises((ValueError, KeyError)):
                            sample()

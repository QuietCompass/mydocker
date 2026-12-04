"""Ordinary archive fixtures for both gate identities, every last deletion and final cleanup."""
import base64
import hashlib
import importlib.util
import io
import json
import pathlib
import tarfile
import unittest

TOOLKIT = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('stress_archive_validator', TOOLKIT / 'validate.py')
validator = importlib.util.module_from_spec(spec)
spec.loader.exec_module(validator)
IDENTITY = ('c' * 40, 'run-fixture', 'abc', 'boot')


def evidence(name, scope, count):
    """Build one small archive's synthetic records, including all per-Attempt originals."""
    commit, run, vm, boot = IDENTITY
    rows = {'environment.json': dict(scope=scope, commit=commit, run_id=run, vm_uuid=vm,
                                    boot_id=boot, actual_uuid=vm, vendor='QEMU', product='q35')}
    ops = [f'op-rootful-{name}-{v}-sandbox' for v in ('create', 'stop', 'delete')]
    mountinfo = b'1 1 0:10 / / rw - ext4 /dev/vda rw\n'
    samples = []
    for i in range(count):
        tag = f'{name}-{i:02}'
        container, attempt = 'container-' + tag, 'attempt-' + tag
        sandbox_digest = hashlib.sha256(('sandbox-' + name).encode()).hexdigest()
        attempt_digest = hashlib.sha256(attempt.encode()).hexdigest()
        p = dict(pid=i+2, start_time_ticks=2, boot_id=boot,
                 cgroup_path=f'/mydocker-rootful-test-m5/sandbox-{sandbox_digest}/attempt-{attempt_digest}', executable='/mrt/bin/mydocker-shim')
        op = dict(id='op-rootful-' + tag + '-start-container', state='succeeded', target=dict(kind='container', id=container))
        start = dict(operation=op, container=dict(attempt_id=attempt))
        terminal = dict(attempt_id=attempt, id=container, sandbox_id='sandbox-' + name,
                        status=dict(phase='stopped', outcome=dict(presence='captured', exit_code=23)))
        rows[f'attempt-{i:02}.json'] = dict(attempt_id=attempt, cgroup_absent=True, process_absent=True,
            owner_history_unchanged=True, namespace_mount_pins_absent_before_next_create=True,
            namespace_references_absent_before_next_create=True, terminal=terminal, process=p,
            original_start=start, replayed_start=start, start_operation=dict(operation=op),
            released_namespaces=[dict(type=k, owner=p, inode=n) for n, k in enumerate(('pid', 'mnt'), 1)],
            stdout_stderr=base64.b64encode(f'M5_STRESS_{i}\n'.encode()).decode())
        rows[f'attempt-{i:02}-release-mountinfo.txt'] = mountinfo
        ops.extend(f'op-rootful-{tag}-{v}-container' for v in ('create', 'start', 'delete'))
        n = i + 1
        if n == 4 or n % 8 == 0 or n == count:
            sample = dict(completed_attempts=n, retained_owners=n+1, sandbox_cgroup_children=['keeper'],
                          retained_owner_bytes=n, retained_owner_files=n, test_process_fds=3,
                          test_process_goroutines=2, test_process_status_raw='VmRSS: 1 kB')
            rows[f'checkpoint-{n:02}.json'] = sample
            samples.append(sample)
    rows['cleanup.json'] = dict(scope=scope, attempt_count=count, retained_history_owners=count+1,
                                samples=samples, active_owned_resources_absent=True, m5_complete=False,
                                performance_claim=False, long_duration_stress_verified=False)
    rows['preflight-mountinfo.txt'] = rows['cleanup-mountinfo.txt'] = mountinfo
    rows['cleanup-processes.json'] = dict(schema_version=1, complete=True, processes=[dict(exact_probe_argv0=False)])
    rows['final-state.raw.json'] = dict(payload=dict(sandboxes=[], container_attempts=[],
        operations=[dict(operation=dict(id=op)) for op in ops],
        events=[dict(operation_id=op, stage='complete', result='succeeded') for op in ops]))
    return rows


def validate(rows, name, role):
    """Write a temporary in-memory tar, using ordinary filenames and original byte bodies."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w') as archive:
        for leaf, value in rows.items():
            raw = value if isinstance(value, bytes) else json.dumps(value).encode()
            member = tarfile.TarInfo(f'mrt/{name}/{leaf}')
            member.size = len(raw)
            archive.addfile(member, io.BytesIO(raw))
    buf.seek(0)
    with tarfile.open(fileobj=buf) as archive:
        return validator.check_lifecycle_stress_archive(archive, role, *IDENTITY)


class LifecycleStressArchiveTests(unittest.TestCase):
    def test_disjoint_complete_gates(self):
        for role, scope, name, count in [('stress', 'M5-bounded-sequential-lifecycle-stress-v1', 'm5stress', 32),
                                         ('stress100', 'lifecycle-stress-100', 'm5stress100', 100)]:
            with self.subTest(role=role):
                result = validate(evidence(name, scope, count), name, role)
                self.assertEqual(result['checkpoints'], [4] + list(range(8, count+1, 8)) + ([100] if count==100 else []))
                self.assertEqual(result['verified_terminal_operations'], 3*count+3)

    def test_incomplete_or_relabelled_records(self):
        name = 'm5stress100'
        for change in (lambda r: r.pop('attempt-99-release-mountinfo.txt'), lambda r: r.pop('checkpoint-100.json'),
                       lambda r: r['environment.json'].update(scope='M5-bounded-sequential-lifecycle-stress-v1'),
                       lambda r: r['attempt-99.json'].update(replayed_start=r['attempt-00.json']['original_start']),
                       lambda r: r['attempt-99.json'].update(process_absent=False),
                       lambda r: r.update({'attempt-99-release-mountinfo.txt': b'9 8 0:3 /mnt:[2] /tmp/fixture rw - nsfs nsfs rw\n'}),
                       lambda r: r['attempt-99.json']['process'].update(cgroup_path=r['attempt-00.json']['process']['cgroup_path']),
                       lambda r: r['final-state.raw.json']['payload']['events'].pop()):
            with self.subTest(change=change), self.assertRaises(ValueError):
                rows = evidence(name, 'lifecycle-stress-100', 100)
                change(rows)
                validate(rows, name, 'stress100')

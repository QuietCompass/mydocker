"""Pure resource-gate negative controls; no Docker, VM or kernel mutation."""
import importlib.util
import contextlib
import json
import os
import pathlib
import stat
import sys
import tempfile
import types
import unittest
from unittest import mock

sys.dont_write_bytecode = True
TOOLKIT = pathlib.Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location('tested_resources', TOOLKIT / 'resource_limits.py')
limits = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(limits)
HSPEC = importlib.util.spec_from_file_location('tested_harness', TOOLKIT / 'harness.py')
harness = importlib.util.module_from_spec(HSPEC)
HSPEC.loader.exec_module(harness)
PROFILE = {'name': 'low-impact-v1', 'filesystem_device': '/dev/nvme0n1p2',
           'filesystem_major_minor': '259:6', 'whole_disk_device': '/dev/nvme0n1',
           'whole_disk_major_minor': '259:4'}
CID = 'a' * 64
IMAGE = 'sha256:' + 'b' * 64


# kernel_values supplies complete fake kernel readback, never host cgroup files.
def kernel_values(kind='vm'):
    fixed = limits.expected_limits(kind)
    return {'cpu.max': f"{fixed['cpu_quota']} 100000\n", 'cpu.weight': '5\n',
            'memory.max': str(fixed['memory_bytes']) + '\n', 'memory.swap.max': '0\n',
            'pids.max': str(fixed['pids']) + '\n', 'parent.subtree_control': 'cpu io memory pids\n',
            'io.max': '259:4 rbps=10485760 wbps=10485760 riops=256 wiops=256\n'}


# inspection supplies an owned limited runner for pure Docker-value validation.
def inspection(kind='vm'):
    fixed = limits.expected_limits(kind)
    host = {'CpuPeriod': 100000, 'CpuQuota': fixed['cpu_quota'], 'CpuShares': 128,
            'Memory': fixed['memory_bytes'], 'MemorySwap': fixed['memory_bytes'],
            'PidsLimit': fixed['pids'], 'NanoCpus': 0, 'Privileged': False,
            'ReadonlyRootfs': True, 'CapDrop': ['ALL'], 'SecurityOpt': ['no-new-privileges=true'],
            'RestartPolicy': {'Name': 'no'}}
    for field, value in [('BlkioDeviceReadBps', 10485760), ('BlkioDeviceWriteBps', 10485760),
                         ('BlkioDeviceReadIOps', 256), ('BlkioDeviceWriteIOps', 256)]:
        host[field] = [{'Path': '/dev/nvme0n1', 'Rate': value}]
    return {'Image': IMAGE, 'Id': CID, 'Name': '/owned', 'State': {'Running': True, 'Pid': 123},
            'Args': ['-smp', '1', '-m', '1024M'],
            'Config': {'User': f'{os.getuid()}:{os.getgid()}', 'Labels': {'mydocker.acceptance.run': 'run-1'}},
            'HostConfig': host}


class GuestUUIDTests(unittest.TestCase):
    def test_uuid_skips_both_ec2_byte_orders(self):
        """A new guest avoids EC2 probing in either DMI UUID byte order."""
        examples = [harness.uuid.UUID(value) for value in (
            'ec201ffc-29a9-477a-ad00-c3d4a0749f72',
            'fc1f20ec-29a9-477a-ad00-c3d4a0749f72',
            '77f3b960-29a9-477a-ad00-c3d4a0749f72',
        )]
        with mock.patch.object(harness.uuid, 'uuid4', side_effect=examples) as generate:
            self.assertEqual(harness.guest_uuid(), str(examples[-1]))
        self.assertEqual(generate.call_count, 3)


class ResourceLimitsTests(unittest.TestCase):
    # test_profile_is_explicit rejects silent defaults, extra tunable ceilings and aliases.
    def test_profile_is_explicit(self):
        self.assertIsNone(limits.validate_profile(None))
        self.assertEqual(limits.validate_profile(PROFILE), PROFILE)
        cases = [{}, dict(PROFILE, cpu_quota=999999), dict(PROFILE, name='unknown'),
                 dict(PROFILE, filesystem_device='/dev/disk/by-id/example'),
                 dict(PROFILE, whole_disk_major_minor='259:6')]
        for value in cases:
            with self.subTest(value=value), self.assertRaises(ValueError):
                limits.validate_profile(value)

    # test_fixed_argv covers both ceilings and whole-disk throttling without launching.
    def test_fixed_argv(self):
        for kind, cpu, memory, pids in [('vm', '100000', '1610612736', '128'),
                                        ('helper', '50000', '268435456', '32')]:
            args = limits.docker_limit_args(PROFILE, kind)
            pairs = dict(zip(args[::2], args[1::2]))
            self.assertEqual(pairs['--cpu-period'], '100000')
            self.assertEqual(pairs['--cpu-quota'], cpu)
            self.assertEqual(pairs['--memory'], memory)
            self.assertEqual(pairs['--memory-swap'], memory)
            self.assertEqual(pairs['--pids-limit'], pids)
            self.assertEqual(pairs['--device-read-bps'], '/dev/nvme0n1:10485760')
            self.assertEqual(pairs['--device-write-iops'], '/dev/nvme0n1:256')
            self.assertNotIn('/dev/nvme0n1p2', ' '.join(args))

    # test_topology_requires_real_parent_relation_and_unstacked_whole_disk uses
    # temporary sysfs-shaped files and mocked block nodes, never privileged mknod.
    def test_topology_requires_real_parent_relation_and_unstacked_whole_disk(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            disk = root / 'nvme0n1'
            partition = disk / 'nvme0n1p2'
            partition.mkdir(parents=True)
            (disk / 'slaves').mkdir()
            (disk / 'dev').write_text('259:4\n')
            (partition / 'dev').write_text('259:6\n')
            (partition / 'partition').write_text('2\n')
            sysroot = root / 'by-device'
            sysroot.mkdir()
            (sysroot / '259:4').symlink_to(disk)
            (sysroot / '259:6').symlink_to(partition)
            original = pathlib.Path.lstat
            # block_stat substitutes only two declared nodes; all sysfs-shaped
            # paths still use the real ordinary temporary filesystem.
            def block_stat(path):
                if str(path) in ('/dev/nvme0n1', '/dev/nvme0n1p2'):
                    minor = 4 if str(path) == '/dev/nvme0n1' else 6
                    return types.SimpleNamespace(st_mode=stat.S_IFBLK, st_rdev=os.makedev(259, minor), st_ino=minor, st_dev=1)
                return original(path)
            with mock.patch.object(pathlib.Path, 'lstat', block_stat):
                facts = limits.validate_device_topology(PROFILE, sysroot)
                self.assertEqual(facts['whole_disk']['major_minor'], '259:4')
                (disk / 'partition').write_text('1\n')
                with self.assertRaises(ValueError):
                    limits.validate_device_topology(PROFILE, sysroot)
                (disk / 'partition').unlink()
                (disk / 'slaves' / 'foreign').touch()
                with self.assertRaises(ValueError):
                    limits.validate_device_topology(PROFILE, sysroot)

    # test_kernel_limits_reject_unlimited_or_wrong_queue requires real-value completeness.
    def test_kernel_limits_reject_unlimited_or_wrong_queue(self):
        for kind in ('vm', 'helper'):
            limits.validate_kernel_limits(kernel_values(kind), PROFILE, kind)
        bad = [('cpu.max', 'max 100000'), ('cpu.max', '200000 100000'),
               ('memory.max', 'max'), ('memory.swap.max', '1'), ('pids.max', 'max'),
               ('cpu.weight', '100'), ('cpu.weight', '0'),
               ('parent.subtree_control', 'cpu memory pids'),
               ('io.max', ''), ('io.max', kernel_values()['io.max'].replace('259:4', '259:6')),
               ('io.max', kernel_values()['io.max'].replace('wiops=256', 'wiops=max')),
               ('io.max', kernel_values()['io.max'].replace('wiops=256', 'riops=256')),
               ('io.max', kernel_values()['io.max'] * 2)]
        for key, value in bad:
            raw = kernel_values()
            raw[key] = value
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                limits.validate_kernel_limits(raw, PROFILE, 'vm')

    # test_inspect_rejects_wrong_owner_and_config refuses Docker claims that drift.
    def test_inspect_rejects_wrong_owner_and_config(self):
        for kind in ('vm', 'helper'):
            limits.validate_inspect(inspection(kind), PROFILE, kind, IMAGE, 'owned', 'run-1', os.getuid())
        for key, value in [('CpuQuota', -1), ('MemorySwap', -1), ('PidsLimit', 512),
                           ('CpuShares', 1024), ('NanoCpus', 1000000000),
                           ('BlkioDeviceWriteIOps', [{'Path': '/dev/nvme0n1p2', 'Rate': 256}])]:
            data = inspection()
            data['HostConfig'][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                limits.validate_inspect(data, PROFILE, 'vm', IMAGE, 'owned', 'run-1', os.getuid())
        for patch in ({'Image': 'wrong'}, {'Id': 'short'}, {'Name': '/foreign'},
                      {'Args': ['-smp', '4', '-m', '4096M']}):
            data = inspection()
            data.update(patch)
            with self.subTest(patch=patch), self.assertRaises(ValueError):
                limits.validate_inspect(data, PROFILE, 'vm', IMAGE, 'owned', 'run-1', os.getuid())

    # test_cgroup_identity_rejects_root_traversal_and_other_container protects proc reads.
    def test_cgroup_identity_rejects_root_traversal_and_other_container(self):
        expected = pathlib.Path('/sys/fs/cgroup/system.slice/docker-' + CID + '.scope')
        self.assertEqual(limits.cgroup_directory('0::/system.slice/docker-' + CID + '.scope\n', CID), expected)
        for raw in ['0::/\n', '0::/../' + CID, '1:cpu:/docker/' + CID,
                    '0::/docker/' + 'c' * 64, '0::/docker/' + CID + '\n1:cpu:/other']:
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                limits.cgroup_directory(raw, CID)
        fields = ['S'] + ['0'] * 18 + ['1001']
        self.assertEqual(limits.process_start('123 (a ) name) ' + ' '.join(fields), 123), '1001')
        with self.assertRaises(ValueError):
            limits.process_start('124 (foreign) ' + ' '.join(fields), 123)

    # test_role_profile_cannot_be_added_or_dropped preserves old role JSON exactly.
    def test_role_profile_cannot_be_added_or_dropped(self):
        with tempfile.TemporaryDirectory() as temporary:
            with mock.patch.object(harness, 'ROOT', pathlib.Path(temporary)), mock.patch.object(harness, 'SETTINGS', {'run_date': '20261029', 'first_ssh_port': 22320}):
                old = harness.config('stress')
                self.assertNotIn('resource_profile', old)
                self.assertEqual(harness.config('stress'), old)
                harness.SETTINGS['resource_profile'] = PROFILE
                with self.assertRaises(AssertionError):
                    harness.config('stress')
        with tempfile.TemporaryDirectory() as temporary:
            with mock.patch.object(harness, 'ROOT', pathlib.Path(temporary)), mock.patch.object(harness, 'SETTINGS', {'run_date': '20261029', 'first_ssh_port': 22320, 'resource_profile': PROFILE}):
                new = harness.config('stress')
                self.assertEqual(new['resource_profile'], PROFILE)
                del harness.SETTINGS['resource_profile']
                with self.assertRaises(AssertionError):
                    harness.config('stress')

    def test_hundred_attempt_role_requires_independent_low_impact_config(self):
        self.assertNotIn('stress100', harness.DEFAULT_ROLES)
        with tempfile.TemporaryDirectory() as tmp:
            settings = {'run_date': '20261201', 'first_ssh_port': 22320}
            with mock.patch.object(harness, 'ROOT', pathlib.Path(tmp)), mock.patch.object(harness, 'SETTINGS', settings):
                with self.assertRaises(ValueError):
                    harness.config('stress100')
                settings['resource_profile'] = PROFILE
                old, new = harness.config('stress'), harness.config('stress100')
                self.assertFalse(new['native_enabled'])
                for field in ('test', 'run_id', 'container', 'uuid', 'port'):
                    self.assertNotEqual(old[field], new[field])
                del settings['resource_profile']
                with self.assertRaises(ValueError):
                    harness.config('stress100')

    # test_freeze_presence_is_strict rejects profile loss before any asset operation.
    def test_freeze_presence_is_strict(self):
        base = {'schema_version': 1, 'commit': 'c' * 40, 'bundle_sha256': 'd' * 64,
                'go_sha256': '', 'modules_sha256': '', 'source_sha256': {}, 'toolkit_sha256': {}}
        for settings, frozen in [({'resource_profile': PROFILE}, base), ({}, dict(base, resource_profile=PROFILE)),
                                  ({'resource_profile': PROFILE}, dict(base, resource_profile=dict(PROFILE, whole_disk_major_minor='259:9')))]:
            with tempfile.TemporaryDirectory() as temporary:
                root = pathlib.Path(temporary)
                (root / 'freeze.json').write_text(json.dumps(frozen))
                with mock.patch.object(harness, 'ROOT', root), mock.patch.object(harness, 'SETTINGS', settings), self.assertRaises(AssertionError):
                    harness.load_freeze()

    # test_failed_resource_gate_never_dispatches_guest_build_or_native is a pure control-flow check.
    def test_failed_resource_gate_never_dispatches_guest_build_or_native(self):
        for action in ('stage', 'prepare', 'native'):
            with mock.patch.object(harness, 'ROOT', pathlib.Path('/fake')), mock.patch.object(harness, 'load_freeze', return_value={}), mock.patch.object(harness, 'resource_gate', side_effect=ValueError('unlimited')), mock.patch.object(harness, 'command') as command:
                with self.assertRaises(ValueError):
                    harness.run_candidate_action(action, {'role': 'stress'}, True)
                command.assert_not_called()

    # test_io_progress_requires_both_directions_and_rejects_other_devices checks
    # attribution only; synthetic counters are never native throughput evidence.
    def test_io_progress_requires_both_directions_and_rejects_other_devices(self):
        before = '259:4 rbytes=4096 wbytes=4096 rios=1 wios=1\n'
        after = '259:4 rbytes=8192 wbytes=12288 rios=2 wios=3\n'
        result = limits.validate_io_progress(before, after, '259:4')
        self.assertEqual(result['counter_delta'], {'rbytes': 4096, 'wbytes': 8192, 'rios': 1, 'wios': 2})
        self.assertFalse(result['rate_measurement'])
        for bad in [before, '', after.replace('wios=3', 'wios=1'),
                    after + '8:0 rbytes=1 wbytes=0 rios=1 wios=0\n', after * 2]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                limits.validate_io_progress(before, bad, '259:4')

    # test_io_progress_accepts_idle_before_only covers a real device-only idle
    # line while keeping complete positive after deltas and foreign I/O rejection.
    def test_io_progress_accepts_idle_before_only(self):
        after = '259:4 rbytes=8192 wbytes=12288 rios=2 wios=3\n'
        for before in ('259:4 \n', '', '259:4 rbytes=0\n', '259:4 \n8:0 \n'):
            with self.subTest(before=before):
                self.assertEqual(limits.validate_io_progress(before, after, '259:4')['counter_delta'],
                                 {'rbytes': 8192, 'wbytes': 12288, 'rios': 2, 'wios': 3})
        for before, final in [('259:4 \n', '259:4 \n'), ('', after.replace('wios=3', 'wios=0')),
                              ('8:0 dbytes=1\n', after), ('', after + '8:0 dios=1\n'),
                              ('259:4 rbytes=x\n', after), ('259:4 \n259:4 \n', after)]:
            with self.subTest(before=before, final=final), self.assertRaises(ValueError):
                limits.validate_io_progress(before, final, '259:4')

    # test_partial_kernel_reads_survive_failure uses fake proc/cgroup reads and
    # confirms a later unreadable file cannot erase completed controller facts.
    def test_partial_kernel_reads_survive_failure(self):
        facts = {}
        data = inspection()
        data['State']['StartedAt'] = 'original'
        raw_stat = '123 (qemu) ' + ' '.join(['S'] + ['0'] * 18 + ['1001'])
        # read_double supplies only synthetic kernel files and fails mid-read.
        def read_double(path, limit=65536):
            path = pathlib.Path(path)
            if path.name == 'stat':return raw_stat
            if path.name == 'cgroup':return '0::/docker/' + CID + '\n'
            if path.name == 'mountinfo':return '1 0 0:1 / /sys/fs/cgroup rw - cgroup2 cgroup rw\n'
            if path.name == 'memory.max':raise PermissionError('unreadable')
            return kernel_values().get(path.name, 'captured\n')
        with mock.patch.object(limits.os, 'pidfd_open', return_value=999, create=True), mock.patch.object(limits.os, 'fdopen', return_value=contextlib.nullcontext()), mock.patch.object(pathlib.Path, 'resolve', lambda path, **kwargs: path), mock.patch.object(pathlib.Path, 'stat', return_value=types.SimpleNamespace(st_dev=1, st_ino=2)), mock.patch.object(limits, 'read_bounded', side_effect=read_double):
            with self.assertRaises(PermissionError):
                limits.observe_limits(data, PROFILE, 'vm', facts)
        self.assertFalse(facts['passed'])
        self.assertEqual(facts['raw']['cpu.max'], '100000 100000\n')
        self.assertEqual(facts['starttime'], '1001')

    # test_descriptor_failure_categories_preserve_partial_facts proves that
    # missing opens alone are retryable; changed process/exe and buffered FDs fail.
    def test_descriptor_failure_categories_preserve_partial_facts(self):
        images = [pathlib.Path('/images/' + name) for name in ('child', 'golden', 'base')]
        for scenario in ('complete', 'missing', 'changed-start', 'changed-exe', 'buffered'):
            with self.subTest(scenario=scenario):
                facts = {}
                reads = {'stat': 0, 'exe': 0}
                # stat_double maps original files and open FDs to stable inodes.
                def stat_double(path, **kwargs):
                    inode = {'child': 4, 'golden': 5, 'base': 6}.get(path.name, int(path.name) if path.name.isdigit() else 0)
                    return types.SimpleNamespace(st_mode=stat.S_IFREG, st_dev=1, st_ino=inode)
                # read_double supplies unchanged or deliberately changed proc
                # starttime and raw flags without touching the running host.
                def read_double(path, limit=65536):
                    if path.name == 'stat':
                        reads['stat'] += 1
                        start = '1002' if scenario == 'changed-start' and reads['stat'] > 1 else '1001'
                        return '123 (qemu) ' + ' '.join(['S'] + ['0'] * 18 + [start])
                    return 'flags:\t' + oct(0 if scenario == 'buffered' else os.O_DIRECT)[2:] + '\n'
                # link_double isolates executable drift from image absence.
                def link_double(path):
                    if path.name == 'exe':
                        reads['exe'] += 1
                        return '/other/qemu-system-x86_64' if scenario == 'changed-exe' and reads['exe'] > 1 else '/usr/bin/qemu-system-x86_64'
                    return '/images/' + {'4': 'child', '5': 'golden', '6': 'base'}[path.name]
                fds = [pathlib.Path('/proc/123/fd/' + str(number)) for number in (4, 5, 6) if number != 6 or scenario == 'complete']
                with mock.patch.object(pathlib.Path, 'stat', stat_double), mock.patch.object(pathlib.Path, 'iterdir', return_value=iter(fds)), mock.patch.object(limits, 'read_bounded', side_effect=read_double), mock.patch.object(limits.os, 'readlink', side_effect=link_double):
                    if scenario == 'complete':
                        self.assertTrue(limits.observe_vm_disks(inspection(), images, facts)['passed'])
                    else:
                        with self.assertRaises(ValueError) as raised:
                            limits.observe_vm_disks(inspection(), images, facts)
                        self.assertEqual(isinstance(raised.exception, limits.MissingImageDescriptors), scenario == 'missing')
                        self.assertFalse(facts['passed'])
                        self.assertTrue(facts['descriptors'])
                        self.assertIn('fdinfo', facts['descriptors'][0])
                        if scenario == 'missing':self.assertEqual(facts['missing_images'], ['/images/base'])

    # test_start_wait_is_bounded_and_pins_identity records all attempts while
    # proving missing-only retry, immediate drift/limit failure and hard timeout.
    def test_start_wait_is_bounded_and_pins_identity(self):
        for scenario in ('settled', 'changed-start', 'changed-exe', 'limits', 'timeout'):
            with self.subTest(scenario=scenario), tempfile.TemporaryDirectory() as temporary:
                root = pathlib.Path(temporary)
                tick = [0.0]
                calls = []
                # observe_double supplies verified missing facts then either
                # the same successful process, drift, a failed limit or absence.
                def observe_double(log, name, run_id, kind, paths, facts, deadline):
                    calls.append(deadline)
                    facts.update({key: key for key in ('profile', 'container_id', 'container_started_at', 'pid', 'starttime', 'cgroup', 'cgroup_device', 'cgroup_inode', 'storage')})
                    facts['inspect'] = {key: key for key in ('Id', 'Image', 'Path', 'Args', 'Config', 'HostConfig')}
                    facts['image_descriptors'] = {'executable': '/usr/bin/qemu-system-x86_64'}
                    facts['retryable_missing_images'] = True
                    facts['passed'] = False
                    if len(calls) == 1 or scenario == 'timeout':
                        if scenario == 'timeout':tick[0] += 45
                        raise harness.resources.MissingImageDescriptors('base image missing')
                    if scenario == 'changed-start':facts['starttime'] = 'replacement'
                    if scenario == 'changed-exe':facts['image_descriptors']['executable'] = '/other/qemu-system-x86_64'
                    if scenario == 'limits':raise ValueError('cpu.max drift')
                    facts['passed'] = True
                with mock.patch.object(harness, 'resource_observation', side_effect=observe_double), mock.patch.object(harness.time, 'monotonic', side_effect=lambda: tick[0]), mock.patch.object(harness.time, 'sleep', side_effect=lambda delay: tick.__setitem__(0, tick[0] + delay)):
                    if scenario == 'settled':
                        self.assertTrue(harness.resource_start_observation({'container': 'owned', 'run_id': 'run-1'}, root, ())['passed'])
                    else:
                        with self.assertRaises((RuntimeError, ValueError, TimeoutError)):
                            harness.resource_start_observation({'container': 'owned', 'run_id': 'run-1'}, root, ())
                self.assertEqual(len(calls), 2)
                self.assertEqual(calls, [90, 90])
                records = sorted((root / 'resource-start-attempts').glob('*.json'))
                self.assertEqual(len(records), 2)
                self.assertFalse(json.loads(records[0].read_text())['observation']['passed'])
                self.assertEqual(json.loads(records[1].read_text())['observation']['passed'], scenario == 'settled')

    # test_other_phase_missing_descriptors_never_retry leaves stage/prepare/native
    # failures terminal even when start would have allowed incomplete opens.
    def test_other_phase_missing_descriptors_never_retry(self):
        for phase in ('stage-before', 'prepare-before', 'native-before', 'prepare-after', 'native-after'):
            with self.subTest(phase=phase), mock.patch.object(harness, 'SETTINGS', {'resource_profile': PROFILE}), mock.patch.object(harness, 'ROOT', pathlib.Path('/fake')), mock.patch.object(harness, 'ASSETS', {'golden': (pathlib.Path('/golden'), ''), 'base': (pathlib.Path('/base'), '')}), mock.patch.object(harness, 'resource_observation', side_effect=harness.resources.MissingImageDescriptors('missing')) as observe, mock.patch.object(harness, 'resource_start_observation') as retry:
                with self.assertRaises(harness.resources.MissingImageDescriptors):harness.resource_gate({'role': 'stress', 'container': 'owned', 'run_id': 'run-1'}, phase)
                observe.assert_called_once()
                retry.assert_not_called()

    # test_missing_observation_requires_final_identity_and_limits preserves raw
    # partial facts and refuses to classify drift or failed limits as retryable.
    def test_missing_observation_requires_final_identity_and_limits(self):
        for scenario in ('missing', 'limits', 'identity', 'buffered'):
            with self.subTest(scenario=scenario), tempfile.TemporaryDirectory() as temporary:
                root = pathlib.Path(temporary)
                facts = {}
                data = inspection()
                data['Path'] = '/usr/bin/qemu-system-x86_64'
                data['State']['StartedAt'] = 'original'
                calls = []
                # limit_double retains completed synthetic reads even when the
                # second hard-limit check deliberately detects unlimited CPU.
                def limit_double(inspect, profile, kind, target):
                    calls.append(kind)
                    target.update({key: key for key in ('container_id', 'container_started_at', 'cgroup', 'cgroup_device', 'cgroup_inode')})
                    target.update({'pid': 123, 'starttime': '1001', 'raw': {'cpu.max': '100000 100000\n'}, 'passed': True})
                    if len(calls) == 2 and scenario == 'limits':
                        target['raw']['cpu.max'] = 'max 100000\n'
                        target['passed'] = False
                        raise ValueError('kernel CPU ceiling differs')
                    return target
                # disk_double isolates a verified missing-open result from
                # buffered I/O and an independently observed replacement PID.
                def disk_double(inspect, paths, target):
                    target.update({'pid': 123, 'starttime': 'replacement' if scenario == 'identity' else '1001',
                                   'executable': '/usr/bin/qemu-system-x86_64', 'descriptors': [{'fd': '4', 'fdinfo': 'flags: 040000\n'}],
                                   'missing_images': ['/images/base'], 'passed': False})
                    if scenario == 'buffered':raise ValueError('QEMU FD is not O_DIRECT')
                    raise harness.resources.MissingImageDescriptors('base missing')
                with mock.patch.object(harness, 'SETTINGS', {'resource_profile': PROFILE}), mock.patch.object(harness, 'IMAGE_ID', IMAGE), mock.patch.object(harness, 'resource_command', return_value=json.dumps([data]).encode()), mock.patch.object(harness, 'resource_exclusive'), mock.patch.object(harness, 'resource_storage', return_value={'paths': {}}), mock.patch.object(harness.resources, 'observe_limits', side_effect=limit_double), mock.patch.object(harness.resources, 'observe_vm_disks', side_effect=disk_double):
                    with self.assertRaises((ValueError, RuntimeError)) as raised:
                        harness.resource_observation(root, 'owned', 'run-1', 'vm', (), facts)
                self.assertEqual(isinstance(raised.exception, harness.resources.MissingImageDescriptors), scenario == 'missing')
                self.assertEqual(facts.get('retryable_missing_images', False), scenario == 'missing')
                record = json.loads(next((root / 'resource-observations').glob('*.json')).read_text())
                self.assertFalse(record['passed'])
                self.assertEqual(record['raw']['cpu.max'], '100000 100000\n')
                self.assertEqual(record['image_descriptors']['descriptors'][0]['fd'], '4')
                if scenario == 'limits':self.assertEqual(record['limits_after_missing']['raw']['cpu.max'], 'max 100000\n')

    # test_helper_failure_paths_still_close exercises transport, gate, cancellation
    # and wait failures with Docker fully mocked; original cancellations survive
    # closure, repeated cleanup signals are deferred, and handlers are restored.
    def test_helper_failure_paths_still_close(self):
        for failure in (None, 'initial-gate', 'launch', 'wait', 'keyboard', 'systemexit', 'wait-keyboard', 'wait-systemexit', 'cleanup-signals'):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as temporary:
                root = pathlib.Path(temporary)
                run = root / 'stress'
                run.mkdir()
                calls = []
                state = {}
                gate_error = {'initial-gate': ValueError('unlimited'), 'keyboard': KeyboardInterrupt('cancelled'), 'systemexit': SystemExit(23)}.get(failure)
                handlers = {number: harness.signal.getsignal(number) for number in (harness.signal.SIGINT, harness.signal.SIGTERM)}
                evidence = {key: key for key in ('container_id', 'container_started_at', 'pid', 'starttime', 'cgroup', 'cgroup_device', 'cgroup_inode')}
                # command_double returns captured control-plane facts and can
                # inject failure after an ambiguous successful detached launch.
                def command_double(log, label, argv, **kwargs):
                    calls.append((label, argv))
                    if label == 'qemu-img-held-launch':
                        state['name'] = argv[argv.index('--name') + 1]
                        state['args'] = argv[argv.index(IMAGE) + 1:]
                        if failure == 'launch':
                            raise RuntimeError('transport failed after launch')
                    if label in ('qemu-img-owner', 'qemu-img-closed'):
                        closed = label == 'qemu-img-closed'
                        data = {'Id': CID, 'Image': IMAGE, 'Name': '/' + state['name'], 'Path': '/bin/sh',
                                'Args': state['args'], 'Config': {'User': f'{os.getuid()}:{os.getgid()}',
                                'Labels': {'mydocker.acceptance.run': 'run-1'}},
                                'State': {'Running': not closed, 'Pid': 0 if closed else 123,
                                          'ExitCode': 125 if failure in ('launch', 'initial-gate') else 0}}
                        return json.dumps([data]).encode()
                    if label == 'qemu-img-wait' and failure == 'wait':
                        raise RuntimeError('wait transport failure')
                    if label == 'qemu-img-wait' and failure == 'wait-keyboard':
                        raise KeyboardInterrupt('wait interrupted')
                    if label == 'qemu-img-wait' and failure == 'wait-systemexit':
                        raise SystemExit(24)
                    if label == 'qemu-img-wait' and failure == 'cleanup-signals':
                        for number in (harness.signal.SIGINT, harness.signal.SIGTERM):
                            harness.signal.getsignal(number)(number, None)
                    if label == 'qemu-img-result':
                        return b'0\n'
                    if label == 'qemu-img-wait':
                        return b'125\n' if failure in ('launch', 'initial-gate') else b'0\n'
                    if label == 'qemu-img-output':
                        return b'{"format":"qcow2"}\n'
                    return b''
                with mock.patch.object(harness, 'SETTINGS', {'resource_profile': PROFILE}), mock.patch.object(harness, 'IMAGE', IMAGE), mock.patch.object(harness, 'IMAGE_ID', IMAGE), mock.patch.object(harness, 'load_freeze'), mock.patch.object(harness, 'resource_exclusive'), mock.patch.object(harness, 'resource_storage'), mock.patch.object(harness, 'config', return_value={'container': 'owned', 'run_id': 'run-1'}), mock.patch.object(harness, 'resource_observation', side_effect=gate_error, return_value=evidence), mock.patch.object(harness, 'command', side_effect=command_double):
                    if failure is None:
                        self.assertEqual(harness.gated_qemu_img(run, root, [], ['info']), b'{"format":"qcow2"}\n')
                    else:
                        with self.assertRaises((ValueError, RuntimeError, BaseExceptionGroup, KeyboardInterrupt, SystemExit, InterruptedError)) as raised:
                            harness.gated_qemu_img(run, root, [], ['info'])
                        if gate_error is not None:
                            self.assertIs(raised.exception, gate_error)
                labels = [label for label, argv in calls]
                self.assertIn('qemu-img-wait', labels)
                self.assertIn('qemu-img-closed', labels)
                self.assertEqual(len(list(run.glob('*-closed.json'))), 1)
                if failure in ('initial-gate', 'launch', 'keyboard', 'systemexit'):
                    self.assertNotIn('qemu-img-release', labels)
                self.assertEqual({number: harness.signal.getsignal(number) for number in handlers}, handlers)
                if failure == 'cleanup-signals':
                    cancellation = json.loads(next(run.glob('*-cancellation.json')).read_text())
                    self.assertFalse(cancellation['passed'])
                    self.assertEqual(cancellation['signals'], [harness.signal.SIGINT, harness.signal.SIGTERM])


if __name__ == '__main__':
    unittest.main()

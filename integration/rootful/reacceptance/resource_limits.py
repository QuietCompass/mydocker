"""Fixed opt-in resource ceilings and read-only host cgroup identity checks.

No function writes cgroups or starts a container. The caller owns explicit Docker
creation, one-shot release, evidence recording and normal shutdown.
"""
import os
import pathlib
import re
import stat

PROFILE_NAME = 'low-impact-v1'
PROFILE_KEYS = {'name', 'filesystem_device', 'filesystem_major_minor',
                'whole_disk_device', 'whole_disk_major_minor'}
MIB = 1024 * 1024
IO_LIMITS = {'rbps': 10 * MIB, 'wbps': 10 * MIB, 'riops': 256, 'wiops': 256}


class MissingImageDescriptors(ValueError):
    """Only an unchanged QEMU process with incomplete image opens may be retried."""


# validate_profile rejects unknown fields and implicit device/ceiling fallbacks;
# omission alone selects the historical harness behavior.
def validate_profile(profile):
    if profile is None:
        return None
    if not isinstance(profile, dict) or set(profile) != PROFILE_KEYS:
        raise ValueError('resource_profile must contain the complete fixed binding')
    if profile['name'] != PROFILE_NAME:
        raise ValueError('unknown resource profile')
    for key in ('filesystem_device', 'whole_disk_device'):
        value = profile[key]
        if not isinstance(value, str) or not re.fullmatch(r'/dev/[A-Za-z0-9_-]+', value):
            raise ValueError('resource device must be a direct /dev block-node path')
    for key in ('filesystem_major_minor', 'whole_disk_major_minor'):
        if not isinstance(profile[key], str) or not re.fullmatch(r'(0|[1-9][0-9]*):(0|[1-9][0-9]*)', profile[key]):
            raise ValueError('noncanonical resource device number')
    if profile['filesystem_device'] == profile['whole_disk_device'] or profile['filesystem_major_minor'] == profile['whole_disk_major_minor']:
        raise ValueError('the reviewed profile requires a distinct ext4 partition and whole disk')
    return dict(profile)


# expected_limits returns immutable ceilings for one VM or one gated helper;
# caller configuration cannot silently increase any numeric value.
def expected_limits(kind):
    if kind not in ('vm', 'helper'):
        raise ValueError('unknown resource kind')
    return {'cpu_period': 100000, 'cpu_quota': 100000 if kind == 'vm' else 50000,
            'cpu_shares': 128, 'cpu_weight_range': [1, 99],
            'memory_bytes': (1536 if kind == 'vm' else 256) * MIB,
            'swap_bytes': 0, 'pids': 128 if kind == 'vm' else 32,
            'io': dict(IO_LIMITS), 'guest_vcpus': 1, 'guest_memory_mib': 1024,
            'guest_gomaxprocs': '1', 'guest_goflags': '-p=1'}


# docker_limit_args supplies explicit quota/period and no-swap settings; whole
# disk limits cover the proven partition because blkcg rejects partition keys.
def docker_limit_args(profile, kind):
    validate_profile(profile)
    limits = expected_limits(kind)
    result = ['--cpu-period', str(limits['cpu_period']), '--cpu-quota', str(limits['cpu_quota']),
              '--cpu-shares', str(limits['cpu_shares']), '--memory', str(limits['memory_bytes']),
              '--memory-swap', str(limits['memory_bytes']), '--pids-limit', str(limits['pids'])]
    for option, key in [('read-bps', 'rbps'), ('write-bps', 'wbps'), ('read-iops', 'riops'), ('write-iops', 'wiops')]:
        result += ['--device-' + option, profile['whole_disk_device'] + ':' + str(limits['io'][key])]
    return result


# read_bounded retains read/close failures and prevents unbounded pseudo-files
# from becoming an acceptance resource leak.
def read_bounded(path, limit=65536):
    with open(path, 'rb') as source:
        raw = source.read(limit + 1)
    if len(raw) > limit:
        raise ValueError('resource evidence exceeds bound: ' + str(path))
    return raw.decode('utf-8')


# validate_device_topology verifies actual sysfs parentage and direct block-node
# identities. It never treats a guessed partition or device-name prefix as proof.
def validate_device_topology(profile, sys_root=pathlib.Path('/sys/dev/block')):
    validate_profile(profile)
    observations = {}
    for prefix in ('filesystem', 'whole_disk'):
        path = pathlib.Path(profile[prefix + '_device'])
        info = path.lstat()
        if not stat.S_ISBLK(info.st_mode):
            raise ValueError('resource path is not a direct block node')
        number = f'{os.major(info.st_rdev)}:{os.minor(info.st_rdev)}'
        if number != profile[prefix + '_major_minor']:
            raise ValueError('resource block device identity differs')
        sys_path = (sys_root / number).resolve(strict=True)
        if read_bounded(sys_path / 'dev').strip() != number:
            raise ValueError('sysfs device identity differs')
        observations[prefix] = {'path': str(path), 'major_minor': number,
                                'sysfs_path': str(sys_path), 'node_inode': info.st_ino,
                                'node_filesystem_device': info.st_dev}
    partition = pathlib.Path(observations['filesystem']['sysfs_path'])
    disk = pathlib.Path(observations['whole_disk']['sysfs_path'])
    if partition.parent != disk or not read_bounded(partition / 'partition').strip().isdigit():
        raise ValueError('ext4 device is not a partition of the declared whole disk')
    if (disk / 'partition').exists() or any((disk / 'slaves').iterdir()):
        raise ValueError('whole-disk binding must be an unstacked physical block device')
    observations['coverage'] = 'whole-disk queue covers the verified child partition; no partition io.max key'
    return observations


# validate_storage_mounts binds every asset and evidence path to the declared
# ext4 partition using both st_dev and current findmnt output supplied by caller.
def validate_storage_mounts(profile, paths, find_mount):
    validate_profile(profile)
    facts = {}
    for supplied in paths:
        path = pathlib.Path(supplied)
        if not path.is_absolute() or path.resolve(strict=True) != path:
            raise ValueError('storage binding path is absent or aliased')
        info = path.stat()
        number = f'{os.major(info.st_dev)}:{os.minor(info.st_dev)}'
        mount = find_mount(path)
        filesystems = mount.get('filesystems', [])
        if len(filesystems) != 1 or set(filesystems[0]) != {'source', 'fstype', 'maj:min', 'target'}:
            raise ValueError('ambiguous findmnt resource binding')
        row = filesystems[0]
        if number != profile['filesystem_major_minor'] or row['maj:min'] != number or row['source'] != profile['filesystem_device'] or row['fstype'] != 'ext4':
            raise ValueError('resource path is not on the declared ext4 partition')
        facts[str(path)] = {'device': number, 'inode': info.st_ino, 'mount': row}
    return facts


# validate_inspect rejects an unlimited/foreign Docker runner before any tool
# release; the independent kernel readback below remains mandatory.
def validate_inspect(data, profile, kind, image, name, run_id, uid):
    validate_profile(profile)
    limits = expected_limits(kind)
    if data.get('Image') != image or data.get('Name') != '/' + name or not re.fullmatch(r'[0-9a-f]{64}', data.get('Id', '')):
        raise ValueError('foreign resource container identity')
    state = data['State']
    if state.get('Running') is not True or type(state.get('Pid')) is not int or state['Pid'] <= 1:
        raise ValueError('resource container is not running')
    config, host = data['Config'], data['HostConfig']
    if config.get('Labels', {}).get('mydocker.acceptance.run') != run_id or config.get('User') != f'{uid}:{os.getgid()}':
        raise ValueError('resource container owner differs')
    expected = {'CpuPeriod': limits['cpu_period'], 'CpuQuota': limits['cpu_quota'],
                'CpuShares': limits['cpu_shares'], 'Memory': limits['memory_bytes'],
                'MemorySwap': limits['memory_bytes'], 'PidsLimit': limits['pids'], 'NanoCpus': 0}
    if any(type(host.get(key)) is not int or host[key] != value for key, value in expected.items()):
        raise ValueError('Docker resource limits differ from fixed profile')
    if host.get('Privileged') is not False or host.get('ReadonlyRootfs') is not True or host.get('CapDrop') != ['ALL']:
        raise ValueError('resource container isolation changed')
    if 'no-new-privileges=true' not in host.get('SecurityOpt', []) or host.get('RestartPolicy', {}).get('Name') != 'no':
        raise ValueError('resource container NNP/restart policy changed')
    for key, rate in [('BlkioDeviceReadBps', 'rbps'), ('BlkioDeviceWriteBps', 'wbps'), ('BlkioDeviceReadIOps', 'riops'), ('BlkioDeviceWriteIOps', 'wiops')]:
        if host.get(key) != [{'Path': profile['whole_disk_device'], 'Rate': limits['io'][rate]}]:
            raise ValueError('Docker I/O binding/limit differs: ' + key)
    if kind == 'vm':
        args = data['Args']
        for option, value in [('-smp', '1'), ('-m', '1024M')]:
            if args.count(option) != 1 or args[args.index(option) + 1] != value:
                raise ValueError('QEMU guest resource dimensions differ')
    return limits


# process_start extracts the kernel starttime from an owned PID's raw stat;
# a proc pathname or numeric PID alone never authorizes a resource observation.
def process_start(raw, pid):
    end = raw.rfind(')')
    if not raw.startswith(str(pid) + ' (') or end < 0:
        raise ValueError('wrong process stat identity')
    fields = raw[end + 2:].split()
    if len(fields) < 20 or not fields[19].isdigit():
        raise ValueError('incomplete process stat')
    return fields[19]


# cgroup_directory accepts only a unified, non-root, container-ID-bound path;
# traversal and mixed legacy cgroups cannot redirect evidence reads.
def cgroup_directory(raw, container_id):
    rows = raw.splitlines()
    if len(rows) != 1 or not rows[0].startswith('0::/'):
        raise ValueError('runner is not in one unified cgroup')
    relative = rows[0][3:]
    path = pathlib.PurePosixPath(relative)
    if str(path) != relative or '..' in path.parts or path.name not in (container_id, 'docker-' + container_id + '.scope'):
        raise ValueError('cgroup path is not bound to the inspected container')
    return pathlib.Path('/sys/fs/cgroup') / relative.lstrip('/')


# validate_kernel_limits requires every actual controller value, including the
# whole-disk I/O line; duplicates, max, missing or partition-only values fail.
def validate_kernel_limits(raw, profile, kind):
    limits = expected_limits(kind)
    exact = {'cpu.max': f"{limits['cpu_quota']} {limits['cpu_period']}",
             'memory.max': str(limits['memory_bytes']), 'memory.swap.max': '0', 'pids.max': str(limits['pids'])}
    if any(raw.get(key, '').strip() != value for key, value in exact.items()):
        raise ValueError('kernel CPU/memory/swap/pids ceiling differs')
    weight = raw.get('cpu.weight', '').strip()
    if not weight.isdigit() or not 1 <= int(weight) < 100:
        raise ValueError('cpu.weight is not below the kernel default; runtime shares conversion is not assumed')
    if not {'cpu', 'memory', 'pids', 'io'} <= set(raw['parent.subtree_control'].split()):
        raise ValueError('resource controllers are not delegated by the actual parent')
    rows = {}
    for line in raw['io.max'].splitlines():
        fields = line.split()
        if not fields or fields[0] in rows:
            raise ValueError('ambiguous io.max device line')
        values = {}
        for field in fields[1:]:
            key, separator, value = field.partition('=')
            if not separator or key in values or key not in IO_LIMITS or not value.isdigit():
                raise ValueError('missing, duplicate or unlimited io.max field')
            values[key] = int(value)
        rows[fields[0]] = values
    if rows != {profile['whole_disk_major_minor']: IO_LIMITS}:
        raise ValueError('kernel I/O cap must cover exactly the bound whole disk')
    return limits


# validate_io_progress proves observed VM reads and writes were charged to the
# bound whole-disk queue. Counters prove attribution, never measured rate accuracy.
def validate_io_progress(before, after, device):
    observations = []
    for index, raw in enumerate((before, after)):
        devices = {}
        for line in raw.splitlines():
            fields = line.split()
            if not fields or fields[0] in devices:
                raise ValueError('ambiguous io.stat device')
            counters = {}
            for field in fields[1:]:
                key, separator, value = field.partition('=')
                if not separator or key in counters or not value.isdigit():
                    raise ValueError('invalid io.stat counter')
                counters[key] = int(value)
            # A newly created cgroup may expose a device-only idle line. Only
            # the before sample may omit the four read/write counters.
            if index == 1 and fields[0] == device and not {'rbytes', 'wbytes', 'rios', 'wios'} <= set(counters):
                raise ValueError('incomplete io.stat counters')
            if fields[0] != device and any(counters.values()):
                raise ValueError('VM I/O was charged to an unbounded device')
            devices[fields[0]] = counters
        observations.append(devices.get(device, {}))
    delta = {key: observations[1].get(key, 0) - observations[0].get(key, 0)
             for key in ('rbytes', 'wbytes', 'rios', 'wios')}
    if any(value <= 0 for value in delta.values()):
        raise ValueError('no complete read/write charge increment on the bound queue')
    return {'device': device, 'counter_delta': delta, 'observed_charge': True,
            'rate_measurement': False, 'all_host_io_covered': False}


# observe_limits reads only the real host procfs/cgroup2 hierarchy while keeping
# a pidfd and comparing starttime, membership and cgroup inode before/after.
# The optional caller-owned mapping retains each completed read even on failure.
def observe_limits(data, profile, kind, facts=None):
    if facts is None:
        facts = {}
    pid, container_id = data['State']['Pid'], data['Id']
    proc = pathlib.Path('/proc') / str(pid)
    facts.update({'pid': pid, 'container_id': container_id,
                  'container_started_at': data['State']['StartedAt'], 'passed': False,
                  'raw': {}, 'ancestors': {}})
    with os.fdopen(os.pidfd_open(pid, 0), 'rb', closefd=True):
        facts['process_stat_before'] = read_bounded(proc / 'stat')
        start = process_start(facts['process_stat_before'], pid)
        facts['starttime'] = start
        membership = read_bounded(proc / 'cgroup')
        facts['membership_raw'] = membership
        directory = cgroup_directory(membership, container_id)
        facts['cgroup'] = str(directory)
        if directory.resolve(strict=True) != directory:
            raise ValueError('cgroup path contains an alias')
        mountinfo = read_bounded('/proc/self/mountinfo', 1 << 20)
        mounts = [line for line in mountinfo.splitlines() if line.split()[4] == '/sys/fs/cgroup']
        facts['cgroup_mountinfo_rows'] = mounts
        if len(mounts) != 1 or mounts[0].split(' - ', 1)[1].split()[0] != 'cgroup2':
            raise ValueError('resource readback is not on the actual cgroup2 mount')
        before = directory.stat()
        facts.update({'cgroup_device': before.st_dev, 'cgroup_inode': before.st_ino,
                      'cgroup_mountinfo': mounts[0]})
        raw = facts['raw']
        for name in ('cpu.max', 'cpu.weight', 'cpu.stat', 'memory.max', 'memory.current', 'memory.swap.max', 'memory.swap.current', 'memory.events', 'pids.max', 'pids.current', 'pids.events', 'io.max', 'io.stat', 'cgroup.procs'):
            raw[name] = read_bounded(directory / name)
        # Peak counters are diagnostic when provided by this kernel; their
        # absence cannot replace any mandatory enforcement readback above.
        for name in ('memory.peak', 'pids.peak'):
            if (directory / name).exists():raw[name] = read_bounded(directory / name)
        raw['parent.subtree_control'] = read_bounded(directory.parent / 'cgroup.subtree_control')
        if str(pid) not in raw['cgroup.procs'].split():
            raise ValueError('inspected PID is absent from its resource cgroup')
        validate_kernel_limits(raw, profile, kind)
        after = directory.stat()
        facts['process_stat_after'] = read_bounded(proc / 'stat')
        facts['membership_after_raw'] = read_bounded(proc / 'cgroup')
        if (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino) or process_start(facts['process_stat_after'], pid) != start or facts['membership_after_raw'] != membership:
            raise ValueError('resource identity changed during readback')
        ancestors = facts['ancestors']
        parent = directory.parent
        while parent != pathlib.Path('/sys/fs/cgroup'):
            ancestors[str(parent)] = {}
            for name in ('cpu.max', 'memory.max', 'memory.swap.max', 'pids.max', 'io.max'):
                ancestors[str(parent)][name] = read_bounded(parent / name)
            parent = parent.parent
        facts.update({'limits': expected_limits(kind), 'passed': True})
        return facts


# observe_vm_disks requires QEMU's actual open image/backing descriptors to match
# the host originals and O_DIRECT, rather than inferring direct I/O from argv.
# Partial descriptor facts survive failure; only missing opens get a retry type.
def observe_vm_disks(data, paths, facts=None):
    if facts is None:
        facts = {}
    pid = data['State']['Pid']
    proc = pathlib.Path('/proc') / str(pid)
    facts.update({'pid': pid, 'expected_images': [], 'descriptors': [], 'images': {}, 'passed': False})
    facts['process_stat_before'] = read_bounded(proc / 'stat')
    start = process_start(facts['process_stat_before'], pid)
    facts['starttime'] = start
    executable = os.readlink(proc / 'exe')
    facts['executable'] = executable
    if pathlib.Path(executable).name != 'qemu-system-x86_64':
        raise ValueError('resource PID is not the original QEMU executable')
    expected = {}
    for path in paths:
        info = pathlib.Path(path).stat()
        facts['expected_images'].append({'path': str(path), 'device': info.st_dev, 'inode': info.st_ino})
        if not stat.S_ISREG(info.st_mode):
            raise ValueError('QEMU image original is not regular')
        key = (info.st_dev, info.st_ino)
        if key in expected:
            raise ValueError('QEMU image originals alias each other')
        expected[key] = str(path)
    observed = facts['images']
    for fd in (proc / 'fd').iterdir():
        descriptor = {'fd': fd.name}
        facts['descriptors'].append(descriptor)
        try:
            before = fd.stat()
        except FileNotFoundError:
            descriptor['vanished_before_stat'] = True
            continue
        key = (before.st_dev, before.st_ino)
        descriptor.update({'device': before.st_dev, 'inode': before.st_ino, 'original_image': expected.get(key)})
        try:
            descriptor['target'] = os.readlink(fd)
        except FileNotFoundError:
            descriptor['vanished_before_readlink'] = True
            if key in expected:
                raise
            continue
        if key not in expected:
            continue
        raw = read_bounded(proc / 'fdinfo' / fd.name)
        descriptor['fdinfo'] = raw
        fields = [line.split(':', 1)[1].strip() for line in raw.splitlines() if line.startswith('flags:')]
        if len(fields) != 1 or not re.fullmatch('[0-7]+', fields[0]) or not int(fields[0], 8) & os.O_DIRECT:
            raise ValueError('QEMU image/backing FD is not O_DIRECT')
        after = fd.stat()
        if key != (after.st_dev, after.st_ino):
            raise ValueError('QEMU image descriptor changed during readback')
        descriptor['target'] = os.readlink(fd)
        observed.setdefault(expected[key], []).append(dict(descriptor))
    facts['missing_images'] = sorted(set(expected.values()) - set(observed))
    facts['process_stat_after'] = read_bounded(proc / 'stat')
    facts['executable_after'] = os.readlink(proc / 'exe')
    if process_start(facts['process_stat_after'], pid) != start:
        raise ValueError('QEMU PID/starttime changed during image descriptor readback')
    if facts['executable_after'] != executable:
        raise ValueError('QEMU executable changed during image descriptor readback')
    if facts['missing_images']:
        raise MissingImageDescriptors('missing original QEMU image descriptors: ' + ', '.join(facts['missing_images']))
    facts['passed'] = True
    return facts

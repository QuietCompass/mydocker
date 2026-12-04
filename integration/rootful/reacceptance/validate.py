#!/usr/bin/env python3
"""Validate a complete Go JSON stream; these checks never substitute for native execution."""
import json


def check_go_stream(raw, package, top_test):
    """Reject skips, failed/empty/truncated streams, wrong selections and missing terminal events."""
    if not raw or not raw.endswith(b'\n'):
        raise ValueError('empty or incomplete Go JSON stream')
    events=[]
    for line in raw.splitlines():
        if not line.strip(): raise ValueError('blank Go JSON record')
        event=json.loads(line)
        if not isinstance(event,dict) or event.get('Package')!=package:
            raise ValueError('wrong package')
        if event.get('Action') not in ('start','run','pause','cont','output','pass','fail','skip','bench'):
            raise ValueError('unknown Go JSON action')
        if event['Action'] in ('fail','skip','bench'):
            raise ValueError('failure, skipped test or benchmark is not native correctness pass')
        name=event.get('Test')
        if name and name!=top_test and not name.startswith(top_test+'/'):
            raise ValueError('unexpected selected test')
        events.append(event)
    if events[-1].get('Action')!='pass' or events[-1].get('Test'):
        raise ValueError('missing final package pass')
    if sum(x['Action']=='pass' and not x.get('Test') for x in events)!=1:
        raise ValueError('duplicate package pass')
    if events[0].get('Action')!='start' or events[0].get('Test'):
        raise ValueError('package start must be first')
    states={}; passes={}; package_done=False
    for index,event in enumerate(events):
        action=event['Action']; name=event.get('Test')
        if package_done: raise ValueError('event after package pass')
        if action=='start':
            if index!=0 or name: raise ValueError('duplicate or misplaced package start')
        elif action=='run':
            if not name or name in states: raise ValueError('duplicate or unnamed test run')
            if name!=top_test:
                if states.get(top_test) not in ('running','paused'):
                    raise ValueError('child outside active top test')
                for ancestor,state in states.items():
                    if name.startswith(ancestor+'/') and state not in ('running','paused'):
                        raise ValueError('child after its known parent completed')
            states[name]='running'
        elif action in ('pause','cont'):
            required='running' if action=='pause' else 'paused'
            if not name or states.get(name)!=required: raise ValueError('invalid pause/continue order')
            states[name]='paused' if action=='pause' else 'running'
        elif action=='pass':
            if name:
                if states.get(name)!='running':
                    raise ValueError('test pass before run, while paused or duplicate pass')
                if any(child.startswith(name+'/') and state in ('running','paused') for child,state in states.items()):
                    raise ValueError('parent passed with active child')
                states[name]='passed'; passes[name]=1
            else:
                if any(state!='passed' for state in states.values()) or top_test not in passes:
                    raise ValueError('package passed with active or missing selected test')
                package_done=True
        elif action=='output' and name and name not in states:
            raise ValueError('test output before its run')
    if not package_done or top_test not in passes or set(states)!=set(passes):
        raise ValueError('missing or unterminated test')
    return {'top_test':top_test,'tests_including_subtests':len(passes),'passed_tests':sorted(passes),'skipped':0,'failed':0}


def check_lifecycle_stress_archive(archive, role, commit, run_id, vm_uuid, boot_id):
    """Bind the original per-deletion and final evidence to one fixed repetition gate."""
    import base64
    import hashlib
    import posixpath

    profiles = {
        'stress': ('M5-bounded-sequential-lifecycle-stress-v1', 'm5stress', 32),
        'stress100': ('lifecycle-stress-100', 'm5stress100', 100),
    }
    scope, name, count = profiles[role]
    prefix = 'mrt/' + name + '/'
    checkpoints = [n for n in range(1, count + 1) if n == 4 or n % 8 == 0 or n == count]
    indexed = {f'attempt-{i:02}.json' for i in range(count)}
    indexed.update(f'attempt-{i:02}-release-mountinfo.txt' for i in range(count))
    indexed.update(f'checkpoint-{i:02}.json' for i in checkpoints)
    wanted = indexed | {'cleanup.json', 'environment.json', 'preflight-mountinfo.txt',
                        'cleanup-mountinfo.txt', 'cleanup-processes.json', 'final-state.raw.json'}
    rows = {}

    def require(value, detail):
        if not value:
            raise ValueError(f'{scope}: {detail}')

    # Read selected regular files in archive order. Seeking back through a large gzip
    # for each Attempt would multiply host I/O. Never extract a path onto the host.
    for member in archive.getmembers():
        if not member.name.startswith(prefix):
            continue
        leaf = member.name[len(prefix):]
        if leaf.startswith(('attempt-', 'checkpoint-')):
            require(leaf in indexed, 'unexpected record ' + leaf)
        if leaf not in wanted:
            continue
        limit = (32 << 20) if leaf == 'final-state.raw.json' else (1 << 20)
        require(leaf not in rows and member.isfile() and 0 < member.size <= limit, leaf)
        raw = archive.extractfile(member).read()
        if leaf.endswith('.json'):
            rows[leaf] = json.loads(raw)
        else:
            pins = set()
            for line in raw.decode().splitlines():
                left, sep, right = line.partition(' - ')
                fields, fs = left.split(), right.split()
                require(sep and len(fields) >= 6 and len(fs) >= 3, leaf)
                root, target, source = fields[3], fields[4], fs[1]
                require(target.startswith('/') and posixpath.normpath(target) == target, leaf)
                for field in (root, target, source):
                    for owned in ('/mrt', '/sys/fs/cgroup/mydocker-rootful-test-m5'):
                        require(field != owned and not field.startswith(owned + '/'), leaf)
                if fs[0] == 'nsfs':
                    pins.update((root.lstrip('/'), source.lstrip('/')))
            rows[leaf] = pins
    require(rows.keys() == wanted, 'missing original records')
    env = rows['environment.json']
    require((env['scope'], env['commit'], env['run_id'], env['vm_uuid'], env['boot_id'])
            == (scope, commit, run_id, vm_uuid, boot_id)
            and env['actual_uuid'].lower() == vm_uuid and env['vendor'] == 'QEMU'
            and 'q35' in env['product'].lower(), 'VM or candidate identity')
    seen = set()
    ops = {f'op-rootful-{name}-{verb}-sandbox' for verb in ('create', 'stop', 'delete')}
    for i in range(count):
        row = rows[f'attempt-{i:02}.json']
        tag = f'{name}-{i:02}'
        attempt, container = 'attempt-' + tag, 'container-' + tag
        require(row['attempt_id'] == attempt and all(row[k] is True for k in (
            'cgroup_absent', 'process_absent', 'owner_history_unchanged',
            'namespace_mount_pins_absent_before_next_create', 'namespace_references_absent_before_next_create')), tag)
        terminal = row['terminal']
        status = terminal['status']
        outcome = status['outcome']
        require((terminal['id'], terminal['attempt_id'], terminal['sandbox_id'])
                == (container, attempt, 'sandbox-' + name) and status['phase'] == 'stopped'
                and outcome['presence'] == 'captured' and type(outcome['exit_code']) is int
                and outcome['exit_code'] == 23 and not outcome.get('signal') and not status.get('conditions'), tag)
        require(base64.b64decode(row['stdout_stderr'], validate=True) == f'M5_STRESS_{i}\n'.encode(), tag)
        start = row['original_start']
        op = row['start_operation']['operation']
        require(start == row['replayed_start'] and start['operation'] == op
                and op['id'] == 'op-rootful-' + tag + '-start-container'
                and op['target'] == {'kind': 'container', 'id': container}
                and op['state'] == 'succeeded' and start['container']['attempt_id'] == attempt, tag)
        for verb in ('create', 'start', 'delete'):
            ops.add(f'op-rootful-{tag}-{verb}-container')
        p = row['process']
        ident = (p['boot_id'], p['pid'], p['start_time_ticks'], p['cgroup_path'], p['executable'])
        require(ident not in seen and p['boot_id'] == boot_id and p['pid'] > 1
                and p['start_time_ticks'] > 0 and p['executable'] == '/mrt/bin/mydocker-shim', tag)
        sandbox_digest = hashlib.sha256(('sandbox-' + name).encode()).hexdigest()
        attempt_digest = hashlib.sha256(attempt.encode()).hexdigest()
        require(p['cgroup_path'] == f'/mydocker-rootful-test-m5/sandbox-{sandbox_digest}/attempt-{attempt_digest}', tag)
        seen.add(ident)
        ns = row['released_namespaces']
        require(sorted(n['type'] for n in ns) == ['mnt', 'pid']
                and all(n['owner'] == p and n['inode'] > 0 for n in ns), tag)
        released = {f"{n['type']}:[{n['inode']}]" for n in ns}
        require(not released.intersection(rows[f'attempt-{i:02}-release-mountinfo.txt']), tag + ' namespace pin')

    cleanup = rows['cleanup.json']
    samples = [rows[f'checkpoint-{n:02}.json'] for n in checkpoints]
    require(cleanup['scope'] == scope and cleanup['attempt_count'] == count
            and cleanup['retained_history_owners'] == count + 1 and cleanup['samples'] == samples
            and cleanup['active_owned_resources_absent'] is True
            and all(cleanup[k] is False for k in ('m5_complete', 'performance_claim', 'long_duration_stress_verified')),
            'cleanup scope/count')
    for n, sample in zip(checkpoints, samples):
        require(sample['completed_attempts'] == n and sample['retained_owners'] == n + 1
                and sample['sandbox_cgroup_children'] == ['keeper'] and 'VmRSS:' in sample['test_process_status_raw']
                and all(sample[k] > 0 for k in ('retained_owner_bytes', 'retained_owner_files',
                                                'test_process_fds', 'test_process_goroutines')), f'checkpoint {n}')
    final = rows['final-state.raw.json']['payload']
    require(final['sandboxes'] == [] and final['container_attempts'] == [], 'active final state')
    completed = {e['operation_id'] for e in final['events'] if e['stage'] == 'complete' and e['result'] in ('succeeded', 'noop')}
    recorded = [r['operation']['id'] for r in final['operations']]
    require(len(recorded) == len(ops) and set(recorded) == completed == ops, 'final operation history')
    processes = rows['cleanup-processes.json']
    require(processes['schema_version'] == 1 and processes['complete'] is True and not processes.get('diagnostic')
            and processes['processes'] and all(p['exact_probe_argv0'] is False for p in processes['processes']),
            'final process scan')
    return {'stress_scope': scope, 'completed_attempts': count, 'checkpoints': checkpoints,
            'verified_terminal_operations': len(ops)}

"""Read-only inventory of the one intentionally live prepared-rootfs Attempt."""
import json
import os
import pathlib
import re
import stat

P = pathlib.Path
PROOF = P('/mrt/m5runboot/running-before.json')
POST = P('/opt/m5-acceptance/evidence/postflight.json')


def read_live(original, installed):
    """Check the current proc start time, cgroup and executable against the first boot."""
    proc = P('/proc') / str(original['pid'])
    boot = P('/proc/sys/kernel/random/boot_id').read_text().strip()
    ticks = int((proc/'stat').read_text().rsplit(') ', 1)[1].split()[19])
    if (original['boot_id'] != boot or ticks != original['start_time_ticks']
        or (proc/'cgroup').read_text().splitlines() != ['0::'+original['cgroup_path']]
        or os.readlink(proc/'exe') != original['executable'] or not os.path.samefile(proc/'exe', installed)):
        raise ValueError('original process disappeared or changed')
    return original['pid']


def inspect(c, boot, children, procs, threads, residual, artifacts):
    """Classify only proved live resources or their inactive disk originals after reboot."""
    if c['role'] != 'runningboot' or c['work_root'] != '/mrt' or c['boot_id']!=boot:
        raise ValueError('expected dedicated Running reboot guest')
    proof = json.loads(PROOF.read_bytes())
    ident = proof['identity']
    if (ident['scope'], ident['run_id'], ident['vm_uuid'], ident['commit']) != (
        'm5-running-prepared-cross-boot-v1', c['run_id'], c['uuid'], c['candidate_commit']):
        raise ValueError('detached running-boot proof')
    live = proof['live']
    if len(live)!=2 or 'child' in live[0] or 'child' not in live[1]:
        raise ValueError('incomplete original inventory')
    keeper, init, child = live[0]['process'], live[1]['process'], live[1]['child']
    pids = {p['pid'] for p in (keeper, init, child)}
    if len(pids)!=3 or child['cgroup_path']!=init['cgroup_path'] or any(p['boot_id']!=ident['boot_id'] for p in (keeper, init, child)):
        raise ValueError('different original owner or child')
    owner_root = P('/mrt/r5x/owners')
    owner_names = [item['owner']['token'] for item in live]
    if len(set(owner_names))!=2 or any(not re.fullmatch('[0-9a-f]{64}', name) for name in owner_names):
        raise ValueError('invalid original owner directories')
    if set(owner_names) != {p.name for p in owner_root.iterdir()}:
        raise ValueError('new owner appeared')
    nodes = {}
    for name in artifacts:
        path = P(name)
        if path.parent.parent!=owner_root or path.parent.name not in owner_names or path.name not in ('control.sock', 'slim-start-gate.json', 'slim-streams.json'):
            raise ValueError('unexpected active disk artifact: '+name)
        s=path.lstat()
        if s.st_uid!=0 or not (stat.S_ISSOCK(s.st_mode) if path.name=='control.sock' else stat.S_ISREG(s.st_mode)):
            raise ValueError('unexpected owner artifact type')
        nodes[name]=dict(device=s.st_dev, inode=s.st_ino, mode=s.st_mode, uid=s.st_uid, gid=s.st_gid)
    if procs.strip() or threads.strip():
        raise ValueError('unexpected task in delegated root')
    if boot==ident['boot_id']:
        cg=P('/sys/fs/cgroup')
        kg=cg/keeper['cgroup_path'].lstrip('/')
        ag=cg/init['cgroup_path'].lstrip('/')
        if (kg==ag or kg.parent!=ag.parent or kg.parent.parent!=P(c['cgroup_root'])
            or set(children)!={str(kg),str(ag),str(kg.parent)}
            or (kg.parent/'cgroup.procs').read_text().strip()
            or {int(x) for x in (kg/'cgroup.procs').read_text().split()}!={keeper['pid']}
            or {int(x) for x in (ag/'cgroup.procs').read_text().split()}!={init['pid'],child['pid']}):
            raise ValueError('unexpected task or cgroup before reboot')
        if {i['pid'] for i in residual}!={keeper['pid'], init['pid']}:
            raise ValueError('unexpected runtime process before reboot')
        for process, installed in ((keeper,'/mrt/bin/mydocker-shim'), (init,'/mrt/bin/mydocker-shim'), (child,'/mrt/rootfs/bin/sleep')):
            read_live(process,installed)
        expected={str(owner_root/token/'control.sock') for token in owner_names}
        if not expected<=nodes.keys() or (owner_root/owner_names[1]/'terminal.json').exists():
            raise ValueError('missing control socket or premature terminal record')
        return dict(phase='before',live_process_count=3,original_artifacts=nodes)
    before=json.loads(POST.read_bytes())
    original=before['running_boot']
    unix=[row.split(maxsplit=7)[7] for row in P('/proc/net/unix').read_text().splitlines()[1:] if len(row.split(maxsplit=7))==8]
    if (before['boot_id']!=ident['boot_id'] or before['uuid']!=c['uuid'] or before['passed'] is not True
        or original['phase']!='before' or original['live_process_count']!=3 or children or residual
        or any(node!=original['original_artifacts'].get(path) for path,node in nodes.items())
        or any(path==str(owner_root) or path.startswith(str(owner_root)+'/') for path in unix)):
        raise ValueError('unexpected post-reboot live resource or replaced disk artifact')
    return dict(phase='after',live_process_count=0,retained_original_artifacts=nodes)


def verify_immediately_before_reboot(c):
    """Repeat the kernel identity checks after host acknowledgement and before requesting reboot."""
    proof=json.loads(PROOF.read_bytes())
    post=json.loads(POST.read_bytes())
    if (post['passed'] is not True or post['uuid']!=c or post['boot_id']!=proof['identity']['boot_id']
        or post['running_boot']['phase']!='before' or post['running_boot']['live_process_count']!=3):
        raise ValueError('pre-reboot inventory is not the acknowledged Running guest')
    keeper,init=proof['live']
    for record,exe in ((keeper['process'],'/mrt/bin/mydocker-shim'),(init['process'],'/mrt/bin/mydocker-shim'),(init['child'],'/mrt/rootfs/bin/sleep')):
        read_live(record,exe)
    if (P('/mrt/r5x/owners')/init['owner']['token']/'terminal.json').exists():
        raise ValueError('workload already terminal before reboot')

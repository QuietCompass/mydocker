"""Reconcile a single missing prepared PID1 with the same-boot surviving keeper."""
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import stat

SCOPE = 'm5-running-prepared-supervisor-loss-v1'
ROOT = Path('/mrt/m5super')
OWNERS = Path('/mrt/r5x/owners')


def check(ok, message):
    if not ok:
        raise ValueError(message)


def bind(before, config, commit, boot):
    """Reject substituted VM, boot, owner, original process or Attempt."""
    ident = before['identity']
    check((ident['scope'], ident['commit'], ident['vm_uuid'], ident['actual_uuid'], ident['boot_id'], ident['run_id']) ==
          (SCOPE, commit, config['uuid'], config['uuid'], boot, config['run_id']), 'different guest or execution')
    keeper, init = before['live']
    owners = [item['owner']['token'] for item in (keeper, init)]
    check(owners[0] != owners[1] and all(re.fullmatch('[a-f0-9]{64}', x) for x in owners), 'owner identity')
    processes = [keeper['process'], init['process'], init['child']]
    check(len({x['pid'] for x in processes}) == 3 and all(x['boot_id'] == boot for x in processes), 'original process identity')
    check(keeper['owner']['target']['kind']=='sandbox' and init['owner']['target']['kind']=='container' and
          init['child']['cgroup_path']==init['process']['cgroup_path'], 'owner kind or cgroup')
    return owners, processes


def check_gone(original):
    """Only confirmed absence or a different process start time excludes the old process."""
    proc = Path('/proc')/str(original['pid'])/'stat'
    try:
        row=proc.read_text()
    except (FileNotFoundError, ProcessLookupError):
        return
    check(int(row.rsplit(') ',1)[1].split()[19])!=original['start_time_ticks'], 'original exited PID still present')


def inspect(c, boot, children, procs, threads, residual, artifacts):
    """Require the exact live keeper, empty original Attempt cgroup and immutable owner files."""
    check(c['role']=='supervisorloss' and c['work_root']=='/mrt' and c['boot_id']==boot, 'wrong role/boot')
    before=json.loads((ROOT/'running-before.json').read_bytes())
    sent=json.loads((ROOT/'fault-sent.json').read_bytes())
    retained=json.loads((ROOT/'retained.json').read_bytes())
    check(json.loads((ROOT/'result.json').read_bytes())=={'scope':SCOPE,'identity':before['identity'],'passed':True,'last_stage':'complete'},'Go fixture incomplete')
    tokens,(keeper,init,child)=bind(before,c,c['candidate_commit'],boot)
    check({p.name for p in OWNERS.iterdir()}==set(tokens), 'unexpected owner directory')
    cg=Path('/sys/fs/cgroup')
    kg=cg/keeper['cgroup_path'].lstrip('/'); ag=cg/init['cgroup_path'].lstrip('/')
    check(kg!=ag and kg.parent==ag.parent and kg.parent.parent==Path(c['cgroup_root']) and
          set(children)=={str(kg),str(ag),str(kg.parent)} and not procs.strip() and not threads.strip(), 'wrong cgroup tree')
    check(not (kg.parent/'cgroup.procs').read_text().strip() and not (ag/'cgroup.procs').read_text().strip() and
          {int(x) for x in (kg/'cgroup.procs').read_text().split()}=={keeper['pid']},'wrong cgroup members')
    st=ag.stat()
    check(str(ag)==retained['attempt_cgroup'] and (st.st_dev,st.st_ino)==(sent['cgroup_device'],sent['cgroup_inode'])==
          (retained['cgroup_device'],retained['cgroup_inode']), 'replaced Attempt cgroup')
    check([row['pid'] for row in residual]==[keeper['pid']], 'unexpected runtime process')
    read_live=runpy.run_path(str(Path(__file__).with_name('runningboot_inventory.py')))['read_live']
    read_live(keeper,'/mrt/bin/mydocker-shim')
    check_gone(init);check_gone(child)
    files={}
    for token in tokens:
        for name in ('shim.json','launch.json'):
            path=OWNERS/token/name
            st=path.lstat()
            check(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_size<=1<<20,'unexpected owner file')
            files[token+'/'+name]={'inode':st.st_ino,'sha256':hashlib.sha256(path.read_bytes()).hexdigest()}
    check(files==before['original_files']==retained['owner_files'] and not os.path.lexists(OWNERS/tokens[1]/'terminal.json'), 'changed original history')
    sockets={str(OWNERS/token/'control.sock') for token in tokens}
    markers={str(OWNERS/tokens[1]/name) for name in ('slim-start-gate.json','slim-streams.json')}
    inventory=set(artifacts)
    check(inventory<=sockets|markers and {str(OWNERS/tokens[0]/'control.sock')}|markers<=inventory,'unexpected runtime artifact')
    for name in inventory:
        st=Path(name).lstat()
        check(st.st_uid==0 and (stat.S_ISSOCK(st.st_mode) if name in sockets else stat.S_ISREG(st.st_mode)), 'wrong artifact type')
    # A stale disk socket may remain after SIGKILL. Only the keeper may still listen.
    proc=Path('/proc')/str(keeper['pid'])
    owned_sockets=set()
    for fd in (proc/'fd').iterdir():
        try: owned_sockets.add(os.readlink(fd))
        except FileNotFoundError: continue

    listeners=set()
    for table in (proc/'net/unix',Path('/proc/net/unix')):
        for line in table.read_text().splitlines()[1:]:
            fields=line.split(maxsplit=7)
            if len(fields)==8 and fields[3]=='00010000' and fields[7].startswith(str(OWNERS)+'/'):
                check('socket:['+fields[6]+']' in owned_sockets,'unowned supervisor listener')
                listeners.add(fields[7])
    check(listeners=={str(OWNERS/tokens[0]/'control.sock')},'unexpected live supervisor control endpoint')
    read_live(keeper,'/mrt/bin/mydocker-shim')
    return {'scope':SCOPE,'keeper':keeper,'former_init':init,'former_child':child,'owner_files':files,
            'attempt_cgroup_inode':ag.stat().st_ino,'attempt_cgroup_device':ag.stat().st_dev,
            'original_keeper_live':True,'original_supervisor_gone':True,'original_child_gone':True}


BOUNDARIES = (
    'signal-request', 'signal-returned', 'supervisor-exit-observed', 'child-gone-keeper-verified',
    'serving-wait-validated', 'daemon-stop-request', 'daemon-stop-returned', 'daemon-start-request',
    'public-list-ready', 'recovered-wait-validated', 'retention-verified',
)


def recovery_measurements(metrics, before, keeper, init):
    """Keep process-level counters separate and derive durations only inside the original observer."""
    current = before['wait']['container']
    check(metrics['identity'] == before['identity'] and metrics['retention_verified'] is True and
          (metrics['sandbox_id'], metrics['attempt_id']) == (current['sandbox_id'], current['attempt_id']),
          'timing lost its verified outcome or owners')
    check(metrics['clock'] == 'go-monotonic-since-signal-request' and type(metrics['observer_pid']) is int and
          metrics['observer_pid'] > 1 and metrics['observer_pid'] not in (keeper['pid'], init['pid']), 'observer identity')
    points = metrics['points']
    check(tuple(p['boundary'] for p in points) == BOUNDARIES, 'missing recovery boundary')
    offsets = [p['offset_ns'] for p in points]
    check(all(type(n) is int and n >= 0 for n in offsets) and offsets[0] == 0 and
          offsets == sorted(offsets), 'monotonic observer offsets')
    phase_ns = {end: stop - start for end, start, stop in zip(BOUNDARIES[1:], offsets, offsets[1:])}
    roles = [('before-fault', 'sandbox-keeper', keeper), ('before-fault', 'attempt-pid1', init),
             ('retained', 'sandbox-keeper', keeper)]
    measures = []
    check(len(metrics['resources']) == len(roles), 'missing original role sample')
    for r, (phase, role, owner) in zip(metrics['resources'], roles):
        check((r['phase'], r['role'], r['process']) == (phase, role, owner), 'sampled another process')
        status = r['proc_status']
        check(len(status) <= 65536, 'unbounded status record')
        def counter(key, suffix=''):
            values = re.findall(r'^' + key + r':[ \t]*([0-9]+)' + suffix + r'[ \t]*$', status, re.M)
            check(len(values) == 1, 'missing or duplicated proc field ' + key)
            return int(values[0])
        check(counter('Pid') == owner['pid'], 'wrong proc status PID')
        fds = r['fd_numbers']
        check(bool(fds) and all(type(n) is int and n >= 0 for n in fds) and len(set(fds)) == len(fds), 'descriptor inventory')
        measures.append(dict(phase=phase, role=role, pid=owner['pid'], rss_kib=counter('VmRSS', r'[ \t]+kB'),
                             threads=counter('Threads'), fds=len(fds)))
    return dict(process_samples=measures, observer_pid=metrics['observer_pid'], clock=metrics['clock'],
                adjacent_observer_intervals_ns=phase_ns, fault_to_validated_public_wait_ns=offsets[-2])


def verify_archive(archive, c, commit, post):
    """Join raw guard, pidfd fault, public Wait/Delete, both states and live kernel postflight."""
    def raw(name):
        member=archive.getmember('mrt/m5super/'+name)
        check(member.isfile() and 0<member.size<=4<<20, 'invalid evidence member')
        return archive.extractfile(member).read()
    def read(name):return json.loads(raw(name+'.json'))
    def state(name):
        payload=raw(name+'-state.json').strip()
        obj=json.loads(payload)
        prefix=b'{"schema_version":19,"payload":';suffix=b',"payload_sha256":"'+obj['payload_sha256'].encode()+b'"}'
        check(payload.startswith(prefix) and payload.endswith(suffix) and hashlib.sha256(payload[len(prefix):-len(suffix)]).hexdigest()==obj['payload_sha256'], 'FileStore checksum')
        return obj['payload']
    before=read('running-before')
    tokens, (keeper,init,child)=bind(before,c,commit,post['boot_id'])
    check(c['role']=='supervisorloss' and c['test']=='TestRootfulM5SupervisorLossAcceptance' and post['passed'] is True and post['uuid']==c['uuid'],'wrong postflight')
    result=read('result')
    check(result==dict(identity=before['identity'],scope=SCOPE,passed=True,last_stage='complete'),'incomplete native case')
    sent=read('fault-sent'); obs=sent['running_wrapper']; retained=read('retained')
    check(sent['identity']==before['identity'] and sent['signal']=='SIGKILL' and sent['original_supervisor']==before['live'][1] and
          obs['owner']==before['wrapper']['owner'] and obs['child']==before['wrapper']['child'] and obs['state']=='running' and
          sent['namespace_pids'][0]==str(init['pid']) and sent['namespace_pids'][-1]=='1','wrong source of injected signal')
    lost=read('observed-loss')
    check(lost==dict(original_keeper_live=keeper,original_supervisor_gone=True,original_child_gone=True),'missing original exit observation')
    old=before['wait']['container']
    for event in ('serving-before-fault','serving-after-fault','recovered-wait'):
        wait=read(event); cur=wait['container']; st=cur['status']
        check(wait['satisfied'] is False and [cur[k] for k in ('id','attempt_id','sandbox_id','spec')]==[old[k] for k in ('id','attempt_id','sandbox_id','spec')] and
              st['phase']=='running' and st['outcome']==old['status']['outcome']=={'presence':'pending','oom':'unknown'}, 'fabricated exit or replacement Attempt')
    check(any(item['type']=='ProcessIdentityUnknown' and item['reason']=='DaemonRecoveryEvidenceMissing' for item in st['conditions']), 'missing permanent identity condition')
    check(retained['retained_container']==cur and retained['operation']==before['operation'] and retained['delete_code']=='failed_precondition','changed Wait or proven Start')
    check(retained['sandbox']['sandbox']['status']['current_container_id']==cur['id'] and retained['sandbox']['sandbox']['status']['current_attempt_id']==cur['attempt_id'],'missing reservation')
    check(all(read(name)=={'present':False,'owner':before['live'][1]['owner']} for name in ('before-reopen-terminal','after-refused-delete-terminal')),'unexpected terminal')
    a,b=state('before-fault'),state('after-refused-delete')
    for field,want,token in (('sandboxes',6,tokens[0]),('container_attempts',7,tokens[1])):
        (first,)=a[field]; (last,)=b[field]
        receipts=first['host_resources']
        check(len(receipts)==want and receipts==last['host_resources'] and all(r['adopted'] is True and r['owner']['token']==token for r in receipts),'changed receipts')
    inv=post['supervisor_loss']
    check(inv['scope']==SCOPE and inv['keeper']==keeper and inv['former_init']==init and inv['former_child']==child and
          inv['original_keeper_live'] is True and inv['original_supervisor_gone'] is True and inv['original_child_gone'] is True and
          inv['owner_files']==retained['owner_files']==before['original_files'] and
          (inv['attempt_cgroup_inode'],inv['attempt_cgroup_device'])==(sent['cgroup_inode'],sent['cgroup_device']) and
          retained['cgroup_inode']==inv['attempt_cgroup_inode'] and
          retained['cgroup_device']==inv['attempt_cgroup_device'] and retained['cgroup_members']=='',
          'postflight disagrees with original kernel evidence')
    measures=recovery_measurements(read('supervisor-measurements'),before,keeper,init)
    return dict(scope=SCOPE,measurements=measures,keeper_live=1,original_supervisor_gone=True,original_child_gone=True,
                terminal_absent=True,attempt_receipts=7,sandbox_receipts=6,delete_code=retained['delete_code'])

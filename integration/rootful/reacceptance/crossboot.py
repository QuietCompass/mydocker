"""Opt-in host protocol for one guest reboot between two retired lifecycle checks."""
import hashlib
import json
import pathlib
import time
import uuid

ROOT = '/opt/m5-acceptance'
PROOF = '/mrt/m5boot/retired-before.json'
SCOPE = 'm5-retired-lifecycle-cross-boot-v1'
RUNNING_SCOPE = 'm5-running-prepared-cross-boot-v1'
RUNNING_PROOF = '/mrt/m5runboot/running-before.json'

# Only this fixed program can request the guest reboot, via its pinned SSH transport.
REBOOT = b"""import hashlib,pathlib,subprocess,sys
p=pathlib.Path
assert p('/sys/class/dmi/id/product_uuid').read_text().strip().lower()==sys.argv[1]
assert p('/proc/sys/kernel/random/boot_id').read_text().strip()==sys.argv[2]
assert sys.argv[4] in ('/mrt/m5boot/retired-before.json','/mrt/m5runboot/running-before.json')
assert hashlib.sha256(p(sys.argv[4]).read_bytes()).hexdigest()==sys.argv[3]
assert p('/sys/class/dmi/id/sys_vendor').read_text().strip()=='QEMU'
assert subprocess.check_output(['systemd-detect-virt','--vm'],text=True).strip() in ('qemu','kvm')
if sys.argv[4].endswith('running-before.json'):
    helper=p('/home/accept/m5-stage/runningboot_inventory.py').read_bytes()
    assert hashlib.sha256(helper).hexdigest()==sys.argv[5]
    scope={}
    exec(compile(helper,'frozen-runningboot-inventory','exec'),scope)
    scope['verify_immediately_before_reboot'](sys.argv[1])
subprocess.run(['sync'],check=True)
subprocess.run(['systemctl','reboot'],check=True)
"""
IDENTITY = b"""import json,pathlib,sys
p=pathlib.Path
assert p('/sys/class/dmi/id/product_uuid').read_text().strip().lower()==sys.argv[1]
print(json.dumps({'uuid':sys.argv[1],'boot_id':p('/proc/sys/kernel/random/boot_id').read_text().strip()}))
"""


def check_identity(c, commit, proof, boot):
    """Reject cross-run originals and invalid or noncanonical boot identities."""
    ident = proof['identity']
    if (uuid.UUID(boot).int == 0 or str(uuid.UUID(boot)) != boot or
        (ident['scope'], ident['run_id'], ident['commit'], ident['vm_uuid'], ident['boot_id'])
            != (RUNNING_SCOPE if c.get('role')=='runningboot' else SCOPE, c['run_id'], commit, c['uuid'], boot) or ident['actual_uuid'].lower()!=c['uuid']):
        raise ValueError('retired lifecycle proof identity mismatch')


def run_second_boot(c, frozen, run, command, ssh_args, resource_gate, save, validator):
    """Observe the released first boot on the host before rebooting the same limited QEMU VM."""
    assert c['role'] in ('crossboot','runningboot') and c['resource_profile']['name']=='low-impact-v1'
    original=json.loads((run/'guest-preflight.json').read_bytes())
    old=original['boot_id']
    log=run/'host'
    ssh=ssh_args(c)
    def read(path):
        return command(log,'read-before-'+path.rsplit('/',1)[-1],ssh+['sudo','-n','cat',path])
    native=json.loads(read(ROOT+'/evidence/native-invocation.json'))
    assert native['native_enabled'] is True and native['uuid']==c['uuid'] and native['candidate_commit']==frozen['commit'] and native['boot_id']==old
    for path in ('test.status','postflight.status'):
        assert read(ROOT+'/evidence/'+path).strip()==b'0'
    validator.check_go_stream(read(ROOT+'/evidence/test.jsonl'),c['package'],c['test'])
    post=json.loads(read(ROOT+'/evidence/postflight.json'))
    assert post['passed'] is True and post['boot_id']==old and post['uuid']==c['uuid']
    running=c['role']=='runningboot'
    proof_path=RUNNING_PROOF if running else PROOF
    raw=read(proof_path)
    assert 0<len(raw)<1048576
    check_identity(c,frozen['commit'],json.loads(raw),old)
    sha=hashlib.sha256(raw).hexdigest()
    with (run/('running-before.original.json' if running else 'retired-before.original.json')).open('xb') as stream:
        stream.write(raw)
    resource_gate(c,'crossboot-before')
    save(run/'guest-reboot-request.json',{'uuid':c['uuid'],'boot_before':old,'original_sha256':sha,'commit':frozen['commit']})
    # A dropped SSH connection is not a reboot acknowledgement. The second boot is mandatory.
    command(log,'request-guest-reboot',ssh+['sudo','-n','python3','-I','-',c['uuid'],old,sha,proof_path,frozen['toolkit_sha256'].get('runningboot_inventory.py','')],stdin=REBOOT,check=False)
    deadline=time.monotonic()+240
    while time.monotonic()<deadline:
        raw=command(log,'observe-boot',ssh+['sudo','-n','python3','-I','-',c['uuid']],stdin=IDENTITY,check=False)
        if raw:
            current=json.loads(raw)
            assert current['uuid']==c['uuid']
            boot=current['boot_id']
            if boot!=old:
                assert str(uuid.UUID(boot))==boot and uuid.UUID(boot).int
                break
        time.sleep(3)
    else:
        raise RuntimeError('a distinct boot on the original guest was not observed')
    resource_gate(c,'crossboot-after')
    save(run/'guest-reboot-observed.json',dict(uuid=c['uuid'],boot_before=old,boot_after=boot,original_sha256=sha))
    # Execute frozen host-side bytes through the authenticated guest channel.
    path=pathlib.Path(__file__).with_name('guest-crossboot-after.py')
    script=path.read_bytes()
    assert hashlib.sha256(script).hexdigest()==frozen['toolkit_sha256'][path.name]
    command(log,'guest-crossboot-after',ssh+['sudo','-n','python3','-I','-',c['uuid'],old,boot,sha,frozen['commit'],c['run_id']],stdin=script,timeout=1400)


def verify(archive,c,frozen,run,validator):
    """Require host-bound boot identities, both original Go streams and both residual scans."""
    def original(name,limit=8<<20):
        member=archive.getmember(name)
        if not member.isfile() or not 0<member.size<=limit:
            raise ValueError('missing regular bounded '+name)
        return archive.extractfile(member).read()
    observed=json.loads((run/'guest-reboot-observed.json').read_bytes())
    request=json.loads((run/'guest-reboot-request.json').read_bytes())
    baseline=json.loads((run/'resource-start.json').read_bytes())
    for phase in ('crossboot-before','crossboot-after'):
        paths=list(run.glob('resource-'+phase+'-*.json'))
        if len(paths)!=1:
            raise ValueError('missing unique reboot resource sample: '+phase)
        sample=json.loads(paths[0].read_bytes())
        keys=('profile','container_id','container_started_at','pid','starttime','cgroup','cgroup_device','cgroup_inode','limits')
        if (sample['passed'] is not True or any(sample[key]!=baseline[key] for key in keys)
            or sample['image_descriptors']['executable']!=baseline['image_descriptors']['executable']):
            raise ValueError('original limited QEMU runner changed across reboot')
    running=c.get('role')=='runningboot'
    before=original((RUNNING_PROOF if running else PROOF).lstrip('/'),1<<20)
    sha=hashlib.sha256(before).hexdigest()
    if before!=(run/('running-before.original.json' if running else 'retired-before.original.json')).read_bytes() or observed['original_sha256']!=sha or request['original_sha256']!=sha:
        raise ValueError('host first-boot evidence changed')
    old,new=observed['boot_before'],observed['boot_after']
    if old==new or observed['uuid']!=c['uuid'] or request['boot_before']!=old or request['uuid']!=c['uuid'] or request['commit']!=frozen['commit']:
        raise ValueError('distinct original boots required')
    prior=json.loads(before)
    fresh=json.loads(original('mrt/m5runboot/running-after.json' if running else 'mrt/m5boot/retired-after.json'))
    check_identity(c,frozen['commit'],prior,old)
    check_identity(c,frozen['commit'],fresh,new)
    if running:
        if json.loads(original('mrt/m5runboot/preopen-terminal.json'))!={'present':False}:
            raise ValueError('shutdown terminal presence cannot establish the missing-terminal scenario')
        check_running(prior,fresh)
        if hashlib.sha256(original('mrt/m5runboot/state-before.raw.json')).hexdigest()!=prior['state']['sha256']:
            raise ValueError('Running FileStore bytes changed')
    else:
        check_replay(prior, fresh, json.loads(original('mrt/m5boot/replay-after.json')))
    base=ROOT.lstrip('/')+'/evidence/'
    for prefix,boot in (('',old),('after-boot/',new)):
        validator.check_go_stream(original(base+prefix+'test.jsonl'),c['package'],c['test'])
        post=json.loads(original(base+prefix+'postflight.json'))
        if (post['uuid']!=c['uuid'] or post['boot_id']!=boot or post['passed'] is not True
            or original(base+prefix+'test.status').strip()!=b'0' or original(base+prefix+'postflight.status').strip()!=b'0'):
            raise ValueError('cross-boot acceptance or postflight incomplete')
    pre=json.loads(original(base+'after-boot/preflight.json'))
    if pre['passed'] is not True or pre['boot_id']!=new or pre['uuid']!=c['uuid']:
        raise ValueError('missing second-boot preflight')
    if running:
        first=json.loads(original(base+'postflight.json'))
        second=json.loads(original(base+'after-boot/postflight.json'))
        if first['running_boot']['phase']!='before' or second['running_boot']['phase']!='after' or second['running_boot']['live_process_count']!=0 or first['running_boot']['live_process_count']!=3:
            raise ValueError('incomplete Running cross-boot resource checks')
        return dict(crossboot_scope=RUNNING_SCOPE,boot_before=old,boot_after=new,running_original_sha256=sha,
                    running_attempt_reboot_verified=True,retained_unknown_attempts=1)
    return dict(crossboot_scope=SCOPE,boot_before=old,boot_after=new,retired_original_sha256=sha,
                running_attempt_reboot_verified=False)


def check_replay(prior, fresh, replay):
    """Bind the archived public response, old pidfd failures and cleanup to two real owners per boot."""
    import base64
    for proof, name in ((prior,'m5-boot-a'),(fresh,'m5-boot-b')):
        if (len(proof['processes'])!=2 or len({p['pid'] for p in proof['processes']})!=2
            or any(p['boot_id']!=proof['identity']['boot_id'] or p['pid']<=1 or p['start_time_ticks']<=0 for p in proof['processes'])
            or not proof['owners'] or proof['terminal']['id']!='container-'+name
            or proof['terminal']['status']['outcome']['exit_code']!=23 or proof['terminal']['status']['phase']!='stopped'
            or base64.b64decode(proof['output'],validate=True)!=(name+'\n').encode()):
            raise ValueError('missing released owner, natural exit or output')
    if (replay['old_processes']!=prior['processes'] or replay['original_processes_present']!=[False,False]
        or len(replay['pidfd_restore_errors'])!=2 or not all(isinstance(x,str) and x for x in replay['pidfd_restore_errors'])
        or replay['public_replay']!=prior['start'] or replay['public_operation']!=prior['operation']
        or replay['sandbox_readback']!='not_found' or replay['container_readback']!='not_found'
        or replay['owners_after']!=prior['owners'] or replay['state_after']['sha256']!=prior['state']['sha256']):
        raise ValueError('cross-boot immutable history, public operation or original process rejection differs')

def check_running(before,after):
    """Bind the lost-process outcome and refused deletion to the exact original target and FileStore."""
    import re
    a,b=before['wait'],after['wait']
    if a['satisfied'] is not False or b['satisfied'] is not False:
        raise ValueError('terminal wait without an original receipt')
    prior,current=a['container'],b['container']
    for key,name in (('id','container-m5-live'),('attempt_id','attempt-m5-live'),('sandbox_id','sandbox-m5-live')):
        if prior[key]!=name or current[key]!=name:
            raise ValueError('changed public target')
    status=current['status']
    if (prior['status']['phase']!='running' or prior['status'].get('conditions') or prior['spec']!=current['spec']
            or prior['spec']['process']['argv']!=['/bin/sleep','7200']
            or prior['spec']['process']['security']!={'profile':'restricted-v1','uid':65532,'gid':65532}
            or prior['status']['outcome']['presence']!='pending'
            or status['phase']!='running' or prior['status']['outcome']!=status['outcome']
            or status['outcome'].get('exit_code') is not None or status['outcome'].get('finished_at') is not None
            or not any(c['type']=='ProcessIdentityUnknown' and c['reason'] for c in status.get('conditions',[]))):
        raise ValueError('unproved outcome or changed Running reservation')
    op=before['operation']['operation']
    if op['id']!='op-rootful-m5-live-start-container' or op['state']!='succeeded' or op['target']!={'kind':'container','id':current['id']}:
        raise ValueError('original Start was not successful on this Container')
    live=before['live']
    if len(live)!=2 or 'child' in live[0] or 'child' not in live[1]:
        raise ValueError('expected one keeper, one init and one child')
    processes=[live[0]['process'],live[1]['process'],live[1]['child']]
    expected={str(p['pid']) for p in processes}
    if len(expected)!=3 or any(p['pid']<=1 or p['boot_id']!=before['identity']['boot_id'] or p['start_time_ticks']<=0 for p in processes):
        raise ValueError('invalid old process identity')
    if (set(after['pidfd_rejections'])!=expected or not all(after['pidfd_rejections'].values())
            or before['operation']!=after['operation'] or before['original_files']!=after['original_files']
            or len(after['original_files'])!=4 or after['delete_code']!='failed_precondition'
            or current!=after['retained_container']):
        raise ValueError('original outcome, launch files or pidfd refusal differ')
    owners={}
    for owner in live:
        token=owner['owner']['token']
        if not re.fullmatch('[a-f0-9]{64}',token):
            raise ValueError('malformed owner')
        for name,field in [('shim.json','config_sha256'),('launch.json','launch_sha256')]:
            item=before['original_files'][token+'/'+name]
            if item['inode']<=0 or not re.fullmatch('[a-f0-9]{64}',item['sha256']) or item['sha256']!=owner[field]:
                raise ValueError('unbound original launch file')
            owners[token+'/'+name]=item
    if owners!=before['original_files']:
        raise ValueError('unexpected owner file')
    sb=after['sandbox']['sandbox']
    if sb['id']!=current['sandbox_id'] or sb['status']['current_container_id']!=current['id'] or sb['status']['current_attempt_id']!=current['attempt_id']:
        raise ValueError('active Sandbox reservation was dropped')

#!/usr/bin/env python3
"""Stage an isolated, fresh M5 VM. Each action is explicit and append-recorded."""
import argparse, contextlib, datetime, hashlib, importlib.util, json, os, pathlib, re, shutil, signal, socket, subprocess, sys, time, uuid
if not __debug__: raise RuntimeError('optimized Python disables safety assertions')
sys.dont_write_bytecode=True
TOOLKIT=pathlib.Path(__file__).resolve().parent
_resource_spec=importlib.util.spec_from_file_location('mydocker_reacceptance_resources',TOOLKIT/'resource_limits.py')
resources=importlib.util.module_from_spec(_resource_spec); _resource_spec.loader.exec_module(resources)
_validator_spec=importlib.util.spec_from_file_location('mydocker_reacceptance_validator',TOOLKIT/'validate.py')
validator=importlib.util.module_from_spec(_validator_spec); _validator_spec.loader.exec_module(validator)
SETTINGS={}
ROOT=None
ASSETS={}
IMAGE=''
IMAGE_ID=''

# load_settings preserves schema-v1 defaults and admits only the complete opt-in
# resource profile; changing its presence later cannot bypass frozen evidence.
def load_settings(path):
    global ROOT, ASSETS, IMAGE, IMAGE_ID, SETTINGS
    SETTINGS=json.loads(pathlib.Path(path).read_text())
    base={'schema_version','evidence_root','source_repo','runner_image','ssh_key_source','ssh_host_key_sha256','run_date','first_ssh_port','assets'}
    assert set(SETTINGS) in (base,base|{'resource_profile'}) and SETTINGS['schema_version']==1
    if 'resource_profile' in SETTINGS:
        assert SETTINGS['resource_profile'] is not None
        resources.validate_profile(SETTINGS['resource_profile'])
    assert re.fullmatch(r'[0-9]{8}',SETTINGS['run_date'])
    assert type(SETTINGS['first_ssh_port']) is int and 1024<=SETTINGS['first_ssh_port']<=65525
    ROOT=pathlib.Path(SETTINGS['evidence_root'])
    assert ROOT.is_absolute() and ROOT.resolve()==ROOT and ROOT.is_dir()
    assert ROOT.stat().st_uid==os.getuid() and ROOT.stat().st_mode&0o022==0
    for key in ('source_repo','ssh_key_source'):
        path=pathlib.Path(SETTINGS[key]); assert path.is_absolute() and path.resolve()==path and not path.is_symlink()
        assert path.is_dir() if key=='source_repo' else path.is_file()
    ASSETS={name:(pathlib.Path(item['path']),item['sha256']) for name,item in SETTINGS['assets'].items()}
    assert set(ASSETS)=={'golden','base','go','modules'}
    for path,sha in ASSETS.values():
        assert path.is_absolute() and path.resolve()==path and path.is_file() and not path.is_symlink() and re.fullmatch(r'[0-9a-f]{64}',sha)
    assert ASSETS['golden'][0].name=='golden.qcow2'
    assert ASSETS['base'][0].name=='ubuntu-24.04-server-cloudimg-amd64.img'
    IMAGE=SETTINGS['runner_image']; assert re.fullmatch(r'[a-zA-Z0-9./_-]+@sha256:[0-9a-f]{64}',IMAGE)
    IMAGE_ID=IMAGE.split('@')[1]

SUITES={
 'security':('mydocker/cmd/mydockerd','TestRootfulM5RestrictedSecurityAcceptance'),
 'devpts':('mydocker/cmd/mydockerd','TestRootfulM5PrivateDevptsAcceptance'),
 'logs':('mydocker/cmd/mydockerd','TestRootfulM5LogCompletionAcceptance'),
 'output':('mydocker/cmd/mydockerd','TestRootfulM5OutputQuotaAcceptance'),
 'walltime':('mydocker/cmd/mydockerd','TestRootfulM5WallTimeAcceptance'),
 'reconnect':('mydocker/cmd/mydockerd','TestRootfulM5ReconnectAcceptance'),
 'workspace':('mydocker/cmd/mydockerd','TestRootfulM5WorkspaceAcceptance'),
 'source':('mydocker/internal/workspace','TestRootfulM5WorkspaceSourceAcceptance'),
 'oscrash':('mydocker/cmd/mydockerd','TestRootfulM5OSCrashAcceptance'),
 'stress':('mydocker/cmd/mydockerd','TestRootfulM5LifecycleStressAcceptance')}
DEFAULT_ROLES=tuple(SUITES)
SUITES['stress100']=('mydocker/cmd/mydockerd','TestRootfulM5LifecycleStress100Acceptance')
SUITES['crossboot']=('mydocker/cmd/mydockerd','TestRootfulM5RetiredBootAcceptance')
SUITES['runningboot']=('mydocker/cmd/mydockerd','TestRootfulM5RunningBootAcceptance')
SUITES['supervisorloss']=('mydocker/cmd/mydockerd','TestRootfulM5SupervisorLossAcceptance')

def digest(path):
    with open(path,'rb') as f: return hashlib.file_digest(f,'sha256').hexdigest()

def save(path,value):
    with open(path,'x') as f: json.dump(value,f,indent=2); f.write('\n')
    os.chmod(path,0o600)

def command(directory,label,argv,stdin=None,check=True,timeout=120):
    directory.mkdir(parents=True,exist_ok=True,mode=0o700)
    n=len(list(directory.glob('*.command.json')))
    prefix=directory/f'{n:03d}-{label}'
    save(str(prefix)+'.command.json',{'argv':argv,'started_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),'stdin_sha256':hashlib.sha256(stdin).hexdigest() if stdin else None})
    with open(str(prefix)+'.stdout','xb') as out,open(str(prefix)+'.stderr','xb') as err:
        try: cp=subprocess.run(argv,input=stdin,stdout=out,stderr=err,timeout=timeout)
        except subprocess.TimeoutExpired:
            pathlib.Path(str(prefix)+'.status').write_text('124\n'); raise
    pathlib.Path(str(prefix)+'.status').write_text(str(cp.returncode)+'\n')
    if check and cp.returncode: raise RuntimeError(f'{label}: exit {cp.returncode}; see {prefix}.stderr')
    return pathlib.Path(str(prefix)+'.stdout').read_bytes()

def guest_uuid():
    """Generate a QEMU DMI identity outside the cloud image's EC2 UUID space."""
    while True:
        candidate = uuid.uuid4()
        if not (candidate.hex.startswith('ec2') or candidate.bytes_le.hex().startswith('ec2')):
            return str(candidate)


# config keeps historical role JSON unchanged; new profile identity must agree
# with the operator on every read and is copied into the staged guest config.
def config(role):
    if role in ('stress100','crossboot','runningboot','supervisorloss') and SETTINGS.get('resource_profile',{}).get('name')!='low-impact-v1':
        raise ValueError(f'{role} requires the frozen low-impact-v1 resource profile')
    path=ROOT/'runs'/role/'config.json'
    if path.exists():
        value=json.loads(path.read_text())
        keys={'schema_version','role','uuid','run_id','environment_id','container','port','work_root','cgroup_root','package','test','native_enabled'}
        if 'resource_profile' in SETTINGS:keys.add('resource_profile')
        assert set(value)==keys and value.get('resource_profile')==SETTINGS.get('resource_profile')
        assert str(uuid.UUID(value['uuid']))==value['uuid'] and int(uuid.UUID(value['uuid']))!=0
        assert type(value['port']) is int and 1024<=value['port']<=65535
        assert re.fullmatch(r'[a-z0-9][a-z0-9-]{0,47}',value['run_id'])
        assert re.fullmatch(r'[a-z0-9][a-z0-9-]{0,95}',value['environment_id'])
        assert re.fullmatch(r'[a-z0-9][a-z0-9-]{0,95}',value['container'])
        assert value['schema_version']==1 and value['role']==role and value['package']==SUITES[role][0] and value['test']==SUITES[role][1]
        assert value['native_enabled'] is False and value['work_root']=='/mrt' and value['cgroup_root']=='/sys/fs/cgroup/mydocker-rootful-test-m5'
        return value
    assert role in SUITES
    path.parent.mkdir(parents=True,mode=0o700)
    i=list(SUITES).index(role)
    assert SETTINGS['first_ssh_port']+i<=65535, 'role port exceeds IPv4 port range'
    value={'schema_version':1,'role':role,'uuid':guest_uuid(),'run_id':'m5-'+role+'-'+SETTINGS['run_date']+'-r1','environment_id':'q35-kvm-m5-'+role+'-'+SETTINGS['run_date']+'-r1','container':'mydocker-m5-'+SETTINGS['run_date']+'-'+role+'-r1','port':SETTINGS['first_ssh_port']+i,'work_root':'/mrt','cgroup_root':'/sys/fs/cgroup/mydocker-rootful-test-m5','package':SUITES[role][0],'test':SUITES[role][1],'native_enabled':False}
    if 'resource_profile' in SETTINGS:
        value['resource_profile']=dict(SETTINGS['resource_profile'])
        value['environment_id']='q35-kvm-low-impact-v1-'+role+'-'+SETTINGS['run_date']+'-r1'
    save(path,value)
    return value

def asset_check(log):
    facts={}
    for name,(path,expected) in ASSETS.items():
        actual=digest(path); assert actual==expected,(name,actual)
        facts[name]={'path':str(path),'sha256':actual,'size':path.stat().st_size}
    actual=command(log,'runner-image',['docker','image','inspect',IMAGE,'--format','{{.Id}}']).decode().strip()
    assert actual==IMAGE_ID
    assert os.geteuid()!=0 and os.access('/dev/kvm',os.R_OK|os.W_OK)
    return {'assets':facts,'runner_image':actual,'host_uid':os.geteuid(),'kvm_access':True,'host_uname':list(os.uname())}

# qemu_img retains historical execution unless the explicit new profile selects
# a held helper whose actual resource cgroup is checked before and after work.
def qemu_img(run,log,write,args):
    common=['--pull','never','--network','none','--read-only','--user',f'{os.getuid()}:{os.getgid()}','--cap-drop','ALL','--security-opt','no-new-privileges=true','--tmpfs','/tmp:rw,nosuid,nodev,size=64m,mode=1777','--mount',f"type=bind,source={ASSETS['golden'][0].parent},target=/golden,readonly",'--mount',f"type=bind,source={ASSETS['base'][0].parent},target=/image,readonly",'--mount',f'type=bind,source={run}/disks,target=/children'+('' if write else ',readonly')]
    if 'resource_profile' not in SETTINGS:
        return command(log,'qemu-img',['docker','run','--rm']+common+['--pids-limit','64','--memory','512m','--entrypoint','/usr/bin/qemu-img',IMAGE]+args)
    return gated_qemu_img(run,log,common,args)

# resource_command bounds each read-only control command by the start retry
# window when present; an exhausted window never launches another observation.
def resource_command(log,label,argv,deadline=None):
    timeout=120 if deadline is None else min(120,deadline-time.monotonic())
    if timeout<=0:raise TimeoutError('start resource observation exceeded its 90 second window')
    return command(log,label,argv,timeout=timeout)

# resource_exclusive refuses any other running fixed-image or acceptance-labelled
# container; the outer driver additionally holds the whole-run interprocess lock.
def resource_exclusive(log, allowed=None, deadline=None):
    active=set()
    for selector in ('ancestor='+IMAGE,'label=mydocker.acceptance.run'):
        active.update(resource_command(log,'resource-active',['docker','ps','--no-trunc','--filter',selector,'--format','{{.ID}}'],deadline).decode().split())
    if active != ({allowed} if allowed else set()):
        raise RuntimeError('low-impact profile requires exclusive acceptance runner ownership')

# resource_storage records the actual ext4/partition/whole-disk binding for all
# assets and child paths; it never writes a controller or trusts a path prefix.
def resource_storage(log, extra=(), deadline=None):
    profile=SETTINGS['resource_profile']
    topology=resources.validate_device_topology(profile)
    # find_mount is a read-only, command-recorded adapter for the storage checker.
    def find_mount(path):
        return json.loads(resource_command(log,'resource-findmnt',['findmnt','--json','--target',str(path),'--output','SOURCE,FSTYPE,MAJ:MIN,TARGET'],deadline))
    paths=[ROOT]+[entry[0] for entry in ASSETS.values()]+list(extra)
    mounts=resources.validate_storage_mounts(profile,paths,find_mount)
    return {'topology':topology,'paths':mounts}

# resource_observation binds Docker's current immutable ID to a live kernel
# identity, controller values, and unchanged storage; every observation retains
# completed reads, including failures. A missing FD is retryable only after all
# identity checks and a second hard-limit readback still pass.
def resource_observation(log,name,run_id,kind,extra=(),facts=None,deadline=None):
    if facts is None:facts={}
    profile=SETTINGS['resource_profile']
    facts.update({'profile':profile,'kind':kind,'passed':False,'observed_at':datetime.datetime.now(datetime.timezone.utc).isoformat()})
    try:
        before=json.loads(resource_command(log,'resource-inspect-before',['docker','inspect',name],deadline))[0]
        facts['inspect']=before
        resources.validate_inspect(before,profile,kind,IMAGE_ID,name,run_id,os.getuid())
        resource_exclusive(log,before['Id'],deadline)
        storage=resource_storage(log,extra,deadline)
        facts['storage']=storage
        resources.observe_limits(before,profile,kind,facts)
        facts['passed']=False
        missing=None
        if kind=='vm':
            disks=facts['image_descriptors']={}
            try:resources.observe_vm_disks(before,extra,disks)
            except resources.MissingImageDescriptors as failure:missing=failure
            if (disks['pid'],disks['starttime'])!=(facts['pid'],facts['starttime']):
                raise RuntimeError('QEMU identity differs between limits and descriptor readback')
        after=json.loads(resource_command(log,'resource-inspect-after',['docker','inspect',name],deadline))[0]
        facts['inspect_after']=after
        resources.validate_inspect(after,profile,kind,IMAGE_ID,name,run_id,os.getuid())
        if any(before[key]!=after[key] for key in ('Id','Image','Path','Args','Config','HostConfig')) or any(before['State'][key]!=after['State'][key] for key in ('Pid','StartedAt','Running')):
            raise RuntimeError('resource container identity/config changed during observation')
        facts['storage_after']=resource_storage(log,extra,deadline)
        if storage!=facts['storage_after']:raise RuntimeError('resource storage binding changed during observation')
        if missing is not None:
            checked=facts['limits_after_missing']={}
            resources.observe_limits(after,profile,kind,checked)
            for key in ('container_id','container_started_at','pid','starttime','cgroup','cgroup_device','cgroup_inode'):
                if facts[key]!=checked[key]:raise RuntimeError('resource identity changed after missing descriptor: '+key)
            facts['retryable_missing_images']=True
            raise missing
        facts['passed']=True
        return facts
    except BaseException as failure:
        facts.update({'passed':False,'error_type':type(failure).__name__,'error':str(failure)})
        raise
    finally:
        directory=log/'resource-observations'
        directory.mkdir(parents=True,exist_ok=True,mode=0o700)
        save(directory/(str(time.time_ns())+'-'+kind+'.json'),facts)

# resource_identity fixes the original process, storage and Docker configuration
# across start attempts; a newly valid replacement never satisfies an old gate.
def resource_identity(facts):
    result={key:facts[key] for key in ('profile','container_id','container_started_at','pid','starttime','cgroup','cgroup_device','cgroup_inode','storage')}
    result['executable']=facts['image_descriptors']['executable']
    result['inspect']={key:facts['inspect'][key] for key in ('Id','Image','Path','Args','Config','HostConfig')}
    return result

# resource_start_observation permits only missing image opens to settle during a
# fixed 90 second monotonic window. Every actual attempt, including drift and
# timeout, remains evidence; ordinary guest phases never call this retry loop.
def resource_start_observation(c,log,paths):
    started=time.monotonic();deadline=started+90;original=None;attempt=0
    directory=log/'resource-start-attempts'
    directory.mkdir(parents=True,exist_ok=True,mode=0o700)
    while True:
        facts={};pending=None;attempt+=1
        try:
            try:resource_observation(log,c['container'],c['run_id'],'vm',paths,facts,deadline)
            except resources.MissingImageDescriptors as failure:
                if facts.get('retryable_missing_images') is not True:raise
                pending=failure
            identity=resource_identity(facts)
            if original is None:original=identity
            elif identity!=original:raise RuntimeError('resource runner changed during start descriptor wait')
            if time.monotonic()>=deadline:raise TimeoutError('start image descriptors did not pass within 90 seconds') from pending
            if pending is None:return facts
        except BaseException as failure:
            facts.update({'passed':False,'error_type':type(failure).__name__,'error':str(failure)})
            raise
        finally:
            save(directory/(str(time.time_ns())+'-'+str(attempt)+'.json'),{'attempt':attempt,'elapsed_seconds':time.monotonic()-started,'window_seconds':90,'observation':facts})
        time.sleep(min(1,max(0,deadline-time.monotonic())))

# resource_gate rechecks the same VM before every expensive guest phase and
# preserves separate raw before/after observations without rewriting a baseline.
def resource_gate(c,phase):
    if 'resource_profile' not in SETTINGS:return
    run=ROOT/'runs'/c['role'];log=run/'host'
    paths=(run/'disks/guest.qcow2',ASSETS['golden'][0],ASSETS['base'][0])
    facts=resource_start_observation(c,log,paths) if phase=='start' else resource_observation(log,c['container'],c['run_id'],'vm',paths)
    baseline=run/'resource-start.json'
    if phase=='start':save(baseline,facts)
    else:
        first=json.loads(baseline.read_text())
        for key in ('profile','container_id','container_started_at','pid','starttime','cgroup','cgroup_device','cgroup_inode'):
            if first[key]!=facts[key]:raise RuntimeError('resource runner differs from original start: '+key)
        if first['image_descriptors']['executable']!=facts['image_descriptors']['executable']:
            raise RuntimeError('resource QEMU executable differs from original start')
        save(run/('resource-'+phase+'-'+str(time.time_ns())+'.json'),facts)
        if phase=='native-after':
            charge=resources.validate_io_progress(first['raw']['io.stat'],facts['raw']['io.stat'],SETTINGS['resource_profile']['whole_disk_major_minor'])
            save(run/'resource-io-charge.json',charge)

# helper_cancellation turns signals into explicit cancellation during work and
# records repeated signals during closure without interrupting owned cleanup.
@contextlib.contextmanager
def helper_cancellation():
    state={'closing':False,'signals':[]}
    previous={}
    # handle_signal defers cancellation only after the caller enters cleanup;
    # every observed signal remains a failure, including signals during closure.
    def handle_signal(number,frame):
        state['signals'].append(number)
        if not state['closing']:raise InterruptedError('helper cancelled by signal '+str(number))
    try:
        for number in (signal.SIGINT,signal.SIGTERM):
            previous[number]=signal.signal(number,handle_signal)
        yield state
        state['closing']=False
        if state['signals']:raise InterruptedError('helper was cancelled before signal-handler restoration')
    finally:
        for number,handler in previous.items():signal.signal(number,handler)

# gated_qemu_img holds a limited helper before and after the image command so
# short-lived tools cannot evade real cgroup readback. No failed gate releases it.
def gated_qemu_img(run,log,common,args):
    load_freeze();resource_exclusive(log)
    c=config(run.name);name=c['container']+'-img-'+uuid.uuid4().hex[:12]
    profile=SETTINGS['resource_profile'];resource_storage(log,(run/'disks',))
    script='\n'.join([
        'n=0',
        'while [ ! -f /tmp/resource-run ]; do',
        ' [ ! -f /tmp/resource-abort ] || exit 125',
        ' n=$((n+1)); [ "$n" -le 120 ] || exit 124',
        ' sleep 1',
        'done',
        'set +e',
        '/usr/bin/qemu-img "$@"',
        'result=$?',
        'printf "%s\\n" "$result" > /tmp/resource-result',
        'n=0',
        'while [ ! -f /tmp/resource-finish ]; do',
        ' n=$((n+1)); [ "$n" -le 120 ] || exit 124',
        ' sleep 1',
        'done',
        'exit "$result"',
    ])
    launch=['docker','run','--detach','--name',name,'--restart','no']+common+resources.docker_limit_args(profile,'helper')+['--label','mydocker.acceptance.run='+c['run_id'],'--label','mydocker.acceptance.helper=qemu-img','--entrypoint','/bin/sh',IMAGE,'-c',script,'qemu-img']+args
    save(run/(name+'-launch.json'),{'name':name,'run_id':c['run_id'],'image':IMAGE_ID,'command':launch})
    with helper_cancellation() as cancellation:
        failure=None;closure_failure=None;result=b''
        try:
            command(log,'qemu-img-held-launch',launch)
            before=resource_observation(log,name,c['run_id'],'helper',(run/'disks',))
            save(run/(name+'-before.json'),before)
            command(log,'qemu-img-release',['docker','exec',name,'/bin/sh','-c',': > /tmp/resource-run'])
            deadline=time.monotonic()+120
            while True:
                result=command(log,'qemu-img-result',['docker','exec',name,'/bin/sh','-c','test -f /tmp/resource-result && cat /tmp/resource-result'],check=False,timeout=10)
                if result.strip():break
                if time.monotonic()>deadline:raise RuntimeError('qemu-img exceeded its fixed helper budget')
                time.sleep(1)
            if not re.fullmatch(rb'[0-9]+\n',result):raise RuntimeError('invalid qemu-img status')
            after=resource_observation(log,name,c['run_id'],'helper',(run/'disks',))
            for key in ('container_id','container_started_at','pid','starttime','cgroup','cgroup_device','cgroup_inode'):
                if before[key]!=after[key]:raise RuntimeError('helper identity changed before completion')
            save(run/(name+'-after.json'),after)
        except BaseException as error:
            failure=error
        finally:
            cancellation['closing']=True
            try:waited,output,final=close_resource_helper(run,log,name,c['run_id'],script,args)
            except BaseException as error:closure_failure=error
        if cancellation['signals']:
            save(run/(name+'-cancellation.json'),{'signals':cancellation['signals'],'passed':False})
            if failure is None:failure=InterruptedError('helper signals deferred until closure: '+str(cancellation['signals']))
        if failure is not None:
            if closure_failure is not None:raise failure from closure_failure
            raise failure
        if closure_failure is not None:raise closure_failure
        if waited.strip()!=b'0' or result.strip()!=b'0' or final['State']['Running'] or final['State']['Pid']!=0 or final['State']['ExitCode']!=0:
            raise RuntimeError('qemu-img did not complete and close successfully')
        return output

# close_resource_helper handles even ambiguous detached launches. It verifies
# exact ownership before markers and independently records wait/logs/final state;
# no timeout, guessed PID or forced kill can be converted into normal closure.
def close_resource_helper(run,log,name,run_id,script,args):
    raw=command(log,'qemu-img-owner',['docker','inspect',name],check=False)
    if not raw.strip():
        save(run/(name+'-missing.json'),{'name':name,'run_id':run_id,'error':'no owned container observable after launch'})
        raise RuntimeError('helper launch has no observable owned container')
    owned=json.loads(raw)[0]
    if owned['Image']!=IMAGE_ID or owned['Name']!='/'+name or owned['Config'].get('Labels',{}).get('mydocker.acceptance.run')!=run_id or owned['Config'].get('User')!=f'{os.getuid()}:{os.getgid()}' or owned['Path']!='/bin/sh' or owned['Args']!=['-c',script,'qemu-img']+args:
        raise RuntimeError('refuse helper cleanup for changed/foreign owner')
    failures=[];waited=b'';output=b'';final=None
    if owned['State']['Running']:
        # Neither marker creates resource-run. Setting both also handles a
        # release command whose transport failed after the guest accepted it.
        try:command(log,'qemu-img-final-gate',['docker','exec',name,'/bin/sh','-c',': > /tmp/resource-abort; : > /tmp/resource-finish'],timeout=10)
        except BaseException as error:failures.append(error)
    try:waited=command(log,'qemu-img-wait',['docker','wait',name],timeout=130)
    except BaseException as error:failures.append(error)
    try:output=command(log,'qemu-img-output',['docker','logs',name],check=False)
    except BaseException as error:failures.append(error)
    try:
        final=json.loads(command(log,'qemu-img-closed',['docker','inspect',name]))[0]
        save(run/(name+'-closed.json'),final)
        if final['Id']!=owned['Id'] or final['State']['Running'] or final['State']['Pid']!=0:
            failures.append(RuntimeError('helper remained running or changed identity'))
    except BaseException as error:failures.append(error)
    if failures:raise BaseExceptionGroup('helper closure failed',failures)
    return waited,output,final

# verify_resource_evidence requires every mandatory successful VM readback and
# the original held-helper before/after/normal-exit evidence before publishing pass.
def verify_resource_evidence(run,c):
    if 'resource_profile' not in SETTINGS:return
    baseline=json.loads((run/'resource-start.json').read_text())
    for phase in ('stage-before','prepare-before','prepare-after','native-before','native-after'):
        paths=list(run.glob('resource-'+phase+'-*.json'))
        if len(paths)!=1:raise RuntimeError('missing or repeated resource phase: '+phase)
        value=json.loads(paths[0].read_text())
        for key in ('profile','container_id','container_started_at','pid','starttime','cgroup','cgroup_device','cgroup_inode'):
            if value[key]!=baseline[key]:raise RuntimeError('resource phase identity differs')
        resources.validate_kernel_limits(value['raw'],SETTINGS['resource_profile'],'vm')
        resources.validate_inspect(value['inspect'],SETTINGS['resource_profile'],'vm',IMAGE_ID,c['container'],c['run_id'],os.getuid())
        if value['passed'] is not True:raise RuntimeError('resource phase did not pass')
        if phase=='native-after':
            charge=resources.validate_io_progress(baseline['raw']['io.stat'],value['raw']['io.stat'],SETTINGS['resource_profile']['whole_disk_major_minor'])
            if json.loads((run/'resource-io-charge.json').read_text())!=charge:raise RuntimeError('resource charge evidence differs')
    before_files=list(run.glob(c['container']+'-img-*-before.json'))
    closed_files=list(run.glob(c['container']+'-img-*-closed.json'))
    if not before_files or len(before_files)!=len(closed_files):raise RuntimeError('helper resource evidence incomplete')
    for before_path in before_files:
        name=before_path.name.removesuffix('-before.json')
        before=json.loads(before_path.read_text());after=json.loads((run/(name+'-after.json')).read_text())
        closed=json.loads((run/(name+'-closed.json')).read_text())
        for value in (before,after):
            resources.validate_kernel_limits(value['raw'],SETTINGS['resource_profile'],'helper')
            resources.validate_inspect(value['inspect'],SETTINGS['resource_profile'],'helper',IMAGE_ID,name,c['run_id'],os.getuid())
            if value['passed'] is not True:raise RuntimeError('helper resource gate failed')
        for key in ('container_id','container_started_at','pid','starttime','cgroup','cgroup_device','cgroup_inode'):
            if before[key]!=after[key]:raise RuntimeError('helper identity drifted')
        if closed['Id']!=before['container_id'] or closed['State']['Running'] or closed['State']['Pid']!=0 or closed['State']['ExitCode']!=0:
            raise RuntimeError('helper did not close normally')

def ssh_args(c):
    return ['ssh','-i',str(ROOT/'ssh_key'),'-p',str(c['port']),'-o','BatchMode=yes','-o','IdentitiesOnly=yes','-o','StrictHostKeyChecking=yes','-o','UserKnownHostsFile='+str(ROOT/'runs'/c['role']/'known_hosts'),'-o','ConnectTimeout=10','-o','ServerAliveInterval=5','-o','ServerAliveCountMax=3','accept@127.0.0.1']

# freeze_candidate binds committed source/toolkit and the optional resource
# declaration before any limited container is created.
def freeze_candidate(commit):
    assert commit and re.fullmatch(r'[0-9a-f]{40}',commit)
    repo=pathlib.Path(SETTINGS['source_repo']); log=ROOT/'freeze-records'
    actual=command(log,'source-head',['git','-C',str(repo),'rev-parse','HEAD']).decode().strip()
    assert actual==commit
    assert not command(log,'source-status',['git','-C',str(repo),'status','--porcelain']).strip(),'freeze requires a committed clean candidate'
    tracked=command(log,'source-files',['git','-C',str(repo),'ls-files','-z']).decode().rstrip('\0').split('\0')
    source={}
    for name in tracked:
        path=repo/name
        assert path.is_file() and not path.is_symlink(),name
        source[name]=digest(path)
    assert not (ROOT/'freeze.json').exists() and not (ROOT/'candidate.bundle').exists()
    command(log,'candidate-bundle',['git','-C',str(repo),'bundle','create',str(ROOT/'candidate.bundle'),'HEAD'])
    command(log,'verify-bundle',['git','-C',str(repo),'bundle','verify',str(ROOT/'candidate.bundle')])
    assert actual==command(log,'source-head-after',['git','-C',str(repo),'rev-parse','HEAD']).decode().strip()
    assert not command(log,'source-status-after',['git','-C',str(repo),'status','--porcelain']).strip()
    assert all(digest(repo/name)==sha for name,sha in source.items())
    files=sorted(p.name for p in TOOLKIT.iterdir() if p.suffix in ('.py','.sh') and p.is_file())
    toolkit={name:digest(TOOLKIT/name) for name in files}
    assert all(source['integration/rootful/reacceptance/'+name]==sha for name,sha in toolkit.items())
    frozen={'schema_version':1,'commit':commit,'bundle_sha256':digest(ROOT/'candidate.bundle'),'go_sha256':ASSETS['go'][1],'modules_sha256':ASSETS['modules'][1],'source_sha256':source,'toolkit_sha256':toolkit}
    if 'resource_profile' in SETTINGS:frozen['resource_profile']=dict(SETTINGS['resource_profile'])
    save(ROOT/'freeze.json',frozen)
    print('frozen',commit,'files',len(source))

# load_freeze rejects adding, dropping or changing a profile after freeze;
# absence retains the historical schema without inventing resource evidence.
def load_freeze():
    value=json.loads((ROOT/'freeze.json').read_text())
    keys={'schema_version','commit','bundle_sha256','go_sha256','modules_sha256','source_sha256','toolkit_sha256'}
    if 'resource_profile' in SETTINGS:keys.add('resource_profile')
    assert set(value)==keys and value.get('resource_profile')==SETTINGS.get('resource_profile')
    assert value['schema_version']==1 and re.fullmatch(r'[0-9a-f]{40}',value['commit'])
    assert set(value['toolkit_sha256'])=={p.name for p in TOOLKIT.iterdir() if p.suffix in ('.py','.sh') and p.is_file()}
    assert all(value['source_sha256']['integration/rootful/reacceptance/'+name]==sha for name,sha in value['toolkit_sha256'].items())
    assert digest(ROOT/'candidate.bundle')==value['bundle_sha256']
    assert value['go_sha256']==ASSETS['go'][1] and value['modules_sha256']==ASSETS['modules'][1]
    assert all(digest(TOOLKIT/name)==sha for name,sha in value['toolkit_sha256'].items())
    return value

def scp_args(c):
    return ['scp','-i',str(ROOT/'ssh_key'),'-P',str(c['port']),'-o','BatchMode=yes','-o','IdentitiesOnly=yes','-o','StrictHostKeyChecking=yes','-o','UserKnownHostsFile='+str(ROOT/'runs'/c['role']/'known_hosts'),'-o','ConnectTimeout=10']

# run_candidate_action checks opt-in resource ceilings before each expensive
# guest phase and preserves the actual post-phase observation independently.
def run_candidate_action(action,c,enable_native):
    run=ROOT/'runs'/c['role']; log=run/'host'; stage='/home/accept/m5-stage'
    f=load_freeze()
    if action in ('stage','prepare','native'):resource_gate(c,action+'-before')
    if action=='stage':
        assert not (run/'staged.json').exists()
        facts=json.loads((run/'guest-preflight.json').read_text())
        assert facts['passed'] and facts['uuid']==c['uuid']
        stage_config=dict(c,boot_id=facts['boot_id'])
        save(run/'stage-config.json',stage_config)
        # Re-read all native prerequisites immediately before first remote mkdir.
        command(log,'prestage-readonly',ssh_args(c)+['sudo','-n','python3','-I','-',c['uuid']],stdin=(TOOLKIT/'guest-preflight.py').read_bytes())
        command(log,'stage-directory',ssh_args(c)+['test ! -e /home/accept/m5-stage && install -d -m 0700 /home/accept/m5-stage'])
        files={ROOT/'candidate.bundle':'candidate.bundle',ROOT/'freeze.json':'freeze.json',ASSETS['go'][0]:'go.tar.gz',ASSETS['modules'][0]:'modules.tar.gz',run/'stage-config.json':'config.json'}
        for name in f['toolkit_sha256']: files[TOOLKIT/name]=name
        for src,dest in files.items(): command(log,'stage-'+dest,scp_args(c)+[str(src),'accept@127.0.0.1:'+stage+'/'+dest],timeout=120)
        save(run/'staged.json',{'commit':f['commit'],'boot_id':facts['boot_id'],'native_enabled':False})
    elif action=='prepare':
        assert json.loads((run/'staged.json').read_text())['commit']==f['commit']
        assert not (run/'prepare-requested.json').exists()
        save(run/'prepare-requested.json',{'commit':f['commit']})
        try:command(log,'guest-prepare',ssh_args(c)+['sudo','-n','bash',stage+'/guest-phase.sh','prepare',stage],timeout=900)
        finally:resource_gate(c,'prepare-after')
        raw=command(log,'prepare-result',ssh_args(c)+['sudo','-n','cat','/opt/m5-acceptance/evidence/prepare-complete.json'])
        result=json.loads(raw); assert result['passed'] and result['commit']==f['commit']; save(run/'prepared.json',result)
    elif action=='native':
        assert enable_native,'native requires explicit --enable-native in addition to frozen candidate'
        assert not (run/'native-requested.json').exists()
        prepared=json.loads((run/'prepared.json').read_text()); assert prepared['passed'] and prepared['commit']==f['commit']
        native_config=dict(c,boot_id=prepared['boot_id'],native_enabled=True)
        save(run/'native-config.json',native_config)
        save(run/'native-requested.json',{'commit':f['commit'],'run_id':c['run_id'],'one_shot':True})
        command(log,'enable-guest-native',scp_args(c)+[str(run/'native-config.json'),'accept@127.0.0.1:'+stage+'/config.json'])
        try:
            command(log,'guest-native',ssh_args(c)+['sudo','-n','bash',stage+'/guest-phase.sh','native',stage],timeout=(4080 if c['role']=='stress100' else 1400))
            if c['role'] in ('crossboot','runningboot'):
                crossboot_module().run_second_boot(c,f,run,command,ssh_args,resource_gate,save,validator)
        finally:resource_gate(c,'native-after')
    elif action=='collect':
        # Failed runs are retained exactly as they are; collect never cleans the guest.
        dest=run/'collected'; dest.mkdir(mode=0o700)
        probe=b"""import json,os,pathlib,sys
p=pathlib.Path
assert p('/sys/class/dmi/id/product_uuid').read_text().strip().lower()==sys.argv[1]
paths=[]; absent=[]
for name in ('opt/m5-acceptance/evidence','mrt'):
    path=p('/')/name
    if path.exists():
        assert path.is_dir() and not path.is_symlink()
        paths.append(name)
    else: absent.append(name)
print(json.dumps({'existing_paths':paths,'missing_paths':absent}))
"""
        inventory=json.loads(command(log,'collection-paths',ssh_args(c)+['sudo','-n','python3','-I','-',c['uuid']],stdin=probe))
        save(dest/'paths.json',inventory)
        if inventory['existing_paths']:
            command(log,'collect-runtime-archive',ssh_args(c)+['sudo','-n','tar','--one-file-system','-czf','-','-C','/']+inventory['existing_paths'],timeout=180,check=False)
            archive=sorted(log.glob('*-collect-runtime-archive.stdout'))[-1]
            shutil.copyfile(archive,dest/'runtime-evidence.tar.gz')
            status=archive.with_suffix('.status').read_text().strip()
            (dest/'archive.status').write_text(status+'\n')
        for name in ['test.jsonl','test.stderr','test.status','postflight.json','postflight.status','source-before.json','source-after.json','prepare-complete.json','native-invocation.json']:
            data=command(log,'collect-'+name,ssh_args(c)+['sudo','-n','cat','/opt/m5-acceptance/evidence/'+name],check=False)
            (dest/name).write_bytes(data)
        save(dest/'files.json',{p.name:digest(p) for p in dest.iterdir() if p.is_file()})
    elif action=='verify':
        import tarfile
        dest=run/'collected'
        assert (dest/'archive.status').read_text().strip()=='0'
        assert (dest/'test.status').read_text().strip()=='0'
        result=validator.check_go_stream((dest/'test.jsonl').read_bytes(),c['package'],c['test'])
        assert (dest/'postflight.status').read_text().strip()=='0'
        post=json.loads((dest/'postflight.json').read_text()); assert post['passed'] and post['uuid']==c['uuid']
        invocation=json.loads((dest/'native-invocation.json').read_text()); assert invocation['candidate_commit']==f['commit'] and invocation['uuid']==c['uuid'] and invocation['native_enabled'] is True
        assert ('resource_profile' in invocation)==('resource_profile' in f) and invocation.get('resource_profile')==f.get('resource_profile')
        assert post['boot_id']==invocation['boot_id']
        for name in ['source-before.json','source-after.json']:
            assert json.loads((dest/name).read_text())==f['source_sha256'],name
        # Bind separately fetched summaries to the retained archive, never extract it.
        with tarfile.open(dest/'runtime-evidence.tar.gz','r:gz') as archive:
            members=archive.getmembers(); names=[m.name for m in members]
            assert len(set(names))==len(names)
            for name in ['test.jsonl','test.status','postflight.json','source-before.json','source-after.json','native-invocation.json']:
                member=archive.getmember('opt/m5-acceptance/evidence/'+name)
                assert member.isfile() and member.size<32*1024*1024
                assert archive.extractfile(member).read()==(dest/name).read_bytes(),name
            if 'resource_profile' in SETTINGS:
                member=archive.getmember('opt/m5-acceptance/evidence/guest-resource-environment.json')
                assert member.isfile() and member.size<4096
                assert json.loads(archive.extractfile(member).read())=={'GOMAXPROCS':'1','GOFLAGS':'-p=1','resource_profile':'low-impact-v1'}
            if c['role'] in ('crossboot','runningboot'):
                result.update(crossboot_module().verify(archive,c,f,run,validator))
            if c['role']=='supervisorloss':
                import runpy
                check=runpy.run_path(str(TOOLKIT/'supervisor_loss_inventory.py'))['verify_archive']
                result['supervisor_loss']=check(archive,c,f['commit'],post)
            if c['role']=='stress100':
                result.update(validator.check_lifecycle_stress_archive(archive,c['role'],f['commit'],c['run_id'],c['uuid'],post['boot_id']))
        verify_resource_evidence(run,c)
        closed=json.loads((run/'closed.json').read_text()); assert closed['runner_state']['ExitCode']==0 and not closed['runner_state']['Running']
        result.update({'commit':f['commit'],'role':c['role'],'run_id':c['run_id'],'uuid':c['uuid'],'boot_id':post['boot_id'],'native_correctness_passed':True,'scope':'single-suite-correctness-rerun','m5_complete':False,'hostile_workload_ready':False,'performance_claim':False,'archive_sha256':digest(dest/'runtime-evidence.tar.gz')})
        if 'resource_profile' in SETTINGS:result['resource_profile']=dict(SETTINGS['resource_profile'])
        save(run/'result.json',result)
        save(run/'manifest.json',{str(p.relative_to(run)):digest(p) for p in run.rglob('*') if p.is_file() and p.name!='guest.qcow2'})
        print(json.dumps(result,indent=2))

def crossboot_module():
    """Load the optional host protocol only for its independently selected role."""
    spec=importlib.util.spec_from_file_location('frozen_crossboot',TOOLKIT/'crossboot.py')
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# main preserves explicit phase selection; only the new frozen resource profile
# changes container ceilings and adds mandatory live readbacks before guest work.
def main():
    parser=argparse.ArgumentParser(); parser.add_argument('--config',required=True); parser.add_argument('--commit'); parser.add_argument('--enable-native',action='store_true'); parser.add_argument('action',choices=['init','host-preflight','freeze','create','start','pin','guest-preflight','stage','prepare','native','collect','verify','stop','close']); parser.add_argument('role',nargs='?',choices=list(SUITES)); a=parser.parse_args(); load_settings(a.config)
    assert os.geteuid()!=0,'host harness must run as ordinary user'
    if a.action=='freeze':
        freeze_candidate(a.commit); return
    if a.action=='init':
        roles=(a.role,) if a.role in ('stress100','crossboot','runningboot','supervisorloss') else DEFAULT_ROLES
        for role in roles: config(role)
        key=ROOT/'ssh_key'
        if not key.exists():
            fd=os.open(key,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,'wb') as out,open(SETTINGS['ssh_key_source'],'rb') as src: shutil.copyfileobj(src,out)
        assert key.stat().st_mode&0o777==0o600
        print(f'initialized {len(roles)} independent roles; native disabled'); return
    if a.action=='host-preflight':
        facts=asset_check(ROOT/'host-preflight')
        save(ROOT/'host-preflight'/('facts-'+str(time.time_ns())+'.json'),facts)
        command(ROOT/'host-preflight','runner-state',['docker','ps','-a','--filter','name=mydocker','--format','{{.Names}}\t{{.Status}}'])
        print(json.dumps(facts,indent=2)); return
    assert a.role,'role required'
    c=config(a.role); run=ROOT/'runs'/a.role; log=run/'host'; child=run/'disks/guest.qcow2'
    if 'resource_profile' in SETTINGS and a.action in ('create','start'):
        load_freeze();resource_exclusive(log);resource_storage(log)
    if a.action in ('stage','prepare','native','collect','verify'):
        run_candidate_action(a.action,c,a.enable_native); return
    if a.action=='create':
        facts=asset_check(log); assert not child.exists()
        child.parent.mkdir(mode=0o700)
        qemu_img(run,log,True,['create','-f','qcow2','-F','qcow2','-b','/golden/golden.qcow2','/children/guest.qcow2'])
        os.chmod(child,0o600)
        info=json.loads(qemu_img(run,log,False,['info','--output=json','--backing-chain','/children/guest.qcow2']))
        assert len(info)==3 and [x['filename'] for x in info]==['/children/guest.qcow2','/golden/golden.qcow2','/image/ubuntu-24.04-server-cloudimg-amd64.img']
        assert all(x['format']=='qcow2' for x in info)
        check=json.loads(qemu_img(run,log,False,['check','--output=json','/children/guest.qcow2'])); assert check.get('check-errors')==0 and check.get('corruptions',0)==0
        save(run/'initial-disk.json',{'sha256':digest(child),'chain':info,'check':check,'assets':facts}); print(child)
    elif a.action=='start':
        asset_check(log); assert digest(child)==json.loads((run/'initial-disk.json').read_text())['sha256']
        with socket.socket() as s: s.bind(('127.0.0.1',c['port']))
        present=command(log,'name-absence',['docker','ps','-a','--filter','name=^/'+c['container']+'$','--format','{{.Names}}']); assert not present.strip()
        args=['docker','run','--detach','--name',c['container'],'--pull','never','--restart','no','--user',f'{os.getuid()}:{os.getgid()}','--device','/dev/kvm:/dev/kvm:rwm','--cap-drop','ALL','--security-opt','no-new-privileges=true','--read-only','--pids-limit','512','--cpus','4','--memory','5120m','--tmpfs','/tmp:rw,nosuid,nodev,size=256m,mode=1777','--network','host','--mount',f'type=bind,source={child},target=/vm/guest.qcow2','--mount',f"type=bind,source={ASSETS['golden'][0].parent},target=/golden,readonly",'--mount',f"type=bind,source={ASSETS['base'][0].parent},target=/image,readonly",'--label','mydocker.acceptance.run='+c['run_id'],IMAGE,'-no-user-config','-nodefaults','-name',c['container'],'-uuid',c['uuid'],'-machine','q35,accel=kvm','-cpu','host','-smp','4','-m','4096M','-drive','if=none,file=/vm/guest.qcow2,format=qcow2,cache=none,aio=native,id=osdisk','-device','virtio-blk-pci,drive=osdisk','-netdev',f'user,id=net0,restrict=on,hostfwd=tcp:127.0.0.1:{c["port"]}-:22','-device','virtio-net-pci,netdev=net0','-object','rng-random,filename=/dev/urandom,id=rng0','-device','virtio-rng-pci,rng=rng0','-display','none','-serial','stdio','-monitor','none','-no-reboot','-rtc','base=utc,clock=host','-sandbox','on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny']
        if 'resource_profile' in SETTINGS:
            for option in ('--pids-limit','--cpus','--memory'):
                index=args.index(option);del args[index:index+2]
            index=args.index(IMAGE);args[index:index]=resources.docker_limit_args(SETTINGS['resource_profile'],'vm')
            args[args.index('-smp')+1]='1';args[args.index('-m')+1]='1024M'
        if c['role'] in ('crossboot','runningboot'):
            args.remove('-no-reboot')  # This role reboots the same running QEMU process and private disk once.
        command(log,'launch',args)
        data=json.loads(command(log,'inspect-running',['docker','inspect',c['container']]))[0]
        assert data['State']['Running'] and data['Image']==IMAGE_ID
        assert data['HostConfig']['Privileged'] is False and data['HostConfig']['ReadonlyRootfs'] is True
        assert data['HostConfig']['CapDrop']==['ALL'] and data['HostConfig']['NetworkMode']=='host'
        assert len(data['Mounts'])==3 and sum(x['RW'] for x in data['Mounts'])==1
        assert [x['Source'] for x in data['Mounts'] if x['RW']]==[str(child)]
        resource_gate(c,'start')
        print('started',c['container'],c['uuid'])
    elif a.action=='pin':
        known=run/'known_hosts'; assert not known.exists()
        data=command(log,'keyscan',['ssh-keyscan','-T','5','-p',str(c['port']),'-t','ed25519','127.0.0.1'],check=False)
        lines=[x for x in data.splitlines() if x and not x.startswith(b'#')]
        assert len(lines)==1 and len(lines[0].split())==3 and lines[0].split()[1]==b'ssh-ed25519'
        actual=command(log,'key-fingerprint',['ssh-keygen','-E','sha256','-lf','-'],stdin=lines[0]+b'\n').decode().split()[1]
        assert actual==SETTINGS['ssh_host_key_sha256'],actual
        known.write_bytes(lines[0]+b'\n'); os.chmod(known,0o600)
        command(log,'cloud-init',ssh_args(c)+['cloud-init status --wait && id && hostnamectl --static'],timeout=120)
        print('SSH host key pinned')
    elif a.action=='guest-preflight':
        raw=command(log,'guest-readonly-preflight',ssh_args(c)+['sudo','-n','python3','-I','-',c['uuid']],stdin=(TOOLKIT/'guest-preflight.py').read_bytes())
        facts=json.loads(raw); assert facts['passed'] and facts['uuid']==c['uuid']; save(run/'guest-preflight.json',facts)
        print('guest read-only preflight passed; boot',facts['boot_id'])
    elif a.action=='stop':
        # Normal VM shutdown only; no docker kill/stop or cleanup claims.
        command(log,'normal-poweroff',ssh_args(c)+['sudo -n sync && sudo -n systemctl poweroff'],check=False)
        print('poweroff requested; use close after runner exits')
    elif a.action=='close':
        data=json.loads(command(log,'inspect-stopped',['docker','inspect',c['container']]))[0]
        assert not data['State']['Running'] and data['State']['Pid']==0 and data['State']['ExitCode']==0
        command(log,'console',['docker','logs',c['container']])
        info=json.loads(qemu_img(run,log,False,['info','--output=json','--backing-chain','/children/guest.qcow2']))
        check=json.loads(qemu_img(run,log,False,['check','--output=json','/children/guest.qcow2'])); assert check.get('check-errors')==0 and check.get('corruptions',0)==0
        initial=json.loads((run/'initial-disk.json').read_text())['chain']
        assert len(info)==len(initial)==3
        assert [x['filename'] for x in info]==[x['filename'] for x in initial]==['/children/guest.qcow2','/golden/golden.qcow2','/image/ubuntu-24.04-server-cloudimg-amd64.img']
        assert [x.get('full-backing-filename') for x in info]==[x.get('full-backing-filename') for x in initial]
        assert all(x['format']=='qcow2' for x in info)
        facts=asset_check(log); save(run/'closed.json',{'runner_state':data['State'],'disk_sha256':digest(child),'chain':info,'check':check,'assets':facts,'native_result':'not_inferred_from_vm_shutdown'})
        print('closed VM assets verified; no native pass inferred')
if __name__=='__main__': main()

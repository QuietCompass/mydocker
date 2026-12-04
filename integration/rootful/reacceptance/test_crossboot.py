"""Unprivileged checks for selection, proof identity, cross-boot replay and residual evidence."""
import base64
import copy
import importlib.util
import pathlib
import unittest

TOOLKIT=pathlib.Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('crossboot_validator',TOOLKIT/'crossboot.py')
boot=importlib.util.module_from_spec(spec)
spec.loader.exec_module(boot)
OLD='56196bbc-8712-4dd4-883e-9ac5a51d42d3'
NEW='17b004ae-1baf-4ed0-89ba-4b72c79696b6'
VM='294ccc92-add8-4603-ab48-5d850054fde4'


def proof(boot_id,name):
    ident=dict(scope=boot.SCOPE,run_id='run',commit='a'*40,vm_uuid=VM,actual_uuid=VM,boot_id=boot_id)
    return dict(identity=ident,owners={'a':{'inode':123,'sha256':'c'*64}},state={'inode':3,'sha256':'d'*64},
                processes=[dict(pid=n,boot_id=boot_id,start_time_ticks=7) for n in (152,153)],
                terminal=dict(id='container-'+name,status=dict(outcome=dict(exit_code=23),phase='stopped')),
                output=base64.b64encode((name+'\n').encode()).decode(),start={'id':'start'},operation={'id':'op'})


class CrossBootProofTests(unittest.TestCase):
    def setUp(self):
        self.a,self.b=proof(OLD,'m5-boot-a'),proof(NEW,'m5-boot-b')
        self.replay=dict(old_processes=self.a['processes'],original_processes_present=[False,False],
                         pidfd_restore_errors=['process absent','different process'],public_replay=self.a['start'],
                         public_operation=self.a['operation'],sandbox_readback='not_found',container_readback='not_found',
                         owners_after=self.a['owners'],state_after={'inode':99,'sha256':'d'*64})

    def test_identical_numeric_pids_are_distinct_across_boot(self):
        for source, ident in ((self.a,OLD),(self.b,NEW)):
            boot.check_identity(dict(run_id='run',uuid=VM),'a'*40,source,ident)
        boot.check_replay(self.a,self.b,self.replay)

    def test_wrong_boot_and_public_replay_are_rejected(self):
        with self.assertRaises(ValueError):
            boot.check_identity(dict(run_id='run',uuid=VM),'a'*40,self.a,NEW)
        for key,value in [('owners_after',{}),('public_replay',{}),('original_processes_present',[False,True]),
                          ('pidfd_restore_errors',['absent','']),('container_readback','permission_denied')]:
            with self.subTest(key=key),self.assertRaises(ValueError):
                boot.check_replay(self.a,self.b,dict(self.replay,**{key:value}))
        reused=copy.deepcopy(self.b)
        reused['processes'][0]['boot_id']=OLD
        with self.assertRaises(ValueError):
            boot.check_replay(self.a,reused,self.replay)


class CrossBootArchiveTests(unittest.TestCase):
    def test_complete_archive_and_incomplete_second_boot(self):
        import hashlib, io, json, tarfile, tempfile
        vspec=importlib.util.spec_from_file_location('go_stream_validator',TOOLKIT/'validate.py')
        validator=importlib.util.module_from_spec(vspec)
        vspec.loader.exec_module(validator)
        c=dict(run_id='run',uuid=VM,package='mydocker/cmd/mydockerd',test='TestRootfulM5RetiredBootAcceptance')
        a,b=proof(OLD,'m5-boot-a'),proof(NEW,'m5-boot-b')
        raw=json.dumps(a).encode()
        sha=hashlib.sha256(raw).hexdigest()
        observed=dict(uuid=VM,boot_before=OLD,boot_after=NEW,original_sha256=sha)
        replay=dict(old_processes=a['processes'],original_processes_present=[False,False],
                    pidfd_restore_errors=['absent','absent'],public_replay=a['start'],public_operation=a['operation'],
                    sandbox_readback='not_found',container_readback='not_found',owners_after=a['owners'],state_after=a['state'])
        rows={'mrt/m5boot/retired-before.json':raw,'mrt/m5boot/retired-after.json':json.dumps(b).encode(),
              'mrt/m5boot/replay-after.json':json.dumps(replay).encode()}
        for prefix,ident in (('',OLD),('after-boot/',NEW)):
            root='opt/m5-acceptance/evidence/'+prefix
            rows[root+'test.jsonl']=b''.join(json.dumps(dict(Action=action,Package=c['package'],**({'Test':c['test']} if name else {}))).encode()+b'\n'
                                            for action,name in [('start',False),('run',True),('pass',True),('pass',False)])
            rows[root+'test.status']=rows[root+'postflight.status']=b'0\n'
            rows[root+'postflight.json']=json.dumps(dict(uuid=VM,boot_id=ident,passed=True)).encode()
        rows['opt/m5-acceptance/evidence/after-boot/preflight.json']=rows['opt/m5-acceptance/evidence/after-boot/postflight.json']
        def check(run,values):
            buf=io.BytesIO()
            with tarfile.open(fileobj=buf,mode='w') as tar:
                for name,data in values.items():
                    member=tarfile.TarInfo(name); member.size=len(data)
                    tar.addfile(member,io.BytesIO(data))
            buf.seek(0)
            with tarfile.open(fileobj=buf) as archive:
                return boot.verify(archive,c,dict(commit='a'*40),run,validator)
        with tempfile.TemporaryDirectory() as tmp:
            run=pathlib.Path(tmp)
            facts={k:k for k in ('profile','container_id','container_started_at','pid','starttime','cgroup','cgroup_device','cgroup_inode','limits')}
            facts.update(passed=True,image_descriptors={'executable':'qemu'})
            for file in ('resource-start.json','resource-crossboot-before-1.json','resource-crossboot-after-2.json'):
                (run/file).write_text(json.dumps(facts))
            (run/'retired-before.original.json').write_bytes(raw)
            (run/'guest-reboot-request.json').write_text(json.dumps(dict(observed,commit='a'*40)))
            bind=run/'guest-reboot-observed.json'
            bind.write_text(json.dumps(observed))
            self.assertEqual(check(run,rows)['boot_after'],NEW)
            with self.assertRaises(ValueError):
                check(run,{**rows,'opt/m5-acceptance/evidence/after-boot/test.status':b'1'})
            bind.write_text(json.dumps(dict(observed,boot_after=OLD)))
            with self.assertRaises(ValueError):
                check(run,rows)

def running_proofs():
    """Produce original records for one Running Attempt and its refused post-reboot deletion."""
    container=dict(id='container-m5-live',attempt_id='attempt-m5-live',sandbox_id='sandbox-m5-live',
                   spec=dict(process=dict(argv=['/bin/sleep','7200'],security=dict(profile='restricted-v1',uid=65532,gid=65532))),
                   status=dict(phase='running',outcome={'presence':'pending','oom':'unknown'}))
    records=[]; files={}
    for k,letter in enumerate(('a','b')):
        base=dict(owner={'token':letter*64},config_sha256='c'*64,launch_sha256='d'*64,
                  process=dict(pid=60+k,boot_id=OLD,start_time_ticks=7))
        records.append(base)
        for name,field in [('shim.json','config_sha256'),('launch.json','launch_sha256')]:
            files[letter*64+'/'+name]=dict(inode=len(files)+7,sha256=base[field])
    records[1]['child']=dict(pid=62,boot_id=OLD,start_time_ticks=8)
    before=dict(identity={'boot_id':OLD},wait=dict(container=container,satisfied=False),live=records,original_files=files,
                operation={'operation':dict(id='op-rootful-m5-live-start-container',state='succeeded',target={'kind':'container','id':container['id']})})
    now=copy.deepcopy(container)
    now['status']['conditions']=[dict(type='ProcessIdentityUnknown',reason='DaemonRecoveryEvidenceMissing')]
    after=dict(wait=dict(container=now,satisfied=False),pidfd_rejections={str(k):'absent' for k in (60,61,62)},
               original_files=copy.deepcopy(files),retained_container=now,operation=before['operation'],delete_code='failed_precondition',
               sandbox=dict(sandbox=dict(id=container['sandbox_id'],status=dict(current_attempt_id=container['attempt_id'],current_container_id=container['id']))))
    return before,after


class RunningBootProofTests(unittest.TestCase):
    def test_lost_identity_retains_original_reservation(self):
        before,after=running_proofs()
        boot.check_running(before,after)

    def test_outcome_pidfd_delete_or_identity_changes_fail(self):
        for case in ('satisfied','captured','missing_unknown','lost_reservation','replaced_pid','deleted','replaced_file','old_operation'):
            before,after=running_proofs()
            if case=='satisfied':after['wait']['satisfied']=True
            if case=='captured':after['wait']['container']['status']['outcome']['exit_code']=0
            if case=='missing_unknown':after['wait']['container']['status']['conditions']=[]
            if case=='lost_reservation':after['sandbox']['sandbox']['status']['current_attempt_id']='new'
            if case=='replaced_pid':after['pidfd_rejections']['99']=after['pidfd_rejections'].pop('62')
            if case=='deleted':after['delete_code']='ok'
            if case=='replaced_file':next(iter(after['original_files'].values()))['inode']=900
            if case=='old_operation':after['operation']={}
            with self.subTest(case=case),self.assertRaises(ValueError):
                boot.check_running(before,after)

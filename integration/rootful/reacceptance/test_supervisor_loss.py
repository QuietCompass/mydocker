"""Exercise the supervisor-loss archive check in memory without a guest or kernel mutations."""
import copy
import hashlib
import io
import json
from pathlib import Path
import runpy
import tarfile
import unittest

module=runpy.run_path(str(Path(__file__).with_name('supervisor_loss_inventory.py')))
scope=module['SCOPE']


def fixture():
    """Build a minimal synthetic set of native, state and kernel observations."""
    cfg={'role':'supervisorloss','test':'TestRootfulM5SupervisorLossAcceptance','uuid':'vm','run_id':'one'}
    ident=dict(scope=scope,boot_id='boot',vm_uuid='vm',actual_uuid='vm',run_id='one',commit='source')
    keeper={'pid':10,'boot_id':'boot','cgroup_path':'/s/keeper'}
    init=dict(keeper,pid=11,cgroup_path='/s/attempt');child=dict(init,pid=12)
    owners=[dict(token='a'*64,target={'kind':'sandbox'}),dict(token='b'*64,target={'kind':'container'})]
    live=[dict(owner=owners[0],process=keeper),dict(owner=owners[1],process=init,child=child)]
    wrapper=dict(owner=owners[1],child={'handle':'original'},state='running')
    current=dict(id='container',sandbox_id='sandbox',attempt_id='attempt',spec={},status=dict(phase='running',outcome=dict(presence='pending',oom='unknown')))
    wait=dict(container=current,satisfied=False); after=copy.deepcopy(wait)
    after['container']['status']['conditions']=[dict(type='ProcessIdentityUnknown',reason='DaemonRecoveryEvidenceMissing')]
    before=dict(identity=ident,live=live,wrapper=wrapper,wait=wait,operation={'id':'start'},original_files={'original':'digest'})
    retained=dict(retained_container=after['container'],operation=before['operation'],delete_code='failed_precondition',
                  sandbox={'sandbox':{'status':dict(current_container_id='container',current_attempt_id='attempt')}},
                  owner_files=before['original_files'],cgroup_inode=27,cgroup_device=2,cgroup_members='')
    state={}
    for field,count,owner in [('sandboxes',6,owners[0]),('container_attempts',7,owners[1])]:
        state[field]=[{'host_resources':[dict(kind=str(i),owner=owner,adopted=True) for i in range(count)]}]
    records={'running-before':before,'result':dict(scope=scope,identity=ident,passed=True,last_stage='complete'),
             'fault-sent':dict(identity=ident,signal='SIGKILL',original_supervisor=live[1],running_wrapper=wrapper,namespace_pids=['11','1'],cgroup_inode=27,cgroup_device=2),
             'observed-loss':dict(original_keeper_live=keeper,original_supervisor_gone=True,original_child_gone=True),
             'serving-before-fault':wait,'serving-after-fault':copy.deepcopy(wait),'recovered-wait':after,'retained':retained}
    for field in ('before-reopen-terminal','after-refused-delete-terminal'):records[field]=dict(present=False,owner=owners[1])
    for field in ('before-fault-state','after-refused-delete-state'):records[field]=copy.deepcopy(state)
    post=dict(boot_id='boot',uuid='vm',passed=True,supervisor_loss=dict(scope=scope,keeper=keeper,former_init=init,former_child=child,
              original_keeper_live=True,original_supervisor_gone=True,original_child_gone=True,owner_files=before['original_files'],attempt_cgroup_inode=27,attempt_cgroup_device=2))
    resources=[]
    for phase,role,original in [('before-fault','sandbox-keeper',keeper),('before-fault','attempt-pid1',init),('retained','sandbox-keeper',keeper)]:
        resources.append(dict(phase=phase,role=role,process=original,fd_numbers=[0,2,5],
                              proc_status='Pid: '+str(original['pid'])+'\nVmRSS: 4096 kB\nThreads: 4\n'))
    records['supervisor-measurements']=dict(identity=ident,sandbox_id=current['sandbox_id'],attempt_id=current['attempt_id'],observer_pid=14,
        clock='go-monotonic-since-signal-request',retention_verified=True,resources=resources,
        points=[dict(boundary=name,offset_ns=i*3) for i,name in enumerate(module['BOUNDARIES'])])
    return cfg,records,post


def verify(cfg,records,post):
    """Encode a checksummed snapshot for each case so mutations reach the semantic checks."""
    image=io.BytesIO()
    with tarfile.open(fileobj=image,mode='w') as store:
        for name,item in records.items():
            raw=json.dumps(item,separators=(',',':')).encode()
            if name.endswith('-state'):
                raw=b'{"schema_version":19,"payload":'+raw+b',"payload_sha256":"'+hashlib.sha256(raw).hexdigest().encode()+b'"}'
            member=tarfile.TarInfo('mrt/m5super/'+name+'.json');member.size=len(raw)
            store.addfile(member,io.BytesIO(raw))
    image.seek(0)
    with tarfile.open(fileobj=image,mode='r') as store:return module['verify_archive'](store,cfg,'source',post)


class SupervisorLossArchive(unittest.TestCase):
    def test_retained_originals(self):
        result=verify(*fixture())
        self.assertTrue(result['original_supervisor_gone'])
        metric=result['measurements']
        self.assertEqual(metric['fault_to_validated_public_wait_ns'],27)
        self.assertEqual(metric['adjacent_observer_intervals_ns']['public-list-ready'],3)
        self.assertEqual([(r['role'],r['rss_kib'],r['threads'],r['fds']) for r in metric['process_samples']],
                         [('sandbox-keeper',4096,4,3),('attempt-pid1',4096,4,3),('sandbox-keeper',4096,4,3)])

    def test_changed_or_missing_original(self):
        changes=[
            lambda c,r,p:c.update(uuid='other'),
            lambda c,r,p:r['supervisor-measurements']['resources'][1].update(role='sandbox-keeper'),
            lambda c,r,p:r['supervisor-measurements']['resources'][0].update(proc_status='VmRSS: 1 MB'),
            lambda c,r,p:r['supervisor-measurements']['resources'][2].update(fd_numbers=[2,2]),
            lambda c,r,p:r['supervisor-measurements']['points'][2].update(offset_ns=1),
            lambda c,r,p:r['supervisor-measurements'].update(retention_verified=False),
            lambda c,r,p:r['supervisor-measurements']['points'].pop(),
            lambda c,r,p:r['fault-sent'].update(namespace_pids=['11','8']),
            lambda c,r,p:r['recovered-wait'].update(satisfied=True),
            lambda c,r,p:r['serving-after-fault']['container']['status']['outcome'].update(signal='SIGKILL'),
            lambda c,r,p:r['recovered-wait']['container']['status'].update(conditions=[]),
            lambda c,r,p:r['after-refused-delete-state']['container_attempts'][0]['host_resources'].pop(),
            lambda c,r,p:r['before-reopen-terminal'].update(present=True),
            lambda c,r,p:p['supervisor_loss'].update(original_keeper_live=False),
            lambda c,r,p:p['supervisor_loss'].update(attempt_cgroup_inode=99),
        ]
        for change in changes:
            case=fixture();change(*case)
            with self.subTest(change=change), self.assertRaises(ValueError):verify(*case)

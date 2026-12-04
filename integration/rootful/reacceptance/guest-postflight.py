#!/usr/bin/env python3
"""Retain raw post-run facts and reject residual active resources without cleaning."""
import json,os,pathlib,stat,sys
if not __debug__: raise RuntimeError('optimized Python disables safety assertions')
p=pathlib.Path
c=json.loads(p(sys.argv[1]).read_text())
work=c['work_root']; cg=p(c['cgroup_root'])
raw=p('/proc/self/mountinfo').read_text(); mounts=[]
for line in raw.splitlines():
    target=line.split()[4]
    if target==work or target.startswith(work+'/'): mounts.append(line)
baseline=json.loads(p('/opt/m5-acceptance/evidence/operator-mounts-before.json').read_text())
expected_paths={'/mrt/pins'} if c['role']=='workspace' else set()
assert set(baseline)==expected_paths
allowed=[]
for line in mounts:
    target=line.split()[4]
    if target not in baseline: continue
    st=os.lstat(target)
    current={'mountinfo_line':line,'device':st.st_dev,'inode':st.st_ino,'mode':st.st_mode,'uid':st.st_uid,'gid':st.st_gid}
    if current==baseline[target]: allowed.append(line)
children=[str(x) for x in cg.rglob('*') if x.is_dir()]
procs=(cg/'cgroup.procs').read_text(); threads=(cg/'cgroup.threads').read_text()
processes=[]; residual=[]
for entry in sorted(p('/proc').iterdir(),key=lambda x:x.name):
    if not entry.name.isdecimal(): continue
    try: data=(entry/'cmdline').read_bytes()
    except (FileNotFoundError,ProcessLookupError): continue
    assert len(data)<=1048576 and (not data or data.endswith(b'\0'))
    processes.append({'pid':int(entry.name),'raw_hex':data.hex()})
    argv=data.rstrip(b'\0').split(b'\0') if data else []
    if argv and (b'mydocker-shim' in argv[0] or argv[0].startswith(b'/bin/mydocker-m5-') or argv[0].endswith(b'/bin/mydockerd')): residual.append(processes[-1])
active_artifacts=[]
for directory,dirs,files in os.walk(work,followlinks=False):
    for name in files:
        path=p(directory)/name; mode=path.lstat().st_mode
        if stat.S_ISSOCK(mode) or stat.S_ISFIFO(mode) or name in ('control.sock','slim-start-gate.json','slim-streams.json'):
            active_artifacts.append(str(path))
boot=p('/proc/sys/kernel/random/boot_id').read_text().strip()
uuid=p('/sys/class/dmi/id/product_uuid').read_text().strip().lower()
passed=not children and not procs.strip() and not threads.strip() and mounts==allowed and len(allowed)==(1 if c['role']=='workspace' else 0) and not residual and not active_artifacts and boot==c['boot_id'] and uuid==c['uuid']
report={'schema_version':1,'passed':passed,'read_only':True,'uuid':uuid,'boot_id':boot,'mountinfo_raw':raw,'work_mounts':mounts,'allowed_operator_mounts':allowed,'operator_mounts_before':baseline,'cgroup_children':children,'cgroup_procs':procs,'cgroup_threads':threads,'processes':processes,'residual_processes':residual,'active_artifacts':active_artifacts,'m5_complete':False,'performance_claim':False}
if c['role'] in ('runningboot','supervisorloss'):
    import runpy
    name,key=('runningboot_inventory.py','running_boot') if c['role']=='runningboot' else ('supervisor_loss_inventory.py','supervisor_loss')
    inventory=runpy.run_path(str(p(__file__).with_name(name)))
    declared=dict(c,candidate_commit=json.loads(p('/opt/m5-acceptance/evidence/native-invocation.json').read_bytes())['candidate_commit'])
    try:
        report[key]=inventory['inspect'](declared,boot,children,procs,threads,residual,active_artifacts)
        passed=boot==c['boot_id'] and uuid==c['uuid'] and not mounts and not baseline
    except (OSError,ValueError,KeyError,IndexError,TypeError,AssertionError) as exc:
        report[key+'_error']=str(exc)
        passed=False
    report['passed']=passed
print(json.dumps(report,indent=2))
if not passed: sys.exit(1)

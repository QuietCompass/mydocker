#!/usr/bin/env python3
"""Read-only VM identity/capability inventory; failure authorizes no preparation."""
import json, os, pathlib, re, subprocess, sys
p = pathlib.Path
expected = sys.argv[1]
prepared = len(sys.argv) == 3 and sys.argv[2] == '--prepared-root'
retired = len(sys.argv) == 4 and sys.argv[2] == '--retired-boot'
running = len(sys.argv) == 4 and sys.argv[2] == '--running-boot'
assert len(sys.argv) == 2 or prepared or retired or running
if retired or running:
    import hashlib, stat
    path = p('/mrt/m5runboot/running-before.json') if running else p('/mrt/m5boot/retired-before.json')
    assert re.fullmatch('[0-9a-f]{64}', sys.argv[3])
    for parent in [p('/mrt'), path.parent]:
        info = parent.lstat()
        assert stat.S_ISDIR(info.st_mode) and info.st_uid == info.st_gid == 0 and info.st_mode & 0o077 == 0
    info = path.lstat()
    assert stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == info.st_gid == 0
    assert stat.S_IMODE(info.st_mode) == 0o600 and 0 < info.st_size < 1048576
    assert hashlib.sha256(path.read_bytes()).hexdigest() == sys.argv[3]
if not __debug__: raise RuntimeError('optimized Python disables safety assertions')
assert re.fullmatch(r'[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}', expected)
assert expected != '00000000-0000-0000-0000-000000000000'
assert os.geteuid() == os.getegid() == 0
raw = {n: (p('/sys/class/dmi/id') / n).read_text() for n in ('sys_vendor','product_name','product_uuid')}
assert raw['sys_vendor'].strip() == 'QEMU'
assert 'q35' in raw['product_name'].lower()
assert raw['product_uuid'].strip().lower() == expected
virt = subprocess.check_output(['systemd-detect-virt','--vm'], text=True).strip()
assert virt in ('kvm','qemu')
assert os.uname().machine == 'x86_64'
boot = p('/proc/sys/kernel/random/boot_id').read_text().strip()
assert re.fullmatch(r'[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}', boot)
status = p('/proc/self/status').read_text()
fields = dict(line.split(':',1) for line in status.splitlines())
assert int(fields['Seccomp']) == 0
assert int(fields['CapEff'].strip(),16) & (1 << 21)
controllers = p('/sys/fs/cgroup/cgroup.controllers').read_text()
subtree = p('/sys/fs/cgroup/cgroup.subtree_control').read_text()
assert {'cpu','memory','pids'} <= set(controllers.split())
assert {'cpu','memory','pids'} <= set(subtree.split())
assert subprocess.check_output(['stat','-f','-c','%T','/sys/fs/cgroup'],text=True).strip() == 'cgroup2fs'
config = p('/boot/config-'+os.uname().release).read_text()
for option in ('CONFIG_SECCOMP','CONFIG_SECCOMP_FILTER','CONFIG_CHECKPOINT_RESTORE','CONFIG_TIME_NS','CONFIG_TIMERFD'):
    assert option+'=y' in config.splitlines(), option
assert 'statically linked' in subprocess.check_output(['file','/usr/bin/busybox'],text=True)
for path in (('/sys/fs/cgroup/mydocker-rootful-test-m5',) if retired or running else
             ('/mrt','/sys/fs/cgroup/mydocker-rootful-test-m5') + (() if prepared else ('/opt/m5-acceptance',))):
    assert not os.path.lexists(path), path
mountinfo = p('/proc/self/mountinfo').read_text()
assert not any(line.split()[4] == '/mrt' or line.split()[4].startswith('/mrt/') for line in mountinfo.splitlines())
processes=[]
for entry in sorted(p('/proc').iterdir(),key=lambda x:x.name):
    if not entry.name.isdecimal(): continue
    try: data=(entry/'cmdline').read_bytes()
    except (FileNotFoundError,ProcessLookupError): continue
    assert len(data) <= 1048576
    assert not data or data.endswith(b'\0')
    argv=data.rstrip(b'\0').split(b'\0') if data else []
    assert not argv or b'mydocker' not in argv[0], (entry.name,argv[0])
    processes.append({'pid':int(entry.name),'raw_hex':data.hex()})
assert sum(len(x['raw_hex'])//2 for x in processes) <= 32*1024*1024
root=json.loads(subprocess.check_output(['findmnt','--json','--target','/']))
assert root['filesystems'][0]['fstype']=='ext4'
print(json.dumps({'schema_version':1,'read_only':True,'uuid':expected,'dmi_raw':raw,'boot_id':boot,'virtualization':virt,'uname':list(os.uname()),'uid':os.geteuid(),'gid':os.getegid(),'status_raw':status,'cgroup_controllers':controllers,'cgroup_subtree_control':subtree,'root_filesystem':root,'mountinfo_raw':mountinfo,'kernel_config_raw':config,'processes':processes,'passed':True},indent=2))

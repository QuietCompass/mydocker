"""Execute only inside the original disposable guest after an observed reboot."""
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys

P=pathlib.Path
ROOT=P('/opt/m5-acceptance')
STAGE=P('/home/accept/m5-stage')
EVIDENCE=ROOT/'evidence/after-boot'


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream,'sha256').hexdigest()


def main():
    """Revalidate originals, reconstruct only the empty cgroup root, then run the second Go phase."""
    if not __debug__ or os.geteuid()!=0 or os.getegid()!=0 or len(sys.argv)!=7:
        raise RuntimeError('dedicated authenticated rootful cross-boot invocation required')
    vm,old,new,sha,commit,run=sys.argv[1:]
    assert re.fullmatch('[0-9a-f]{64}',sha) and re.fullmatch('[0-9a-f]{40}',commit)
    assert old!=new and P('/proc/sys/kernel/random/boot_id').read_text().strip()==new
    assert P('/sys/class/dmi/id/product_uuid').read_text().strip().lower()==vm
    c=json.loads((STAGE/'config.json').read_bytes()); frozen=json.loads((STAGE/'freeze.json').read_bytes())
    running = c['role']=='runningboot'
    assert (c['role'], c['test']) in (('crossboot','TestRootfulM5RetiredBootAcceptance'),('runningboot','TestRootfulM5RunningBootAcceptance'))
    assert c['package']=='mydocker/cmd/mydockerd' and c['native_enabled'] is True
    assert c['uuid']==vm and c['run_id']==run and c['boot_id']==old and frozen['commit']==commit
    assert c['resource_profile']==frozen['resource_profile'] and c['resource_profile']['name']=='low-impact-v1'
    assert not EVIDENCE.exists()
    for name,expected in frozen['toolkit_sha256'].items():
        assert digest(STAGE/name)==expected
    source=ROOT/'source'
    assert subprocess.check_output(['git','-C',source,'rev-parse','HEAD'],text=True).strip()==commit
    assert not subprocess.check_output(['git','-C',source,'status','--porcelain'])
    for name,expected in frozen['source_sha256'].items():
        assert digest(source/name)==expected
    subprocess.run(['sha256sum','--check',ROOT/'evidence/binaries.sha256'],check=True)
    assert digest(P('/mrt/bin/mydocker-shim'))==digest(ROOT/'bin/mydocker-shim')
    proof = P('/mrt/m5runboot/running-before.json') if running else P('/mrt/m5boot/retired-before.json')
    before=json.loads(proof.read_bytes())
    assert before['identity']['boot_id']==old and before['identity']['vm_uuid']==vm and before['identity']['run_id']==run and before['identity']['commit']==commit
    raw=subprocess.check_output([sys.executable,'-I',STAGE/'guest-preflight.py',vm,'--running-boot' if running else '--retired-boot',sha])
    facts=json.loads(raw)
    assert facts['passed'] is True and facts['boot_id']==new and facts['uuid']==vm
    oldfacts=json.loads((ROOT/'evidence/native-readonly-preflight.json').read_bytes())
    assert oldfacts['passed'] is True and oldfacts['boot_id']==old and oldfacts['uuid']==vm
    assert facts['root_filesystem']==oldfacts['root_filesystem'] and facts['dmi_raw']==oldfacts['dmi_raw']
    cg=P('/sys/fs/cgroup/mydocker-rootful-test-m5')
    assert c['work_root']=='/mrt' and c['cgroup_root']==str(cg) and not cg.exists()
    os.umask(0o077)
    EVIDENCE.mkdir(mode=0o700)
    (EVIDENCE/'preflight.json').write_bytes(raw)
    next_config=dict(c,boot_id=new)
    (EVIDENCE/'config.json').write_text(json.dumps(next_config))
    cg.mkdir(mode=0o755)
    env={**os.environ,'PATH':str(ROOT/'toolchain/go/bin')+':'+os.environ['PATH'],'GOTOOLCHAIN':'local','GOPROXY':'off','GOSUMDB':'off',
         'GOMODCACHE':str(ROOT/'modules'),'GOCACHE':str(ROOT/'cache'),'CGO_ENABLED':'0','GOMAXPROCS':'1','GOFLAGS':'-p=1',
         'MYDOCKER_ROOTFUL_TEST':'1','MYDOCKER_ALLOW_PRIVILEGED_TEST':'1','MYDOCKER_DISPOSABLE_ENVIRONMENT':'I_UNDERSTAND_MYDOCKER_MUTATES_THIS_DISPOSABLE_VM',
         'MYDOCKER_ROOTFUL_WORK_ROOT':'/mrt','MYDOCKER_ROOTFUL_CGROUP_ROOT':str(cg),'MYDOCKER_ROOTFUL_ROOTFS':'/mrt/rootfs',
         'MYDOCKER_ROOTFUL_SHIM':'/mrt/bin/mydocker-shim'}
    selector='RUNNINGBOOT' if running else 'CROSSBOOT'
    env['MYDOCKER_ROOTFUL_M5_'+selector]='1'
    for suffix,value in dict(PHASE='after', VM_UUID=vm, COMMIT=commit, RUN_ID=run, BEFORE_SHA256=sha).items():
        env['MYDOCKER_'+selector+'_'+suffix]=value
    with (EVIDENCE/'test.jsonl').open('xb') as out,(EVIDENCE/'test.stderr').open('xb') as err:
        code=subprocess.run(['timeout','--kill-after=45s','22m','go','test','-json','-v','-count=1','-timeout=20m','-tags=mydocker_rootful',
                             c['package'],'-run','^'+c['test']+'$'],env=env,cwd=source,stdout=out,stderr=err).returncode
    (EVIDENCE/'test.status').write_text(str(code)+'\n')
    with (EVIDENCE/'postflight.json').open('xb') as out:
        post=subprocess.run([sys.executable,'-I',STAGE/'guest-postflight.py',EVIDENCE/'config.json'],stdout=out).returncode
    (EVIDENCE/'postflight.status').write_text(str(post)+'\n')
    sys.exit(code or post)


if __name__=='__main__':
    main()

#!/usr/bin/env bash
# All mutations occur only inside the exact fresh disposable VM after identity checks.
set -Eeuo pipefail
unset PYTHONOPTIMIZE PYTHONPATH PYTHONHOME
[[ $# == 2 ]] || exit 2
phase=$1
stage=$2
[[ $stage == /home/accept/m5-stage ]] || exit 2
[[ $phase == prepare || $phase == native ]] || exit 2
[[ $EUID == 0 && $(id -g) == 0 ]] || exit 2
resource_selected=$(python3 -I - "$stage" "$phase" <<'CHECK'
import hashlib,json,os,pathlib,re,stat,subprocess,sys
p=pathlib.Path; stage=p(sys.argv[1]); phase=sys.argv[2]
c=json.loads((stage/'config.json').read_text()); f=json.loads((stage/'freeze.json').read_text())
assert c['role'] in ('security','devpts','logs','output','walltime','reconnect','workspace','source','oscrash','stress','stress100','crossboot','runningboot','supervisorloss')
assert f['schema_version']==1 and re.fullmatch(r'[0-9a-f]{40}',f['commit'])
assert c['schema_version']==1
assert ('resource_profile' in c)==('resource_profile' in f)
if 'resource_profile' in c:
    import importlib.util
    spec=importlib.util.spec_from_file_location('bound_resource_limits',stage/'resource_limits.py')
    resource=importlib.util.module_from_spec(spec)
    # The toolkit hash is checked below before this module is executed.
expected={'security':'TestRootfulM5RestrictedSecurityAcceptance','devpts':'TestRootfulM5PrivateDevptsAcceptance','logs':'TestRootfulM5LogCompletionAcceptance','output':'TestRootfulM5OutputQuotaAcceptance','walltime':'TestRootfulM5WallTimeAcceptance','reconnect':'TestRootfulM5ReconnectAcceptance','workspace':'TestRootfulM5WorkspaceAcceptance','source':'TestRootfulM5WorkspaceSourceAcceptance','oscrash':'TestRootfulM5OSCrashAcceptance','stress':'TestRootfulM5LifecycleStressAcceptance','stress100':'TestRootfulM5LifecycleStress100Acceptance','crossboot':'TestRootfulM5RetiredBootAcceptance','runningboot':'TestRootfulM5RunningBootAcceptance','supervisorloss':'TestRootfulM5SupervisorLossAcceptance'}
assert c['test']==expected[c['role']]
if c['role'] in ('stress100','crossboot','runningboot','supervisorloss'): assert c.get('resource_profile',{}).get('name')=='low-impact-v1'
assert c['package']==('mydocker/internal/workspace' if c['role']=='source' else 'mydocker/cmd/mydockerd')
for name,expected_sha in f['toolkit_sha256'].items():
    with open(stage/name,'rb') as x: assert hashlib.file_digest(x,'sha256').hexdigest()==expected_sha
if 'resource_profile' in c:
    assert 'resource_limits.py' in f['toolkit_sha256']
    spec.loader.exec_module(resource)
    resource.validate_profile(c['resource_profile'])
    assert c['resource_profile']==f['resource_profile']
assert p('/sys/class/dmi/id/sys_vendor').read_text().strip()=='QEMU'
assert 'q35' in p('/sys/class/dmi/id/product_name').read_text().lower()
assert p('/sys/class/dmi/id/product_uuid').read_text().strip().lower()==c['uuid']
assert p('/proc/sys/kernel/random/boot_id').read_text().strip()==c['boot_id']
assert subprocess.check_output(['systemd-detect-virt','--vm'],text=True).strip() in ('kvm','qemu')
assert c['work_root']=='/mrt' and c['cgroup_root']=='/sys/fs/cgroup/mydocker-rootful-test-m5'
assert f['go_sha256']=='5901c52b7a78002aeff14a21f93e0f064f74ce1360fce51c6ee68cd471216a17'
assert f['modules_sha256']=='f52a0fe8854f82cd013aa2ac43e5e5cfdc887d2c37eb17f110143d7ffbd2f8cd'
for name,key in [('candidate.bundle','bundle_sha256'),('go.tar.gz','go_sha256'),('modules.tar.gz','modules_sha256')]:
    with open(stage/name,'rb') as x: assert hashlib.file_digest(x,'sha256').hexdigest()==f[key]
assert not os.path.lexists('/mrt') and not os.path.lexists(c['cgroup_root'])
if phase=='prepare': assert not os.path.lexists('/opt/m5-acceptance')
else:
    assert c['native_enabled'] is True
    assert not os.path.lexists('/opt/m5-acceptance/evidence/native-invocation.json')
    assert (p('/opt/m5-acceptance/evidence')/'prepare-complete.json').is_file()
    assert c['test']!='PENDING_FREEZE_TEST_NAME'
    assert re.fullmatch(r'TestRootfulM5[A-Za-z0-9]+',c['test'])
print('1' if 'resource_profile' in c else '0')
CHECK
)
get() { python3 -I - "$stage/$1.json" "$2" <<'PY'
import json,sys
print(json.load(open(sys.argv[1]))[sys.argv[2]])
PY
}
commit=$(get freeze commit)
vm_uuid=$(get config uuid)
boot_id=$(get config boot_id)
run_id=$(get config run_id)
environment_id=$(get config environment_id)
role=$(get config role)
package=$(get config package)
test_name=$(get config test)
root=/opt/m5-acceptance
work=/mrt
cgroup=/sys/fs/cgroup/mydocker-rootful-test-m5
export PATH="$root/toolchain/go/bin:$PATH" GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off
export GOMODCACHE="$root/modules" GOCACHE="$root/cache" CGO_ENABLED=0
if [[ $resource_selected == 1 ]]; then
  export GOMAXPROCS=1 GOFLAGS=-p=1
fi
umask 0022
if [[ $phase == prepare ]]; then
  install -d -m 0700 "$root" "$root/toolchain" "$root/modules" "$root/cache" "$root/bin" "$root/evidence"
  cp "$stage/config.json" "$stage/freeze.json" "$root/evidence/"
  if [[ $resource_selected == 1 ]]; then
    printf '{"GOMAXPROCS":"1","GOFLAGS":"-p=1","resource_profile":"low-impact-v1"}\n' >"$root/evidence/guest-resource-environment.json"
  fi
  tar -xzf "$stage/go.tar.gz" --no-same-owner -C "$root/toolchain"
  tar -xzf "$stage/modules.tar.gz" --no-same-owner -C "$root/modules"
  git init "$root/source" >"$root/evidence/git-init.stdout" 2>"$root/evidence/git-init.stderr"
  git -C "$root/source" fetch "$stage/candidate.bundle" HEAD >"$root/evidence/git-fetch.stdout" 2>"$root/evidence/git-fetch.stderr"
  git -C "$root/source" checkout --detach "$commit" >"$root/evidence/git-checkout.stdout" 2>"$root/evidence/git-checkout.stderr"
  [[ $(git -C "$root/source" rev-parse HEAD) == "$commit" && -z $(git -C "$root/source" status --porcelain) ]]
  cd "$root/source"
  go version >"$root/evidence/go-version.txt"
  go mod verify >"$root/evidence/go-mod-verify.stdout" 2>"$root/evidence/go-mod-verify.stderr"
  python3 -I - "$stage/freeze.json" "$root/source" >"$root/evidence/source-before.json" <<'PY'
import hashlib,json,pathlib,sys
f=json.load(open(sys.argv[1])); root=pathlib.Path(sys.argv[2]); result={}
for name,expected in f['source_sha256'].items():
    with open(root/name,'rb') as x: actual=hashlib.file_digest(x,'sha256').hexdigest()
    assert actual==expected,name
    result[name]=actual
print(json.dumps(result,indent=2))
PY
  for binary in mydocker mydockerd mydocker-shim; do
    go build -trimpath -buildvcs=true -o "$root/bin/$binary" "./cmd/$binary" >"$root/evidence/build-$binary.stdout" 2>"$root/evidence/build-$binary.stderr"
    go version -m "$root/bin/$binary" >"$root/evidence/build-$binary.info"
  done
  chmod 0755 "$root/bin/"*
  sha256sum "$root/bin/"* >"$root/evidence/binaries.sha256"
  go test -tags=mydocker_rootful -run '^$' ./... >"$root/evidence/tagged-compile.stdout" 2>"$root/evidence/tagged-compile.stderr"
  printf '{"commit":"%s","uuid":"%s","boot_id":"%s","passed":true}\n' "$commit" "$vm_uuid" "$boot_id" >"$root/evidence/prepare-complete.json"
  exit 0
fi
# Native execution is one-shot. The exact command and failed attempt remain on disk.
cd "$root/source"
[[ $(git rev-parse HEAD) == "$commit" && -z $(git status --porcelain) ]]
sha256sum -c "$root/evidence/binaries.sha256"
[[ $(stat -f -c %T /sys/fs/cgroup) == cgroup2fs ]]
for controller in cpu memory pids; do
  grep -qw "$controller" /sys/fs/cgroup/cgroup.controllers
  grep -qw "$controller" /sys/fs/cgroup/cgroup.subtree_control
done
[[ $(awk '$1=="Seccomp:"{print $2}' /proc/self/status) == 0 ]]
[[ $(file /usr/bin/busybox) == *'statically linked'* ]]
python3 -I "$stage/guest-preflight.py" "$vm_uuid" --prepared-root >"$root/evidence/native-readonly-preflight.json"
python3 -I - "$stage/config.json" "$commit" <<'PY'
import json,pathlib,sys
c=json.load(open(sys.argv[1])); c['candidate_commit']=sys.argv[2]
with open('/opt/m5-acceptance/evidence/native-invocation.json','x') as f: json.dump(c,f,indent=2)
PY
install -d -m 0700 "$work"
printf 'mydocker disposable rootful test root\n' >"$work/.mydocker-rootful-test-root"
chmod 0600 "$work/.mydocker-rootful-test-root"
install -d -m 0755 "$work/bin" "$work/rootfs" "$work/rootfs/bin" "$work/rootfs/etc" "$work/rootfs/tmp"
chmod 1777 "$work/rootfs/tmp"
for applet in sh sleep; do install -o root -g root -m 0755 /usr/bin/busybox "$work/rootfs/bin/$applet"; done
install -m 0644 /dev/null "$work/rootfs/etc/resolv.conf"
install -m 0755 "$root/bin/mydocker-shim" "$work/bin/mydocker-shim"
mkdir "$cgroup"
for controller in cpu memory pids; do grep -qw "$controller" "$cgroup/cgroup.controllers"; done
if [[ $role == workspace ]]; then
  install -d -m 0700 "$work/source" "$work/pins"
  mount --bind "$work/pins" "$work/pins"
  mount --make-private "$work/pins"
fi
python3 -I - "$role" >"$root/evidence/operator-mounts-before.json" <<'PYMOUNT'
import json,os,pathlib,stat,sys
result={}
if sys.argv[1]=='workspace':
    path='/mrt/pins'; rows=[r for r in pathlib.Path('/proc/self/mountinfo').read_text().splitlines() if r.split()[4]==path]
    assert len(rows)==1 and rows[0].split()[6]=='-' and rows[0].split()[7]=='ext4' and 'rw' in rows[0].split()[5].split(',')
    st=os.lstat(path); assert stat.S_ISDIR(st.st_mode) and st.st_uid==st.st_gid==0 and stat.S_IMODE(st.st_mode)==0o700
    result[path]={'mountinfo_line':rows[0],'device':st.st_dev,'inode':st.st_ino,'mode':st.st_mode,'uid':st.st_uid,'gid':st.st_gid}
print(json.dumps(result,indent=2))
PYMOUNT
export MYDOCKER_ROOTFUL_TEST=1 MYDOCKER_ALLOW_PRIVILEGED_TEST=1
export MYDOCKER_DISPOSABLE_ENVIRONMENT=I_UNDERSTAND_MYDOCKER_MUTATES_THIS_DISPOSABLE_VM
export MYDOCKER_ROOTFUL_WORK_ROOT="$work" MYDOCKER_ROOTFUL_CGROUP_ROOT="$cgroup"
export MYDOCKER_ROOTFUL_ROOTFS="$work/rootfs" MYDOCKER_ROOTFUL_SHIM="$work/bin/mydocker-shim"
export MYDOCKER_ROOTFUL_WORKSPACE_ROOT="$work/source" MYDOCKER_ROOTFUL_WORKSPACE_PIN_ROOT="$work/pins"
export MYDOCKER_WORKSPACE_ROOTFUL_RUN_ROOT="$work/m5w-run-$run_id"
export MYDOCKER_WORKSPACE_VM_UUID="$vm_uuid" MYDOCKER_WORKSPACE_CANDIDATE_COMMIT="$commit"
export MYDOCKER_WORKSPACE_RUN_ID="$run_id" MYDOCKER_WORKSPACE_ENVIRONMENT_ID="$environment_id"
export MYDOCKER_OUTPUT_QUOTA_VM_UUID="$vm_uuid" MYDOCKER_OUTPUT_QUOTA_CANDIDATE_COMMIT="$commit"
export MYDOCKER_OUTPUT_QUOTA_RUN_ID="$run_id" MYDOCKER_OUTPUT_QUOTA_ENVIRONMENT_ID="$environment_id"
export MYDOCKER_ROOTFUL_M5_WALL_TIME=1
export MYDOCKER_WALL_TIME_VM_UUID="$vm_uuid" MYDOCKER_WALL_TIME_CANDIDATE_COMMIT="$commit"
export MYDOCKER_WALL_TIME_RUN_ID="$run_id" MYDOCKER_WALL_TIME_ENVIRONMENT_ID="$environment_id"
export MYDOCKER_ROOTFUL_M5_RECONNECT=1
export MYDOCKER_ROOTFUL_M5_RECONNECT_VM_UUID="$vm_uuid" MYDOCKER_ROOTFUL_M5_RECONNECT_COMMIT="$commit"
export MYDOCKER_ROOTFUL_M5_RECONNECT_RUN_ID="$run_id" MYDOCKER_ROOTFUL_M5_RECONNECT_ENVIRONMENT_ID="$environment_id"
export MYDOCKER_ROOTFUL_M5_OSCRASH=1
export MYDOCKER_ROOTFUL_M5_OSCRASH_VM_UUID="$vm_uuid" MYDOCKER_ROOTFUL_M5_OSCRASH_COMMIT="$commit"
export MYDOCKER_ROOTFUL_M5_OSCRASH_RUN_ID="$run_id" MYDOCKER_ROOTFUL_M5_OSCRASH_ENVIRONMENT_ID="$environment_id"
export MYDOCKER_ROOTFUL_M5_OSCRASH_DAEMON="$root/bin/mydockerd"
if [[ $role == crossboot ]]; then
  export MYDOCKER_ROOTFUL_M5_CROSSBOOT=1 MYDOCKER_CROSSBOOT_PHASE=before
  export MYDOCKER_CROSSBOOT_VM_UUID="$vm_uuid" MYDOCKER_CROSSBOOT_RUN_ID="$run_id" MYDOCKER_CROSSBOOT_COMMIT="$commit"
fi
if [[ $role == runningboot ]]; then
  export MYDOCKER_ROOTFUL_M5_RUNNINGBOOT=1 MYDOCKER_RUNNINGBOOT_PHASE=before
  export MYDOCKER_RUNNINGBOOT_VM_UUID="$vm_uuid" MYDOCKER_RUNNINGBOOT_RUN_ID="$run_id" MYDOCKER_RUNNINGBOOT_COMMIT="$commit"
fi
if [[ $role == supervisorloss ]]; then
  export MYDOCKER_ROOTFUL_M5_SUPERVISOR_LOSS=1 MYDOCKER_SUPERVISOR_LOSS_COMMIT="$commit"
  export MYDOCKER_SUPERVISOR_LOSS_VM_UUID="$vm_uuid" MYDOCKER_SUPERVISOR_LOSS_RUN_ID="$run_id"
fi
phase_timeout=22m
test_timeout=20m
if [[ $role == stress100 ]]; then
  export MYDOCKER_ROOTFUL_M5_STRESS_100=1
  unset MYDOCKER_ROOTFUL_M5_STRESS
  phase_timeout=67m
  test_timeout=65m
else
  unset MYDOCKER_ROOTFUL_M5_STRESS_100
  export MYDOCKER_ROOTFUL_M5_STRESS=1
fi
export MYDOCKER_ROOTFUL_M5_STRESS_VM_UUID="$vm_uuid" MYDOCKER_ROOTFUL_M5_STRESS_COMMIT="$commit"
export MYDOCKER_ROOTFUL_M5_STRESS_RUN_ID="$run_id"
printf '%s\n' "$package" "$test_name" >"$root/evidence/test-selection.txt"
# Each role executes exactly one rootful top-level suite; every skip is a rejection.
set +e
timeout --signal=TERM --kill-after=45s "$phase_timeout" go test -json -v -count=1 -timeout="$test_timeout" -tags=mydocker_rootful "$package" -run "^${test_name}$" >"$root/evidence/test.jsonl" 2>"$root/evidence/test.stderr"
result=$?
set -e
printf '%s\n' "$result" >"$root/evidence/test.status"
set +e
python3 -I "$stage/guest-postflight.py" "$stage/config.json" >"$root/evidence/postflight.json"
post=$?
set -e
printf '%s\n' "$post" >"$root/evidence/postflight.status"
python3 -I - "$stage/freeze.json" "$root/source" >"$root/evidence/source-after.json" <<'PY'
import hashlib,json,pathlib,sys
f=json.load(open(sys.argv[1])); root=pathlib.Path(sys.argv[2]); result={}
for name,expected in f['source_sha256'].items():
    with open(root/name,'rb') as x: actual=hashlib.file_digest(x,'sha256').hexdigest()
    assert actual==expected,name
    result[name]=actual
print(json.dumps(result,indent=2))
PY
if [[ $result != 0 ]]; then exit "$result"; fi
exit "$post"

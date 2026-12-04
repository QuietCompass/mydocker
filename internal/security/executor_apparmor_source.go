package security

import "strings"

// executorAppArmorSource substitutes only validated fixed-format labels into a
// closed template. It has no ambient includes, path interpolation or fallback profile.
func executorAppArmorSource(executor, command, label string) string {
	return strings.NewReplacer("@EXECUTOR@", executor, "@COMMAND@", command, "@COMPOUND@", label).Replace(executorAppArmorTemplate)
}

// executorAppArmorTemplate requires root-controlled nonreplaceable private
// ancestors, a protected filesystem Unix control socket, closed sensitive FDs and
// a trusted child exec boundary. It is a fixed compatibility subset, not a policy
// for arbitrary rootfs paths or an independently complete hostile-code sandbox.
const executorAppArmorTemplate = `# mydocker executor-apparmor-v1; compile with the separately pinned feature ABI.
# No filesystem includes, attachment patterns, complain mode or unconfined exec fallback.
profile "@EXECUTOR@" flags=(mediate_deleted) {
  / r,
  /{bin,sbin,usr,opt,lib,lib32,lib64}/** mrix,
  /etc/** r,
  /{workspace,tmp,home,var/tmp}/ rw,
  /{workspace,tmp,home,var/tmp}/** rwklmrix,
  /proc/{cpuinfo,meminfo,stat,uptime,version,loadavg} r,
  /sys/devices/system/** r,
  /sys/kernel/mm/** r,
  /sys/fs/cgroup/** r,
  /dev/{null,zero,full,random,urandom,tty,ptmx} rw,
  /dev/pts/{ptmx,[0-9]*} rw,
  network inet stream,
  network inet dgram,
  network inet6 stream,
  network inet6 dgram,
  unix,
  /run/mydocker-executor/ r,
  /run/mydocker-executor/bin/ r,
  /run/mydocker-executor/bin/executor mrix,
  /run/mydocker-executor/config.json r,
  /run/mydocker-executor/control.sock rw,
  /run/mydocker-executor/spool/ rw,
  /run/mydocker-executor/spool/** rwk,
  /proc/[0-9]*/{stat,status,attr/current,attr/exec} rw,
  change_profile -> &@COMMAND@,
  signal (send,receive) peer="@EXECUTOR@",
  signal (send,receive) peer="@COMPOUND@",
  signal (receive) peer=unconfined,
  ptrace (readby,tracedby) peer=unconfined,
}
profile "@COMMAND@" flags=(mediate_deleted) {
  / r,
  /{bin,sbin,usr,opt,lib,lib32,lib64}/** mrix,
  /etc/** r,
  /{workspace,tmp,home,var/tmp}/ rw,
  /{workspace,tmp,home,var/tmp}/** rwklmrix,
  /proc/{cpuinfo,meminfo,stat,uptime,version,loadavg} r,
  /sys/devices/system/** r,
  /sys/kernel/mm/** r,
  /sys/fs/cgroup/** r,
  /dev/{null,zero,full,random,urandom,tty,ptmx} rw,
  /dev/pts/{ptmx,[0-9]*} rw,
  network inet stream,
  network inet dgram,
  network inet6 stream,
  network inet6 dgram,
  unix (create,bind,listen,shutdown,getattr,setattr,getopt,setopt),
  # Anonymous/abstract Unix communication is unsupported; creation is not communication.
  # The supported Ubuntu hook matches individual peer profiles, not the complete stack.
  deny /run/mydocker-executor{,/**} rwklmx,
  deny /proc/[0-9]*/** rwklmx,
  deny /proc/sys/** w,
  deny /sys/** w,
  deny ptrace (read,trace),
  deny signal (send) peer="@EXECUTOR@",
  signal (send,receive) peer="@COMPOUND@",
  signal (receive) set=(hup,int,kill,term) peer="@EXECUTOR@",
  signal (receive) peer=unconfined,
  ptrace (readby,tracedby) peer=unconfined,
}
`

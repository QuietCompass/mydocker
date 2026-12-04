package isolation

// CommandAnchorIdentity records the original direct child and its session leader
// identity in the caller's PID namespace. It is diagnostic evidence only: there
// is deliberately no restore/reopen constructor accepting this serializable value.
type CommandAnchorIdentity struct {
	SchemaVersion uint32 `json:"schema_version"`
	BootID        string `json:"boot_id"`
	PIDNamespace  uint64 `json:"pid_namespace_inode"`
	ParentPID     int    `json:"parent_pid"`
	ParentStart   uint64 `json:"parent_start_ticks"`
	PID           int    `json:"pid"`
	Start         uint64 `json:"start_ticks"`
	PGID          int    `json:"pgid"`
	SID           int    `json:"sid"`
	ExecutableDev uint64 `json:"executable_dev"`
	ExecutableIno uint64 `json:"executable_ino"`
}

// CommandAnchorExit is a waitid terminal observation; neither WNOWAIT nor a
// successful reap proves command descendants or external references are gone.
type CommandAnchorExit struct {
	PID    int    `json:"pid"`
	UID    uint32 `json:"uid"`
	Code   int32  `json:"code"`
	Status int32  `json:"status"`
}

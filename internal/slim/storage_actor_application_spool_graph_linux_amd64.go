//go:build linux && amd64

package slim

import (
	"errors"
	"os"
	"slices"

	"golang.org/x/sys/unix"
	"mydocker/internal/domain"
)

// storageActorSpoolNode retains one actual original and its fixed parent index.
// A captured graph never grants permission to end a process or release a mount.
type storageActorSpoolNode struct {
	parent   int
	name     string
	file     *os.File
	identity quotaPinIdentity
	stat     unix.Stat_t
	children []string
}

// storageActorSpoolGraph is a bounded in-memory FD inventory. It is not
// serializable or restorable; partial capture/deletion retains its uncertainty.
type storageActorSpoolGraph struct {
	ops     storageActorSpoolOps
	policy  domain.ExecutorApplicationSpoolPolicy
	nodes   []storageActorSpoolNode
	bytes   int64
	unknown error
}

// captureStorageActorSpoolGraph reads only the reference application's actual
// leaf/application/command/output.jsonl shape. Callers must first establish the
// original runtime's closure; this inventory alone cannot prove absent writers.
// The returned partial graph owns its acquired FDs even when capture fails.
func captureStorageActorSpoolGraph(leaf *os.File, identity quotaPinIdentity, policy domain.ExecutorApplicationSpoolPolicy, ops storageActorSpoolOps) (graph *storageActorSpoolGraph, resultErr error) {
	if leaf == nil || policy.Validate() != nil || identity.Mode != unix.S_IFDIR|0700 || identity.UID == 0 || identity.GID == 0 || identity.Magic != unix.EXT4_SUPER_MAGIC || ops.duplicate == nil || ops.identity == nil || ops.stat == nil || ops.child == nil || ops.names == nil || ops.close == nil || ops.unlink == nil || ops.sync == nil {
		return nil, errors.New("application spool graph lacks original source and bounded policy")
	}
	graph = &storageActorSpoolGraph{ops: ops, policy: policy}
	defer func() { graph.unknown = errors.Join(graph.unknown, resultErr) }()
	file, err := ops.duplicate(leaf)
	if err != nil {
		return graph, err
	}
	graph.nodes = append(graph.nodes, storageActorSpoolNode{parent: -1, file: file, identity: identity})
	actual, err := ops.identity(file)
	if err != nil || actual != identity {
		return graph, errors.Join(errors.New("application graph root differs"), err)
	}
	graph.nodes[0].stat, err = ops.stat(file)
	if err != nil {
		return graph, err
	}
	if err := graph.readChildren(0, 1); err != nil {
		return graph, err
	}
	if len(graph.nodes[0].children) == 0 {
		return graph, graph.verify()
	}
	if graph.nodes[0].children[0] != "application" {
		return graph, errors.New("application source contains an unapproved root entry")
	}
	application, err := graph.openNode(0, "application", true)
	if err != nil {
		return graph, err
	}
	if err := graph.readChildren(application, policy.MaxCommands); err != nil {
		return graph, err
	}
	commands := append([]string(nil), graph.nodes[application].children...)
	for _, name := range commands {
		if !storageActorSpoolCommandName(name) {
			return graph, errors.New("application spool command name violates fixed protocol")
		}
		command, err := graph.openNode(application, name, true)
		if err != nil {
			return graph, err
		}
		if err := graph.readChildren(command, 1); err != nil {
			return graph, err
		}
		children := graph.nodes[command].children
		if len(children) == 0 {
			continue
		}
		if children[0] != "output.jsonl" {
			return graph, errors.New("application command contains an unapproved file")
		}
		output, err := graph.openNode(command, "output.jsonl", false)
		if err != nil {
			return graph, err
		}
		size := graph.nodes[output].stat.Size
		if size < 0 || size > policy.EncodedBytes-graph.bytes {
			return graph, errors.New("application encoded files exceed independent approved budget")
		}
		graph.bytes += size
	}
	return graph, graph.verify()
}

// storageActorSpoolCommandName mirrors the fixed external application's path
// vocabulary without importing its integration fixture into production code.
func storageActorSpoolCommandName(name string) bool {
	if len(name) == 0 || len(name) > 64 {
		return false
	}
	for _, c := range name {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// openNode retains each acquired descriptor before reading it. Full mount,
// generation, ownership, type and regular-file link count must match the leaf.
func (graph *storageActorSpoolGraph) openNode(parent int, name string, directory bool) (int, error) {
	if parent < 0 || parent >= len(graph.nodes) || len(graph.nodes) >= 2+2*graph.policy.MaxCommands {
		return 0, errors.New("application graph node capacity exceeded")
	}
	file, err := graph.ops.child(graph.nodes[parent].file, name, directory)
	if err != nil {
		return 0, err
	}
	index := len(graph.nodes)
	graph.nodes = append(graph.nodes, storageActorSpoolNode{parent: parent, name: name, file: file})
	entry := &graph.nodes[index]
	entry.identity, err = graph.ops.identity(file)
	if err != nil {
		return index, err
	}
	entry.stat, err = graph.ops.stat(file)
	if err != nil {
		return index, err
	}
	root := graph.nodes[0].identity
	mode := uint32(unix.S_IFREG | 0600)
	if directory {
		mode = unix.S_IFDIR | 0700
	}
	if !storageActorSpoolSameFilesystem(entry.identity, root) || entry.identity.Mode != mode || entry.identity.UID != root.UID || entry.identity.GID != root.GID || entry.identity.Inode == root.Inode || entry.stat.Mode != mode || entry.stat.Uid != root.UID || entry.stat.Gid != root.GID || entry.stat.Ino != entry.identity.Inode || uint64(entry.stat.Dev) != root.Device || (!directory && entry.stat.Nlink != 1) {
		return index, errors.New("application graph object escapes original private source")
	}
	for i := 0; i < index; i++ {
		if graph.nodes[i].identity.Inode == entry.identity.Inode {
			return index, errors.New("application graph reuses an original inode")
		}
	}
	return index, nil
}

// readChildren stores a bounded name set and detects directory mutation during
// capture; a disappeared or renamed entry is uncertainty, never implicit cleanup.
func (graph *storageActorSpoolGraph) readChildren(index, maximum int) error {
	entry := &graph.nodes[index]
	names, err := graph.ops.names(entry.file, maximum)
	if err != nil {
		return err
	}
	stat, err := graph.ops.stat(entry.file)
	if err != nil || !sameStorageActorSpoolStat(entry.stat, stat) {
		return errors.Join(errors.New("application directory changed during capture"), err)
	}
	entry.children = append([]string{}, names...)
	return nil
}

// sameStorageActorSpoolStat excludes access time but retains link, byte, write
// and metadata-change facts so reading an original cannot hide concurrent edits.
func sameStorageActorSpoolStat(a, b unix.Stat_t) bool {
	return a.Dev == b.Dev && a.Ino == b.Ino && a.Mode == b.Mode && a.Uid == b.Uid && a.Gid == b.Gid && a.Nlink == b.Nlink && a.Size == b.Size && a.Mtim == b.Mtim && a.Ctim == b.Ctim
}

// verify joins every held and named original plus the complete bounded shape
// before any deletion. It never updates the original identities to match drift.
func (graph *storageActorSpoolGraph) verify() (resultErr error) {
	if graph == nil || graph.unknown != nil || len(graph.nodes) == 0 {
		return errors.New("application graph is incomplete or unknown")
	}
	defer func() { graph.unknown = errors.Join(graph.unknown, resultErr) }()
	for index := range graph.nodes {
		entry := &graph.nodes[index]
		if entry.file == nil {
			return errors.New("application graph original FD missing")
		}
		identity, err := graph.ops.identity(entry.file)
		if err != nil || identity != entry.identity {
			return errors.Join(errors.New("application graph original identity changed"), err)
		}
		st, err := graph.ops.stat(entry.file)
		if err != nil || !sameStorageActorSpoolStat(st, entry.stat) {
			return errors.Join(errors.New("application graph original bytes or metadata changed"), err)
		}
		if entry.identity.Mode&unix.S_IFMT == unix.S_IFDIR {
			names, err := graph.ops.names(entry.file, len(entry.children))
			if err != nil || !slices.Equal(names, entry.children) {
				return errors.Join(errors.New("application graph complete names changed"), err)
			}
		}
		if index == 0 {
			continue
		}
		named, err := graph.ops.child(graph.nodes[entry.parent].file, entry.name, entry.identity.Mode&unix.S_IFMT == unix.S_IFDIR)
		if err != nil {
			return err
		}
		id, readErr := graph.ops.identity(named)
		stats, statErr := graph.ops.stat(named)
		closeErr := graph.ops.close(named)
		if readErr != nil || statErr != nil || closeErr != nil || id != entry.identity || !sameStorageActorSpoolStat(stats, entry.stat) {
			return errors.Join(errors.New("application graph named original changed"), readErr, statErr, closeErr)
		}
	}
	return nil
}

// removeContents performs only descriptor-relative inverse filesystem effects
// after the actual same runtime owner's closure gate has authorized its caller.
// It cannot remove the source leaf or prove runtime closure by itself. A partial
// failure is sticky and cannot retry against replacement names or reused FDs.
func (graph *storageActorSpoolGraph) removeContents() (resultErr error) {
	if err := graph.verify(); err != nil {
		return err
	}
	defer func() { graph.unknown = errors.Join(graph.unknown, resultErr) }()
	for index := len(graph.nodes) - 1; index > 0; index-- {
		entry := &graph.nodes[index]
		parent := graph.nodes[entry.parent].file
		directory := entry.identity.Mode&unix.S_IFMT == unix.S_IFDIR
		actual, err := graph.ops.identity(entry.file)
		if err != nil || actual != entry.identity {
			return errors.Join(errors.New("application original changed before removal"), err)
		}
		named, err := graph.ops.child(parent, entry.name, directory)
		if err != nil {
			return err
		}
		id, readErr := graph.ops.identity(named)
		closeErr := graph.ops.close(named)
		if readErr != nil || closeErr != nil || id != entry.identity {
			return errors.Join(errors.New("application named original changed before removal"), readErr, closeErr)
		}
		if directory {
			if _, err := graph.ops.names(entry.file, 0); err != nil {
				return err
			}
		}
		if err := graph.ops.unlink(parent, entry.name, directory); err != nil {
			return err
		}
		file := entry.file
		entry.file = nil
		if err := errors.Join(graph.ops.close(file), graph.ops.sync(parent)); err != nil {
			return err
		}
	}
	if _, err := graph.ops.names(graph.nodes[0].file, 0); err != nil {
		return err
	}
	return nil
}

// close consumes only graph-held descriptors, including a partial failed scan.
// It never removes files; a late Close remains unknown even after other FDs close.
func (graph *storageActorSpoolGraph) close() error {
	if graph == nil {
		return nil
	}
	for i := len(graph.nodes) - 1; i >= 0; i-- {
		file := graph.nodes[i].file
		graph.nodes[i].file = nil
		if file != nil {
			graph.unknown = errors.Join(graph.unknown, graph.ops.close(file))
		}
	}
	return graph.unknown
}

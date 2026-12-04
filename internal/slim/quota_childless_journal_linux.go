//go:build linux && amd64

package slim

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"

	"golang.org/x/sys/unix"
	"mydocker/internal/ownership"
	"mydocker/internal/strictjson"
)

const quotaChildlessDirectory = "childless-owner"

// quotaChildlessRecord is an independent version-one journal. Files and their
// original inode identities remain diagnostic after failure; no reopen grants
// process ownership or permission to repeat any mount, unlink or quota effect.
type quotaChildlessRecord struct {
	Version  uint32               `json:"schema_version"`
	Phase    string               `json:"phase"`
	Intent   quotaNamespaceIntent `json:"intent"`
	Root     quotaPinIdentity     `json:"journal_root"`
	File     quotaPinIdentity     `json:"record_file"`
	Previous string               `json:"previous"`
	Payload  json.RawMessage      `json:"payload"`
	Checksum string               `json:"checksum"`
}

// quotaChildlessJournal holds the original directory until teardown and allocator
// retirement finish. The controller mutex serializes all accesses to this object.
type quotaChildlessJournal struct {
	pin       *quotaNamespacePin
	root      *os.File
	identity  quotaPinIdentity
	records   []quotaChildlessRecord
	uncertain error
}

// createQuotaChildlessJournal refuses existing names before its first birth. It
// never opens a previous owner record as an effectful controller.
func createQuotaChildlessJournal(ctx context.Context, pin *quotaNamespacePin) (_ *quotaChildlessJournal, resultErr error) {
	if pin == nil || pin.reopened || pin.frozen || pin.tainted || pin.childless != nil || pin.fixed != nil || len(pin.records) != 2 {
		return nil, errors.New("childless owner requires fresh unused pin")
	}
	if _, err := pin.checkRoot(ctx); err != nil {
		return nil, err
	}
	if err := unix.Mkdirat(int(pin.root.Fd()), quotaChildlessDirectory, 0700); err != nil {
		return nil, err
	}
	root, err := pin.openLeaf(quotaChildlessDirectory)
	if err != nil {
		return nil, err
	}
	defer func() {
		if resultErr != nil {
			resultErr = errors.Join(resultErr, pin.ops.close(root))
		}
	}()
	id, err := pin.ops.identity(root)
	if err != nil {
		return nil, err
	}
	if id.Mode != unix.S_IFDIR|0700 || id.UID != 0 || id.GID != 0 || id.Device != pin.identity.Device || id.MountID != pin.identity.MountID || id.UniqueMountID != pin.identity.UniqueMountID {
		return nil, errors.New("childless journal is not original private pin filesystem")
	}
	if err := pin.ops.sync(pin.root); err != nil {
		return nil, err
	}
	return &quotaChildlessJournal{pin: pin, root: root, identity: id}, nil
}

// quotaChildlessChecksum binds canonical payload and original inode identity.
func quotaChildlessChecksum(record quotaChildlessRecord) (string, error) {
	record.Checksum = ""
	return ownership.EvidenceDigest(record)
}

// quotaChildlessRecordName fixes the small, bounded phase sequence vocabulary.
func quotaChildlessRecordName(index int) string { return fmt.Sprintf("record-%02d.json", index) }

// read reopens only a bounded regular original and checks metadata before reads.
func (j *quotaChildlessJournal) read(index int) (out quotaChildlessRecord, resultErr error) {
	fd, err := unix.Openat(int(j.root.Fd()), quotaChildlessRecordName(index), unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return out, err
	}
	file := os.NewFile(uintptr(fd), "childless-owner-record")
	defer func() {
		resultErr = errors.Join(resultErr, j.pin.ops.close(file))
		if resultErr != nil {
			out = quotaChildlessRecord{}
			j.uncertain = resultErr
		}
	}()
	id, err := j.pin.ops.identity(file)
	if err != nil {
		return out, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return out, err
	}
	if id.Device != j.identity.Device || id.MountID != j.identity.MountID || id.UniqueMountID != j.identity.UniqueMountID || id.Magic != unix.EXT4_SUPER_MAGIC || id.Mode != unix.S_IFREG|0600 || id.UID != 0 || id.GID != 0 || st.Mode != unix.S_IFREG|0600 || st.Nlink != 1 || st.Size <= 0 || st.Size > 256<<10 {
		return out, errors.New("unsafe childless journal record")
	}
	raw, err := io.ReadAll(io.LimitReader(file, (256<<10)+1))
	if err != nil || int64(len(raw)) != st.Size {
		return out, errors.Join(errors.New("childless record read incomplete"), err)
	}
	if err := strictjson.Decode(raw, &out); err != nil {
		return out, err
	}
	canonical, err := json.Marshal(out)
	if err != nil || !bytes.Equal(raw, canonical) {
		return out, errors.Join(errors.New("noncanonical childless record"), err)
	}
	checksum, err := quotaChildlessChecksum(out)
	if err != nil || checksum != out.Checksum || out.File != id || out.Root != j.identity || out.Intent != j.pin.intent || out.Version != 1 {
		return out, errors.Join(errors.New("childless journal original changed"), err)
	}
	return out, nil
}

// verify checks original root/name/complete file set and every retained byte.
// It remains usable after unpin because the plain ext4 controller root is retained.
func (j *quotaChildlessJournal) verify(ctx context.Context) (resultErr error) {
	if j == nil {
		return errors.New("missing childless journal")
	}
	defer func() {
		if resultErr != nil {
			j.uncertain = resultErr
		}
	}()
	if j == nil || j.root == nil || j.uncertain != nil || ctx == nil || ctx.Err() != nil {
		return errors.New("childless journal closed or uncertain")
	}
	if _, err := j.pin.checkRoot(ctx); err != nil {
		return err
	}
	held, err := j.pin.ops.identity(j.root)
	if err != nil || held != j.identity {
		return errors.Join(errors.New("childless journal original root changed"), err)
	}
	named, err := j.pin.openLeaf(quotaChildlessDirectory)
	if err != nil {
		return err
	}
	actual, err := j.pin.ops.identity(named)
	err = errors.Join(err, j.pin.ops.close(named))
	if err != nil || actual != held {
		return errors.Join(errors.New("childless journal named root changed"), err)
	}
	fd, err := unix.Openat(int(j.root.Fd()), ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	inventory := os.NewFile(uintptr(fd), "childless-owner-inventory")
	names, readErr := inventory.Readdirnames(11)
	closeErr := j.pin.ops.close(inventory)
	if readErr != nil && !errors.Is(readErr, io.EOF) || closeErr != nil || len(names) != len(j.records) || len(names) > 10 {
		return errors.Join(errors.New("childless journal inventory differs"), readErr, closeErr)
	}
	sort.Strings(names)
	for i, name := range names {
		if name != quotaChildlessRecordName(i) {
			return errors.New("unknown childless journal file")
		}
		record, err := j.read(i)
		if err != nil {
			return err
		}
		want, _ := json.Marshal(j.records[i])
		got, _ := json.Marshal(record)
		if !bytes.Equal(want, got) {
			return errors.New("childless record replaced")
		}
	}
	return j.pin.verifyRecords(ctx)
}

// append writes one immutable phase before the next effect. Every write, link,
// sync and temporary Close is checked; a lost response permanently fences owner.
func (j *quotaChildlessJournal) append(ctx context.Context, phase string, payload any) (resultErr error) {
	defer func() {
		if resultErr != nil {
			j.uncertain = resultErr
		}
	}()
	if err := j.verify(ctx); err != nil {
		return err
	}
	phases := []string{"birth", "child-closed", "overlay-created", "cleanup-prepared", "overlay-unmounted", "unpin-prepared", "namespace-released", "quota-retired"}
	if len(j.records) >= len(phases) || phases[len(j.records)] != phase {
		return errors.New("childless phase out of order")
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	file, err := j.pin.ops.temporary(j.root)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, j.pin.ops.close(file)) }()
	id, err := j.pin.ops.identity(file)
	if err != nil {
		return err
	}
	if id.Device != j.identity.Device || id.MountID != j.identity.MountID || id.UniqueMountID != j.identity.UniqueMountID || id.Mode != unix.S_IFREG|0600 || id.UID != 0 || id.GID != 0 {
		return errors.New("invalid childless temporary record")
	}
	record := quotaChildlessRecord{Version: 1, Phase: phase, Intent: j.pin.intent, Root: j.identity, File: id, Payload: raw}
	if len(j.records) > 0 {
		record.Previous = j.records[len(j.records)-1].Checksum
	}
	record.Checksum, err = quotaChildlessChecksum(record)
	if err != nil {
		return err
	}
	wire, err := json.Marshal(record)
	if err != nil || len(wire) > 256<<10 {
		return errors.Join(errors.New("childless record oversized"), err)
	}
	if n, err := file.Write(wire); err != nil || n != len(wire) {
		return errors.Join(io.ErrShortWrite, err)
	}
	if err := j.pin.ops.sync(file); err != nil {
		return err
	}
	if err := j.verify(ctx); err != nil {
		return err
	}
	if err := j.pin.ops.link(file, j.root, quotaChildlessRecordName(len(j.records))); err != nil {
		return err
	}
	if err := j.pin.ops.sync(j.root); err != nil {
		return err
	}
	read, err := j.read(len(j.records))
	if err != nil {
		return err
	}
	if read.Checksum != record.Checksum {
		return errors.New("childless publication response differs")
	}
	j.records = append(j.records, record)
	return j.verify(ctx)
}

// close consumes ownership once and remembers unknown Close without retrying it.
func (j *quotaChildlessJournal) close() error {
	if j.root == nil {
		return j.uncertain
	}
	file := j.root
	j.root = nil
	err := j.pin.ops.close(file)
	j.uncertain = errors.Join(j.uncertain, err)
	return j.uncertain
}

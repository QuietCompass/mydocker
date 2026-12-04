//go:build mydocker_rootful && linux && amd64

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"mydocker/internal/security"
	"mydocker/internal/shim"
	"mydocker/internal/slim"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"time"
)

// init exposes only explicit tagged quota-executor preparation and native modes.
// It never alters the ordinary fixture or public runtime command dispatch.
func init() {
	if len(os.Args) < 2 || (os.Args[1] != "quota-executor-prepare" && os.Args[1] != "quota-executor-native") {
		return
	}
	runtime.LockOSThread()
	if err := quotaExecutorEntry(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(0)
}

// quotaExecutorEntry shares the pinned parser and original AppArmor preparation,
// but requires a separate exact native opt-in for the actual quota lifecycle.
func quotaExecutorEntry(args []string) error {
	if len(args) == 0 || (args[0] != "quota-executor-prepare" && args[0] != "quota-executor-native") {
		return errors.New("unknown quota executor fixture command")
	}
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	out := flags.String("out", "", "new evidence directory")
	plan := flags.String("plan", "", "frozen plan.json")
	uuid := flags.String("vm-uuid", "", "fresh Q35 VM UUID")
	parser := flags.String("parser", "", "pinned parser")
	binary := flags.String("shim", "", "tagged static original shim")
	enabled := flags.Bool("enable-native", false, "authorize only the explicit disposable VM")
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if flags.NArg() != 0 || !filepath.IsAbs(*out) || !canonicalUUID.MatchString(*uuid) {
		return errors.New("invalid quota executor fixture arguments")
	}
	resource, err := anchorFixtureResource(*uuid)
	if err != nil {
		return err
	}
	if args[0] == "quota-executor-prepare" {
		if *enabled || *plan != "" {
			return errors.New("quota executor preparation cannot authorize execution")
		}
		return prepare(*out, *uuid, resource.Config.WrapperEvidence, 65532, 65532, *parser, *binary)
	}
	if !*enabled || *plan == "" || *parser != "" || *binary != "" || os.Getenv("MYDOCKER_QUOTA_EXECUTOR_NATIVE") != "disposable-kvm-fixed-executor-quota-v1" {
		return errors.New("quota executor native requires exact opt-in and frozen plan")
	}
	return runQuotaExecutorNative(*plan, *out, *uuid, resource)
}

// runQuotaExecutorNative combines the real pinned E/C compiler, protected
// executable and bounded cgroup with the actual same-owner quota lifecycle.
// Failed or unknown resources remain available for fresh-VM failure evidence.
func runQuotaExecutorNative(planPath, out, uuid string, resource shim.WorkloadBootstrapPayload) (err error) {
	plan, err := readPlan(planPath)
	if err != nil {
		return err
	}
	if plan.VMUUID != uuid || plan.Policy.Scope != resource.Config.WrapperEvidence || plan.Policy.UID != 65532 || plan.Policy.GID != 65532 {
		return errors.New("anchor fixture scope/VM differs")
	}
	record := anchorNativeRecord{SchemaVersion: 1, Resource: resource}
	var lifecycle slim.NativeQuotaExecutorRecord
	fixed := true
	record.Preflight, err = preflightNative(uuid)
	if err != nil {
		return err
	}
	assets, err := verifyPreparedAssets(planPath, plan)
	if err != nil {
		return err
	}
	if err = os.Mkdir(out, 0700); err != nil {
		return err
	}
	defer func() {
		if err != nil {
			record.Error = err.Error()
		}
		record.Passed = err == nil && lifecycle.Passed && lifecycle.OriginalPID1Closed && record.CgroupRemoved && record.ProfilesRemoved && record.PathsRemoved && record.PrivateNamespace.Closed && record.PrivateNamespace.BaselineRestored && record.ExecLeaf.Unmounted && record.ExecLeaf.DirectoryRemoved && record.ExecLeaf.HandlesClosed
		raw, marshalErr := json.MarshalIndent(struct {
			Environment anchorNativeRecord             `json:"environment"`
			Lifecycle   slim.NativeQuotaExecutorRecord `json:"lifecycle"`
		}{record, lifecycle}, "", "  ")
		err = errors.Join(err, marshalErr)
		if marshalErr == nil {
			err = errors.Join(err, writeNew(filepath.Join(out, "quota-executor-native.json"), append(raw, '\n'), 0600))
		}
	}()
	namespace, err := enterFixturePrivateMountNamespace(record.Preflight)
	if namespace != nil {
		defer func() {
			err = errors.Join(err, namespace.Close())
			record.PrivateNamespace = namespace.Facts()
		}()
	}
	if err != nil {
		return err
	}
	raw, err := boundedFile(planPath, 1<<20)
	if err != nil {
		return err
	}
	record.PlanSHA256 = hashBytes(raw)
	existing, err := profileDirectories([]string{plan.Policy.ExecutorProfile, plan.Policy.CommandProfile})
	if err != nil || len(existing) != 0 {
		return errors.Join(errors.New("anchor profiles already exist or cannot be inspected"), err)
	}
	features, err := captureAnchorNativeFeatures(out, &record, func() ([]byte, error) { return rawFeatureTree(aaRoot + "/features") })
	if err != nil {
		return err
	}
	record.ParserDependencies, err = parserDependencies(filepath.Dir(planPath))
	if err != nil {
		return err
	}
	compiled, args, err := compileNative(filepath.Dir(planPath), out, features)
	record.ParserArgs = args
	if err != nil {
		return err
	}
	if err = recheckDependencies(record.ParserDependencies); err != nil {
		return err
	}
	after, err := featureTree(aaRoot + "/features")
	if err != nil || !bytes.Equal(features, after) {
		return errors.Join(errors.New("kernel features changed"), err)
	}
	// Unlike the socket probe, the trusted anchor requires protected ancestors.
	if err = os.Mkdir(privateRoot, 0755); err != nil {
		return err
	}
	childrenReaped := true
	leaf, err := prepareExecLeaf(assets["probe"], plan.ProbeSHA256, namespace)
	if leaf != nil {
		defer func() {
			err = errors.Join(err, leaf.Close(childrenReaped))
			record.ExecLeaf = leaf.Facts()
		}()
	}
	if err != nil {
		return err
	}
	var fixedFile *os.File
	if fixed {
		fixedFile, err = prepareFixedCommandExecutable(assets["probe"], plan.ProbeSHA256)
		if fixedFile != nil {
			defer func() { err = errors.Join(err, fixedFile.Close()) }()
		}
		if err != nil {
			return err
		}
	}
	if err = kernelWrite(aaRoot+"/.load", compiled); err != nil {
		return err
	}
	record.Loaded, err = snapshotLoaded(plan, compiled)
	if err != nil {
		return err
	}
	directories, limits, err := createAnchorFixtureCgroup(resource.Cgroup)
	record.CgroupLimits = limits
	if err != nil {
		return err
	}
	filters, err := security.ResolveExecutorFilters(security.ExecutorECV2)
	if err != nil {
		return err
	}
	namespaces, err := shim.NativeAnchorNamespaces()
	if err != nil {
		return err
	}
	input := shim.NativeAnchorInput{SchemaVersion: 1, VMUUID: uuid, Resource: resource, Profile: shim.AnchorExecutionProfile{Filters: filters, AppArmor: plan.Policy}, Original: shim.AnchorAppArmorOriginal{SourceSHA256: plan.Policy.SourceSHA256, PolicyFeatureSHA256: plan.Policy.PolicyFeatureSHA256, CompiledSHA256: hashBytes(compiled), Compiled: compiled, KernelFeatures: features}, InitialNamespaces: namespaces}
	if err = leaf.Verify(); err != nil {
		return err
	}
	input.Case = "release"
	childrenReaped = false
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	lifecycle, err = slim.RunNativeQuotaExecutorLifecycle(ctx, input)
	cancel()
	childrenReaped = lifecycle.OriginalPID1Closed
	if err != nil {
		return err
	}
	if !lifecycle.Passed || !childrenReaped {
		return errors.New("quota executor complete original lifecycle unconfirmed")
	}
	// Only the actual fixed lifecycle's PID1 wait and final quota retirement allow
	// fixture cleanup. Empty cgroups are additional removal checks, not authority.
	for index := len(directories) - 1; index >= 0; index-- {
		if err = os.Remove(directories[index]); err != nil {
			return err
		}
	}
	record.CgroupRemoved = true
	actual, err := snapshotLoaded(plan, compiled)
	if err != nil || !reflect.DeepEqual(actual, record.Loaded) {
		return errors.Join(errors.New("original loaded policy changed before removal"), err)
	}
	for _, name := range []string{plan.Policy.CommandProfile, plan.Policy.ExecutorProfile} {
		if err = kernelWrite(aaRoot+"/.remove", []byte(name)); err != nil {
			return err
		}
	}
	remaining, err := profileDirectories([]string{plan.Policy.ExecutorProfile, plan.Policy.CommandProfile})
	if err != nil || len(remaining) != 0 {
		return errors.Join(errors.New("anchor profiles remain"), err)
	}
	record.ProfilesRemoved = true
	if err = leaf.Close(childrenReaped); err != nil {
		return err
	}
	if fixed {
		if err = removeFixedCommandExecutable(fixedFile); err != nil {
			return err
		}
	}
	if err = os.Remove(privateRoot); err != nil {
		return err
	}
	_, err = observeAbsent([]string{privateRoot, directories[0]})
	record.PathsRemoved = err == nil
	return err
}

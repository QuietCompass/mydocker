package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	v1 "mydocker/api/runtime/v1"
	"mydocker/evaluation/fsbench"
)

const (
	filesystemArmByteCopy = "byte_copy_reference"
	filesystemArmNative   = "native_reference"
	filesystemArmOverlay  = "overlay"

	filesystemPageCacheCold = "operator-attested-cold-before-run"
	filesystemPageCacheWarm = "warmed-by-one-complete-identical-arm-and-spec"
	filesystemWarmupNone    = "none"
	filesystemWarmupOne     = "one-complete-identical-arm-and-spec"

	filesystemSnapshotBoundary = "image_verified_ensure_snapshot_provider_boundary"
	filesystemPollInterval     = 10 * time.Millisecond
	filesystemExitTimeout      = 5 * time.Minute
	maximumFilesystemLogPages  = 1024
)

var filesystemLimitations = []string{
	"external_reference_is_not_a_mydocker_copy_mode",
	"reference_and_overlay_control_planes_are_not_strictly_equal",
	"snapshot_timing_is_a_provider_boundary_not_a_component_attribution",
}

const filesystemColdCacheLimitation = "cold_cache_state_is_operator_attested_not_evaluator_enforced"

var filesystemRevisionPattern = regexp.MustCompile(`^[0-9a-f]{40}([0-9a-f]{24})?$`)

// filesystemPublicClient is the complete public-only boundary used by
// scenario-v4; no daemon, engine, provider, or state package is reachable.
type filesystemPublicClient interface {
	StorageInfo(context.Context) (v1.StorageInfoResponse, error)
	EnsureImage(context.Context, string) (v1.ImageResponse, error)
	CreateSandbox(context.Context, string, v1.CreateSandboxRequest) (v1.SandboxResponse, error)
	StopSandbox(context.Context, string, string) (v1.SandboxResponse, error)
	DeleteSandbox(context.Context, string, string) (v1.OperationResponse, error)
	CreateContainer(context.Context, string, string, v1.CreateContainerRequest) (v1.ContainerResponse, error)
	StartContainer(context.Context, string, string) (v1.ContainerResponse, error)
	GetContainer(context.Context, string) (v1.ContainerResponse, error)
	GetContainerFilesystemUsage(context.Context, string, string) (v1.ContainerFilesystemUsageResponse, error)
	Logs(context.Context, string, string, v1.LogCursor, int) (v1.LogListResponse, error)
	KillContainer(context.Context, string, string, v1.TerminationPolicy) (v1.ContainerResponse, error)
	DeleteContainer(context.Context, string, string) (v1.OperationResponse, error)
	Events(context.Context, v1.ResumeToken, int) (v1.EventListResponse, error)
}

// filesystemRecordedEnvironment contains only path-free build, storage, and
// operator declaration evidence; unlike legacy raw records it has no cwd,
// worktree root, cgroup path, mountpoint, device source, or output path.
type filesystemRecordedEnvironment struct {
	ID                   string                            `json:"id"`
	GOOS                 string                            `json:"goos"`
	GOARCH               string                            `json:"goarch"`
	DaemonBuild          filesystemDaemonBuildEvidence     `json:"daemon_build"`
	EvaluatorBuild       filesystemEvaluatorBuildEvidence  `json:"evaluator_build"`
	ManagedStorage       v1.ManagedStorageIdentity         `json:"managed_storage"`
	FixtureStorage       v1.ManagedStorageLocationIdentity `json:"fixture_storage"`
	ScratchStorage       v1.ManagedStorageLocationIdentity `json:"scratch_storage"`
	PageCacheDeclaration string                            `json:"page_cache_declaration"`
	Concurrency          int                               `json:"concurrency"`
	BackgroundNoise      string                            `json:"background_noise"`
	Warmup               string                            `json:"warmup"`
	ExperimentStartedAt  time.Time                         `json:"experiment_started_at"`
}

// filesystemDaemonBuildEvidence retains only the path-free revision/dirty
// fields needed by the exact binary gate.
type filesystemDaemonBuildEvidence struct {
	Source            string `json:"source"`
	Unavailable       bool   `json:"unavailable"`
	UnavailableReason string `json:"unavailable_reason,omitempty"`
	VCSRevision       string `json:"vcs_revision,omitempty"`
	VCSModified       *bool  `json:"vcs_modified,omitempty"`
}

// filesystemEvaluatorBuildEvidence retains only normalized Git revision and
// dirty-bit evidence, excluding module paths, tags, argv, and build flags.
type filesystemEvaluatorBuildEvidence struct {
	VCSRevision string `json:"vcs_revision"`
	VCSModified string `json:"vcs_modified"`
}

// filesystemUsageEvidence normalizes evaluator-private full-tree accounting
// and public writable-upper accounting without collapsing their distinct scopes.
type filesystemUsageEvidence struct {
	Origin               string                              `json:"origin"`
	Method               string                              `json:"method"`
	Scope                string                              `json:"scope"`
	ApparentBytes        uint64                              `json:"apparent_bytes"`
	AllocatedBytes       uint64                              `json:"allocated_bytes"`
	Inodes               uint64                              `json:"inodes"`
	FilesystemInstanceID string                              `json:"filesystem_instance_id,omitempty"`
	MountProfile         *v1.ContainerFilesystemMountProfile `json:"mount_profile,omitempty"`
}

// filesystemOperationEvidence records only bounded public operation identity
// and result fields, never a request body, argv, environment, or error text.
type filesystemOperationEvidence struct {
	OperationID string `json:"operation_id"`
	Action      string `json:"action"`
	TargetKind  string `json:"target_kind"`
	TargetID    string `json:"target_id"`
	APIResult   string `json:"api_result"`
}

// filesystemEventEvidence strips untrusted Details while preserving ordered,
// duration-bearing public lifecycle facts and the corrected snapshot boundary.
type filesystemEventEvidence struct {
	Sequence            uint64           `json:"sequence"`
	OperationID         string           `json:"operation_id"`
	Type                string           `json:"type"`
	Target              v1.ResourceRef   `json:"target"`
	Resources           []v1.ResourceRef `json:"resources"`
	Stage               string           `json:"stage"`
	SemanticBoundary    string           `json:"semantic_boundary,omitempty"`
	Result              string           `json:"result"`
	Reason              string           `json:"reason"`
	OccurredAt          time.Time        `json:"occurred_at"`
	DurationNanoseconds *int64           `json:"duration_ns,omitempty"`
}

// filesystemCleanupEvidence distinguishes natural workload completion from
// failure-only forced termination and seals both daemon and private cleanup.
type filesystemCleanupEvidence struct {
	Attempted          bool     `json:"attempted"`
	NaturalExit        bool     `json:"natural_exit"`
	ForcedTermination  bool     `json:"forced_termination"`
	ContainerDeleted   bool     `json:"container_deleted"`
	SandboxStopped     bool     `json:"sandbox_stopped"`
	SandboxDeleted     bool     `json:"sandbox_deleted"`
	PrivateTreeRemoved bool     `json:"private_tree_removed"`
	Complete           bool     `json:"complete"`
	OperationIDs       []string `json:"operation_ids,omitempty"`
}

// filesystemComparisonEvidence makes eligibility and known design limits
// machine-readable without claiming component causality or a controlled A/B.
type filesystemComparisonEvidence struct {
	Eligible             bool     `json:"eligible"`
	EvidenceQuality      string   `json:"evidence_quality"`
	Limitations          []string `json:"limitations"`
	IneligibilityReasons []string `json:"ineligibility_reasons,omitempty"`
}

// filesystemErrorEvidence intentionally retains only a closed category and
// public error code so raw-v7 cannot capture a host pathname from an error.
type filesystemErrorEvidence struct {
	Code     v1.ErrorCode `json:"code"`
	Category string       `json:"category"`
}

// filesystemRawRecord is the closed raw-v7 line shape shared by warmups,
// formal samples, and the terminal run summary.
type filesystemRawRecord struct {
	SchemaVersion         uint32                        `json:"schema_version"`
	RecordType            string                        `json:"record_type"`
	ExperimentID          string                        `json:"experiment_id"`
	Scenario              scenarioIdentity              `json:"scenario"`
	Environment           filesystemRecordedEnvironment `json:"environment"`
	Classification        string                        `json:"classification"`
	SampleIndex           int                           `json:"sample_index"`
	Formal                bool                          `json:"formal"`
	Arm                   string                        `json:"arm"`
	Fixture               fsbench.FixtureIdentity       `json:"fixture"`
	Workload              fsbench.WorkloadSpec          `json:"workload"`
	CopyResult            *fsbench.CopyResult           `json:"copy_result,omitempty"`
	BeforeUsage           *filesystemUsageEvidence      `json:"before_usage,omitempty"`
	AfterUsage            *filesystemUsageEvidence      `json:"after_usage,omitempty"`
	WorkloadResult        *fsbench.WorkloadResult       `json:"workload_result,omitempty"`
	Operations            []filesystemOperationEvidence `json:"operations"`
	Events                []filesystemEventEvidence     `json:"events"`
	EventEvidenceComplete bool                          `json:"event_evidence_complete"`
	Cleanup               filesystemCleanupEvidence     `json:"cleanup"`
	Comparison            filesystemComparisonEvidence  `json:"comparison"`
	Success               bool                          `json:"success"`
	Error                 *filesystemErrorEvidence      `json:"error,omitempty"`
	Summary               *filesystemRunSummary         `json:"summary,omitempty"`
}

// filesystemRunSummary seals the raw-v7 stream and reports formal versus
// unmeasured warmup counts separately.
type filesystemRunSummary struct {
	Completed              bool `json:"completed"`
	LifecycleSuccess       bool `json:"lifecycle_success"`
	EventEvidenceComplete  bool `json:"event_evidence_complete"`
	CleanupComplete        bool `json:"cleanup_complete"`
	ExpectedWarmups        int  `json:"expected_warmups"`
	CompletedWarmups       int  `json:"completed_warmups"`
	ExpectedFormalSamples  int  `json:"expected_formal_samples"`
	CompletedFormalSamples int  `json:"completed_formal_samples"`
}

type filesystemOperationExpectation struct {
	evidence               filesystemOperationEvidence
	complete               bool
	required               bool
	attemptID              string
	createFilesystemStages [3]bool
	lastFilesystemStage    int
}

// filesystemNativeExecution carries process-exit facts even when result
// parsing fails, so cleanup evidence never invents natural completion.
type filesystemNativeExecution struct {
	Result            fsbench.WorkloadResult
	NaturalExit       bool
	ForcedTermination bool
}

// filesystemSampleOutcome keeps lifecycle, cleanup, and event failures
// independent until the raw sample and terminal summary have sealed each axis.
type filesystemSampleOutcome struct {
	lifecycleErr error
	cleanupErr   error
	eventErr     error
}

// Err combines the independently retained sample failures for command status
// and per-sample success without changing their summary classification.
func (outcome filesystemSampleOutcome) Err() error {
	return errors.Join(outcome.lifecycleErr, outcome.cleanupErr, outcome.eventErr)
}

type filesystemBenchmarkRunner struct {
	client               filesystemPublicClient
	clock                wallClock
	ids                  func(string) (string, error)
	encoder              *json.Encoder
	experimentID         string
	scenario             scenario
	scenarioDigest       string
	fixture              fsbench.FixtureIdentity
	fixturePath          string
	scratchPath          string
	scratch              *filesystemScratchOwnership
	environment          filesystemRecordedEnvironment
	baseReasons          []string
	eventAfter           v1.ResumeToken
	resourceIDs          map[string]struct{}
	operationIDs         map[string]struct{}
	expectations         map[string]*filesystemOperationExpectation
	completedWarmups     int
	completedFormal      int
	allEventsComplete    bool
	allCleanupComplete   bool
	allNaturalExit       bool
	anyForcedTermination bool
	lifecycleFailed      bool
	nativeExecutor       func(context.Context, string, fsbench.WorkloadSpec) (filesystemNativeExecution, error)
}

// filesystemScratchOwnership retains the opened safe parent and exact inode
// created by this evaluator so later cleanup never trusts a replacement path.
type filesystemScratchOwnership struct {
	parentFD int
	base     string
	device   uint64
	inode    uint64
	uid      uint32
	closed   bool
}

// validateFilesystemBenchmarkScenario enforces the minimal formal matrix and
// rejects every arm/cache combination whose comparison meaning is ambiguous.
func (input scenario) validateFilesystemBenchmarkScenario() error {
	if input.Kind != filesystemBenchmarkKind || input.Filesystem == nil {
		return invalidArgument("kind", "schema version 4 requires kind filesystem_benchmark")
	}
	if input.RootFS != "" || input.ImageDigest != "" || input.ImageImport != nil || !reflect.DeepEqual(input.Process, v1.ProcessSpec{}) || !reflect.DeepEqual(input.KillPolicy, v1.TerminationPolicy{}) || !reflect.DeepEqual(input.Environment, scenarioEnvironment{}) {
		return invalidArgument("scenario", "filesystem benchmark must omit legacy lifecycle fields")
	}
	for field, value := range map[string]string{"name": input.Name, "version": input.Version, "environment.id": input.Filesystem.Environment.ID} {
		if err := v1.ValidateResourceID(field, value); err != nil {
			return invalidArgument(field, "must be a bounded path-free identity")
		}
	}
	if input.Classification != "cold" && input.Classification != "warm" {
		return invalidArgument("classification", "must be cold or warm")
	}
	if input.Samples <= 0 || input.Samples > maxEvaluationSamples || input.Concurrency != 1 {
		return invalidArgument("samples", "samples must be bounded and concurrency must equal one")
	}
	if input.Filesystem.Fixture.Validate() != nil || input.Filesystem.Workload.Validate() != nil {
		return invalidArgument("filesystem_benchmark", "fixture and workload must satisfy their closed schemas")
	}
	if input.Filesystem.Environment.BackgroundNoise != "none" {
		return invalidArgument("environment.background_noise", "must be none")
	}
	if input.Classification == "cold" {
		if input.Samples != 1 || input.WarmupAttempts != 0 || input.Filesystem.Environment.PageCacheDeclaration != filesystemPageCacheCold || input.Filesystem.Environment.Warmup != filesystemWarmupNone {
			return invalidArgument("classification", "cold requires one sample, no warmup, and the exact operator-attested cache declaration")
		}
	} else if input.WarmupAttempts != 1 || input.Filesystem.Environment.PageCacheDeclaration != filesystemPageCacheWarm || input.Filesystem.Environment.Warmup != filesystemWarmupOne {
		return invalidArgument("classification", "warm requires one complete identical unmeasured warmup")
	}
	switch input.Filesystem.Arm {
	case filesystemArmByteCopy:
		if input.Filesystem.Workload.Kind != fsbench.WorkloadNoop || input.Filesystem.Sandbox != nil {
			return invalidArgument("arm", "byte_copy_reference requires noop and no Sandbox")
		}
	case filesystemArmNative:
		if input.Classification != "warm" || input.Filesystem.Workload.Kind == fsbench.WorkloadNoop || input.Filesystem.Sandbox != nil {
			return invalidArgument("arm", "native_reference supports only warm sequential, random, or metadata workloads and no Sandbox")
		}
	case filesystemArmOverlay:
		if input.Filesystem.Sandbox == nil {
			return invalidArgument("sandbox", "overlay requires a Sandbox spec")
		}
		if input.Classification == "cold" && input.Filesystem.Workload.Kind != fsbench.WorkloadNoop {
			return invalidArgument("workload", "cold overlay is reserved for the noop copy-boundary matrix")
		}
		if input.Filesystem.Sandbox.Network.Mode != "none" && input.Filesystem.Sandbox.Network.Mode != "loopback" {
			return invalidArgument("sandbox.network.mode", "filesystem benchmark supports none or loopback")
		}
		if len(input.Filesystem.Sandbox.Network.Attachments) != 0 {
			return invalidArgument("sandbox.network.attachments", "must be empty before M4C")
		}
		if err := (v1.CreateSandboxRequest{SandboxID: "scenario-validation", Spec: *input.Filesystem.Sandbox}).Validate(); err != nil {
			return err
		}
	default:
		return invalidArgument("arm", "must be byte_copy_reference, native_reference, or overlay")
	}
	return nil
}

// validateFilesystemCLIOptions keeps host paths outside both closed schemas
// and rejects legacy use or overlapping evaluator-owned roots.
func validateFilesystemCLIOptions(input scenario, options commandOptions) error {
	if input.SchemaVersion != filesystemScenarioVersion {
		if options.filesystemFixturePath != "" || options.filesystemScratchPath != "" {
			return invalidArgument("arguments", "filesystem fixture/scratch flags require schema-v4")
		}
		return nil
	}
	if !cleanAbsoluteNonRoot(options.filesystemFixturePath) || !cleanAbsoluteNonRoot(options.filesystemScratchPath) {
		return invalidArgument("arguments", "schema-v4 requires clean absolute non-root fixture and scratch paths")
	}
	if pathsOverlap(options.filesystemFixturePath, options.filesystemScratchPath) {
		return invalidArgument("filesystem-scratch", "fixture and scratch roots must not overlap")
	}
	if options.outputPath != "-" {
		if !cleanAbsoluteNonRoot(options.outputPath) {
			return invalidArgument("output", "schema-v4 raw output must be an absolute clean path or -")
		}
		outputPath, outputErr := canonicalPotentialPath(options.outputPath)
		fixturePath, fixtureErr := canonicalPotentialPath(options.filesystemFixturePath)
		scratchPath, scratchErr := canonicalPotentialPath(options.filesystemScratchPath)
		if outputErr != nil || fixtureErr != nil || scratchErr != nil {
			return invalidArgument("output", "filesystem benchmark paths cannot be safely resolved")
		}
		if pathWithinRoot(outputPath, fixturePath) {
			return invalidArgument("output", "raw output must not modify the immutable fixture")
		}
		if pathWithinRoot(outputPath, scratchPath) {
			return invalidArgument("output", "raw output must not be inside evaluator scratch")
		}
	}
	return nil
}

// cleanAbsoluteNonRoot recognizes paths safe for later descriptor-based checks.
func cleanAbsoluteNonRoot(path string) bool {
	return path != "" && filepath.IsAbs(path) && filepath.Clean(path) == path && path != string(filepath.Separator) && !strings.ContainsRune(path, '\x00')
}

// pathsOverlap reports component-aware equality or ancestry in either direction.
func pathsOverlap(left, right string) bool {
	return pathWithinRoot(left, right) || pathWithinRoot(right, left)
}

// pathWithinRoot reports component-aware containment without resolving links.
func pathWithinRoot(path, root string) bool {
	relative, err := filepath.Rel(root, path)
	return err == nil && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator))
}

// canonicalPotentialPath resolves every existing ancestor and preserves the
// missing suffix so overlap checks cannot be bypassed through a parent symlink.
func canonicalPotentialPath(path string) (string, error) {
	if !cleanAbsoluteNonRoot(path) {
		return "", errors.New("path is not clean and absolute")
	}
	current := path
	var suffix []string
	for {
		if _, err := os.Lstat(current); err == nil {
			resolved, resolveErr := filepath.EvalSymlinks(current)
			if resolveErr != nil {
				return "", resolveErr
			}
			parts := append([]string{resolved}, suffix...)
			return filepath.Join(parts...), nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		parent := filepath.Dir(current)
		if parent == current {
			return "", errors.New("path has no existing ancestor")
		}
		suffix = append([]string{filepath.Base(current)}, suffix...)
		current = parent
	}
}

// runFilesystemBenchmark performs path-free preflight, owns the private
// scratch lifetime, executes scenario-v4, and durably seals raw-v7 JSONL.
func runFilesystemBenchmark(ctx context.Context, options commandOptions, input scenario, scenarioDigest string, daemonInfo v1.InfoResponse, apiClient filesystemPublicClient, stdout, stderr io.Writer, ids func(string) (string, error), clock wallClock) int {
	fixture, err := fsbench.InspectFixtureIdentity(options.filesystemFixturePath)
	if err != nil {
		return writeRunError(stderr, v1.WrapError(v1.CodeFailedPrecondition, "fixture", "filesystem fixture verification failed", false, err))
	}
	if !reflect.DeepEqual(fixture, input.Filesystem.Fixture) {
		return writeRunError(stderr, v1.NewError(v1.CodeFailedPrecondition, "fixture", "verified fixture identity differs from scenario identity"))
	}
	selfDigest, err := fsbench.CurrentExecutableDigest()
	if err != nil || selfDigest != fixture.BinaryDigest {
		return writeRunError(stderr, v1.NewError(v1.CodeFailedPrecondition, "fixture.binary_digest", "evaluator executable differs from the fixture workload binary"))
	}
	storageInfo, err := apiClient.StorageInfo(ctx)
	if err != nil {
		return writeRunError(stderr, err)
	}
	if err := storageInfo.Validate(); err != nil {
		return writeRunError(stderr, v1.NewError(v1.CodeInternal, "storage_info", "mydockerd returned invalid managed-storage identity"))
	}
	storageInfo = storageInfo.Clone()
	fixtureStorage, err := fsbench.InspectStorage(filepath.Join(options.filesystemFixturePath, fsbench.RootFSDirectoryName))
	if err != nil {
		return writeRunError(stderr, err)
	}
	scratch, err := createFilesystemScratch(options.filesystemScratchPath)
	if err != nil {
		return writeRunError(stderr, err)
	}
	scratchOwned := true
	defer func() {
		if scratchOwned {
			_ = scratch.Remove()
		}
	}()
	scratchStorage, err := fsbench.InspectStorage(options.filesystemScratchPath)
	if err != nil {
		return writeRunError(stderr, err)
	}
	environment := filesystemRecordedEnvironment{
		ID: input.Filesystem.Environment.ID, GOOS: runtime.GOOS, GOARCH: runtime.GOARCH,
		DaemonBuild: filesystemDaemonBuildIdentity(daemonInfo.DaemonBuild), EvaluatorBuild: filesystemEvaluatorBuildIdentity(collectBuildEnvironment()),
		ManagedStorage: storageInfo.ManagedStorage, FixtureStorage: fixtureStorage, ScratchStorage: scratchStorage,
		PageCacheDeclaration: input.Filesystem.Environment.PageCacheDeclaration,
		Concurrency:          input.Concurrency, BackgroundNoise: input.Filesystem.Environment.BackgroundNoise,
		Warmup: input.Filesystem.Environment.Warmup, ExperimentStartedAt: clock.Now(),
	}
	baseReasons := filesystemEnvironmentIneligibilityReasons(environment, fixture)
	output, err := openFilesystemBenchmarkOutput(options.outputPath, stdout)
	if err != nil {
		return writeRunError(stderr, err)
	}
	runner := &filesystemBenchmarkRunner{
		client: apiClient, clock: clock, ids: ids, encoder: json.NewEncoder(output.writer),
		experimentID: options.experimentID, scenario: input, scenarioDigest: scenarioDigest,
		fixture: fixture, fixturePath: options.filesystemFixturePath, scratchPath: options.filesystemScratchPath, scratch: scratch,
		environment: environment, baseReasons: baseReasons, resourceIDs: make(map[string]struct{}),
		operationIDs: make(map[string]struct{}), expectations: make(map[string]*filesystemOperationExpectation),
		allEventsComplete: true, allCleanupComplete: true, allNaturalExit: true,
	}
	runErr := runner.run(ctx)
	postflightErr := runner.verifyFilesystemFixturePostflight(ctx)
	if postflightErr != nil {
		runner.lifecycleFailed = true
	}
	runErr = errors.Join(runErr, postflightErr)
	scratchErr := scratch.Remove()
	if scratchErr == nil {
		scratchOwned = false
	}
	summaryErr := runner.emitSummary(errors.Join(runErr, scratchErr), scratchErr == nil)
	finalizeErr := output.Finalize()
	if err := errors.Join(runErr, scratchErr, summaryErr, finalizeErr); err != nil {
		return writeRunError(stderr, err)
	}
	return 0
}

// verifyFilesystemFixturePostflight performs every content-reading integrity
// check only after the final sample, preserving operator-established cold state
// while still making any fixture or daemon image drift fail the sealed run.
func (runner *filesystemBenchmarkRunner) verifyFilesystemFixturePostflight(ctx context.Context) error {
	verified, err := fsbench.VerifyFixture(runner.fixturePath)
	if err != nil || !reflect.DeepEqual(verified, runner.fixture) {
		return v1.NewError(v1.CodeFailedPrecondition, "fixture", "filesystem fixture content differs after the benchmark samples")
	}
	if runner.scenario.Filesystem.Arm != filesystemArmOverlay {
		return nil
	}
	response, err := runner.client.EnsureImage(ctx, runner.fixture.ManifestDigest)
	if err != nil {
		return err
	}
	return validateFilesystemImage(response, runner.fixture)
}

// filesystemDaemonBuildIdentity normalizes untrusted public build metadata to
// the fixed source/reason vocabulary and a Git-shaped path-free revision.
func filesystemDaemonBuildIdentity(input v1.DaemonBuildIdentity) filesystemDaemonBuildEvidence {
	revision := input.VCSRevision
	if !filesystemRevisionPattern.MatchString(revision) {
		revision = unknownEvidence
	}
	var modified *bool
	if input.VCSModified != nil {
		value := *input.VCSModified
		modified = &value
	}
	return filesystemDaemonBuildEvidence{
		Source: input.Source, Unavailable: input.Unavailable, UnavailableReason: input.UnavailableReason,
		VCSRevision: revision, VCSModified: modified,
	}
}

// filesystemEvaluatorBuildIdentity discards all potentially path-bearing Go
// build metadata and normalizes only the Git revision plus dirty bit.
func filesystemEvaluatorBuildIdentity(input buildEnvironment) filesystemEvaluatorBuildEvidence {
	revision := input.VCSRevision
	if !filesystemRevisionPattern.MatchString(revision) {
		revision = unknownEvidence
	}
	modified := input.VCSModified
	if modified != "true" && modified != "false" {
		modified = unknownEvidence
	}
	return filesystemEvaluatorBuildEvidence{VCSRevision: revision, VCSModified: modified}
}

// validateFilesystemImage binds the daemon's public Image projection to every
// descriptor and diffID in the verified evaluator fixture.
func validateFilesystemImage(response v1.ImageResponse, fixture fsbench.FixtureIdentity) error {
	image := response.Image
	if image.Digest != fixture.ManifestDigest || image.Manifest.Digest != fixture.ManifestDigest || image.Config.Digest != fixture.ConfigDigest ||
		len(image.Layers) != 1 || image.Layers[0].Digest != fixture.LayerDigest || len(image.DiffIDs) != 1 || image.DiffIDs[0] != fixture.DiffID {
		return v1.NewError(v1.CodeFailedPrecondition, "image", "daemon Image identity differs from the verified filesystem fixture")
	}
	return nil
}

// filesystemEnvironmentIneligibilityReasons enforces the exact clean-revision
// and same-filesystem/device gates while returning only bounded reason codes.
func filesystemEnvironmentIneligibilityReasons(environment filesystemRecordedEnvironment, fixture fsbench.FixtureIdentity) []string {
	reasons := make([]string, 0, 8)
	if placeholderEvidence(environment.ID) {
		reasons = append(reasons, "scenario_environment_placeholder")
	}
	daemon := environment.DaemonBuild
	if daemon.Unavailable || !filesystemRevisionPattern.MatchString(daemon.VCSRevision) || daemon.VCSModified == nil {
		reasons = append(reasons, "daemon_build_identity_unavailable")
	} else if *daemon.VCSModified {
		reasons = append(reasons, "daemon_build_modified")
	}
	evaluatorModified, evaluatorModifiedKnown := parseEvaluatorModified(environment.EvaluatorBuild.VCSModified)
	if !filesystemRevisionPattern.MatchString(environment.EvaluatorBuild.VCSRevision) || !evaluatorModifiedKnown {
		reasons = append(reasons, "evaluator_build_identity_unavailable")
	} else if evaluatorModified {
		reasons = append(reasons, "evaluator_build_modified")
	}
	if filesystemRevisionPattern.MatchString(daemon.VCSRevision) && filesystemRevisionPattern.MatchString(environment.EvaluatorBuild.VCSRevision) && daemon.VCSRevision != environment.EvaluatorBuild.VCSRevision {
		reasons = append(reasons, "daemon_evaluator_revision_mismatch")
	}
	managed := environment.ManagedStorage
	if managed.Unavailable || managed.ImageRoot == nil {
		reasons = append(reasons, "managed_storage_environment_unavailable")
	} else if !sameFilesystemDevice(*managed.ImageRoot, environment.ScratchStorage) {
		reasons = append(reasons, "scratch_image_root_storage_mismatch")
	}
	layoutFound := false
	for _, layout := range managed.OCILayouts {
		if layout.LayoutID == fixture.LayoutID {
			layoutFound = true
			if !sameFilesystemDevice(layout.Storage, environment.FixtureStorage) {
				reasons = append(reasons, "fixture_layout_storage_mismatch")
			}
			break
		}
	}
	if !layoutFound {
		reasons = append(reasons, "fixture_layout_not_configured")
	}
	return sortedUniqueStrings(reasons)
}

// sameFilesystemDevice compares the complete path-free storage gate while
// allowing only legitimate per-mount rw/ro VFS differences.
func sameFilesystemDevice(left, right v1.ManagedStorageLocationIdentity) bool {
	return left.Filesystem == right.Filesystem && left.SuperOptionsSHA256 == right.SuperOptionsSHA256 &&
		reflect.DeepEqual(left.Device, right.Device) && reflect.DeepEqual(comparableFilesystemMountOptions(left.MountOptions), comparableFilesystemMountOptions(right.MountOptions))
}

// comparableFilesystemMountOptions removes only the documented per-mount
// read-mode difference while retaining every other performance-relevant fact.
func comparableFilesystemMountOptions(options []string) []string {
	result := make([]string, 0, len(options))
	for _, option := range options {
		if option != "ro" && option != "rw" {
			result = append(result, option)
		}
	}
	return result
}

// sortedUniqueStrings canonicalizes bounded reason sets for stable raw output.
func sortedUniqueStrings(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		seen[value] = struct{}{}
	}
	result := make([]string, 0, len(seen))
	for value := range seen {
		result = append(result, value)
	}
	sort.Strings(result)
	return result
}

// createFilesystemScratch claims one new child under an owned 0700 parent and
// retains descriptor/inode evidence for race-safe cleanup.
func createFilesystemScratch(path string) (*filesystemScratchOwnership, error) {
	if !cleanAbsoluteNonRoot(path) {
		return nil, v1.NewError(v1.CodeInvalidArgument, "filesystem-scratch", "scratch must be a clean absolute non-root path")
	}
	parent := filepath.Dir(path)
	parentFD, err := openFilesystemDirectoryNoSymlinks(parent)
	if err != nil {
		return nil, v1.NewError(v1.CodeInvalidArgument, "filesystem-scratch", "scratch parent must contain no symlink component")
	}
	keepParent := false
	defer func() {
		if !keepParent {
			_ = unix.Close(parentFD)
		}
	}()
	var parentStat unix.Stat_t
	if err := unix.Fstat(parentFD, &parentStat); err != nil || parentStat.Mode&unix.S_IFMT != unix.S_IFDIR || parentStat.Mode&0o777 != 0o700 || parentStat.Uid != uint32(os.Geteuid()) {
		return nil, v1.NewError(v1.CodeFailedPrecondition, "filesystem-scratch", "scratch parent must be evaluator-owned mode 0700")
	}
	base := filepath.Base(path)
	if err := unix.Mkdirat(parentFD, base, 0o700); err != nil {
		if errors.Is(err, unix.EEXIST) {
			return nil, v1.NewError(v1.CodeAlreadyExists, "filesystem-scratch", "scratch target already exists")
		}
		return nil, v1.NewError(v1.CodeInternal, "filesystem-scratch", "cannot create evaluator-owned scratch")
	}
	var created unix.Stat_t
	if err := unix.Fstatat(parentFD, base, &created, unix.AT_SYMLINK_NOFOLLOW); err != nil || created.Mode&unix.S_IFMT != unix.S_IFDIR || created.Mode&0o777 != 0o700 || created.Uid != uint32(os.Geteuid()) {
		_ = unix.Unlinkat(parentFD, base, unix.AT_REMOVEDIR)
		return nil, v1.NewError(v1.CodeInternal, "filesystem-scratch", "created scratch identity cannot be proven")
	}
	if err := unix.Fsync(parentFD); err != nil {
		_ = unix.Unlinkat(parentFD, base, unix.AT_REMOVEDIR)
		return nil, v1.NewError(v1.CodeInternal, "filesystem-scratch", "cannot synchronize scratch parent")
	}
	keepParent = true
	return &filesystemScratchOwnership{
		parentFD: parentFD, base: base, device: uint64(created.Dev), inode: created.Ino, uid: created.Uid,
	}, nil
}

// openFilesystemBenchmarkOutput creates raw-v7 relative to one retained,
// no-symlink parent descriptor so the file and synchronized directory cannot
// diverge through a parent-path replacement between their opens.
func openFilesystemBenchmarkOutput(path string, stdout io.Writer) (outputDestination, error) {
	if path == "-" {
		return outputDestination{writer: stdout, sync: func() error { return nil }, close: func() error { return nil }}, nil
	}
	if !cleanAbsoluteNonRoot(path) {
		return outputDestination{}, v1.NewError(v1.CodeInvalidArgument, "output", "filesystem raw output must be an absolute clean non-root path")
	}
	parentFD, err := openFilesystemDirectoryNoSymlinks(filepath.Dir(path))
	if err != nil {
		return outputDestination{}, v1.NewError(v1.CodeInvalidArgument, "output", "filesystem raw output parent contains a symlink or unavailable component")
	}
	base := filepath.Base(path)
	fileFD, err := unix.Openat(parentFD, base, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		_ = unix.Close(parentFD)
		return outputDestination{}, v1.NewError(v1.CodeInvalidArgument, "output", "cannot create a new filesystem raw output")
	}
	if err := unix.Fchmod(fileFD, 0o600); err != nil {
		_ = unix.Close(fileFD)
		_ = unix.Unlinkat(parentFD, base, 0)
		_ = unix.Fsync(parentFD)
		_ = unix.Close(parentFD)
		return outputDestination{}, v1.NewError(v1.CodeInternal, "output", "cannot seal filesystem raw output permissions")
	}
	directory := os.NewFile(uintptr(parentFD), "mydocker-eval-filesystem-output-parent")
	file := os.NewFile(uintptr(fileFD), "mydocker-eval-filesystem-output")
	if directory == nil || file == nil {
		if file != nil {
			_ = file.Close()
		} else {
			_ = unix.Close(fileFD)
		}
		if directory != nil {
			_ = unix.Unlinkat(int(directory.Fd()), base, 0)
			_ = directory.Sync()
			_ = directory.Close()
		} else {
			_ = unix.Unlinkat(parentFD, base, 0)
			_ = unix.Fsync(parentFD)
			_ = unix.Close(parentFD)
		}
		return outputDestination{}, v1.NewError(v1.CodeInternal, "output", "cannot retain filesystem raw output descriptors")
	}
	return outputDestination{
		writer: file,
		sync: func() error {
			fileErr := file.Sync()
			directoryErr := directory.Sync()
			return errors.Join(fileErr, directoryErr)
		},
		close: func() error {
			fileErr := file.Close()
			directoryErr := directory.Close()
			return errors.Join(fileErr, directoryErr)
		},
	}, nil
}

// openFilesystemDirectoryNoSymlinks opens each absolute directory component
// with O_NOFOLLOW and returns ownership of the final descriptor.
func openFilesystemDirectoryNoSymlinks(path string) (int, error) {
	if path == string(filepath.Separator) {
		return unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	}
	if !cleanAbsoluteNonRoot(path) {
		return -1, errors.New("directory path is unsafe")
	}
	currentFD, err := unix.Open(string(filepath.Separator), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return -1, errors.New("cannot open filesystem root")
	}
	for _, component := range strings.Split(strings.TrimPrefix(path, string(filepath.Separator)), string(filepath.Separator)) {
		nextFD, openErr := unix.Openat(currentFD, component, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		if openErr != nil {
			_ = unix.Close(currentFD)
			return -1, errors.New("directory contains a symlink or unavailable component")
		}
		_ = unix.Close(currentFD)
		currentFD = nextFD
	}
	return currentFD, nil
}

// Remove quarantines only the originally created inode, then recursively
// unlinks through retained directory descriptors without following links.
func (ownership *filesystemScratchOwnership) Remove() error {
	if ownership == nil || ownership.closed || ownership.parentFD < 0 || ownership.base == "" {
		return v1.NewError(v1.CodeFailedPrecondition, "filesystem-scratch", "scratch cleanup ownership is unavailable")
	}
	defer func() {
		_ = unix.Close(ownership.parentFD)
		ownership.closed = true
	}()
	var current unix.Stat_t
	if err := unix.Fstatat(ownership.parentFD, ownership.base, &current, unix.AT_SYMLINK_NOFOLLOW); err != nil || !ownership.matches(current) {
		return v1.NewError(v1.CodeFailedPrecondition, "filesystem-scratch", "scratch path no longer names the created inode")
	}
	quarantine, err := filesystemQuarantineName()
	if err != nil {
		return err
	}
	if err := unix.Renameat2(ownership.parentFD, ownership.base, ownership.parentFD, quarantine, unix.RENAME_NOREPLACE); err != nil {
		return v1.NewError(v1.CodeFailedPrecondition, "filesystem-scratch", "cannot quarantine the owned scratch inode")
	}
	rootFD, err := unix.Openat(ownership.parentFD, quarantine, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return v1.NewError(v1.CodeInternal, "filesystem-scratch", "cannot open quarantined scratch")
	}
	var quarantined unix.Stat_t
	if err := unix.Fstat(rootFD, &quarantined); err != nil || !ownership.matches(quarantined) {
		_ = unix.Close(rootFD)
		return v1.NewError(v1.CodeFailedPrecondition, "filesystem-scratch", "quarantined scratch identity changed")
	}
	visited := uint64(0)
	removeErr := removeFilesystemTreeAt(rootFD, &visited)
	closeErr := unix.Close(rootFD)
	if removeErr == nil && closeErr == nil {
		removeErr = unix.Unlinkat(ownership.parentFD, quarantine, unix.AT_REMOVEDIR)
	}
	if removeErr != nil || closeErr != nil {
		return v1.NewError(v1.CodeInternal, "filesystem-scratch", "cannot remove quarantined scratch")
	}
	if err := unix.Fsync(ownership.parentFD); err != nil {
		return v1.NewError(v1.CodeInternal, "filesystem-scratch", "cannot synchronize scratch parent")
	}
	return nil
}

// matches reports whether a directory observation is the exact inode claimed
// at creation, including owner and type.
func (ownership *filesystemScratchOwnership) matches(stat unix.Stat_t) bool {
	return stat.Mode&unix.S_IFMT == unix.S_IFDIR && uint64(stat.Dev) == ownership.device && stat.Ino == ownership.inode && stat.Uid == ownership.uid
}

// ValidateCurrent fails before any path-based reference write when the private
// scratch name no longer resolves to the exact inode retained at creation.
func (ownership *filesystemScratchOwnership) ValidateCurrent() error {
	if ownership == nil || ownership.closed || ownership.parentFD < 0 || ownership.base == "" {
		return v1.NewError(v1.CodeFailedPrecondition, "filesystem-scratch", "scratch ownership is unavailable")
	}
	var current unix.Stat_t
	if err := unix.Fstatat(ownership.parentFD, ownership.base, &current, unix.AT_SYMLINK_NOFOLLOW); err != nil || !ownership.matches(current) {
		return v1.NewError(v1.CodeFailedPrecondition, "filesystem-scratch", "scratch path no longer names the evaluator-owned inode")
	}
	return nil
}

// RemoveChild quarantines and removes one immediate evaluator-created sample
// tree beneath the retained scratch inode without trusting its host pathname.
func (ownership *filesystemScratchOwnership) RemoveChild(name string) error {
	if ownership == nil || ownership.closed || name == "" || name == "." || name == ".." || filepath.Base(name) != name {
		return v1.NewError(v1.CodeFailedPrecondition, "filesystem-scratch", "private sample cleanup identity is invalid")
	}
	rootFD, err := unix.Openat(ownership.parentFD, ownership.base, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return v1.NewError(v1.CodeFailedPrecondition, "filesystem-scratch", "owned scratch is unavailable during sample cleanup")
	}
	defer unix.Close(rootFD)
	var rootStat unix.Stat_t
	if err := unix.Fstat(rootFD, &rootStat); err != nil || !ownership.matches(rootStat) {
		return v1.NewError(v1.CodeFailedPrecondition, "filesystem-scratch", "owned scratch identity changed during sample cleanup")
	}
	var childStat unix.Stat_t
	if err := unix.Fstatat(rootFD, name, &childStat, unix.AT_SYMLINK_NOFOLLOW); errors.Is(err, unix.ENOENT) {
		return nil
	} else if err != nil || childStat.Mode&unix.S_IFMT != unix.S_IFDIR {
		return v1.NewError(v1.CodeFailedPrecondition, "filesystem-scratch", "private sample tree identity cannot be proven")
	}
	quarantine, err := filesystemQuarantineName()
	if err != nil {
		return err
	}
	if err := unix.Renameat2(rootFD, name, rootFD, quarantine, unix.RENAME_NOREPLACE); err != nil {
		return v1.NewError(v1.CodeFailedPrecondition, "filesystem-scratch", "cannot quarantine private sample tree")
	}
	childFD, err := unix.Openat(rootFD, quarantine, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return v1.NewError(v1.CodeInternal, "filesystem-scratch", "cannot open quarantined sample tree")
	}
	var opened unix.Stat_t
	if err := unix.Fstat(childFD, &opened); err != nil || opened.Dev != childStat.Dev || opened.Ino != childStat.Ino {
		_ = unix.Close(childFD)
		return v1.NewError(v1.CodeFailedPrecondition, "filesystem-scratch", "quarantined sample identity changed")
	}
	visited := uint64(0)
	removeErr := removeFilesystemTreeAt(childFD, &visited)
	closeErr := unix.Close(childFD)
	if removeErr == nil && closeErr == nil {
		removeErr = unix.Unlinkat(rootFD, quarantine, unix.AT_REMOVEDIR)
	}
	if removeErr != nil || closeErr != nil {
		return v1.NewError(v1.CodeInternal, "filesystem-scratch", "cannot remove quarantined sample tree")
	}
	return nil
}

// Empty verifies through the retained scratch inode that no published target
// or failed-copy staging directory remains after per-sample cleanup.
func (ownership *filesystemScratchOwnership) Empty() (bool, error) {
	if ownership == nil || ownership.closed {
		return false, v1.NewError(v1.CodeFailedPrecondition, "filesystem-scratch", "scratch ownership is unavailable")
	}
	rootFD, err := unix.Openat(ownership.parentFD, ownership.base, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return false, v1.NewError(v1.CodeFailedPrecondition, "filesystem-scratch", "owned scratch is unavailable")
	}
	var rootStat unix.Stat_t
	if err := unix.Fstat(rootFD, &rootStat); err != nil || !ownership.matches(rootStat) {
		_ = unix.Close(rootFD)
		return false, v1.NewError(v1.CodeFailedPrecondition, "filesystem-scratch", "owned scratch identity changed")
	}
	directory := os.NewFile(uintptr(rootFD), "mydocker-eval-scratch")
	if directory == nil {
		_ = unix.Close(rootFD)
		return false, v1.NewError(v1.CodeInternal, "filesystem-scratch", "cannot own scratch descriptor")
	}
	_, readErr := directory.Readdirnames(1)
	closeErr := directory.Close()
	if errors.Is(readErr, io.EOF) && closeErr == nil {
		return true, nil
	}
	if readErr == nil && closeErr == nil {
		return false, nil
	}
	return false, v1.NewError(v1.CodeInternal, "filesystem-scratch", "cannot verify empty scratch")
}

// filesystemQuarantineName generates a non-secret collision-resistant name
// used only below the retained private parent descriptor.
func filesystemQuarantineName() (string, error) {
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", v1.NewError(v1.CodeInternal, "filesystem-scratch", "cannot generate scratch quarantine identity")
	}
	return ".mydocker-eval-delete-" + hex.EncodeToString(random[:]), nil
}

// removeFilesystemTreeAt recursively removes bounded entries relative to an
// already opened directory and never follows a symlink or pathname root.
func removeFilesystemTreeAt(directoryFD int, visited *uint64) error {
	duplicate, err := unix.Dup(directoryFD)
	if err != nil {
		return errors.New("cannot duplicate scratch directory descriptor")
	}
	directory := os.NewFile(uintptr(duplicate), "mydocker-eval-scratch")
	if directory == nil {
		_ = unix.Close(duplicate)
		return errors.New("cannot own scratch directory descriptor")
	}
	names, readErr := directory.Readdirnames(-1)
	closeErr := directory.Close()
	if readErr != nil || closeErr != nil {
		return errors.New("cannot enumerate scratch directory")
	}
	sort.Strings(names)
	for _, name := range names {
		*visited++
		if *visited > fsbench.MaxCopyTreeEntries+fsbench.MaxWorkloadFiles+32 || name == "" || name == "." || name == ".." || strings.ContainsRune(name, filepath.Separator) {
			return errors.New("scratch cleanup entry bound or name is invalid")
		}
		var before unix.Stat_t
		if err := unix.Fstatat(directoryFD, name, &before, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return errors.New("cannot inspect scratch cleanup entry")
		}
		if before.Mode&unix.S_IFMT == unix.S_IFDIR {
			childFD, err := unix.Openat(directoryFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
			if err != nil {
				return errors.New("cannot open scratch cleanup directory")
			}
			if err := removeFilesystemTreeAt(childFD, visited); err != nil {
				_ = unix.Close(childFD)
				return err
			}
			var after unix.Stat_t
			statErr := unix.Fstat(childFD, &after)
			closeErr := unix.Close(childFD)
			if statErr != nil || closeErr != nil || after.Dev != before.Dev || after.Ino != before.Ino {
				return errors.New("scratch cleanup directory identity changed")
			}
			if err := unix.Unlinkat(directoryFD, name, unix.AT_REMOVEDIR); err != nil {
				return errors.New("cannot remove scratch cleanup directory")
			}
			continue
		}
		if err := unix.Unlinkat(directoryFD, name, 0); err != nil {
			return errors.New("cannot remove scratch cleanup entry")
		}
	}
	return nil
}

// run executes the required unmeasured warmup before formal samples and stops
// at the first failure so no later sample inherits an unknown cache state.
func (runner *filesystemBenchmarkRunner) run(ctx context.Context) error {
	tail, err := runner.captureEventTail(ctx)
	if err != nil {
		return err
	}
	runner.eventAfter = tail
	for index := 0; index < runner.scenario.WarmupAttempts; index++ {
		if err := runner.runSample(ctx, sampleContext{Classification: "warmup", Index: index}, false); err != nil {
			return err
		}
	}
	for index := 0; index < runner.scenario.Samples; index++ {
		if err := runner.runSample(ctx, sampleContext{Classification: runner.scenario.Classification, Index: index}, true); err != nil {
			return err
		}
	}
	return nil
}

// captureEventTail obtains a stable pre-run cursor without recording unrelated
// historical events in any filesystem sample.
func (runner *filesystemBenchmarkRunner) captureEventTail(ctx context.Context) (v1.ResumeToken, error) {
	var after v1.ResumeToken
	for page := 0; page < maxEventPages; page++ {
		response, err := runner.client.Events(ctx, after, 500)
		if err != nil {
			return "", err
		}
		after = response.NextResumeToken
		if !response.HasMore {
			return after, nil
		}
	}
	return "", v1.NewError(v1.CodeUnavailable, "events", "event page limit exceeded while capturing filesystem benchmark tail")
}

// runSample executes exactly one arm/spec instance, emits its complete raw-v7
// evidence after cleanup/event collection, and returns the same bounded error.
func (runner *filesystemBenchmarkRunner) runSample(ctx context.Context, sample sampleContext, formal bool) error {
	record := filesystemRawRecord{
		SchemaVersion: filesystemRawSchemaVersion, RecordType: "filesystem_warmup",
		ExperimentID: runner.experimentID, Scenario: runner.scenarioIdentity(), Environment: runner.environment,
		Classification: sample.Classification, SampleIndex: sample.Index, Formal: formal,
		Arm: runner.scenario.Filesystem.Arm, Fixture: runner.fixture, Workload: runner.scenario.Filesystem.Workload,
		Operations: []filesystemOperationEvidence{}, Events: []filesystemEventEvidence{},
	}
	if formal {
		record.RecordType = "filesystem_sample"
	}
	var outcome filesystemSampleOutcome
	switch runner.scenario.Filesystem.Arm {
	case filesystemArmByteCopy, filesystemArmNative:
		outcome = runner.runReferenceSample(ctx, sample, &record)
	case filesystemArmOverlay:
		outcome = runner.runOverlaySample(ctx, sample, &record)
	default:
		outcome.lifecycleErr = v1.NewError(v1.CodeInternal, "arm", "validated filesystem arm is unavailable")
	}
	if outcome.lifecycleErr != nil {
		runner.lifecycleFailed = true
	} else if formal {
		runner.completedFormal++
	} else {
		runner.completedWarmups++
	}
	runErr := outcome.Err()
	reasons := append([]string(nil), runner.baseReasons...)
	if !formal {
		reasons = append(reasons, "non_formal_warmup")
	}
	if runErr != nil {
		reasons = append(reasons, "sample_failed")
	}
	if !record.EventEvidenceComplete {
		reasons = append(reasons, "event_evidence_incomplete")
		runner.allEventsComplete = false
	}
	if !record.Cleanup.Complete {
		reasons = append(reasons, "sample_cleanup_incomplete")
		runner.allCleanupComplete = false
	}
	if !record.Cleanup.NaturalExit {
		runner.allNaturalExit = false
	}
	if record.Cleanup.ForcedTermination {
		runner.anyForcedTermination = true
	}
	record.Success = runErr == nil
	record.Comparison = filesystemComparisonEvidence{
		Eligible: formal && len(reasons) == 0, EvidenceQuality: "debug",
		Limitations: runner.comparisonLimitations(), IneligibilityReasons: sortedUniqueStrings(reasons),
	}
	if record.Comparison.Eligible {
		record.Comparison.EvidenceQuality = "baseline"
	}
	if runErr != nil {
		errorEvidence := filesystemStableError(runErr)
		record.Error = &errorEvidence
	}
	emitErr := runner.emit(record)
	return errors.Join(runErr, emitErr)
}

// runReferenceSample copies and hashes the fixture source inside the measured
// boundary, binds it to the manifest, then optionally executes that exact copy.
func (runner *filesystemBenchmarkRunner) runReferenceSample(ctx context.Context, sample sampleContext, record *filesystemRawRecord) filesystemSampleOutcome {
	record.EventEvidenceComplete = true
	fail := func(lifecycleErr error, target string) filesystemSampleOutcome {
		return filesystemSampleOutcome{lifecycleErr: lifecycleErr, cleanupErr: runner.cleanupReferenceTarget(target, record)}
	}
	if err := runner.scratch.ValidateCurrent(); err != nil {
		return filesystemSampleOutcome{lifecycleErr: err}
	}
	target := filepath.Join(runner.scratchPath, fmt.Sprintf("sample-%s-%06d", sample.Classification, sample.Index))
	rootfs := filepath.Join(runner.fixturePath, fsbench.RootFSDirectoryName)
	copyResult, err := fsbench.CopyTreeReference(rootfs, target)
	if err != nil {
		return fail(err, target)
	}
	record.CopyResult = &copyResult
	if err := validateFilesystemCopyResult(copyResult, runner.fixture); err != nil {
		return fail(err, target)
	}
	sourceUsage, err := fsbench.MeasureUsage(rootfs)
	if err != nil {
		return fail(err, target)
	}
	record.BeforeUsage = referenceUsageEvidence("fixture_rootfs_source", "full_fixture_rootfs", sourceUsage)
	before, err := fsbench.MeasureUsage(target)
	if err != nil {
		return fail(err, target)
	}
	if !reflect.DeepEqual(before, copyResult.DestinationUsage) {
		return fail(v1.NewError(v1.CodeInternal, "copy_result", "copy usage and independent pre-workload scan disagree"), target)
	}
	if runner.scenario.Filesystem.Arm == filesystemArmNative {
		record.BeforeUsage = referenceUsageEvidence("evaluator_private_copy_tree", "full_private_copy_before_workload", before)
		executeNative := runner.nativeExecutor
		if executeNative == nil {
			executeNative = runNativeFilesystemWorkload
		}
		execution, workloadErr := executeNative(ctx, target, runner.scenario.Filesystem.Workload)
		record.Cleanup.NaturalExit = execution.NaturalExit
		record.Cleanup.ForcedTermination = execution.ForcedTermination
		if workloadErr != nil {
			return fail(workloadErr, target)
		}
		if err := validateFilesystemWorkloadResult(runner.scenario.Filesystem.Workload, runner.fixture, execution.Result); err != nil {
			return fail(err, target)
		}
		record.WorkloadResult = &execution.Result
	} else {
		record.Cleanup.NaturalExit = true
	}
	after, err := fsbench.MeasureUsage(target)
	if err == nil {
		record.AfterUsage = referenceUsageEvidence("evaluator_private_copy_tree", "full_private_copy_after_workload", after)
	}
	cleanupErr := runner.cleanupReferenceTarget(target, record)
	return filesystemSampleOutcome{lifecycleErr: err, cleanupErr: cleanupErr}
}

// referenceUsageEvidence converts one evaluator-private scan without implying
// that it has the daemon writable-upper scope.
func referenceUsageEvidence(origin, scope string, usage fsbench.Usage) *filesystemUsageEvidence {
	return &filesystemUsageEvidence{
		Origin: origin, Method: usage.Method, Scope: scope,
		ApparentBytes: usage.ApparentBytes, AllocatedBytes: usage.AllocatedBytes, Inodes: usage.Inodes,
	}
}

// validateFilesystemCopyResult binds bytes observed during the timed copy and
// destination accounting to the manifest identity sealed again post-samples.
func validateFilesystemCopyResult(result fsbench.CopyResult, fixture fsbench.FixtureIdentity) error {
	if err := result.Validate(); err != nil || !reflect.DeepEqual(result.SourceTree, fixture.SourceTree) {
		return v1.NewError(v1.CodeInternal, "copy_result", "byte-copy result does not match the fixture source-tree identity")
	}
	return nil
}

// runNativeFilesystemWorkload invokes only the copied fixture binary with the
// private harness flag and retains no command path, cwd, environment, or argv.
func runNativeFilesystemWorkload(ctx context.Context, copiedRoot string, spec fsbench.WorkloadSpec) (filesystemNativeExecution, error) {
	canonical, err := spec.CanonicalJSON()
	if err != nil {
		return filesystemNativeExecution{}, err
	}
	binary := filepath.Join(copiedRoot, "bin", "mydocker-fs-workload")
	workRoot := filepath.Join(copiedRoot, "benchmark", "work")
	command := exec.CommandContext(ctx, binary, "--fs-workload", "--spec-base64", base64.StdEncoding.EncodeToString(canonical), "--work-root", workRoot)
	command.Env = []string{}
	var stdout boundedCommandBuffer
	stdout.remaining = fsbench.MaxWorkloadResultBytes
	var stderr boundedCommandBuffer
	stderr.remaining = fsbench.MaxWorkloadResultBytes
	command.Stdout = &stdout
	command.Stderr = &stderr
	runErr := command.Run()
	execution := filesystemNativeExecution{}
	if command.ProcessState != nil {
		if status, ok := command.ProcessState.Sys().(syscall.WaitStatus); ok {
			execution.NaturalExit = status.Exited()
			execution.ForcedTermination = ctx.Err() != nil && status.Signaled()
		}
	}
	if runErr != nil || stdout.truncated || stderr.truncated {
		return execution, v1.NewError(v1.CodeFailedPrecondition, "native_workload", "native fixture workload did not complete successfully")
	}
	if stderr.buffer.Len() != 0 {
		return execution, v1.NewError(v1.CodeFailedPrecondition, "native_workload", "native fixture workload emitted stderr")
	}
	result, err := fsbench.ParseWorkloadResultLine(stdout.buffer.Bytes())
	if err != nil {
		return execution, v1.NewError(v1.CodeFailedPrecondition, "native_workload", "native fixture workload emitted invalid output")
	}
	execution.Result = result
	return execution, nil
}

// validateFilesystemWorkloadResult matches result identity and exact requested
// work to the common spec used by native and OverlayFS executions.
func validateFilesystemWorkloadResult(spec fsbench.WorkloadSpec, fixture fsbench.FixtureIdentity, result fsbench.WorkloadResult) error {
	digest, err := spec.DigestSHA256()
	if err != nil || result.Validate() != nil || result.SpecDigest != digest || result.SelfBinarySHA256 != fixture.BinaryDigest || result.Kind != spec.Kind || result.SyncPolicy != spec.SyncPolicy {
		return v1.NewError(v1.CodeFailedPrecondition, "workload_result", "workload result identity differs from fixture or spec")
	}
	var bytesRequested, operationsRequested, filesRequested uint64
	switch spec.Kind {
	case fsbench.WorkloadNoop:
	case fsbench.WorkloadSequentialWrite:
		bytesRequested = spec.TotalBytes
		operationsRequested = (spec.TotalBytes + spec.BlockBytes - 1) / spec.BlockBytes
		filesRequested = 1
	case fsbench.WorkloadRandomWrite:
		bytesRequested = spec.BlockBytes * spec.Operations
		operationsRequested = spec.Operations
		filesRequested = 1
	case fsbench.WorkloadMetadata:
		operationsRequested = spec.Files * 4
		filesRequested = spec.Files
	default:
		return v1.NewError(v1.CodeInternal, "workload_result", "validated workload kind is unavailable")
	}
	if result.RequestedBytes != bytesRequested || result.RequestedOperations != operationsRequested || result.RequestedFiles != filesRequested {
		return v1.NewError(v1.CodeFailedPrecondition, "workload_result", "workload result counts differ from the scenario spec")
	}
	return nil
}

// cleanupReferenceTarget removes only one immediate child of the owned scratch
// root and records no private pathname in the cleanup evidence.
func (runner *filesystemBenchmarkRunner) cleanupReferenceTarget(target string, record *filesystemRawRecord) error {
	record.Cleanup.Attempted = true
	if !pathWithinRoot(target, runner.scratchPath) || filepath.Dir(target) != runner.scratchPath {
		return v1.NewError(v1.CodeFailedPrecondition, "filesystem-scratch", "private sample cleanup target is outside the owned scratch")
	}
	if err := runner.scratch.RemoveChild(filepath.Base(target)); err != nil {
		return err
	}
	empty, err := runner.scratch.Empty()
	if err != nil || !empty {
		if err != nil {
			return err
		}
		return v1.NewError(v1.CodeInternal, "filesystem-scratch", "private sample cleanup left unexpected entries")
	}
	record.Cleanup.PrivateTreeRemoved = true
	record.Cleanup.Complete = true
	return nil
}

type filesystemOverlayState struct {
	sandboxID         string
	containerID       string
	attemptID         string
	sandboxMayExist   bool
	containerMayExist bool
	startSent         bool
	naturalExit       bool
}

// runOverlaySample creates one fresh image-backed Attempt, observes usage only
// through public API, waits for natural stop, parses public logs, then cleans up.
func (runner *filesystemBenchmarkRunner) runOverlaySample(ctx context.Context, sample sampleContext, record *filesystemRawRecord) filesystemSampleOutcome {
	state := filesystemOverlayState{}
	lifecycleErr := runner.executeOverlayLifecycle(ctx, sample, record, &state)
	cleanupErr := runner.cleanupOverlaySample(ctx, sample, record, &state, lifecycleErr)
	eventErr := runner.collectFilesystemEvents(ctx, record)
	return filesystemSampleOutcome{lifecycleErr: lifecycleErr, cleanupErr: cleanupErr, eventErr: eventErr}
}

// executeOverlayLifecycle performs the successful path without using Kill as
// a completion mechanism; all daemon-managed objects stay behind public calls.
func (runner *filesystemBenchmarkRunner) executeOverlayLifecycle(ctx context.Context, sample sampleContext, record *filesystemRawRecord, state *filesystemOverlayState) error {
	var err error
	state.sandboxID, err = runner.newFilesystemResourceID("sandbox")
	if err != nil {
		return err
	}
	state.containerID, err = runner.newFilesystemResourceID("container")
	if err != nil {
		return err
	}
	state.attemptID, err = runner.newFilesystemResourceID("attempt")
	if err != nil {
		return err
	}

	operationID, err := runner.beginFilesystemOperation(sample, record, "sandbox.create", "sandbox", state.sandboxID, false)
	if err != nil {
		return err
	}
	state.sandboxMayExist = true
	sandboxResponse, callErr := runner.client.CreateSandbox(ctx, operationID, v1.CreateSandboxRequest{SandboxID: state.sandboxID, Spec: *runner.scenario.Filesystem.Sandbox})
	if err := runner.finishFilesystemOperation(record, operationID, sandboxResponse.Operation, callErr); err != nil {
		return err
	}
	if sandboxResponse.Sandbox.ID != state.sandboxID || sandboxResponse.Sandbox.Status.Phase != "ready" {
		return v1.NewError(v1.CodeFailedPrecondition, "sandbox", "create response did not confirm the requested Ready Sandbox")
	}

	process, err := filesystemContainerProcess(runner.scenario.Filesystem.Workload)
	if err != nil {
		return err
	}
	request := v1.CreateContainerRequest{
		SandboxID: state.sandboxID, ContainerID: state.containerID, AttemptID: state.attemptID,
		ImageDigest: runner.fixture.ManifestDigest, Process: process,
	}
	operationID, err = runner.beginFilesystemOperation(sample, record, "container.create", "container", state.containerID, true)
	if err != nil {
		return err
	}
	state.containerMayExist = true
	runner.expectations[operationID].attemptID = state.attemptID
	containerResponse, callErr := runner.client.CreateContainer(ctx, operationID, state.sandboxID, request)
	if err := runner.finishFilesystemOperation(record, operationID, containerResponse.Operation, callErr); err != nil {
		return err
	}
	if err := validateFilesystemContainerIdentity(containerResponse.Container, *state, runner.fixture.ManifestDigest, "created"); err != nil {
		return err
	}
	before, err := runner.client.GetContainerFilesystemUsage(ctx, state.containerID, state.attemptID)
	if err != nil {
		return err
	}
	if err := validateOverlayFilesystemUsage(before, *state, runner.fixture.ManifestDigest, "created", ""); err != nil {
		return err
	}
	record.BeforeUsage = overlayUsageEvidence(before)

	operationID, err = runner.beginFilesystemOperation(sample, record, "container.start", "container", state.containerID, false)
	if err != nil {
		return err
	}
	state.startSent = true
	startResponse, callErr := runner.client.StartContainer(ctx, operationID, state.containerID)
	if err := runner.finishFilesystemOperation(record, operationID, startResponse.Operation, callErr); err != nil {
		return err
	}
	if startResponse.Container.ID != state.containerID || startResponse.Container.AttemptID != state.attemptID || startResponse.Container.SandboxID != state.sandboxID ||
		(startResponse.Container.Status.Phase != "running" && startResponse.Container.Status.Phase != "stopped") {
		return v1.NewError(v1.CodeFailedPrecondition, "container", "start response did not preserve the requested Attempt identity")
	}
	stopped := startResponse.Container
	if stopped.Status.Phase != "stopped" {
		stopped, err = runner.waitForNaturalStop(ctx, *state)
		if err != nil {
			return err
		}
	}
	if err := validateNaturalFilesystemExit(stopped, *state, runner.fixture.ManifestDigest); err != nil {
		return err
	}
	state.naturalExit = true
	after, err := runner.client.GetContainerFilesystemUsage(ctx, state.containerID, state.attemptID)
	if err != nil {
		return err
	}
	if err := validateOverlayFilesystemUsage(after, *state, runner.fixture.ManifestDigest, "stopped", before.FilesystemInstanceID); err != nil {
		return err
	}
	record.AfterUsage = overlayUsageEvidence(after)
	result, err := runner.readOverlayWorkloadResult(ctx, *state)
	if err != nil {
		return err
	}
	if err := validateFilesystemWorkloadResult(runner.scenario.Filesystem.Workload, runner.fixture, result); err != nil {
		return err
	}
	record.WorkloadResult = &result
	return nil
}

// filesystemContainerProcess builds the only in-container argv from canonical
// scenario data; argv is sent to the daemon but never serialized into raw-v7.
func filesystemContainerProcess(spec fsbench.WorkloadSpec) (v1.ProcessSpec, error) {
	canonical, err := spec.CanonicalJSON()
	if err != nil {
		return v1.ProcessSpec{}, err
	}
	process := v1.ProcessSpec{
		Argv:             []string{"/bin/mydocker-fs-workload", "--fs-workload", "--spec-base64", base64.StdEncoding.EncodeToString(canonical)},
		WorkingDirectory: fsbench.DefaultWorkRoot,
		Termination:      v1.TerminationPolicy{Signal: "SIGTERM", GracePeriodNanoseconds: int64(2 * time.Second), EscalationSignal: "SIGKILL"},
	}
	if err := process.Validate(); err != nil {
		return v1.ProcessSpec{}, err
	}
	return process, nil
}

// validateFilesystemContainerIdentity binds every public projection to the
// fresh Sandbox/Container/Attempt and immutable fixture manifest.
func validateFilesystemContainerIdentity(container v1.Container, state filesystemOverlayState, digest, phase string) error {
	if container.ID != state.containerID || container.SandboxID != state.sandboxID || container.AttemptID != state.attemptID || container.Spec.ImageDigest != digest || container.Status.Phase != phase {
		return v1.NewError(v1.CodeFailedPrecondition, "container", "public Container projection changed filesystem sample identity")
	}
	return nil
}

// waitForNaturalStop polls the public Container projection until the fixture
// exits by itself or a bounded five-minute wait/context expires.
func (runner *filesystemBenchmarkRunner) waitForNaturalStop(ctx context.Context, state filesystemOverlayState) (v1.Container, error) {
	waitContext, cancel := context.WithTimeout(ctx, filesystemExitTimeout)
	defer cancel()
	for {
		response, err := runner.client.GetContainer(waitContext, state.containerID)
		if err != nil {
			return v1.Container{}, err
		}
		container := response.Container
		if container.ID != state.containerID || container.SandboxID != state.sandboxID || container.AttemptID != state.attemptID || container.Spec.ImageDigest != runner.fixture.ManifestDigest {
			return v1.Container{}, v1.NewError(v1.CodeFailedPrecondition, "container", "poll response changed filesystem sample identity")
		}
		if container.Status.Phase == "stopped" {
			return container, nil
		}
		if container.Status.Phase != "running" {
			return v1.Container{}, v1.NewError(v1.CodeFailedPrecondition, "container", "workload left Running without reaching Stopped")
		}
		timer := time.NewTimer(filesystemPollInterval)
		select {
		case <-waitContext.Done():
			timer.Stop()
			return v1.Container{}, v1.NewError(v1.CodeUnavailable, "container", "timed out waiting for natural workload exit")
		case <-timer.C:
		}
	}
}

// validateNaturalFilesystemExit requires an ordinary zero exit and complete
// outcome evidence; a signal or OOM can never qualify as workload completion.
func validateNaturalFilesystemExit(container v1.Container, state filesystemOverlayState, digest string) error {
	if err := validateFilesystemContainerIdentity(container, state, digest, "stopped"); err != nil {
		return err
	}
	outcome := container.Status.Outcome
	if outcome.Presence != "captured" || outcome.ExitCode == nil || *outcome.ExitCode != 0 || outcome.Signal != "" || outcome.OOM != "false" || outcome.StartedAt == nil || outcome.FinishedAt == nil || outcome.RunningDurationNanoseconds == nil {
		return v1.NewError(v1.CodeFailedPrecondition, "container.outcome", "filesystem workload did not exit naturally with code zero")
	}
	return nil
}

// validateOverlayFilesystemUsage requires exact Attempt/image/phase identity,
// the stable writable-upper contract, and an unchanged filesystem instance.
func validateOverlayFilesystemUsage(response v1.ContainerFilesystemUsageResponse, state filesystemOverlayState, digest, phase, instanceID string) error {
	if err := response.Validate(); err != nil || response.ContainerID != state.containerID || response.AttemptID != state.attemptID || response.ImageDigest != digest || response.ContainerPhase != phase {
		return v1.NewError(v1.CodeFailedPrecondition, "filesystem_usage", "public filesystem usage changed sample identity or contract")
	}
	if instanceID != "" && response.FilesystemInstanceID != instanceID {
		return v1.NewError(v1.CodeFailedPrecondition, "filesystem_usage", "writable filesystem instance changed within one Attempt")
	}
	return nil
}

// overlayUsageEvidence projects the public writable-upper response verbatim
// except for Container/Attempt IDs already represented by operation evidence.
func overlayUsageEvidence(response v1.ContainerFilesystemUsageResponse) *filesystemUsageEvidence {
	profile := response.MountProfile
	profile.OptionNames = append([]string(nil), profile.OptionNames...)
	return &filesystemUsageEvidence{
		Origin: "daemon_public_container_filesystem_usage", Method: response.Usage.Method, Scope: response.Usage.Scope,
		ApparentBytes: response.Usage.ApparentBytes, AllocatedBytes: response.Usage.AllocatedBytes,
		Inodes: response.Usage.Inodes, FilesystemInstanceID: response.FilesystemInstanceID, MountProfile: &profile,
	}
}

// readOverlayWorkloadResult gathers bounded public frames, requires no stderr,
// and accepts exactly one canonical path-free workload JSON line on stdout.
func (runner *filesystemBenchmarkRunner) readOverlayWorkloadResult(ctx context.Context, state filesystemOverlayState) (fsbench.WorkloadResult, error) {
	var stdout bytes.Buffer
	var after v1.LogCursor
	for page := 0; page < maximumFilesystemLogPages; page++ {
		response, err := runner.client.Logs(ctx, state.containerID, state.attemptID, after, 100)
		if err != nil {
			return fsbench.WorkloadResult{}, err
		}
		if err := response.Validate(); err != nil {
			return fsbench.WorkloadResult{}, v1.NewError(v1.CodeInternal, "logs", "public workload logs violate their closed contract")
		}
		for _, frame := range response.Frames {
			if frame.ContainerID != state.containerID || frame.AttemptID != state.attemptID {
				return fsbench.WorkloadResult{}, v1.NewError(v1.CodeInternal, "logs", "public workload logs changed Attempt identity")
			}
			if frame.Stream == "stderr" {
				return fsbench.WorkloadResult{}, v1.NewError(v1.CodeFailedPrecondition, "logs", "filesystem workload emitted stderr")
			}
			if stdout.Len()+len(frame.Payload) > fsbench.MaxWorkloadResultBytes {
				return fsbench.WorkloadResult{}, v1.NewError(v1.CodeFailedPrecondition, "logs", "filesystem workload stdout exceeds its bound")
			}
			_, _ = stdout.Write(frame.Payload)
		}
		after = response.NextCursor
		if !response.HasMore {
			result, err := fsbench.ParseWorkloadResultLine(stdout.Bytes())
			if err != nil {
				return fsbench.WorkloadResult{}, v1.NewError(v1.CodeFailedPrecondition, "logs", "filesystem workload stdout is not one canonical result line")
			}
			return result, nil
		}
	}
	return fsbench.WorkloadResult{}, v1.NewError(v1.CodeUnavailable, "logs", "filesystem workload log page limit exceeded")
}

// cleanupOverlaySample removes a possibly persisted Attempt and Sandbox after
// success or failure; Kill is issued only as failure recovery for a live/unknown process.
func (runner *filesystemBenchmarkRunner) cleanupOverlaySample(ctx context.Context, sample sampleContext, record *filesystemRawRecord, state *filesystemOverlayState, lifecycleErr error) error {
	record.Cleanup.Attempted = true
	record.Cleanup.NaturalExit = state.naturalExit
	record.Cleanup.PrivateTreeRemoved = true
	var cleanupErr error
	if state.containerMayExist && state.startSent && !state.naturalExit && lifecycleErr != nil {
		needsKill := true
		if response, err := runner.client.GetContainer(ctx, state.containerID); err == nil && response.Container.ID == state.containerID && response.Container.AttemptID == state.attemptID && response.Container.Status.Phase == "stopped" {
			needsKill = false
		}
		if needsKill {
			operationID, err := runner.beginFilesystemOperation(sample, record, "container.kill", "container", state.containerID, false)
			if err == nil {
				record.Cleanup.OperationIDs = append(record.Cleanup.OperationIDs, operationID)
				response, callErr := runner.client.KillContainer(ctx, operationID, state.containerID, v1.TerminationPolicy{
					Signal: "SIGTERM", GracePeriodNanoseconds: int64(2 * time.Second), EscalationSignal: "SIGKILL",
				})
				err = runner.finishFilesystemOperation(record, operationID, response.Operation, callErr)
				if err == nil {
					record.Cleanup.ForcedTermination = true
				}
			}
			cleanupErr = errors.Join(cleanupErr, err)
		}
	}
	if state.containerMayExist {
		operationID, err := runner.beginFilesystemOperation(sample, record, "container.delete", "container", state.containerID, false)
		if err == nil {
			record.Cleanup.OperationIDs = append(record.Cleanup.OperationIDs, operationID)
			response, callErr := runner.client.DeleteContainer(ctx, operationID, state.containerID)
			err = runner.finishFilesystemOperation(record, operationID, &response.Operation, callErr)
			if err == nil {
				record.Cleanup.ContainerDeleted = true
			}
		}
		cleanupErr = errors.Join(cleanupErr, err)
	} else {
		record.Cleanup.ContainerDeleted = true
	}
	if state.sandboxMayExist {
		operationID, err := runner.beginFilesystemOperation(sample, record, "sandbox.stop", "sandbox", state.sandboxID, false)
		if err == nil {
			record.Cleanup.OperationIDs = append(record.Cleanup.OperationIDs, operationID)
			response, callErr := runner.client.StopSandbox(ctx, operationID, state.sandboxID)
			err = runner.finishFilesystemOperation(record, operationID, response.Operation, callErr)
			if err == nil {
				record.Cleanup.SandboxStopped = true
			}
		}
		cleanupErr = errors.Join(cleanupErr, err)
		operationID, err = runner.beginFilesystemOperation(sample, record, "sandbox.delete", "sandbox", state.sandboxID, false)
		if err == nil {
			record.Cleanup.OperationIDs = append(record.Cleanup.OperationIDs, operationID)
			response, callErr := runner.client.DeleteSandbox(ctx, operationID, state.sandboxID)
			err = runner.finishFilesystemOperation(record, operationID, &response.Operation, callErr)
			if err == nil {
				record.Cleanup.SandboxDeleted = true
			}
		}
		cleanupErr = errors.Join(cleanupErr, err)
	} else {
		record.Cleanup.SandboxStopped = true
		record.Cleanup.SandboxDeleted = true
	}
	record.Cleanup.Complete = cleanupErr == nil && record.Cleanup.ContainerDeleted && record.Cleanup.SandboxStopped && record.Cleanup.SandboxDeleted
	return cleanupErr
}

// beginFilesystemOperation generates fresh durable identity before the first
// request attempt and registers exact event target/stage expectations.
func (runner *filesystemBenchmarkRunner) beginFilesystemOperation(sample sampleContext, record *filesystemRawRecord, action, targetKind, targetID string, filesystemCreate bool) (string, error) {
	operationID, err := runner.ids("operation")
	if err != nil {
		return "", v1.NewError(v1.CodeInternal, "operation_id", "cannot generate filesystem operation identity")
	}
	if err := v1.ValidateOperationID(operationID); err != nil {
		return "", v1.NewError(v1.CodeInternal, "operation_id", "generated filesystem operation identity is invalid")
	}
	if _, duplicate := runner.operationIDs[operationID]; duplicate {
		return "", v1.NewError(v1.CodeInternal, "operation_id", "generated filesystem operation identity is not fresh")
	}
	runner.operationIDs[operationID] = struct{}{}
	evidence := filesystemOperationEvidence{OperationID: operationID, Action: action, TargetKind: targetKind, TargetID: targetID, APIResult: "unknown"}
	record.Operations = append(record.Operations, evidence)
	expectation := &filesystemOperationExpectation{evidence: evidence, lastFilesystemStage: -1}
	expectation.required = true
	if !filesystemCreate {
		expectation.lastFilesystemStage = 2
	}
	runner.expectations[operationID] = expectation
	_ = sample
	return operationID, nil
}

// finishFilesystemOperation validates the returned public Operation while
// preserving the pre-send terminal-event requirement when the response is lost.
func (runner *filesystemBenchmarkRunner) finishFilesystemOperation(record *filesystemRawRecord, operationID string, operation *v1.Operation, callErr error) error {
	expectation := runner.expectations[operationID]
	if expectation == nil {
		return v1.NewError(v1.CodeInternal, "operation_id", "filesystem operation expectation is missing")
	}
	if callErr != nil {
		setFilesystemOperationResult(record, operationID, "response_unavailable")
		expectation.evidence.APIResult = "response_unavailable"
		return callErr
	}
	if operation == nil || operation.Validate() != nil || operation.ID != operationID || operation.Target.Kind != expectation.evidence.TargetKind || operation.Target.ID != expectation.evidence.TargetID {
		return v1.NewError(v1.CodeInternal, "operation", "public mutation response changed operation identity")
	}
	wantType := expectation.evidence.Action[strings.LastIndex(expectation.evidence.Action, ".")+1:]
	if operation.Type != wantType || (operation.Result != "succeeded" && operation.Result != "noop") {
		return v1.NewError(v1.CodeInternal, "operation", "public mutation response has an unexpected verb or result")
	}
	expectation.evidence.APIResult = operation.Result
	setFilesystemOperationResult(record, operationID, operation.Result)
	return nil
}

// setFilesystemOperationResult updates the one raw operation row registered
// before the request and silently leaves no alias to caller-owned memory.
func setFilesystemOperationResult(record *filesystemRawRecord, operationID, result string) {
	for index := range record.Operations {
		if record.Operations[index].OperationID == operationID {
			record.Operations[index].APIResult = result
			return
		}
	}
}

// newFilesystemResourceID validates unique path-segment-safe identities for
// every fresh warmup and formal Sandbox, Container, and Attempt.
func (runner *filesystemBenchmarkRunner) newFilesystemResourceID(prefix string) (string, error) {
	id, err := runner.ids(prefix)
	if err != nil {
		return "", v1.NewError(v1.CodeInternal, prefix+"_id", "cannot generate filesystem resource identity")
	}
	if err := v1.ValidateResourceID(prefix+"_id", id); err != nil {
		return "", v1.NewError(v1.CodeInternal, prefix+"_id", "generated filesystem resource identity is invalid")
	}
	if _, duplicate := runner.resourceIDs[id]; duplicate {
		return "", v1.NewError(v1.CodeInternal, prefix+"_id", "generated filesystem resource identity is not fresh")
	}
	runner.resourceIDs[id] = struct{}{}
	return id, nil
}

// collectFilesystemEvents pages once from the prior sample boundary, projects
// only owned operations, and verifies terminal plus create-stage completeness.
func (runner *filesystemBenchmarkRunner) collectFilesystemEvents(ctx context.Context, record *filesystemRawRecord) error {
	owned := make(map[string]struct{}, len(record.Operations))
	for _, operation := range record.Operations {
		owned[operation.OperationID] = struct{}{}
	}
	after := runner.eventAfter
	for page := 0; page < maxEventPages; page++ {
		response, err := runner.client.Events(ctx, after, 500)
		if err != nil {
			return err
		}
		for _, event := range response.Events {
			if _, ok := owned[event.OperationID]; !ok {
				continue
			}
			if err := runner.recordFilesystemEvent(record, event); err != nil {
				return err
			}
		}
		after = response.NextResumeToken
		runner.eventAfter = after
		if !response.HasMore {
			for operationID := range owned {
				expectation := runner.expectations[operationID]
				if expectation.required && !expectation.complete {
					return v1.NewError(v1.CodeUnavailable, "events", "successful filesystem operation is missing terminal evidence")
				}
			}
			record.EventEvidenceComplete = true
			return nil
		}
	}
	return v1.NewError(v1.CodeUnavailable, "events", "event page limit exceeded during filesystem benchmark")
}

// recordFilesystemEvent validates one stripped public event and explicitly
// labels snapshot_prepare as a combined image/ensure/provider boundary.
func (runner *filesystemBenchmarkRunner) recordFilesystemEvent(record *filesystemRawRecord, event v1.Event) error {
	if err := event.Validate(); err != nil {
		return v1.NewError(v1.CodeInternal, "events", "filesystem event violates the public contract")
	}
	expectation := runner.expectations[event.OperationID]
	if expectation == nil || event.Type != expectation.evidence.Action[strings.LastIndex(expectation.evidence.Action, ".")+1:] || event.Target.Kind != expectation.evidence.TargetKind || event.Target.ID != expectation.evidence.TargetID {
		return v1.NewError(v1.CodeInternal, "events", "filesystem event changed operation target or verb")
	}
	if expectation.evidence.Action == "container.create" {
		attemptFound := false
		for _, resource := range event.Resources {
			attemptFound = attemptFound || resource.Kind == "attempt" && resource.ID == expectation.attemptID
		}
		if !attemptFound {
			return v1.NewError(v1.CodeInternal, "events", "filesystem create event omits the fresh Attempt identity")
		}
	}
	projected := filesystemEventEvidence{
		Sequence: event.Sequence, OperationID: event.OperationID, Type: event.Type, Target: event.Target,
		Resources: append([]v1.ResourceRef(nil), event.Resources...), Stage: event.Stage, Result: event.Result,
		Reason: event.Reason, OccurredAt: event.OccurredAt, DurationNanoseconds: event.DurationNanoseconds,
	}
	if event.Stage == "snapshot_prepare" {
		projected.SemanticBoundary = filesystemSnapshotBoundary
	}
	record.Events = append(record.Events, projected)
	if event.Stage == "complete" {
		terminalResult := event.Result == "succeeded" || event.Result == "noop" || event.Result == "failed"
		knownAPIResult := expectation.evidence.APIResult == "succeeded" || expectation.evidence.APIResult == "noop"
		if !terminalResult || expectation.complete || (knownAPIResult && event.Result != expectation.evidence.APIResult) {
			return v1.NewError(v1.CodeInternal, "events", "filesystem operation terminal evidence is duplicate or disagrees with API result")
		}
		terminalSucceeded := event.Result == "succeeded" || event.Result == "noop"
		if terminalSucceeded && expectation.evidence.Action == "container.create" && !allFilesystemBenchmarkStages(expectation.createFilesystemStages) {
			return v1.NewError(v1.CodeUnavailable, "events", "successful filesystem create completed before all provider-boundary evidence")
		}
		expectation.complete = true
		return nil
	}
	if expectation.complete {
		return v1.NewError(v1.CodeInternal, "events", "filesystem operation emitted stage evidence after its terminal event")
	}
	if expectation.evidence.Action != "container.create" {
		return nil
	}
	stageIndex := -1
	for index, stage := range imageLifecycleEventStages {
		if event.Stage == stage {
			stageIndex = index
			break
		}
	}
	if stageIndex < 0 {
		return nil
	}
	if expectation.createFilesystemStages[stageIndex] || stageIndex <= expectation.lastFilesystemStage || event.Result != "pending" || event.DurationNanoseconds == nil {
		return v1.NewError(v1.CodeUnavailable, "events", "filesystem provider-boundary stages are missing, duplicate, or out of order")
	}
	expectation.createFilesystemStages[stageIndex] = true
	expectation.lastFilesystemStage = stageIndex
	return nil
}

// allFilesystemBenchmarkStages reports whether create emitted snapshot,
// Overlay mount, and bundle preparation boundaries exactly once in order.
func allFilesystemBenchmarkStages(stages [3]bool) bool {
	return stages[0] && stages[1] && stages[2]
}

// scenarioIdentity returns the canonical path-free schema-v4 input identity.
func (runner *filesystemBenchmarkRunner) scenarioIdentity() scenarioIdentity {
	return scenarioIdentity{Name: runner.scenario.Name, Version: runner.scenario.Version, DigestSHA256: runner.scenarioDigest}
}

// emit writes one closed raw-v7 line without routing through legacy raw schemas.
func (runner *filesystemBenchmarkRunner) emit(record filesystemRawRecord) error {
	record.SchemaVersion = filesystemRawSchemaVersion
	if err := runner.encoder.Encode(record); err != nil {
		return v1.NewError(v1.CodeInternal, "output", "cannot append filesystem raw evidence")
	}
	return nil
}

// emitSummary seals counts, event/cleanup status, and the environment/sample
// eligibility gates after scratch removal has been attempted.
func (runner *filesystemBenchmarkRunner) emitSummary(runErr error, scratchRemoved bool) error {
	lifecycleSuccess := !runner.lifecycleFailed && runner.completedWarmups == runner.scenario.WarmupAttempts && runner.completedFormal == runner.scenario.Samples
	cleanupComplete := runner.allCleanupComplete && scratchRemoved
	reasons := append([]string(nil), runner.baseReasons...)
	if runErr != nil {
		reasons = append(reasons, "run_failed")
	}
	if !runner.allEventsComplete {
		reasons = append(reasons, "event_evidence_incomplete")
	}
	if !runner.allCleanupComplete {
		reasons = append(reasons, "sample_cleanup_incomplete")
	}
	if !scratchRemoved {
		reasons = append(reasons, "scratch_cleanup_incomplete")
	}
	reasons = sortedUniqueStrings(reasons)
	record := filesystemRawRecord{
		SchemaVersion: filesystemRawSchemaVersion, RecordType: "run_summary", ExperimentID: runner.experimentID,
		Scenario: runner.scenarioIdentity(), Environment: runner.environment, Classification: runner.scenario.Classification,
		SampleIndex: -1, Formal: false, Arm: runner.scenario.Filesystem.Arm, Fixture: runner.fixture,
		Workload: runner.scenario.Filesystem.Workload, Operations: []filesystemOperationEvidence{}, Events: []filesystemEventEvidence{},
		EventEvidenceComplete: runner.allEventsComplete,
		Cleanup: filesystemCleanupEvidence{
			Attempted: true, NaturalExit: runner.allNaturalExit, ForcedTermination: runner.anyForcedTermination,
			PrivateTreeRemoved: scratchRemoved, Complete: cleanupComplete,
		},
		Success: runErr == nil && lifecycleSuccess && cleanupComplete && runner.allEventsComplete,
		Summary: &filesystemRunSummary{
			Completed: true, LifecycleSuccess: lifecycleSuccess, EventEvidenceComplete: runner.allEventsComplete,
			CleanupComplete: cleanupComplete, ExpectedWarmups: runner.scenario.WarmupAttempts, CompletedWarmups: runner.completedWarmups,
			ExpectedFormalSamples: runner.scenario.Samples, CompletedFormalSamples: runner.completedFormal,
		},
		Comparison: filesystemComparisonEvidence{
			Eligible:        runErr == nil && lifecycleSuccess && cleanupComplete && runner.allEventsComplete && len(reasons) == 0,
			EvidenceQuality: "debug", Limitations: runner.comparisonLimitations(), IneligibilityReasons: reasons,
		},
	}
	if record.Comparison.Eligible {
		record.Comparison.EvidenceQuality = "baseline"
	}
	if runErr != nil {
		errorEvidence := filesystemStableError(runErr)
		record.Error = &errorEvidence
	}
	return runner.emit(record)
}

// comparisonLimitations returns the fixed cross-arm caveats and adds the
// operator-attested cache limitation for cold samples without mutating globals.
func (runner *filesystemBenchmarkRunner) comparisonLimitations() []string {
	limitations := append([]string(nil), filesystemLimitations...)
	if runner.scenario.Classification == "cold" {
		limitations = append(limitations, filesystemColdCacheLimitation)
	}
	sort.Strings(limitations)
	return limitations
}

// filesystemStableError maps any joined/local/remote failure to a bounded code
// and category, deliberately discarding fields, messages, and causes.
func filesystemStableError(err error) filesystemErrorEvidence {
	var typed *v1.Error
	if errors.As(err, &typed) && typed.Code.Valid() {
		return filesystemErrorEvidence{Code: typed.Code, Category: "public_or_validated_failure"}
	}
	return filesystemErrorEvidence{Code: v1.CodeInternal, Category: "unclassified_internal_failure"}
}

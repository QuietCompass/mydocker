package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"strings"
	"time"

	"mydocker/evaluation/fsbench"
)

type evaluationOwnedModeOptions struct {
	prepareTarget  string
	workload       bool
	lifecycleProbe bool
	specBase64     string
	workRoot       string
}

// runEvaluationOwnedMode handles strict evaluator-owned commands before the
// legacy scenario parser can connect to mydockerd or create its raw output.
func runEvaluationOwnedMode(ctx context.Context, args []string, stdout, stderr io.Writer) (bool, int) {
	return runEvaluationOwnedModeWithProbeDuration(ctx, args, stdout, stderr, fsbench.MaxLifecycleProbeDuration)
}

// runEvaluationOwnedModeWithProbeDuration keeps the production five-minute
// bound injectable for fast CLI dispatch tests without weakening the real mode.
func runEvaluationOwnedModeWithProbeDuration(ctx context.Context, args []string, stdout, stderr io.Writer, probeDuration time.Duration) (bool, int) {
	if !evaluationOwnedModeRequested(args) {
		return false, 0
	}
	options, err := parseEvaluationOwnedModeOptions(args)
	if err != nil {
		return true, writeRunError(stderr, err)
	}
	switch {
	case options.prepareTarget != "":
		identity, err := fsbench.PrepareCurrentExecutable(options.prepareTarget)
		if err != nil {
			return true, writeRunError(stderr, err)
		}
		if err := json.NewEncoder(stdout).Encode(identity); err != nil {
			return true, writeRunError(stderr, errors.New("cannot emit fixture identity"))
		}
		return true, 0
	case options.workload:
		spec, err := fsbench.ParseSpecBase64(options.specBase64)
		if err != nil {
			return true, writeRunError(stderr, invalidArgument("spec-base64", err.Error()))
		}
		selfDigest, err := fsbench.CurrentExecutableDigest()
		if err != nil {
			return true, writeRunError(stderr, err)
		}
		result, err := fsbench.RunWorkload(spec, options.workRoot, selfDigest)
		if err != nil {
			return true, writeRunError(stderr, err)
		}
		if err := json.NewEncoder(stdout).Encode(result); err != nil {
			return true, writeRunError(stderr, errors.New("cannot emit workload result"))
		}
		return true, 0
	case options.lifecycleProbe:
		if err := fsbench.RunLifecycleProbe(ctx, stdout, probeDuration); err != nil {
			return true, writeRunError(stderr, err)
		}
		return true, 0
	default:
		return true, writeRunError(stderr, invalidArgument("arguments", "exactly one evaluator-owned mode is required"))
	}
}

// evaluationOwnedModeRequested recognizes only the private fixture/workload
// vocabulary and leaves all legacy scenario flags untouched.
func evaluationOwnedModeRequested(args []string) bool {
	for _, argument := range args {
		name := argument
		if equals := strings.IndexByte(name, '='); equals >= 0 {
			name = name[:equals]
		}
		switch name {
		case "--prepare-filesystem-fixture", "-prepare-filesystem-fixture", "--fs-workload", "-fs-workload", "--lifecycle-probe", "-lifecycle-probe", "--spec-base64", "-spec-base64", "--work-root", "-work-root":
			return true
		}
	}
	return false
}

// parseEvaluationOwnedModeOptions accepts no scenario, transport, output, or
// positional flags and enforces three mutually exclusive command shapes.
func parseEvaluationOwnedModeOptions(args []string) (evaluationOwnedModeOptions, error) {
	options := evaluationOwnedModeOptions{workRoot: fsbench.DefaultWorkRoot}
	flagCounts, err := evaluationOwnedFlagCounts(args)
	if err != nil {
		return evaluationOwnedModeOptions{}, err
	}
	for _, count := range flagCounts {
		if count != 1 {
			return evaluationOwnedModeOptions{}, invalidArgument("arguments", "evaluator-owned flags may be supplied exactly once")
		}
	}
	flags := flag.NewFlagSet("mydocker-eval-filesystem", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&options.prepareTarget, "prepare-filesystem-fixture", "", "new evaluator-owned fixture directory")
	flags.BoolVar(&options.workload, "fs-workload", false, "run the embedded filesystem workload")
	flags.BoolVar(&options.lifecycleProbe, "lifecycle-probe", false, "run the bounded lifecycle readiness probe")
	flags.StringVar(&options.specBase64, "spec-base64", "", "canonical workload spec as strict base64")
	flags.StringVar(&options.workRoot, "work-root", fsbench.DefaultWorkRoot, "private native harness work root")
	if err := flags.Parse(args); err != nil {
		return evaluationOwnedModeOptions{}, invalidArgument("arguments", "invalid evaluator-owned flag syntax")
	}
	if flags.NArg() != 0 {
		return evaluationOwnedModeOptions{}, invalidArgument("arguments", "positional arguments are not supported")
	}
	selected := 0
	if options.prepareTarget != "" {
		selected++
	}
	if options.workload {
		selected++
	}
	if options.lifecycleProbe {
		selected++
	}
	if selected != 1 {
		return evaluationOwnedModeOptions{}, invalidArgument("arguments", "exactly one evaluator-owned mode is required")
	}
	switch {
	case options.prepareTarget != "":
		if len(flagCounts) != 1 || flagCounts["prepare-filesystem-fixture"] != 1 {
			return evaluationOwnedModeOptions{}, invalidArgument("arguments", "fixture preparation accepts no workload flags")
		}
	case options.workload:
		if options.specBase64 == "" {
			return evaluationOwnedModeOptions{}, invalidArgument("spec-base64", "is required for --fs-workload")
		}
		for name := range flagCounts {
			if name != "fs-workload" && name != "spec-base64" && name != "work-root" {
				return evaluationOwnedModeOptions{}, invalidArgument("arguments", "filesystem workload contains an incompatible mode flag")
			}
		}
	case options.lifecycleProbe:
		if len(args) != 1 || args[0] != "--lifecycle-probe" {
			return evaluationOwnedModeOptions{}, invalidArgument("arguments", "--lifecycle-probe accepts no other flags")
		}
	}
	return options, nil
}

// evaluationOwnedFlagCounts normalizes the known double-dash vocabulary,
// rejects single-dash aliases, and supplies duplicate evidence to strict parsing.
func evaluationOwnedFlagCounts(args []string) (map[string]int, error) {
	counts := make(map[string]int)
	for _, argument := range args {
		if !strings.HasPrefix(argument, "-") {
			continue
		}
		name := argument
		if equals := strings.IndexByte(name, '='); equals >= 0 {
			name = name[:equals]
		}
		if !strings.HasPrefix(name, "--") {
			return nil, invalidArgument("arguments", "evaluator-owned modes require double-dash flags")
		}
		name = strings.TrimPrefix(name, "--")
		counts[name]++
	}
	return counts, nil
}

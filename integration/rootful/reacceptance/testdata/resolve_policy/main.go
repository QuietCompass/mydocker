// Command resolve_policy emits launch intent for offline comparison with original
// guest evidence. It invokes only the pure production policy resolvers.
package main

import (
	"encoding/json"
	"fmt"
	"os"

	"mydocker/internal/rootfsview"
	"mydocker/internal/security"
)

type selectors struct {
	Scope                  string
	UID, GID               uint32
	Filters, Guard, Rootfs string
}

type resolved struct {
	AppArmor     security.ExecutorAppArmorPolicy
	ControlRoot  string
	FilterStack  []string
	Rootfs       rootfsview.Plan
	RootfsSHA256 string
}

// resolve regenerates all policy inputs from the archived Create selectors, with
// the storage guard, executor filter and command supplement in their install order.
func resolve(input selectors) (resolved, error) {
	var result resolved
	policy, err := security.ResolveExecutorAppArmorExternal(input.Scope, input.UID, input.GID)
	if err != nil {
		return result, err
	}
	filters, err := security.ResolveExecutorFilters(input.Filters)
	if err != nil {
		return result, err
	}
	guard, err := security.ResolveStorageGuard(input.Guard)
	if err != nil {
		return result, err
	}
	plan, err := rootfsview.Resolve(input.Rootfs)
	if err != nil {
		return result, err
	}
	digest, err := plan.EvidenceDigest()
	if err != nil {
		return result, err
	}
	return resolved{AppArmor: policy, ControlRoot: security.ExecutorControlRoot, FilterStack: []string{guard.Seccomp.SHA256, filters.Executor.SHA256, filters.Command.SHA256}, Rootfs: plan, RootfsSHA256: digest}, nil
}

// main reads a single set of profile selectors from the evidence reader and
// emits the resolved policy. The process never installs or exercises the policy.
func main() {
	var input selectors
	if err := json.NewDecoder(os.Stdin).Decode(&input); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	result, err := resolve(input)
	if err == nil {
		err = json.NewEncoder(os.Stdout).Encode(result)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

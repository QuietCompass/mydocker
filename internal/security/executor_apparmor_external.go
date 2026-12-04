package security

import "strings"

// ExecutorAppArmorExternalV1 is the separately versioned actual external E
// template. It preserves the older fixed-probe template and adds only the
// approved application config read plus explicit retained-oldroot exclusion.
const ExecutorAppArmorExternalV1 = "executor-apparmor-external-v1"

// ExecutorControlRoot is the fixed root-only reversible-pivot directory. Its
// ownership, mount graph and absence from child FDs require separate readback.
const ExecutorControlRoot = "/run/mydocker-executor/control"

// ResolveExecutorAppArmorExternal binds the production external E/A/C labels
// to a fixed source. It performs no load, namespace creation or policy fallback.
func ResolveExecutorAppArmorExternal(scope string, uid, gid uint32) (ExecutorAppArmorPolicy, error) {
	policy, err := ResolveExecutorAppArmor(scope, uid, gid)
	if err != nil {
		return ExecutorAppArmorPolicy{}, err
	}
	policy.SchemaVersion = 2
	policy.Profile = ExecutorAppArmorExternalV1
	policy.ExecutorProfile = "mydocker-external-executor-v1-" + scope
	policy.CommandProfile = policy.ExecutorProfile + "-command"
	policy.CommandLabel = policy.ExecutorProfile + "//&" + policy.CommandProfile
	source := executorAppArmorSource(policy.ExecutorProfile, policy.CommandProfile, policy.CommandLabel)
	source = strings.Replace(source, "# mydocker executor-apparmor-v1;", "# mydocker executor-apparmor-external-v1;", 1)
	source = strings.Replace(source, "  /run/mydocker-executor/config.json r,", "  /run/mydocker-executor/application.json r,", 1)
	// Both profiles receive the explicit denial even though C also denies the
	// whole private tree. The E label also covers the trusted per-command A.
	source = strings.ReplaceAll(source, "  / r,\n", "  / r,\n  deny /run/mydocker-executor/control{,/**} rwklmx,\n")
	policy.Source = source
	policy.SourceSHA256 = executorAppArmorHash([]byte(source))
	return policy, nil
}

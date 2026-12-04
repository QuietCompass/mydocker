//go:build linux && amd64

package security

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"
)

// executorAppArmorFixture renders one deterministic scoped policy without loading a profile or invoking a parser.
func executorAppArmorFixture(t *testing.T) ExecutorAppArmorPolicy {
	t.Helper()
	policy, err := ResolveExecutorAppArmor(strings.Repeat("1", 64), 1000, 1001)
	if err != nil {
		t.Fatal(err)
	}
	return policy
}

// TestExecutorAppArmorRejectsAmbiguousIdentityAndScope prevents root/reserved IDs and policy-name injection before source generation.
func TestExecutorAppArmorRejectsAmbiguousIdentityAndScope(t *testing.T) {
	for _, test := range []struct {
		scope    string
		uid, gid uint32
	}{
		{"", 1000, 1001}, {strings.Repeat("1", 63), 1000, 1001}, {strings.Repeat("a", 65), 1000, 1001}, {strings.Repeat("A", 64), 1000, 1001},
		{strings.Repeat("1", 63) + "\n", 1000, 1001}, {strings.Repeat("1", 63) + "*", 1000, 1001}, {strings.Repeat("1", 63) + "/", 1000, 1001},
		{strings.Repeat("1", 64), 0, 1001}, {strings.Repeat("1", 64), 1000, 0}, {strings.Repeat("1", 64), ^uint32(0), 1001}, {strings.Repeat("1", 64), 1000, ^uint32(0)},
	} {
		actual, err := ResolveExecutorAppArmor(test.scope, test.uid, test.gid)
		if err == nil || !reflect.DeepEqual(actual, ExecutorAppArmorPolicy{}) {
			t.Fatalf("unsafe identity/scope produced source: %#v, %v", test, err)
		}
	}
}

// TestExecutorAppArmorFixedSourceAndEvidence binds the reviewed template, exact compound ordering, pinned ABI bytes and canonical complete metadata.
func TestExecutorAppArmorFixedSourceAndEvidence(t *testing.T) {
	policy := executorAppArmorFixture(t)
	if policy.SourceSHA256 != "8d85ca247be379ce1aede82a0b6dc913724cfb0f93c1f6854b24831415f94a5d" {
		t.Fatalf("source changed: %s", policy.SourceSHA256)
	}
	if policy.PolicyFeatureSHA256 != "e510bb8f6788b45e48de2f859a6f94a7b8416cbac5a1051814cfce925fa911bd" {
		t.Fatal("pinned upstream feature ABI changed")
	}
	if policy.CommandLabel != policy.ExecutorProfile+"//&"+policy.CommandProfile || policy.ExecutorProfile >= policy.CommandProfile {
		t.Fatal("compound label order is not the kernel's same-namespace lexical order")
	}
	if !strings.Contains(policy.Source, "change_profile -> &"+policy.CommandProfile+",") {
		t.Fatal("E lacks its exact one-way stack permission")
	}
	commandSource := strings.Split(policy.Source, "profile \""+policy.CommandProfile+"\"")[1]
	for _, forbidden := range []string{"change_profile", "change_hat", "peer=\"" + policy.ExecutorProfile + "\",\n  unix", "#include", " ux,", " Ux,", " pux,", " pix,"} {
		if strings.Contains(commandSource, forbidden) {
			t.Fatalf("C contains unsafe transition or fallback %q", forbidden)
		}
	}
	for _, required := range []string{"deny /run/mydocker-executor{,/**} rwklmx,", "deny /proc/[0-9]*/** rwklmx,", "deny ptrace (read,trace),", "deny signal (send) peer=\"" + policy.ExecutorProfile + "\",", "signal (send,receive) peer=\"" + policy.CommandLabel + "\","} {
		if !strings.Contains(commandSource, required) {
			t.Fatalf("C lost boundary %q", required)
		}
	}
	abi := ExecutorAppArmorFeatureABI()
	abi[0] = 'X'
	if executorAppArmorHash(ExecutorAppArmorFeatureABI()) != policy.PolicyFeatureSHA256 {
		t.Fatal("returned ABI bytes alias retained policy")
	}
	digest, err := policy.EvidenceDigest()
	if err != nil {
		t.Fatal(err)
	}
	if digest != "e368772fbec9396655e614fa8fbb0bce6481326e13932c1dc53b31a67c4d1971" {
		t.Fatal("canonical AppArmor template evidence changed")
	}
	raw, err := json.Marshal(policy)
	if err != nil {
		t.Fatal(err)
	}
	var roundtrip ExecutorAppArmorPolicy
	if err := json.Unmarshal(raw, &roundtrip); err != nil {
		t.Fatal(err)
	}
	if got, err := roundtrip.EvidenceDigest(); err != nil || got != digest {
		t.Fatal("policy round-trip changed input evidence")
	}
}

// TestExecutorAppArmorUnixCommunicationUnsupported retains creation/metadata but
// permits no anonymous/abstract peer traffic, including a misleading full-stack
// rule or a bare-E fallback. Signal keeps its separate full-label contract.
func TestExecutorAppArmorUnixCommunicationUnsupported(t *testing.T) {
	policy := executorAppArmorFixture(t)
	command := strings.Split(policy.Source, "profile \""+policy.CommandProfile+"\"")[1]
	var rules []string
	for _, line := range strings.Split(command, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "unix") || strings.HasPrefix(line, "allow unix") || strings.HasPrefix(line, "deny unix") {
			rules = append(rules, line)
		}
	}
	if !reflect.DeepEqual(rules, []string{"unix (create,bind,listen,shutdown,getattr,setattr,getopt,setopt),"}) {
		t.Fatalf("C acquired Unix communication permission: %q", rules)
	}
	for _, peer := range []string{policy.CommandLabel, policy.ExecutorProfile, policy.CommandProfile, "*"} {
		changed := policy
		changed.Source = strings.Replace(changed.Source, "  deny /run/mydocker-executor", "  unix (send,receive) peer=(label=\""+peer+"\"),\n  deny /run/mydocker-executor", 1)
		changed.SourceSHA256 = executorAppArmorHash([]byte(changed.Source))
		if err := changed.Validate(); err == nil {
			t.Fatalf("self-rehashed Unix peer permission accepted: %q", peer)
		}
	}
}

// TestExecutorAppArmorRejectsRehashedTemplateMutations proves metadata, paths, transitions and source cannot self-authorize by presenting a new checksum.
func TestExecutorAppArmorRejectsRehashedTemplateMutations(t *testing.T) {
	policy := executorAppArmorFixture(t)
	mutations := map[string]func(*ExecutorAppArmorPolicy){
		"schema": func(p *ExecutorAppArmorPolicy) { p.SchemaVersion++ }, "profile": func(p *ExecutorAppArmorPolicy) { p.Profile = "other" },
		"os": func(p *ExecutorAppArmorPolicy) { p.OS = "other" }, "architecture": func(p *ExecutorAppArmorPolicy) { p.Architecture = "386" },
		"executor label": func(p *ExecutorAppArmorPolicy) { p.ExecutorProfile += "-other" }, "command profile": func(p *ExecutorAppArmorPolicy) { p.CommandProfile += "-other" },
		"compound reversed":   func(p *ExecutorAppArmorPolicy) { p.CommandLabel = p.CommandProfile + "//&" + p.ExecutorProfile },
		"nonstack transition": func(p *ExecutorAppArmorPolicy) { p.Transition = "change_profile" }, "private root": func(p *ExecutorAppArmorPolicy) { p.PrivateRoot = "/tmp/private" },
		"control socket": func(p *ExecutorAppArmorPolicy) { p.ControlSocket = "/tmp/control" }, "workspace": func(p *ExecutorAppArmorPolicy) { p.WorkspaceRoot = "/" },
		"ABI": func(p *ExecutorAppArmorPolicy) { p.PolicyFeatureABI = "other" }, "ABI digest": func(p *ExecutorAppArmorPolicy) { p.PolicyFeatureSHA256 = strings.Repeat("0", 64) },
		"source digest": func(p *ExecutorAppArmorPolicy) { p.SourceSHA256 = "" },
		"rehashed source": func(p *ExecutorAppArmorPolicy) {
			p.Source = strings.Replace(p.Source, "deny ptrace (read,trace),", "ptrace,", 1)
			p.SourceSHA256 = executorAppArmorHash([]byte(p.Source))
		},
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			changed := policy
			mutate(&changed)
			if _, err := changed.EvidenceDigest(); err == nil {
				t.Fatal("altered fixed template produced evidence")
			}
		})
	}
}

// TestExecutorAppArmorJSONRequiresCompleteBoundDocument rejects omissions, nulls, duplicates, aliases, scope/identity rebinding and self-approved source tampering.
func TestExecutorAppArmorJSONRequiresCompleteBoundDocument(t *testing.T) {
	policy := executorAppArmorFixture(t)
	raw, err := json.Marshal(policy)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	pretty, err := json.MarshalIndent(fields, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateExecutorAppArmorJSON(pretty, policy); err != nil {
		t.Fatal(err)
	}
	for field := range fields {
		for _, replacement := range []json.RawMessage{nil, json.RawMessage("null")} {
			if err := ValidateExecutorAppArmorJSON(editPolicyJSON(t, raw, []string{field}, replacement), policy); err == nil {
				t.Fatalf("missing/null %s accepted", field)
			}
		}
	}
	for name, document := range map[string][]byte{
		"duplicate": bytes.Replace(raw, []byte(`"uid":1000`), []byte(`"uid":1000,"uid":1000`), 1),
		"alias":     bytes.Replace(raw, []byte(`"uid"`), []byte(`"UID"`), 1), "unknown": append([]byte(`{"extra":0,`), raw[1:]...),
		"trailing": append(append([]byte(nil), raw...), []byte(` {}`)...), "null": []byte("null"), "invalid utf8": {'"', 0xff, '"'},
		"oversize": bytes.Repeat([]byte(" "), maximumAppArmorInputBytes+1),
	} {
		t.Run(name, func(t *testing.T) {
			if err := ValidateExecutorAppArmorJSON(document, policy); err == nil {
				t.Fatal("untrusted document accepted")
			}
		})
	}
	for _, changed := range []ExecutorAppArmorPolicy{
		func() ExecutorAppArmorPolicy {
			p, _ := ResolveExecutorAppArmor(strings.Repeat("2", 64), policy.UID, policy.GID)
			return p
		}(),
		func() ExecutorAppArmorPolicy {
			p, _ := ResolveExecutorAppArmor(policy.Scope, policy.UID+1, policy.GID)
			return p
		}(),
		func() ExecutorAppArmorPolicy {
			p, _ := ResolveExecutorAppArmor(policy.Scope, policy.UID, policy.GID+1)
			return p
		}(),
	} {
		if err := ValidateExecutorAppArmorJSON(raw, changed); err == nil {
			t.Fatal("different original identity/scope accepted")
		}
	}
	forged := policy
	forged.Source += "\nprofile other {}\n"
	forged.SourceSHA256 = executorAppArmorHash([]byte(forged.Source))
	payload, err := json.Marshal(forged)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateExecutorAppArmorJSON(payload, forged); err == nil {
		t.Fatal("forged expected source authorized itself")
	}
}

// TestExecutorAppArmorLabelNeedsExactEnforcedCompound rejects namespace changes, mode drift, incomplete labels and all noncanonical procattr framing.
func TestExecutorAppArmorLabelNeedsExactEnforcedCompound(t *testing.T) {
	policy := executorAppArmorFixture(t)
	for role, label := range map[string]string{"executor": policy.ExecutorProfile, "command": policy.CommandLabel} {
		raw := label + " (enforce)\n"
		reader := &executorAppArmorBorrowedReader{Reader: strings.NewReader(raw)}
		if got, err := ReadExecutorAppArmorLabel(reader, policy, role); err != nil || got != label || reader.closed {
			t.Fatalf("exact label failed or borrowed source closed: %q, %v", got, err)
		}
		for _, bad := range []string{label, label + " (enforce)", label + " (complain)\n", label + " (mixed)\n", ":foreign://" + raw, raw + "\n", raw + "\x00", " " + raw, "unconfined\n", policy.CommandProfile + " (enforce)\n", policy.CommandProfile + "//&" + policy.ExecutorProfile + " (enforce)\n"} {
			if _, err := ReadExecutorAppArmorLabel(strings.NewReader(bad), policy, role); err == nil {
				t.Fatalf("bad %s label accepted: %q", role, bad)
			}
		}
		if _, err := ReadExecutorAppArmorLabel(&executorAppArmorErrorReader{raw: []byte(raw)}, policy, role); err == nil {
			t.Fatal("read error accompanying complete label was ignored")
		}
	}
	for _, role := range []string{"", "other"} {
		if _, err := ReadExecutorAppArmorLabel(strings.NewReader(policy.ExecutorProfile+" (enforce)\n"), policy, role); err == nil {
			t.Fatal("unknown role accepted")
		}
	}
	for _, reader := range []io.Reader{nil, strings.NewReader(""), strings.NewReader(strings.Repeat("x", 4097))} {
		if _, err := ReadExecutorAppArmorLabel(reader, policy, "executor"); err == nil {
			t.Fatal("empty or oversized label accepted")
		}
	}
}

// executorAppArmorBorrowedReader detects accidental closure of caller-owned evidence sources.
type executorAppArmorBorrowedReader struct {
	io.Reader
	closed bool
}

// Close records a forbidden ownership transfer without closing the embedded fixture.
func (reader *executorAppArmorBorrowedReader) Close() error { reader.closed = true; return nil }

// executorAppArmorErrorReader returns complete-looking bytes with an independent read failure.
type executorAppArmorErrorReader struct{ raw []byte }

// Read simulates source loss in the same call that supplies its final bytes.
func (reader *executorAppArmorErrorReader) Read(target []byte) (int, error) {
	return copy(target, reader.raw), errors.New("evidence source lost")
}

// TestExecutorAppArmorRawDataRequiresAllOriginalBytes rejects truncation, suffixes, substitutions, unbound digests and read failures without claiming compiler provenance.
func TestExecutorAppArmorRawDataRequiresAllOriginalBytes(t *testing.T) {
	original := []byte{0, 1, 2, 0xff, 3, 4}
	digest := executorAppArmorHash(original)
	reader := &executorAppArmorBorrowedReader{Reader: bytes.NewReader(original)}
	if err := CompareExecutorAppArmorRawData(reader, original, digest); err != nil || reader.closed {
		t.Fatalf("exact bytes failed or source closed: %v", err)
	}
	for _, observed := range [][]byte{nil, original[:len(original)-1], append(append([]byte(nil), original...), 0), {0, 1, 2, 0xff, 3, 5}} {
		if err := CompareExecutorAppArmorRawData(bytes.NewReader(observed), original, digest); err == nil {
			t.Fatal("inexact loaded blob accepted")
		}
	}
	for _, hash := range []string{"", strings.ToUpper(digest), strings.Repeat("0", 64)} {
		if err := CompareExecutorAppArmorRawData(bytes.NewReader(original), original, hash); err == nil {
			t.Fatal("unbound compiler output accepted")
		}
	}
	for _, compiled := range [][]byte{nil, bytes.Repeat([]byte{0}, maximumAppArmorInputBytes+1)} {
		if err := CompareExecutorAppArmorRawData(bytes.NewReader(compiled), compiled, executorAppArmorHash(compiled)); err == nil {
			t.Fatal("empty or oversized compilation accepted")
		}
	}
	for _, reader := range []io.Reader{nil, &executorAppArmorErrorReader{raw: original}, bytes.NewReader(bytes.Repeat([]byte{0}, maximumAppArmorInputBytes+1))} {
		if err := CompareExecutorAppArmorRawData(reader, original, digest); err == nil {
			t.Fatal("invalid source accepted")
		}
	}
}

// TestExecutorAppArmorFeaturesRequirePinnedFacilities accepts complete observed bytes but rejects each absent, downgraded or contradictory facility used by the template.
func TestExecutorAppArmorFeaturesRequirePinnedFacilities(t *testing.T) {
	abi := ExecutorAppArmorFeatureABI()
	actual, err := ReadExecutorAppArmorFeatures(bytes.NewReader(abi))
	if err != nil || !bytes.Equal(actual, abi) {
		t.Fatalf("complete fixture rejected: %v", err)
	}
	actual[0] = 'X'
	if abi[0] == 'X' {
		t.Fatal("returned bytes alias source")
	}
	for name, old := range map[string]string{
		"stack": "stack {yes\n}", "onexec": "change_onexec {yes\n}", "profile": "change_profile {yes\n}", "NNP": "post_nnp_subset {yes\n}",
		"unix": "af_unix {yes\n}", "ptrace": "ptrace {mask {read trace\n}\n}", "file": "file {mask {create read write exec append mmap_exec link lock\n}\n}",
		"signal":  "signal {mask {hup int quit ill trap abrt bus fpe kill usr1 segv usr2 pipe alrm term stkflt chld cont stop stp ttin ttou urg xcpu xfsz vtalrm prof winch io pwr sys emt lost\n}\n}",
		"version": "v9 {yes\n}", "permission table": "permstable32_version {0x000002\n}",
	} {
		t.Run(name, func(t *testing.T) {
			changed := bytes.Replace(abi, []byte(old), nil, 1)
			if bytes.Equal(changed, abi) {
				t.Fatal("mutation failed")
			}
			if _, err := ReadExecutorAppArmorFeatures(bytes.NewReader(changed)); err == nil {
				t.Fatal("missing feature accepted")
			}
		})
	}
	for _, changed := range [][]byte{
		bytes.Replace(abi, []byte("af_unix {yes"), []byte("af_unix {no"), 1), bytes.Replace(abi, []byte("stack {yes"), []byte("stack {yes no"), 1),
		bytes.Replace(abi, []byte("permstable32_version {0x000002"), []byte("permstable32_version {0x000001"), 1),
		bytes.Replace(abi, []byte("network_v8 {af_mask {unspec unix inet "), []byte("network_v8 {af_mask {unspec unix "), 1), bytes.Replace(abi, []byte("chld cont"), []byte("cont"), 1),
	} {
		if _, err := ReadExecutorAppArmorFeatures(bytes.NewReader(changed)); err == nil {
			t.Fatal("downgraded feature accepted")
		}
	}
}

// TestExecutorAppArmorFeatureParserRejectsAmbiguousFraming prevents conflicting fields, mixed nodes, path injection and unbounded parser work.
func TestExecutorAppArmorFeatureParserRejectsAmbiguousFraming(t *testing.T) {
	abi := ExecutorAppArmorFeatureABI()
	for name, bad := range map[string][]byte{
		"duplicate root":  append(append([]byte(nil), abi...), []byte("domain {stack {yes}}")...),
		"duplicate child": bytes.Replace(abi, []byte("stack {yes\n}"), []byte("stack {yes\n} stack {no}"), 1),
		"duplicate value": bytes.Replace(abi, []byte("af_unix {yes"), []byte("af_unix {yes yes"), 1),
		"mixed child":     bytes.Replace(abi, []byte("af_unix {yes"), []byte("af_unix {yes child {no}"), 1),
		"unclosed":        abi[:len(abi)-3], "extra close": append(append([]byte(nil), abi...), '}'),
		"path injection": append(append([]byte(nil), abi...), []byte("domain/stack {yes}")...),
		"unicode":        append(append([]byte(nil), abi...), []byte("é {yes}")...), "invalid utf8": {0xff},
		"oversize": bytes.Repeat([]byte("x"), 64<<10+1), "long token": []byte(strings.Repeat("x", 129) + " {yes}"),
		"deep":       []byte(strings.Repeat("x {", 18) + "yes" + strings.Repeat("}", 18)),
		"node count": []byte("extra {" + strings.Join(executorAppArmorManyNodes(), " ") + "}"),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ReadExecutorAppArmorFeatures(bytes.NewReader(bad)); err == nil {
				t.Fatal("ambiguous feature input accepted")
			}
		})
	}
	if _, err := ReadExecutorAppArmorFeatures(&executorAppArmorErrorReader{raw: abi}); err == nil {
		t.Fatal("feature read error ignored")
	}
}

// executorAppArmorManyNodes constructs distinct bounded feature keys to exercise the independent total-node limit.
func executorAppArmorManyNodes() []string {
	items := make([]string, 1025)
	for index := range items {
		items[index] = "n" + strings.Repeat("x", index/100) + string(rune('a'+index/26%26)) + string(rune('a'+index%26)) + " {yes}"
	}
	return items
}

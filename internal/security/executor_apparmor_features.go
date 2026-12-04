package security

import (
	"errors"
	"fmt"
	"io"
	"strings"
)

// ReadExecutorAppArmorFeatures reads a bounded AppArmor feature document and
// requires the facilities used by this fixed policy ABI. It does not establish
// kernel provenance: the caller must pin the securityfs source and bind these exact
// bytes, parser identity and policy ABI to its trusted compilation result.
func ReadExecutorAppArmorFeatures(reader io.Reader) ([]byte, error) {
	raw, err := readExecutorAppArmorInput(reader, 64<<10)
	if err != nil {
		return nil, err
	}
	parser := executorFeatureParser{}
	for index := 0; index < len(raw); {
		value := raw[index]
		if value == ' ' || value == '\t' || value == '\r' || value == '\n' {
			index++
			continue
		}
		if value == '{' || value == '}' {
			parser.tokens = append(parser.tokens, string(value))
			index++
			continue
		}
		start := index
		for index < len(raw) && raw[index] != '{' && raw[index] != '}' && raw[index] != ' ' && raw[index] != '\t' && raw[index] != '\r' && raw[index] != '\n' {
			if !executorFeatureValueCharacter(raw[index]) {
				return nil, errors.New("AppArmor feature document contains an invalid byte")
			}
			index++
		}
		if index-start > 128 {
			return nil, errors.New("AppArmor feature token exceeds bound")
		}
		parser.tokens = append(parser.tokens, string(raw[start:index]))
		if len(parser.tokens) > 8192 {
			return nil, errors.New("AppArmor feature token count exceeds bound")
		}
	}
	features := make(map[string][]string)
	if err := parser.object("", 0, features, false); err != nil {
		return nil, err
	}
	required := []struct {
		path   string
		values []string
	}{
		{"domain/change_onexec", []string{"yes"}}, {"domain/change_profile", []string{"yes"}},
		{"domain/stack", []string{"yes"}}, {"domain/post_nnp_subset", []string{"yes"}},
		{"network/af_unix", []string{"yes"}}, {"network_v8/af_mask", []string{"unix", "inet", "inet6"}},
		{"ptrace/mask", []string{"read", "trace"}}, {"signal/mask", []string{"hup", "int", "kill", "term", "chld", "urg", "winch"}},
		{"file/mask", []string{"create", "read", "write", "exec", "append", "mmap_exec", "link", "lock"}},
		{"policy/versions/v9", []string{"yes"}},
	}
	for _, requirement := range required {
		path, wanted := requirement.path, requirement.values
		actual, ok := features[path]
		if !ok {
			return nil, fmt.Errorf("AppArmor feature %s is absent", path)
		}
		if len(wanted) == 1 {
			if len(actual) != 1 || actual[0] != wanted[0] {
				return nil, fmt.Errorf("AppArmor feature %s differs from the pinned ABI", path)
			}
			continue
		}
		for _, token := range wanted {
			present := false
			for _, value := range actual {
				if value == token {
					present = true
					break
				}
			}
			if !present {
				return nil, fmt.Errorf("AppArmor feature %s lacks %s", path, token)
			}
		}
	}
	if err := executorKernelPermissionTable(features); err != nil {
		return nil, err
	}
	return raw, nil
}

// executorKernelPermissionTable admits only the two reviewed kernel table
// formats. Ubuntu's v3 decoder explicitly retains v2 policy-table compatibility;
// this does not alter the pinned v2 policy ABI or rewrite observed kernel bytes.
func executorKernelPermissionTable(features map[string][]string) error {
	version := features["policy/permstable32_version"]
	if len(version) != 1 || version[0] != "0x000002" && version[0] != "0x000003" {
		return errors.New("AppArmor kernel permission table is not a supported v2 or v3 format")
	}
	wanted := strings.Fields("allow deny subtree cond kill complain prompt audit quiet hide xindex tag label")
	actual := features["policy/permstable32"]
	if len(actual) != len(wanted) {
		return errors.New("AppArmor kernel permission table fields differ")
	}
	for index, field := range wanted {
		if actual[index] != field {
			return errors.New("AppArmor kernel permission table fields differ")
		}
	}
	return nil
}

// executorFeatureParser consumes the brace format emitted by libapparmor feature
// serialization. Limits and duplicate rejection prevent malformed input from
// manufacturing a required capability by hiding a conflicting value.
type executorFeatureParser struct {
	tokens      []string
	next, nodes int
}

// object parses a bounded feature object into unique leaf paths without accepting
// mixed scalar/object content, incomplete braces or multiple definitions.
func (parser *executorFeatureParser) object(prefix string, depth int, leaves map[string][]string, nested bool) error {
	if depth > 16 {
		return errors.New("AppArmor feature nesting exceeds bound")
	}
	seen := map[string]bool{}
	for parser.next < len(parser.tokens) {
		name := parser.tokens[parser.next]
		if name == "}" {
			if !nested {
				return errors.New("unexpected AppArmor feature closing brace")
			}
			parser.next++
			return nil
		}
		parser.next++
		if name == "{" || parser.next >= len(parser.tokens) || parser.tokens[parser.next] != "{" {
			return errors.New("AppArmor feature name lacks its object")
		}
		if name == "." || name == ".." {
			return errors.New("AppArmor feature name is not a path component")
		}
		for index := range name {
			if !executorFeatureCharacter(name[index]) {
				return errors.New("AppArmor feature name contains an invalid byte")
			}
		}
		if seen[name] {
			return errors.New("duplicate AppArmor feature name")
		}
		seen[name] = true
		parser.nodes++
		if parser.nodes > 1024 {
			return errors.New("AppArmor feature node count exceeds bound")
		}
		parser.next++
		path := name
		if prefix != "" {
			path = prefix + "/" + name
		}
		if parser.next+1 < len(parser.tokens) && parser.tokens[parser.next+1] == "{" {
			if err := parser.object(path, depth+1, leaves, true); err != nil {
				return err
			}
			continue
		}
		var values []string
		seenValues := map[string]bool{}
		for parser.next < len(parser.tokens) && parser.tokens[parser.next] != "}" {
			value := parser.tokens[parser.next]
			parser.next++
			if value == "{" || seenValues[value] {
				return errors.New("mixed or duplicate AppArmor feature value")
			}
			seenValues[value] = true
			values = append(values, value)
		}
		if parser.next >= len(parser.tokens) {
			return errors.New("unterminated AppArmor feature object")
		}
		parser.next++
		leaves[path] = values
	}
	if nested {
		return errors.New("unterminated AppArmor feature document")
	}
	return nil
}

// executorFeatureCharacter keeps feature names in the original narrow alphabet;
// accepting an opaque scalar capability must never permit path or name injection.
func executorFeatureCharacter(value byte) bool {
	return value >= 'a' && value <= 'z' || value >= 'A' && value <= 'Z' || value >= '0' && value <= '9' || strings.ContainsRune("_.-", rune(value))
}

// executorFeatureValueCharacter additionally retains the observed Ubuntu
// namespaces/userns_create scalar "pciu&". Unknown values grant no facilities;
// control bytes, escapes, Unicode and unreviewed punctuation still fail closed.
func executorFeatureValueCharacter(value byte) bool {
	return executorFeatureCharacter(value) || value == '&'
}

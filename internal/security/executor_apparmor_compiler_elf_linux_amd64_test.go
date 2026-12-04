//go:build linux && amd64

package security

import (
	"debug/elf"
	"testing"
)

// TestExecutorAACompilerOriginalDependencyClosure covers the historical
// libc-only parser, the frozen Ubuntu parser's explicit loader dependency,
// and mismatches in each original's transitive dependency or SONAME.
func TestExecutorAACompilerOriginalDependencyClosure(t *testing.T) {
	const interp = "/lib64/ld-linux-x86-64.so.2"
	const ld = "ld-linux-x86-64.so.2"
	for _, test := range []string{"historical", "explicit-loader", "unexpected-parser", "duplicate-loader", "missing-libc", "loader-foreign-name", "loader-transitive", "libc-foreign-name", "libc-transitive", "libc-interpreter", "parser-interpreter", "loader-is-executable"} {
		parser := executorAAELF{kind: elf.ET_DYN, interpreter: interp, needed: []string{ld, "libc.so.6"}}
		loader := executorAAELF{kind: elf.ET_DYN, soname: []string{ld}}
		libc := executorAAELF{kind: elf.ET_DYN, interpreter: interp, soname: []string{"libc.so.6"}, needed: []string{ld}}
		switch test {
		case "historical":
			parser.needed = []string{"libc.so.6"}
		case "unexpected-parser":
			parser.needed = []string{"lib-other.so", "libc.so.6"}
		case "duplicate-loader":
			parser.needed = []string{ld, ld, "libc.so.6"}
		case "missing-libc":
			parser.needed = []string{ld}
		case "loader-foreign-name":
			loader.soname = []string{"lib-other.so"}
		case "loader-transitive":
			loader.needed = []string{"libc.so.6"}
		case "libc-foreign-name":
			libc.soname = []string{"lib-other.so"}
		case "libc-transitive":
			libc.needed = []string{ld, "lib-other.so"}
		case "libc-interpreter":
			libc.interpreter = "/other/loader"
		case "parser-interpreter":
			parser.interpreter = "/other/loader"
		case "loader-is-executable":
			loader.kind = elf.ET_EXEC
		}
		err := verifyExecutorAAClosure(interp, parser, loader, libc)
		want := test == "historical" || test == "explicit-loader"
		if (err == nil) != want {
			t.Fatalf("%s: err=%v", test, err)
		}
	}
}

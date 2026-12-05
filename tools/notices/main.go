// Command notices gathers license texts from the selected public Go module graph.
// It is a packaging tool, never a license issuer or runtime entitlement gate.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
)

type module struct {
	Path, Version, Dir string
	Main               bool
	Replace            *module
}

func main() {
	output := flag.String("output", "THIRD_PARTY_NOTICES.txt", "destination")
	flag.Parse()
	modules := []module{}
	seen := map[string]bool{}
	for _, target := range []string{"linux/amd64", "linux/arm64", "darwin/amd64", "darwin/arm64"} {
		parts := strings.Split(target, "/")
		command := exec.CommandContext(context.Background(), "go", "list", "-deps", "-json", "./cmd/server", "./cmd/migrate", "./cmd/seed")
		command.Env = append(os.Environ(), "GOOS="+parts[0], "GOARCH="+parts[1], "CGO_ENABLED=0")
		raw, err := command.Output()
		check(err)
		decoder := json.NewDecoder(bytes.NewReader(raw))
		for {
			var pkg struct{ Module *module }
			err := decoder.Decode(&pkg)
			if err == io.EOF {
				break
			}
			check(err)
			m := pkg.Module
			if m == nil || m.Main || seen[m.Path] {
				continue
			}
			if m.Replace != nil {
				check(fmt.Errorf("replacement module prohibited: %s", m.Path))
			}
			modules = append(modules, *m)
			seen[m.Path] = true
		}
	}
	sort.Slice(modules, func(i, j int) bool { return modules[i].Path < modules[j].Path })
	var text strings.Builder
	text.WriteString("Clavex public Go dependency notices\nIncludes the runtime dependency union for the four supported executable targets.\nApplication terms: LICENSE and FEATURES.md. The artefact SBOM identifies linked dependencies.\n\n")
	goRoot, err := exec.CommandContext(context.Background(), "go", "env", "GOROOT").Output()
	check(err)
	goLicense, err := os.ReadFile(filepath.Join(strings.TrimSpace(string(goRoot)), "LICENSE"))
	check(err)
	fmt.Fprintf(&text, "=== Go toolchain %s ===\n%s\n", runtime.Version(), goLicense)
	for _, m := range modules {
		if m.Dir == "" {
			check(fmt.Errorf("module not downloaded: %s", m.Path))
		}
		fmt.Fprintf(&text, "\n=== %s %s ===\n", m.Path, m.Version)
		entries, err := os.ReadDir(m.Dir)
		check(err)
		found := false
		for _, entry := range entries {
			name := strings.ToUpper(entry.Name())
			if entry.IsDir() || (!strings.HasPrefix(name, "LICENSE") && !strings.HasPrefix(name, "LICENCE") && !strings.HasPrefix(name, "COPYING") && !strings.HasPrefix(name, "NOTICE")) {
				continue
			}
			info, err := entry.Info()
			check(err)
			if !info.Mode().IsRegular() {
				check(fmt.Errorf("nonregular notice: %s", entry.Name()))
			}
			data, err := os.ReadFile(filepath.Join(m.Dir, entry.Name()))
			check(err)
			fmt.Fprintf(&text, "--- %s ---\n%s\n", entry.Name(), data)
			found = true
		}
		if !found {
			fmt.Fprintln(&text, "No top-level notice file supplied in this module archive; review its upstream license before distribution.")
		}
	}
	check(os.WriteFile(*output, []byte(text.String()), 0644))
}
func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

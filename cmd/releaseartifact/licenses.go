package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"pqtrail/internal/release"
)

// releasePlatforms are the builds of .goreleaser.yaml. A module that only one
// of them compiles is still in the file.
var releasePlatforms = []string{"linux/amd64", "linux/arm64", "darwin/amd64", "darwin/arm64"}

// thirdPartyLicenses lists the modules compiled into cmd/pqtrail for every
// release platform, from the module cache, and returns their license file.
func thirdPartyLicenses() ([]byte, error) {
	goroot, err := goCmd(nil, "env", "GOROOT")
	if err != nil {
		return nil, err
	}
	var mods []release.Module
	for _, p := range releasePlatforms {
		goos, goarch, _ := strings.Cut(p, "/")
		out, err := goCmd([]string{"GOOS=" + goos, "GOARCH=" + goarch, "CGO_ENABLED=0"},
			"list", "-deps", "-f", "{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}} {{.Dir}}{{end}}{{end}}", "pqtrail/cmd/pqtrail")
		if err != nil {
			return nil, err
		}
		for _, line := range strings.Split(out, "\n") {
			if line == "" {
				continue
			}
			f := strings.SplitN(line, " ", 3)
			if len(f) != 3 {
				return nil, fmt.Errorf("go list: unexpected line %q", line)
			}
			mods = append(mods, release.Module{Path: f[0], Version: f[1], Dir: f[2]})
		}
	}
	return release.ThirdPartyLicenses(goroot, mods)
}

func goCmd(env []string, args ...string) (string, error) {
	cmd := exec.Command("go", args...) //nolint:gosec // G204: fixed go subcommands from this file
	cmd.Env = append(os.Environ(), env...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("go %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return strings.TrimSpace(string(out)), nil
}

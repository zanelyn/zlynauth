// Command candidate archives the module and its examples from the same Git object.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"golang.org/x/mod/module"
	"golang.org/x/mod/zip"
)

func main() {
	if len(os.Args) != 4 {
		fmt.Fprintln(os.Stderr, "usage: candidate <repository> <revision> <empty output directory>")
		os.Exit(2)
	}
	version, err := archiveCandidate(context.Background(), os.Args[1], os.Args[2], os.Args[3])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if _, err := fmt.Fprintln(os.Stdout, version); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func git(ctx context.Context, dir string, args ...string) ([]byte, error) {
	// #nosec G204 G702 -- Each caller selects the Git operation. Revisions and source paths follow option terminators.
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = dir
	return cmd.Output()
}

func archiveCandidate(ctx context.Context, source, revision, output string) (string, error) {
	absSource, err := filepath.Abs(source)
	if err != nil {
		return "", fmt.Errorf("resolve repository path: %w", err)
	}
	absOutput, err := filepath.Abs(output)
	if err != nil {
		return "", fmt.Errorf("resolve output directory: %w", err)
	}
	entries, err := os.ReadDir(absOutput)
	if err != nil {
		return "", fmt.Errorf("read output directory: %w", err)
	}
	if len(entries) != 0 {
		return "", fmt.Errorf("output directory %q must be empty", absOutput)
	}

	// CreateFromVCS also invokes Git. Give every subprocess the same settings.
	for _, entry := range os.Environ() {
		name, _, _ := strings.Cut(entry, "=")
		if strings.HasPrefix(strings.ToUpper(name), "GIT_") {
			if err := os.Unsetenv(name); err != nil {
				return "", err
			}
		}
	}
	for name, value := range map[string]string{
		"GIT_NO_REPLACE_OBJECTS": "1", "GIT_ATTR_NOSYSTEM": "1",
		"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.DevNull,
		"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "core.attributesFile", "GIT_CONFIG_VALUE_0": os.DevNull,
		"TZ": "UTC0", // Git writes the legacy ZIP date and time in the process time zone.
	} {
		if err := os.Setenv(name, value); err != nil {
			return "", err
		}
	}
	object, err := git(ctx, absSource, "rev-parse", "--verify", "--end-of-options", revision+"^{object}")
	if err != nil {
		return "", fmt.Errorf("resolve candidate revision: %w", err)
	}
	return writeCandidate(ctx, absSource, strings.TrimSpace(string(object)), absOutput)
}

func writeCandidate(ctx context.Context, source, sha, output string) (_ string, result error) {
	repo := filepath.Join(output, "repo")
	// #nosec G703 -- The release command claims a fixed child path in the validated output directory.
	if err := os.Mkdir(repo, 0o700); err != nil {
		return "", fmt.Errorf("claim candidate repository directory: %w", err)
	}
	var createdFiles []string
	defer func() {
		if result == nil {
			return
		}
		for _, name := range createdFiles {
			// #nosec G703 -- Only ZIPs created with O_EXCL by this invocation are registered.
			result = errors.Join(result, os.Remove(name))
		}
		// #nosec G703 -- This invocation created the repository directory inside output.
		result = errors.Join(result, os.RemoveAll(repo))
	}()

	// A local no-checkout clone shares Git objects, including an unreferenced tree.
	// It has its own ordinary .git directory, empty template and no info/attributes.
	if _, err := git(ctx, output, "clone", "--local", "--shared", "--no-checkout", "--template=", "--", source, repo); err != nil {
		return "", fmt.Errorf("isolate candidate objects: %w", err)
	}
	objectType, err := git(ctx, repo, "cat-file", "-t", sha+"^{}")
	if err != nil {
		return "", fmt.Errorf("read candidate object type: %w", err)
	}
	archiveArgs := []string{"-c", "core.autocrlf=input", "-c", "core.eol=lf", "archive", "--format=zip"}
	if strings.TrimSpace(string(objectType)) == "tree" {
		// Git defaults to the clock for trees. Use the earliest date representable in a ZIP header.
		archiveArgs = append(archiveArgs, "--mtime=1980-01-01T00:00:00Z")
	}
	examplesData, err := git(ctx, repo, append(archiveArgs, sha, "examples")...)
	if err != nil {
		return "", fmt.Errorf("archive candidate examples: %w", err)
	}
	examplesPath := filepath.Join(output, "examples.zip")
	// #nosec G304 G703 -- The release command writes a new file in the validated empty output directory.
	examplesFile, err := os.OpenFile(examplesPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return "", err
	}
	createdFiles = append(createdFiles, examplesPath)
	_, writeErr := examplesFile.Write(examplesData)
	if err := errors.Join(writeErr, examplesFile.Close()); err != nil {
		return "", err
	}
	version := module.Version{Path: "github.com/zanelyn/zlynauth", Version: "v0.0.0-ci.g" + sha}
	modulePath := filepath.Join(output, "module.zip")
	// #nosec G304 G703 -- The release command writes a new file in the validated empty output directory.
	file, err := os.OpenFile(modulePath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return "", err
	}
	createdFiles = append(createdFiles, modulePath)
	return version.Version, errors.Join(zip.CreateFromVCS(file, version, repo, sha, ""), file.Close())
}

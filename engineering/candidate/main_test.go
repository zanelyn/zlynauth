package main

import (
	"archive/zip"
	"bytes"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/mod/module"
	modzip "golang.org/x/mod/zip"
)

func TestCandidateArchives(t *testing.T) {
	const modulePath = "github.com/zanelyn/zlynauth"
	dir := t.TempDir()
	for _, entry := range os.Environ() {
		name, _, _ := strings.Cut(entry, "=")
		if strings.HasPrefix(strings.ToUpper(name), "GIT_") {
			t.Setenv(name, "")
			if err := os.Unsetenv(name); err != nil {
				t.Fatal(err)
			}
		}
	}
	t.Setenv("GIT_CONFIG_GLOBAL", filepath.Join(dir, "user-config"))
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("GIT_ATTR_NOSYSTEM", "1")
	t.Setenv("GOWORK", "off")
	t.Setenv("GOFLAGS", " ")
	commitTime := time.Date(2025, time.February, 3, 4, 5, 6, 0, time.UTC)
	t.Setenv("GIT_AUTHOR_DATE", commitTime.Format(time.RFC3339))
	t.Setenv("GIT_COMMITTER_DATE", commitTime.Format(time.RFC3339))
	tool := filepath.Join(dir, "candidate")
	if runtime.GOOS == "windows" {
		tool += ".exe"
	}
	// #nosec G204 -- Build this command in a fresh test directory.
	build := exec.CommandContext(t.Context(), "go", "build", "-buildvcs=false", "-o", tool, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v: %s", err, out)
	}
	repo, linked := t.TempDir(), filepath.Join(dir, "linked")
	git := func(args ...string) string {
		t.Helper()
		out, err := git(t.Context(), repo, args...)
		if err != nil {
			t.Fatalf("git %s: %v: %s", args[0], err, out)
		}
		return strings.TrimSpace(string(out))
	}
	write := func(name, value string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(name), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	git("init", "--template=")
	for name, data := range map[string]string{
		"go.mod": "module " + modulePath + "\n", "doc.go": "package zlynauth\n",
		"examples/demo/go.mod": "module example.org/demo\n", "examples/demo/main.go": "package main\n",
		".gitattributes": "omit export-ignore\n", "omit": "excluded\n", "examples/demo/omit": "excluded\n",
	} {
		write(filepath.Join(repo, name), data)
	}
	git("add", ".")
	git("-c", "user.name=Test", "-c", "user.email=test@localhost", "-c", "commit.gpgSign=false", "commit", "-m", "fixture")
	sha := git("rev-parse", "HEAD")
	wantVersion := "v0.0.0-ci.g" + sha
	git("worktree", "add", "--detach", linked, sha)
	archive := func(source, revision, version string) string {
		t.Helper()
		output := t.TempDir()
		// #nosec G204 -- Exercise the freshly built command against the test repositories.
		cmd := exec.CommandContext(t.Context(), tool, source, revision, output)
		out, err := cmd.CombinedOutput()
		if err != nil || strings.TrimSpace(string(out)) != version {
			t.Fatalf("candidate: %v: %s", err, out)
		}
		return output
	}
	clean := archive(repo, "HEAD", wantVersion)
	write(filepath.Join(repo, ".git", "info", "attributes"), "*.go export-ignore\n")
	attrs := filepath.Join(dir, "user-attributes")
	write(attrs, "go.mod export-ignore\n")
	git("config", "--global", "core.attributesFile", attrs)
	isolated := archive(linked, "HEAD", wantVersion)
	modulePrefix := modulePath + "@" + wantVersion + "/"
	if _, err := modzip.CheckZip(module.Version{Path: modulePath, Version: wantVersion}, filepath.Join(isolated, "module.zip")); err != nil {
		t.Fatalf("invalid Go module ZIP: %v", err)
	}
	for name, prefix := range map[string]string{"module.zip": modulePrefix, "examples.zip": "examples/demo/"} {
		first, err := fs.ReadFile(os.DirFS(clean), name)
		if err != nil {
			t.Fatal(err)
		}
		second, err := fs.ReadFile(os.DirFS(isolated), name)
		if err != nil || !bytes.Equal(first, second) {
			t.Fatalf("%s changed under local attributes: %v", name, err)
		}
		files, err := zip.NewReader(bytes.NewReader(second), int64(len(second)))
		if err != nil {
			t.Fatal(err)
		}
		code := "doc.go"
		if name == "examples.zip" {
			code = "main.go"
			for _, file := range files.File {
				if !file.Modified.Equal(commitTime) {
					t.Errorf("%s has modification time %v, want %v", file.Name, file.Modified, commitTime)
				}
			}
		} else if _, err := fs.Stat(files, prefix+"examples/demo/go.mod"); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("nested go.mod must only appear in examples.zip: %v", err)
		}
		for _, included := range []string{"go.mod", code} {
			if _, err := fs.Stat(files, prefix+included); err != nil {
				t.Errorf("%s missing from %s: %v", included, name, err)
			}
		}
		if _, err := fs.Stat(files, prefix+"omit"); err == nil {
			t.Errorf("%s ignored the committed export-ignore attribute", name)
		}
	}

	t.Run("tree archives are deterministic", func(t *testing.T) {
		const treeOnlyPath = "examples/demo/tree-only.txt"
		const treeOnlyContents = "Uncommitted example content.\n"
		write(filepath.Join(repo, treeOnlyPath), treeOnlyContents)
		git("add", "--", treeOnlyPath)
		tree := git("write-tree")
		version := "v0.0.0-ci.g" + tree
		t.Setenv("TZ", "UTC-13")
		first := archive(repo, tree, version)
		t.Setenv("TZ", "UTC+11")
		second := archive(linked, tree, version)
		wantTime := time.Date(1980, time.January, 1, 0, 0, 0, 0, time.UTC)
		for _, name := range []string{"examples.zip", "module.zip"} {
			before := readCandidateArtifact(t, first, name)
			after := readCandidateArtifact(t, second, name)
			if !bytes.Equal(before, after) {
				t.Errorf("%s differs between archives of the same tree", name)
			}
			if name != "examples.zip" {
				continue
			}
			files, err := zip.NewReader(bytes.NewReader(after), int64(len(after)))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := fs.Stat(files, "examples/demo/go.mod"); err != nil {
				t.Fatal(err)
			}
			if data, err := fs.ReadFile(files, treeOnlyPath); err != nil || string(data) != treeOnlyContents {
				t.Errorf("%s in tree archive = %q, %v", treeOnlyPath, data, err)
			}
			for _, file := range files.File {
				if !file.Modified.Equal(wantTime) {
					t.Errorf("%s has modification time %v, want %v", file.Name, file.Modified, wantTime)
				}
			}
		}
	})

	t.Run("preserves the winner after the output check", func(t *testing.T) {
		output := archive(linked, "HEAD", wantVersion)
		examples := readCandidateArtifact(t, output, "examples.zip")
		module := readCandidateArtifact(t, output, "module.zip")

		// Simulate a caller resuming after its empty-directory check once the winner has written its output.
		if _, err := writeCandidate(t.Context(), repo, sha, output); !errors.Is(err, fs.ErrExist) {
			t.Fatalf("second writer did not fail to claim the repository directory: %v", err)
		}
		if got := git("-C", filepath.Join(output, "repo"), "rev-parse", "HEAD"); got != sha {
			t.Errorf("winning clone has HEAD %s, want %s", got, sha)
		}
		for name, want := range map[string][]byte{"examples.zip": examples, "module.zip": module} {
			if got := readCandidateArtifact(t, output, name); !bytes.Equal(got, want) {
				t.Errorf("second writer changed winning %s", name)
			}
		}
	})

	for _, name := range []string{"examples.zip", "module.zip"} {
		t.Run("preserves an existing "+name, func(t *testing.T) {
			output := t.TempDir()
			write(filepath.Join(output, name), "preserve")
			if _, err := writeCandidate(t.Context(), repo, sha, output); !errors.Is(err, fs.ErrExist) {
				t.Fatalf("writer did not fail to claim %s: %v", name, err)
			}
			if got := readCandidateArtifact(t, output, name); string(got) != "preserve" {
				t.Errorf("existing %s changed: %q", name, got)
			}
			entries, err := os.ReadDir(output)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 1 {
				t.Errorf("writer left partial output: %v", entries)
			}
		})
	}

	t.Run("relative output directory", func(t *testing.T) {
		relBase := t.TempDir()
		t.Chdir(relBase)
		if err := os.Mkdir("out", 0700); err != nil {
			t.Fatal(err)
		}
		// #nosec G204 -- Exercise the freshly built command with a relative output directory.
		cmd := exec.CommandContext(t.Context(), tool, repo, "HEAD", "out")
		if out, err := cmd.CombinedOutput(); err != nil || strings.TrimSpace(string(out)) != wantVersion {
			t.Fatalf("relative output: %v: %s", err, out)
		}
		for _, name := range []string{"module.zip", "examples.zip"} {
			if _, err := os.Stat(filepath.Join(relBase, "out", name)); err != nil {
				t.Fatalf("missing %s in relative output: %v", name, err)
			}
		}
	})

	t.Run("rejects non-empty output directory", func(t *testing.T) {
		existing := t.TempDir()
		sentinel := filepath.Join(existing, "examples.zip")
		write(sentinel, "preserve")
		// #nosec G204 -- Exercise the freshly built command against a non-empty directory.
		cmd := exec.CommandContext(t.Context(), tool, repo, "HEAD", existing)
		if out, err := cmd.CombinedOutput(); err == nil {
			t.Fatalf("accepted non-empty output directory: %s", out)
		}
		got, err := os.ReadFile(sentinel) // #nosec G304 -- Test sentinel inside t.TempDir().
		if err != nil || string(got) != "preserve" {
			t.Fatalf("existing file changed: %q, %v", got, err)
		}
	})
}

func readCandidateArtifact(t *testing.T, dir, name string) []byte {
	t.Helper()
	data, err := fs.ReadFile(os.DirFS(dir), name)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	collector "github.com/eshu-hq/eshu-collector-cloudflare"
)

func TestRunSeedDispatchInstallsBinaryAndManifest(t *testing.T) {
	t.Parallel()

	dest := t.TempDir()
	var stdout, stderr strings.Builder
	if err := run([]string{"seed", "--dest", dest}, nil, &stdout, &stderr, nil); err != nil {
		t.Fatalf("seed dispatch failed: %v", err)
	}
	for _, name := range []string{"collector", "manifest.yaml"} {
		info, statErr := os.Stat(filepath.Join(dest, name))
		if statErr != nil {
			t.Fatalf("seed did not write %s: %v", name, statErr)
		}
		if info.IsDir() {
			t.Fatalf("seed wrote %s as directory", name)
		}
	}
	manifest, readErr := os.ReadFile(filepath.Join(dest, "manifest.yaml"))
	if readErr != nil {
		t.Fatal(readErr)
	}
	if !bytes.Equal(manifest, collector.ManifestYAML) {
		t.Fatal("seed without --image-ref rewrote the manifest")
	}
	if !strings.HasPrefix(stdout.String(), "seeded ") {
		t.Fatalf("unexpected stdout: %q", stdout.String())
	}
}

func TestRunSeedStampsDigestPinnedRefAndEnvFallback(t *testing.T) {
	t.Parallel()

	ref := "ghcr.io/eshu-hq/eshu-collector-cloudflare@sha256:871f126d60c9e63679705d62c01ca078206fd0a2a35650d01756c01eed19c2d0"
	dest := t.TempDir()
	var stdout, stderr strings.Builder
	if err := run([]string{"seed", "--dest", dest, "--image-ref", ref}, nil, &stdout, &stderr, nil); err != nil {
		t.Fatalf("seed --image-ref failed: %v", err)
	}
	manifest, err := os.ReadFile(filepath.Join(dest, "manifest.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(manifest), ref) {
		t.Fatal("seeded manifest did not stamp --image-ref")
	}

	dest2 := t.TempDir()
	var stdout2, stderr2 strings.Builder
	lookup := func(k string) (string, bool) {
		if k == "COLLECTOR_IMAGE_REF" {
			return ref + "\n", true
		}
		return "", false
	}
	if err := run([]string{"seed", "--dest", dest2}, nil, &stdout2, &stderr2, lookup); err != nil {
		t.Fatalf("seed env ref failed: %v", err)
	}
	manifest2, err := os.ReadFile(filepath.Join(dest2, "manifest.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(manifest2), ref) {
		t.Fatal("seeded manifest did not stamp COLLECTOR_IMAGE_REF")
	}
}

func TestRunSeedRejectsInvalidInputs(t *testing.T) {
	t.Parallel()

	for _, ref := range []string{
		"not-a-digest",
		"ghcr.io/eshu-hq/eshu-collector-cloudflare:0.1.0",
		"ghcr.io/eshu-hq/eshu-collector-cloudflare@sha256:xyz",
	} {
		dest := t.TempDir()
		var stdout, stderr strings.Builder
		if err := run([]string{"seed", "--dest", dest, "--image-ref", ref}, nil, &stdout, &stderr, nil); err == nil {
			t.Fatalf("seed accepted invalid ref %q", ref)
		}
		if _, statErr := os.Stat(filepath.Join(dest, "collector")); !os.IsNotExist(statErr) {
			t.Fatalf("seed wrote binary for invalid ref %q", ref)
		}
	}

	var stdout, stderr strings.Builder
	if err := run([]string{"seed"}, nil, &stdout, &stderr, nil); err == nil {
		t.Fatal("seed without --dest succeeded")
	}
	if err := runSeed([]string{"--unknown"}, &stdout, nil); err == nil {
		t.Fatal("seed unknown flag succeeded")
	}
	if err := runSeed([]string{"--dest", t.TempDir(), "extra"}, &stdout, nil); err == nil {
		t.Fatal("seed positional arg succeeded")
	}
}

func TestWriteAtomicFailsClosed(t *testing.T) {
	t.Parallel()

	target := filepath.Join(t.TempDir(), "manifest.yaml")
	if err := writeAtomic(target, 0o644, func(io.Writer) error { return errors.New("boom") }); err == nil {
		t.Fatal("writeAtomic error = nil, want failure")
	}
	if _, statErr := os.Stat(target); !os.IsNotExist(statErr) {
		t.Fatal("writeAtomic left partial file")
	}
}

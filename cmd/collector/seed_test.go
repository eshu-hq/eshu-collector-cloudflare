// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	collector "github.com/eshu-hq/eshu-collector-cloudflare"
	"github.com/eshu-hq/eshu-sdk/collector/seed"
)

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) {
	return 0, errors.New("stdout write failed")
}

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
	if !strings.Contains(stdout.String(), "seeded collector sha256:") || !strings.Contains(stdout.String(), "changed=true") {
		t.Fatalf("unexpected stdout: %q", stdout.String())
	}

	// Second install is idempotent (changed=false).
	var stdout2, stderr2 strings.Builder
	if err := run([]string{"seed", "--dest", dest}, nil, &stdout2, &stderr2, nil); err != nil {
		t.Fatalf("second seed dispatch failed: %v", err)
	}
	if !strings.Contains(stdout2.String(), "changed=false") {
		t.Fatalf("second seed stdout = %q, want changed=false", stdout2.String())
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
		if k == seed.ImageRefEnv {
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

func TestRunSeedRejectsInvalidInputsAndSentinels(t *testing.T) {
	t.Parallel()

	for _, ref := range []string{
		"not-a-digest",
		"ghcr.io/eshu-hq/eshu-collector-cloudflare:0.1.0",
		"ghcr.io/eshu-hq/eshu-collector-cloudflare@sha256:xyz",
	} {
		dest := t.TempDir()
		var stdout, stderr strings.Builder
		err := run([]string{"seed", "--dest", dest, "--image-ref", ref}, nil, &stdout, &stderr, nil)
		if !errors.Is(err, seed.ErrInvalidImageRef) {
			t.Fatalf("seed(%q) error = %v, want ErrInvalidImageRef", ref, err)
		}
		if _, statErr := os.Stat(filepath.Join(dest, "collector")); !os.IsNotExist(statErr) {
			t.Fatalf("seed wrote binary for invalid ref %q", ref)
		}
	}

	var stdout, stderr strings.Builder
	for _, args := range [][]string{
		{"seed"},
		{"seed", "--unknown"},
		{"seed", "--dest", t.TempDir(), "extra"},
	} {
		if err := run(args, nil, &stdout, &stderr, nil); !errors.Is(err, seed.ErrUsage) {
			t.Fatalf("run(%v) error = %v, want ErrUsage", args, err)
		}
	}

	ref := "ghcr.io/eshu-hq/eshu-collector-cloudflare@sha256:" + strings.Repeat("a", 64)
	if _, err := seed.StampImageRef([]byte("apiVersion: eshu.dev/v1alpha1\n"), ref); !errors.Is(err, seed.ErrManifestImage) {
		t.Fatalf("StampImageRef(no image) error = %v, want ErrManifestImage", err)
	}

	// Failing stdout writer propagates error.
	if err := run([]string{"seed", "--dest", t.TempDir()}, nil, failingWriter{}, &stderr, nil); err == nil {
		t.Fatal("seed with failing stdout succeeded, want error")
	}
}

// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	collector "github.com/eshu-hq/eshu-collector-cloudflare"
)

const (
	seededBinaryName   = "collector"
	seededManifestName = "manifest.yaml"
	imageRefEnv        = "COLLECTOR_IMAGE_REF"
)

var (
	imageRefPattern = regexp.MustCompile(
		`^[a-z0-9]+([._-][a-z0-9]+)*(:[0-9]+)?(/[a-z0-9]+([._-][a-z0-9]+)*)*@sha256:[0-9a-f]{64}$`)
	manifestImageLinePattern = regexp.MustCompile(`(?m)^([ \t]*image:[ \t]*)\S+[ \t]*$`)
)

func runSeed(args []string, stdout io.Writer, getenv func(string) string) error {
	flags := flag.NewFlagSet("seed", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	dest := flags.String("dest", "", "directory to write the collector binary and manifest into")
	imageRef := flags.String("image-ref", "", "optional digest-pinned image reference (name@sha256:<64 lowercase hex>)")
	if err := flags.Parse(args); err != nil {
		return fmt.Errorf("seed: %w", err)
	}
	if flags.NArg() > 0 {
		return fmt.Errorf("seed: unexpected argument %q", flags.Arg(0))
	}
	executable, err := os.Executable()
	if err != nil {
		return errors.New("seed: resolve own executable")
	}
	manifest, err := manifestFor(collector.ManifestYAML, selectImageRef(*imageRef, getenv))
	if err != nil {
		return err
	}
	digest, err := seed(*dest, executable, manifest)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "seeded %s sha256:%s\n", filepath.Join(*dest, seededBinaryName), digest)
	return err
}

func selectImageRef(flagValue string, getenv func(string) string) string {
	if ref := strings.TrimSuffix(flagValue, "\n"); ref != "" {
		return ref
	}
	if getenv == nil {
		return ""
	}
	return strings.TrimSuffix(getenv(imageRefEnv), "\n")
}

func manifestFor(manifest []byte, image string) ([]byte, error) {
	if image == "" {
		return manifest, nil
	}
	if !imageRefPattern.MatchString(image) {
		return nil, errors.New("seed: image reference must be name@sha256:<64 lowercase hex digits>")
	}
	return stampImage(manifest, image)
}

func stampImage(manifest []byte, image string) ([]byte, error) {
	if len(manifestImageLinePattern.FindAllIndex(manifest, -1)) != 1 {
		return nil, errors.New("seed: manifest must declare exactly one artifact image to stamp")
	}
	return manifestImageLinePattern.ReplaceAllFunc(manifest, func(line []byte) []byte {
		prefix := manifestImageLinePattern.FindSubmatch(line)[1]
		return append(append([]byte(nil), prefix...), image...)
	}), nil
}

func seed(dest string, executable string, manifest []byte) (string, error) {
	dest = strings.TrimSpace(dest)
	if dest == "" {
		return "", errors.New("seed: --dest is required")
	}
	if err := os.MkdirAll(dest, 0o750); err != nil {
		return "", errors.New("seed: create destination directory")
	}
	digest, err := copyExecutable(executable, filepath.Join(dest, seededBinaryName))
	if err != nil {
		return "", err
	}
	if err := writeAtomic(filepath.Join(dest, seededManifestName), 0o644, func(w io.Writer) error {
		_, err := w.Write(manifest)
		return err
	}); err != nil {
		return "", errors.New("seed: write manifest")
	}
	return digest, nil
}

func copyExecutable(source string, target string) (string, error) {
	cleanSource := filepath.Clean(source)
	root, err := os.OpenRoot(filepath.Dir(cleanSource))
	if err != nil {
		return "", errors.New("seed: open own executable")
	}
	defer func() {
		_ = root.Close()
	}()
	in, err := root.Open(filepath.Base(cleanSource))
	if err != nil {
		return "", errors.New("seed: open own executable")
	}
	defer func() {
		if cerr := in.Close(); cerr != nil {
			return
		}
	}()
	hash := sha256.New()
	if err := writeAtomic(target, 0o755, func(w io.Writer) error {
		_, err := io.Copy(io.MultiWriter(w, hash), in)
		return err
	}); err != nil {
		return "", errors.New("seed: write binary")
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func writeAtomic(target string, mode os.FileMode, write func(io.Writer) error) (err error) {
	tmp, err := os.CreateTemp(filepath.Dir(target), ".seed-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() {
		if err == nil {
			return
		}
		cerr := tmp.Close()
		rerr := os.Remove(tmpName)
		if cerr != nil || rerr != nil {
			return
		}
	}()
	if err = write(tmp); err != nil {
		return err
	}
	if err = tmp.Chmod(mode); err != nil {
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, target)
}

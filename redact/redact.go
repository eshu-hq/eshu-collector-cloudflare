// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

// Package redact provides keyed HMAC-SHA256 fingerprinting and URL/DNS
// sanitization so Cloudflare collector payloads never persist raw secrets,
// credentials, WAF/edge rule expressions, or credentialed endpoints.
package redact

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
)

const (
	markerPrefix = "redacted:hmac-sha256:"
	unknown      = "unknown"
)

var (
	awsRegionPattern = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-[0-9]+$`)
	secretIndicators = regexp.MustCompile(`(?i)(token|secret|password|passwd|credential|api[_-]?key|access[_-]?key|private[_-]?key|authorization|bearer\s+|signature|sig=)`)
)

// Key holds deployment-scoped secret material used to compute deterministic
// keyed HMAC-SHA256 redaction markers.
type Key struct {
	material []byte
}

// NewKey constructs a redaction key from non-blank secret material.
func NewKey(material []byte) (Key, error) {
	if len(strings.TrimSpace(string(material))) == 0 {
		return Key{}, fmt.Errorf("redaction key material must not be blank")
	}
	copied := make([]byte, len(material))
	copy(copied, material)
	return Key{material: copied}, nil
}

// IsZero reports whether the key has no material.
func (k Key) IsZero() bool {
	return len(k.material) == 0
}

// Value is a deterministic non-secret redaction marker with classification metadata.
type Value struct {
	Marker string `json:"marker"`
	Reason string `json:"reason"`
	Source string `json:"source"`
}

// String computes a keyed HMAC-SHA256 marker for raw under reason and source.
func String(raw, reason, source string, key Key) Value {
	return Bytes([]byte(raw), reason, source, key)
}

// Bytes computes a keyed HMAC-SHA256 marker over raw bytes with length framing.
func Bytes(raw []byte, reason, source string, key Key) Value {
	normalizedReason := normalizeContext(reason)
	normalizedSource := normalizeContext(source)
	return Value{
		Marker: marker(raw, normalizedReason, normalizedSource, key),
		Reason: normalizedReason,
		Source: normalizedSource,
	}
}

// ExpressionFingerprint hashes a WAF or edge rule match expression into a
// deterministic marker without retaining the raw expression.
func ExpressionFingerprint(expr, source string, key Key) (string, error) {
	if key.IsZero() {
		return "", fmt.Errorf("redaction key is required to fingerprint expression")
	}
	trimmed := strings.TrimSpace(expr)
	if trimmed == "" {
		return "", nil
	}
	return String(trimmed, "expression", source, key).Marker, nil
}

// NormalizeDNSName lowercases a DNS name and trims whitespace and trailing dots.
func NormalizeDNSName(name string) string {
	trimmed := strings.ToLower(strings.TrimSpace(name))
	return strings.TrimRight(trimmed, ".")
}

// DNSTargetResult captures the sanitized DNS target fields for cloudflare_dns_record.
type DNSTargetResult struct {
	Target            *string
	NormalizedTarget  *string
	TargetFingerprint *string
	TargetRedacted    bool
}

// ClassifyDNSTarget preserves canonical targets for A/AAAA/CNAME/NS/MX/PTR/SRV
// records unless secret-like, and redacts TXT/SPF and secret-like record values.
func ClassifyDNSTarget(recordType, content string, key Key) (DNSTargetResult, error) {
	if key.IsZero() {
		return DNSTargetResult{}, fmt.Errorf("redaction key is required to classify DNS target")
	}
	rt := strings.ToUpper(strings.TrimSpace(recordType))
	trimmed := strings.TrimSpace(content)
	if trimmed == "" {
		return DNSTargetResult{}, nil
	}
	source := "cloudflare_dns_record." + strings.ToLower(rt)
	host, ok := extractDNSTargetHost(rt, trimmed)
	if !ok {
		fp := String(trimmed, "dns_target", source, key).Marker
		return DNSTargetResult{
			TargetFingerprint: &fp,
			TargetRedacted:    true,
		}, nil
	}
	normalized := NormalizeDNSName(host)
	if addr, err := netip.ParseAddr(host); err == nil {
		normalized = addr.String()
	}
	fp := String(normalized, "dns_target", source, key).Marker
	return DNSTargetResult{
		Target:            &host,
		NormalizedTarget:  &normalized,
		TargetFingerprint: &fp,
		TargetRedacted:    false,
	}, nil
}

func extractDNSTargetHost(recordType, content string) (string, bool) {
	switch recordType {
	case "A", "AAAA", "CNAME", "NS", "PTR", "ALIAS":
		if strings.ContainsAny(content, " \t\r\n?&=;") || LooksSecretLike(content) {
			return "", false
		}
		return content, true
	case "MX":
		return extractStructuredTargetHost(content, 1)
	case "SRV":
		return extractStructuredTargetHost(content, 2, 3)
	default:
		return "", false
	}
}

func extractStructuredTargetHost(content string, numericPrefixCounts ...int) (string, bool) {
	if strings.ContainsAny(content, "\r\n?&=;") {
		return "", false
	}
	fields := strings.Fields(content)
	if len(fields) == 0 {
		return "", false
	}
	allowed := len(fields) == 1
	for _, n := range numericPrefixCounts {
		if len(fields) == n+1 {
			allowed = true
			break
		}
	}
	if !allowed {
		return "", false
	}
	for _, numField := range fields[:len(fields)-1] {
		if _, err := strconv.ParseUint(numField, 10, 16); err != nil {
			return "", false
		}
	}
	host := fields[len(fields)-1]
	if host == "" || LooksSecretLike(host) {
		return "", false
	}
	return host, true
}

// LogpushDestination holds credential-free metadata parsed from a Logpush destination_conf.
type LogpushDestination struct {
	Scheme      string
	Host        *string
	Bucket      *string
	PathPrefix  *string
	Fingerprint string
}

// SanitizeLogpushDestination strips credentials, query parameters, and tokens
// from a Logpush destination_conf while computing a keyed fingerprint.
func SanitizeLogpushDestination(raw string, key Key) (LogpushDestination, error) {
	if key.IsZero() {
		return LogpushDestination{}, fmt.Errorf("redaction key is required to sanitize logpush destination")
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		fp := String("", "logpush_destination", "cloudflare_logpush_job", key).Marker
		return LogpushDestination{Scheme: unknown, Fingerprint: fp}, nil
	}
	fp := String(trimmed, "logpush_destination", "cloudflare_logpush_job", key).Marker
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Scheme == "" {
		return LogpushDestination{Scheme: unknown, Fingerprint: fp}, nil
	}
	scheme := strings.ToLower(strings.TrimSpace(parsed.Scheme))
	region := ""
	if parsed.RawQuery != "" {
		candidate := strings.TrimSpace(parsed.Query().Get("region"))
		if awsRegionPattern.MatchString(candidate) {
			region = candidate
		}
	}
	out := LogpushDestination{
		Scheme:      scheme,
		Fingerprint: fp,
	}
	prefix := strings.Trim(path.Clean("/"+parsed.Path), "/")
	if prefix != "" && prefix != "." && !LooksSecretLike(prefix) {
		out.PathPrefix = &prefix
	}
	host := strings.ToLower(strings.TrimSpace(parsed.Hostname()))
	switch scheme {
	case "s3", "r2", "gs", "gcs", "azure":
		if host != "" {
			out.Bucket = &host
		}
		if scheme == "s3" && region != "" {
			s3Host := "s3." + region + ".amazonaws.com"
			out.Host = &s3Host
		}
	default:
		if host != "" {
			out.Host = &host
		}
	}
	return out, nil
}

// SanitizeOriginService strips userinfo, path, query parameters, and fragments
// from a tunnel origin service URL (for example http://user:pass@host:8080/x?k=v -> http://host:8080).
func SanitizeOriginService(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if strings.Contains(trimmed, "://") {
		parsed, err := url.Parse(trimmed)
		if err != nil || parsed.Scheme == "" || parsed.Host == "" {
			return stripQueryAndUserinfo(trimmed)
		}
		scheme := strings.ToLower(parsed.Scheme)
		host := strings.ToLower(parsed.Host)
		return scheme + "://" + host
	}
	return stripQueryAndUserinfo(trimmed)
}

func stripQueryAndUserinfo(raw string) string {
	s := strings.TrimSpace(raw)
	if idx := strings.IndexAny(s, "?#"); idx >= 0 {
		s = s[:idx]
	}
	scheme := ""
	rest := s
	if idx := strings.Index(s, "://"); idx >= 0 {
		scheme = strings.ToLower(strings.TrimSpace(s[:idx]))
		rest = s[idx+3:]
	}
	authority := rest
	if slash := strings.IndexByte(rest, '/'); slash >= 0 {
		authority = rest[:slash]
	}
	if at := strings.LastIndexByte(authority, '@'); at >= 0 {
		authority = authority[at+1:]
	}
	authority = strings.TrimSpace(authority)
	if scheme != "" {
		if authority == "" {
			return ""
		}
		return scheme + "://" + strings.ToLower(authority)
	}
	return authority
}

// SanitizeEndpointPath removes scheme, authority, userinfo, query parameters,
// and fragments from an API path before emitting it in a collection warning.
func SanitizeEndpointPath(rawPath string) string {
	trimmed := strings.TrimSpace(rawPath)
	if idx := strings.IndexAny(trimmed, "?#"); idx >= 0 {
		trimmed = trimmed[:idx]
	}
	if idx := strings.Index(trimmed, "://"); idx >= 0 {
		rest := trimmed[idx+3:]
		if slash := strings.IndexByte(rest, '/'); slash >= 0 {
			trimmed = rest[slash:]
		} else {
			trimmed = ""
		}
	} else if strings.HasPrefix(trimmed, "//") {
		rest := trimmed[2:]
		if slash := strings.IndexByte(rest, '/'); slash >= 0 {
			trimmed = rest[slash:]
		} else {
			trimmed = ""
		}
	} else if !strings.HasPrefix(trimmed, "/") {
		firstSlash := strings.IndexByte(trimmed, '/')
		prefix := trimmed
		if firstSlash >= 0 {
			prefix = trimmed[:firstSlash]
		}
		if strings.ContainsRune(prefix, '@') {
			if firstSlash >= 0 {
				trimmed = trimmed[firstSlash:]
			} else {
				trimmed = ""
			}
		}
	}
	trimmed = strings.TrimSpace(trimmed)
	if trimmed == "" {
		return "/"
	}
	if !strings.HasPrefix(trimmed, "/") {
		return "/" + trimmed
	}
	return trimmed
}

// LooksSecretLike reports whether a string contains common credential or token indicators.
func LooksSecretLike(value string) bool {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return false
	}
	if secretIndicators.MatchString(trimmed) {
		return true
	}
	return strings.Contains(trimmed, "://") && strings.Contains(trimmed, "@")
}

func marker(raw []byte, reason, source string, key Key) string {
	sum := hmac.New(sha256.New, key.material)
	writeField(sum, []byte("redact.v1"))
	writeField(sum, []byte(reason))
	writeField(sum, []byte(source))
	writeField(sum, raw)
	return markerPrefix + hex.EncodeToString(sum.Sum(nil))
}

func normalizeContext(value string) string {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return unknown
	}
	return trimmed
}

type fieldWriter interface {
	Write([]byte) (int, error)
}

func writeField(writer fieldWriter, value []byte) {
	var length [8]byte
	binary.BigEndian.PutUint64(length[:], uint64(len(value)))
	_, _ = writer.Write(length[:])
	_, _ = writer.Write(value)
}

// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package redact

import (
	"strings"
	"testing"

	sdkredact "github.com/eshu-hq/eshu-sdk/collector/redact"
)

func testKey(t *testing.T) Key {
	t.Helper()
	key, err := NewKey([]byte("unit-test-hmac-key-material"))
	if err != nil {
		t.Fatalf("NewKey() error = %v", err)
	}
	return key
}

func TestNewKeyRejectsBlank(t *testing.T) {
	t.Parallel()

	for _, bad := range [][]byte{nil, []byte(""), []byte("   \t\n")} {
		if k, err := NewKey(bad); err == nil || !k.IsZero() {
			t.Fatalf("NewKey(%q) = (%+v, %v), want error and zero key", bad, k, err)
		}
	}
}

func TestExpressionFingerprintDeterministicAndOpaque(t *testing.T) {
	t.Parallel()

	key := testKey(t)
	rawExpr := `(http.host eq "admin.example.com" and ip.src ne 192.0.2.1)`
	fp1, err := ExpressionFingerprint(rawExpr, "cloudflare_waf_ruleset", key)
	if err != nil {
		t.Fatalf("ExpressionFingerprint() error = %v", err)
	}
	fp2, err := ExpressionFingerprint("  "+rawExpr+"  ", "cloudflare_waf_ruleset", key)
	if err != nil {
		t.Fatalf("ExpressionFingerprint(trimmed) error = %v", err)
	}
	if !strings.HasPrefix(fp1, markerPrefix) || fp1 != fp2 {
		t.Fatalf("fingerprints = %q, %q, want equal %s...", fp1, fp2, markerPrefix)
	}
	if strings.Contains(fp1, "admin.example.com") {
		t.Fatal("fingerprint leaked raw expression content")
	}
	empty, err := ExpressionFingerprint("  ", "cloudflare_waf_ruleset", key)
	if err != nil || empty != "" {
		t.Fatalf("ExpressionFingerprint(blank) = (%q, %v), want empty/nil", empty, err)
	}
	if _, err := ExpressionFingerprint(rawExpr, "", Key{}); err == nil {
		t.Fatal("ExpressionFingerprint(zero key) = nil, want error")
	}
}

func TestClassifyDNSTargetRedactsTXTAndPreservesOrigins(t *testing.T) {
	t.Parallel()

	key := testKey(t)

	// CNAME preserves canonical target for origin correlation.
	cname, err := ClassifyDNSTarget("CNAME", "ALB-Prod.US-East-1.ELB.AmazonAWS.com.", key)
	if err != nil {
		t.Fatalf("ClassifyDNSTarget(CNAME) error = %v", err)
	}
	if cname.TargetRedacted {
		t.Fatal("CNAME TargetRedacted = true, want false")
	}
	if cname.Target == nil || *cname.Target != "ALB-Prod.US-East-1.ELB.AmazonAWS.com." {
		t.Fatalf("CNAME Target = %v", cname.Target)
	}
	if cname.NormalizedTarget == nil || *cname.NormalizedTarget != "alb-prod.us-east-1.elb.amazonaws.com" {
		t.Fatalf("CNAME NormalizedTarget = %v", cname.NormalizedTarget)
	}
	if cname.TargetFingerprint == nil || !strings.HasPrefix(*cname.TargetFingerprint, markerPrefix) {
		t.Fatalf("CNAME TargetFingerprint = %v", cname.TargetFingerprint)
	}

	// IPv6 AAAA canonicalizes IP.
	aaaa, err := ClassifyDNSTarget("AAAA", "2001:0db8:0000:0000:0000:0000:0000:0001", key)
	if err != nil {
		t.Fatalf("ClassifyDNSTarget(AAAA) error = %v", err)
	}
	if aaaa.NormalizedTarget == nil || *aaaa.NormalizedTarget != "2001:db8::1" {
		t.Fatalf("AAAA NormalizedTarget = %v, want 2001:db8::1", aaaa.NormalizedTarget)
	}

	// TXT omits raw Target/NormalizedTarget and marks redacted.
	txtVal := "synthetic-verification-record-value"
	txt, err := ClassifyDNSTarget("TXT", txtVal, key)
	if err != nil {
		t.Fatalf("ClassifyDNSTarget(TXT) error = %v", err)
	}
	if !txt.TargetRedacted {
		t.Fatal("TXT TargetRedacted = false, want true")
	}
	if txt.Target != nil || txt.NormalizedTarget != nil {
		t.Fatalf("TXT leaked raw target: %+v", txt)
	}
	if txt.TargetFingerprint == nil || !strings.HasPrefix(*txt.TargetFingerprint, markerPrefix) {
		t.Fatalf("TXT TargetFingerprint = %v", txt.TargetFingerprint)
	}

	// Secret-like value even on an A record fails closed to redacted.
	secretLike, err := ClassifyDNSTarget("A", "token=super-secret-value", key)
	if err != nil {
		t.Fatalf("ClassifyDNSTarget(secret-like) error = %v", err)
	}
	if !secretLike.TargetRedacted || secretLike.Target != nil {
		t.Fatalf("secret-like target was not redacted: %+v", secretLike)
	}

	// Blank target is empty, zero key fails closed.
	blank, err := ClassifyDNSTarget("A", "  ", key)
	if err != nil || blank.Target != nil || blank.TargetFingerprint != nil {
		t.Fatalf("ClassifyDNSTarget(blank) = %+v, %v", blank, err)
	}
	if _, err := ClassifyDNSTarget("A", "198.51.100.1", Key{}); err == nil {
		t.Fatal("ClassifyDNSTarget(zero key) = nil, want error")
	}
}

func TestSanitizeLogpushDestinationStripsCredentialsAndQueries(t *testing.T) {
	t.Parallel()

	key := testKey(t)
	s3Raw := "s3://acme-edge-logs/cloudflare/http_requests?region=us-east-1&access-key-id=AKIAFAKE&secret-access-key=SECRETFAKE"
	s3, err := SanitizeLogpushDestination(s3Raw, key)
	if err != nil {
		t.Fatalf("SanitizeLogpushDestination(s3) error = %v", err)
	}
	if s3.Scheme != "s3" {
		t.Fatalf("Scheme = %q, want s3", s3.Scheme)
	}
	if s3.Bucket == nil || *s3.Bucket != "acme-edge-logs" {
		t.Fatalf("Bucket = %v, want acme-edge-logs", s3.Bucket)
	}
	if s3.PathPrefix == nil || *s3.PathPrefix != "cloudflare/http_requests" {
		t.Fatalf("PathPrefix = %v, want cloudflare/http_requests", s3.PathPrefix)
	}
	if s3.Host == nil || *s3.Host != "s3.us-east-1.amazonaws.com" {
		t.Fatalf("Host = %v, want s3.us-east-1.amazonaws.com", s3.Host)
	}
	if !strings.HasPrefix(s3.Fingerprint, markerPrefix) {
		t.Fatalf("Fingerprint = %q, want prefix %s", s3.Fingerprint, markerPrefix)
	}

	httpsRaw := "https://svc:secretpass@logs.example.com:8443/ingest/cf?auth=secret123#frag"
	https, err := SanitizeLogpushDestination(httpsRaw, key)
	if err != nil {
		t.Fatalf("SanitizeLogpushDestination(https) error = %v", err)
	}
	if https.Scheme != "https" || https.Host == nil || *https.Host != "logs.example.com" {
		t.Fatalf("https sanitized = %+v", https)
	}
	if https.PathPrefix == nil || *https.PathPrefix != "ingest/cf" {
		t.Fatalf("https PathPrefix = %v", https.PathPrefix)
	}
	if https.Bucket != nil {
		t.Fatalf("https Bucket = %v, want nil", https.Bucket)
	}

	bad, err := SanitizeLogpushDestination("://bad-url", key)
	if err != nil || bad.Scheme != unknown || !strings.HasPrefix(bad.Fingerprint, markerPrefix) {
		t.Fatalf("bad url = %+v, %v", bad, err)
	}
	empty, err := SanitizeLogpushDestination("", key)
	if err != nil || empty.Scheme != unknown {
		t.Fatalf("empty url = %+v, %v", empty, err)
	}
	if _, err := SanitizeLogpushDestination(s3Raw, Key{}); err == nil {
		t.Fatal("SanitizeLogpushDestination(zero key) = nil, want error")
	}
}

func TestSanitizeOriginServiceAndHelpers(t *testing.T) {
	t.Parallel()

	cases := []struct {
		in   string
		want string
	}{
		{"http://user:pass@host:8080/x?k=v", "http://host:8080"},
		{"https://API:Secret@Internal.Example.com:8443/v1/health?token=abc#f", "https://internal.example.com:8443"},
		{"tcp://10.0.1.5:5432", "tcp://10.0.1.5:5432"},
		{"user:pass@host:8080/x?k=v", "host:8080"},
		{"http_status:404?debug=1", "http_status:404"},
		{"  ", ""},
	}
	for _, tc := range cases {
		if got := SanitizeOriginService(tc.in); got != tc.want {
			t.Errorf("SanitizeOriginService(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	if got := SanitizeEndpointPath("zones/z1/dns_records?per_page=100&token=x"); got != "/zones/z1/dns_records" {
		t.Fatalf("SanitizeEndpointPath = %q", got)
	}
	if got := SanitizeEndpointPath(""); got != "/" {
		t.Fatalf("SanitizeEndpointPath(empty) = %q", got)
	}
	if !LooksSecretLike("https://u:p@host") || !LooksSecretLike("Bearer abc") || LooksSecretLike("example.com") {
		t.Fatal("LooksSecretLike classification mismatch")
	}
	if got := NormalizeDNSName("  API.Example.COM. "); got != "api.example.com" {
		t.Fatalf("NormalizeDNSName = %q", got)
	}
}

func TestRedactMultiAtOriginEndpointPathAndSecretLogpushPrefix(t *testing.T) {
	t.Parallel()

	originCases := []struct {
		in   string
		want string
	}{
		{"user@corp.example:secret@origin.internal:8080/health", "origin.internal:8080"},
		{"http://user@corp:p%zz@origin.internal:8080/health", "http://origin.internal:8080"},
		{"http://user@corp.example:secret@origin.internal:8080/users/alice@example.com?token=1", "http://origin.internal:8080"},
		{"origin.internal:8080/users/alice@example.com", "origin.internal:8080"},
		{"http://user:pass@/only-path", ""},
	}
	for _, tc := range originCases {
		if got := SanitizeOriginService(tc.in); got != tc.want {
			t.Errorf("SanitizeOriginService(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	endpointCases := []struct {
		in   string
		want string
	}{
		{"https://user:secret@api.cloudflare.com/client/v4/zones?token=abc", "/client/v4/zones"},
		{"https://user@corp:p%zz@api.cloudflare.com/client/v4/zones/z1?x=1#frag", "/client/v4/zones/z1"},
		{"https://api.cloudflare.com?token=abc", "/"},
		{"//user:secret@api.cloudflare.com/client/v4/zones", "/client/v4/zones"},
		{"//user:secret@api.cloudflare.com", "/"},
		{"user:secret@api.cloudflare.com/client/v4/zones", "/client/v4/zones"},
		{"user:secret@api.cloudflare.com", "/"},
		{"/zones/z1/dns_records", "/zones/z1/dns_records"},
	}
	for _, tc := range endpointCases {
		if got := SanitizeEndpointPath(tc.in); got != tc.want {
			t.Errorf("SanitizeEndpointPath(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	key := testKey(t)
	secretPrefixRaw := "https://logs.example.com/ingest/token=super-secret-value/logs?auth=abc"
	lp, err := SanitizeLogpushDestination(secretPrefixRaw, key)
	if err != nil {
		t.Fatalf("SanitizeLogpushDestination(secret prefix) error = %v", err)
	}
	if lp.PathPrefix != nil {
		t.Fatalf("SanitizeLogpushDestination leaked secret-like PathPrefix = %q, want nil", *lp.PathPrefix)
	}
	if lp.Host == nil || *lp.Host != "logs.example.com" || !strings.HasPrefix(lp.Fingerprint, markerPrefix) {
		t.Fatalf("SanitizeLogpushDestination(secret prefix) = %+v", lp)
	}
}

func TestClassifyDNSTargetMXAndSRV(t *testing.T) {
	t.Parallel()

	key := testKey(t)

	preserved := []struct {
		recordType string
		content    string
		wantNorm   string
	}{
		{"MX", "10 mail.example.com.", "mail.example.com"},
		{"MX", "mail.example.com", "mail.example.com"},
		{"SRV", "0 5 5060 sip.example.com.", "sip.example.com"},
		{"SRV", "5 5060 sip.example.com", "sip.example.com"},
		{"SRV", "sip.example.com", "sip.example.com"},
	}
	for _, tc := range preserved {
		res, err := ClassifyDNSTarget(tc.recordType, tc.content, key)
		if err != nil {
			t.Fatalf("ClassifyDNSTarget(%s, %q) error = %v", tc.recordType, tc.content, err)
		}
		if res.TargetRedacted {
			t.Errorf("ClassifyDNSTarget(%s, %q) redacted = true, want false", tc.recordType, tc.content)
		}
		if res.Target == nil || res.NormalizedTarget == nil || *res.NormalizedTarget != tc.wantNorm {
			t.Errorf("ClassifyDNSTarget(%s, %q) = (target=%v, norm=%v), want norm %q", tc.recordType, tc.content, res.Target, res.NormalizedTarget, tc.wantNorm)
		}
	}

	redacted := []struct {
		recordType string
		content    string
	}{
		{"MX", "not-a-num mail.example.com"},
		{"MX", "10 secret=abc.example.com"},
		{"MX", "10 mail.example.com extra"},
		{"SRV", "0 5 99999 sip.example.com"},
		{"SRV", "0 5 5060 token=abc.example.com"},
		{"SRV", "0 5"},
	}
	for _, tc := range redacted {
		res, err := ClassifyDNSTarget(tc.recordType, tc.content, key)
		if err != nil {
			t.Fatalf("ClassifyDNSTarget(%s, %q) error = %v", tc.recordType, tc.content, err)
		}
		if !res.TargetRedacted || res.Target != nil || res.NormalizedTarget != nil || res.TargetFingerprint == nil {
			t.Errorf("ClassifyDNSTarget(%s, %q) = %+v, want redacted with nil target/norm and non-nil fingerprint", tc.recordType, tc.content, res)
		}
	}
}

func TestKeyAndValueAliasSDKRedact(t *testing.T) {
	t.Parallel()

	key := testKey(t)
	assertSDKKey(key)
	if key.IsZero() {
		t.Fatal("SDK key alias is zero, want material")
	}

	// Pin frozen base-commit HMAC-SHA256 markers recorded from origin/main so
	// any framing or domain-separator drift in collector/redact fails loudly.
	const wantSecretMarker = "redacted:hmac-sha256:3be6bf925fa85ced093c349883d23c08feae2aed8a116299075ca1fdafa6ef7b"
	const wantEmptyMarker = "redacted:hmac-sha256:af070014eb04b2625f875fc5496a8aa38c04303e6f580a0f40194969260ff42b"

	gotStr := String("secret", "reason", "source", key)
	assertSDKValue(gotStr)
	if want := (Value{Marker: wantSecretMarker, Reason: "reason", Source: "source"}); gotStr != want {
		t.Fatalf("String(secret) = %+v, want frozen base %+v", gotStr, want)
	}
	if gotBytes := Bytes([]byte("secret"), "reason", "source", key); gotBytes != gotStr {
		t.Fatalf("Bytes(secret) = %+v, want %+v", gotBytes, gotStr)
	}
	if gotEmpty := String("", "reason", "source", key); gotEmpty.Marker != wantEmptyMarker {
		t.Fatalf("String(empty).Marker = %q, want frozen base %q", gotEmpty.Marker, wantEmptyMarker)
	}
	if markerPrefix != sdkredact.Prefix {
		t.Fatalf("markerPrefix = %q, want SDK prefix %q", markerPrefix, sdkredact.Prefix)
	}
}

func assertSDKKey(_ sdkredact.Key) {}

func assertSDKValue(_ sdkredact.Value) {}

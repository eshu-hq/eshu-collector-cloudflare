// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package cloudflare

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/eshu-hq/eshu-collector-cloudflare/redact"
	"github.com/eshu-hq/eshu-sdk/collector/transport"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
)

const defaultHTTPTimeout = 30 * time.Second

// ClientConfig configures the read-only Cloudflare REST API v4 client.
type ClientConfig struct {
	BaseURL string
	Token   string
	// HTTPClient executes read-only requests; must be safe for concurrent Do
	// calls when ZoneConcurrency > 1 (the default *http.Client is safe).
	HTTPClient      transport.HTTPDoer
	PerPage         int
	MaxPages        int
	MaxRecords      int
	ZoneConcurrency int
	TracerProvider  trace.TracerProvider
	Now             func() time.Time
}

// Client is a bounded read-only Cloudflare REST API v4 HTTP client.
type Client struct {
	baseURL         *url.URL
	token           string
	httpClient      transport.HTTPDoer
	perPage         int
	maxPages        int
	maxRecords      int
	zoneConcurrency int
	tracer          trace.Tracer
	now             func() time.Time
}

type endpointDegradedError struct {
	status      int
	endpoint    string
	warningKind string
	outcome     string
	reason      string
}

func (e *endpointDegradedError) Error() string {
	return fmt.Sprintf("cloudflare endpoint %s returned %d (%s)", e.endpoint, e.status, e.outcome)
}

func (e *endpointDegradedError) toWarning(accountID string, zoneID *string) WarningObservation {
	status := clampInt32(e.status)
	retryable := false
	ep := e.endpoint
	reason := e.reason
	return WarningObservation{
		AccountID:   accountID,
		WarningKind: e.warningKind,
		Outcome:     e.outcome,
		ZoneID:      zoneID,
		Endpoint:    &ep,
		HTTPStatus:  &status,
		Reason:      &reason,
		Retryable:   &retryable,
	}
}

func handleDegradedError(accountID string, zoneID *string, snap *AccountSnapshot, err error) error {
	var degraded *endpointDegradedError
	if errors.As(err, &degraded) {
		snap.Partial = true
		snap.Warnings = append(snap.Warnings, degraded.toWarning(accountID, zoneID))
		return nil
	}
	return err
}

// NewClient validates cfg and returns a bounded Cloudflare REST API v4 client.
func NewClient(cfg ClientConfig) (*Client, error) {
	rawBase := strings.TrimSpace(cfg.BaseURL)
	if rawBase == "" {
		rawBase = DefaultBaseURL
	}
	base, err := transport.ParseBaseURL("cloudflare", rawBase)
	if err != nil {
		return nil, err
	}
	token := strings.TrimSpace(cfg.Token)
	if token == "" {
		return nil, fmt.Errorf("cloudflare API token is required")
	}
	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = transport.DefaultHTTPClient(defaultHTTPTimeout)
	}
	perPage := cfg.PerPage
	if perPage <= 0 || perPage > DefaultPerPage {
		perPage = DefaultPerPage
	}
	maxPages := cfg.MaxPages
	if maxPages <= 0 {
		maxPages = DefaultMaxPages
	}
	maxRecords := cfg.MaxRecords
	if maxRecords <= 0 {
		maxRecords = DefaultMaxRecords
	}
	zoneConcurrency := cfg.ZoneConcurrency
	if zoneConcurrency <= 0 {
		zoneConcurrency = DefaultZoneConcurrency
	}
	if zoneConcurrency > MaxZoneConcurrency {
		zoneConcurrency = MaxZoneConcurrency
	}
	tp := cfg.TracerProvider
	if tp == nil {
		tp = otel.GetTracerProvider()
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	return &Client{
		baseURL:         base,
		token:           token,
		httpClient:      httpClient,
		perPage:         perPage,
		maxPages:        maxPages,
		maxRecords:      maxRecords,
		zoneConcurrency: zoneConcurrency,
		tracer:          tp.Tracer(InstrumentationName),
		now:             now,
	}, nil
}

// CollectAccount gathers zones, SSL settings, DNS records, WAF rulesets,
// edge rules, Zero Trust tunnels, Access apps, and Logpush metadata.
func (c *Client) CollectAccount(ctx context.Context, req CollectAccountRequest) (AccountSnapshot, error) {
	accountID := strings.TrimSpace(req.AccountID)
	if accountID == "" {
		return AccountSnapshot{}, fmt.Errorf("cloudflare account_id is required")
	}
	if req.RedactionKey.IsZero() {
		return AccountSnapshot{}, fmt.Errorf("redaction key is required")
	}
	snap := AccountSnapshot{
		AccountID:   accountID,
		AccountName: strings.TrimSpace(req.AccountName),
		ObservedAt:  c.now().UTC(),
	}
	if err := c.collectZones(ctx, accountID, makeZoneFilter(req.ZoneIDs), req.RedactionKey, &snap); err != nil {
		return AccountSnapshot{}, err
	}
	if err := c.collectTunnels(ctx, accountID, &snap); err != nil {
		return AccountSnapshot{}, err
	}
	if err := c.collectAccessApps(ctx, accountID, &snap); err != nil {
		return AccountSnapshot{}, err
	}
	if err := c.collectAccountLogpush(ctx, accountID, req.RedactionKey, &snap); err != nil {
		return AccountSnapshot{}, err
	}
	return snap, nil
}

func getPaginatedList[T any](
	c *Client,
	ctx context.Context,
	operation string,
	endpointPath string,
	baseQuery url.Values,
	accountID string,
	zoneID *string,
	snap *AccountSnapshot,
) ([]T, bool, error) {
	var all []T
	cursor := ""
	for page := 1; ; page++ {
		q := url.Values{}
		for k, vs := range baseQuery {
			for _, v := range vs {
				q.Add(k, v)
			}
		}
		q.Set("per_page", strconv.Itoa(c.perPage))
		if cursor != "" {
			q.Set("cursor", cursor)
		} else {
			q.Set("page", strconv.Itoa(page))
		}
		var pageItems []T
		env, err := c.doGet(ctx, operation, endpointPath, q, func(raw json.RawMessage) error {
			if len(raw) == 0 || string(raw) == "null" {
				return nil
			}
			if err := json.Unmarshal(raw, &pageItems); err != nil {
				return transport.HTTPError{Provider: "cloudflare", Message: "decode response list", Operation: operation, Cause: err}
			}
			return nil
		})
		if err != nil {
			return nil, false, err
		}
		remaining := c.maxRecords - len(all)
		if remaining <= 0 {
			addTruncationWarning(snap, accountID, zoneID, endpointPath, int64(len(pageItems)))
			return all, true, nil
		}
		if len(pageItems) > remaining {
			overflow := int64(len(pageItems) - remaining)
			all = append(all, pageItems[:remaining]...)
			addTruncationWarning(snap, accountID, zoneID, endpointPath, overflow)
			return all, true, nil
		}
		all = append(all, pageItems...)

		nextCursor := ""
		if env.ResultInfo != nil && env.ResultInfo.Cursors != nil {
			nextCursor = strings.TrimSpace(env.ResultInfo.Cursors.After)
		}
		hasMore := false
		if env.ResultInfo != nil {
			if env.ResultInfo.TotalPages > 0 {
				hasMore = page < env.ResultInfo.TotalPages
			} else if nextCursor != "" {
				hasMore = true
			}
		}
		if !hasMore || len(pageItems) == 0 {
			return all, false, nil
		}
		if page >= c.maxPages {
			hidden := int64(0)
			if env.ResultInfo != nil && env.ResultInfo.TotalCount > len(all) {
				hidden = int64(env.ResultInfo.TotalCount - len(all))
			}
			addTruncationWarning(snap, accountID, zoneID, endpointPath, hidden)
			return all, true, nil
		}
		cursor = nextCursor
	}
}

func addTruncationWarning(snap *AccountSnapshot, accountID string, zoneID *string, endpointPath string, hidden int64) {
	ep := redact.SanitizeEndpointPath(endpointPath)
	reason := "pagination bound reached"
	retryable := false
	w := WarningObservation{
		AccountID:   accountID,
		WarningKind: "truncated",
		Outcome:     "truncated",
		ZoneID:      zoneID,
		Endpoint:    &ep,
		Reason:      &reason,
		Retryable:   &retryable,
	}
	if hidden > 0 {
		w.HiddenCount = &hidden
	}
	snap.Warnings = append(snap.Warnings, w)
}

func (c *Client) getObject(ctx context.Context, operation, endpointPath string, out any) error {
	_, err := c.doGet(ctx, operation, endpointPath, nil, func(raw json.RawMessage) error {
		if len(raw) == 0 || string(raw) == "null" {
			return nil
		}
		if err := json.Unmarshal(raw, out); err != nil {
			return transport.HTTPError{Provider: "cloudflare", Message: "decode response object", Operation: operation, Cause: err}
		}
		return nil
	})
	return err
}

func (c *Client) doGet(ctx context.Context, operation, endpointPath string, query url.Values, decodeResult func(json.RawMessage) error) (apiEnvelope, error) {
	ctx, span := c.tracer.Start(
		ctx,
		SpanAPI,
		trace.WithSpanKind(trace.SpanKindClient),
		trace.WithAttributes(
			attribute.String("cloudflare.operation", operation),
			attribute.String("http.request.method", http.MethodGet),
		),
	)
	defer span.End()

	var env apiEnvelope
	err := transport.DoJSON(ctx, transport.JSONRequest{
		Provider:  "cloudflare",
		Method:    http.MethodGet,
		BaseURL:   c.baseURL,
		Endpoint:  endpointPath,
		Operation: operation,
		Query:     query,
		Client:    c.httpClient,
		Headers: func(r *http.Request) {
			r.Header.Set("Authorization", "Bearer "+c.token)
		},
		StatusError: func(resp *http.Response) error {
			return classifyHTTPResponse(resp, operation, endpointPath)
		},
		Decode: func(body io.Reader) error {
			limited := io.LimitReader(body, maxFixtureBytes+1)
			raw, readErr := io.ReadAll(limited)
			if readErr != nil {
				return readErr
			}
			if len(raw) > maxFixtureBytes {
				return fmt.Errorf("cloudflare response exceeds %d bytes", maxFixtureBytes)
			}
			if unmarshalErr := json.Unmarshal(raw, &env); unmarshalErr != nil {
				return unmarshalErr
			}
			if !env.Success {
				code := 0
				if len(env.Errors) > 0 {
					code = env.Errors[0].Code
				}
				return fmt.Errorf("cloudflare api reported success=false (code=%d)", code)
			}
			return nil
		},
	})
	if err == nil && decodeResult != nil {
		err = decodeResult(env.Result)
	}
	recordAPISpanOutcome(span, err)
	return env, err
}

func recordAPISpanOutcome(span trace.Span, err error) {
	if err == nil {
		span.SetAttributes(attribute.String("cloudflare.outcome", "ok"))
		return
	}
	var degraded *endpointDegradedError
	if errors.As(err, &degraded) {
		span.SetAttributes(
			attribute.String("cloudflare.outcome", "degraded"),
			attribute.String("cloudflare.warning_kind", degraded.warningKind),
			attribute.Int("http.response.status_code", degraded.status),
		)
		return
	}
	var httpErr transport.HTTPError
	if errors.As(err, &httpErr) && httpErr.StatusCode > 0 {
		span.SetAttributes(attribute.Int("http.response.status_code", httpErr.StatusCode))
	}
	span.SetAttributes(attribute.String("cloudflare.outcome", "error"))
	span.SetStatus(codes.Error, "cloudflare api request failed")
}

func classifyHTTPResponse(resp *http.Response, operation, endpointPath string) error {
	ep := redact.SanitizeEndpointPath(endpointPath)
	switch resp.StatusCode {
	case http.StatusForbidden:
		return &endpointDegradedError{
			status:      http.StatusForbidden,
			endpoint:    ep,
			warningKind: "permission_denied",
			outcome:     "permission_hidden",
			reason:      "cloudflare api permission denied",
		}
	case http.StatusNotFound:
		return &endpointDegradedError{
			status:      http.StatusNotFound,
			endpoint:    ep,
			warningKind: "unsupported",
			outcome:     "unsupported",
			reason:      "cloudflare api endpoint unavailable or unsupported",
		}
	default:
		return transport.HTTPError{
			Provider:        "cloudflare",
			StatusCode:      resp.StatusCode,
			Message:         http.StatusText(resp.StatusCode),
			RetryAfter:      transport.ParseRetryAfterHeader(resp.Header.Get("Retry-After")),
			RateLimitReason: strings.TrimSpace(resp.Header.Get("RateLimit-Reason")),
			Operation:       operation,
		}
	}
}

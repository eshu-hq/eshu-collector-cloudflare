// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"strings"

	collector "github.com/eshu-hq/eshu-collector-cloudflare"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
)

func healthDigest(outcomeDigest string, result sdk.Result, page *collector.ResultPage) string {
	if result.State == sdk.ResultTerminal || result.State == sdk.ResultUnchanged || result.State == sdk.ResultRetryable {
		return ""
	}
	if page != nil && page.More {
		return ""
	}
	return outcomeDigest
}

func terminalCause(result sdk.Result) string {
	for _, status := range result.Statuses {
		if strings.TrimSpace(status.FailureClass) != "" {
			return firstLine(status.FailureClass)
		}
	}
	return "claim-terminal"
}

func firstLine(message string) string {
	if i := strings.IndexByte(message, '\n'); i >= 0 {
		return message[:i]
	}
	return message
}

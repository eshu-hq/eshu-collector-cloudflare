// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"

	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

const cloudflareMetricPrefix = "eshu_dp_cloudflare_"

type emittedMetricsEnvelope struct {
	Metrics []emittedMetric `json:"metrics"`
}

type emittedMetric struct {
	Name   string             `json:"name"`
	Points []emittedDataPoint `json:"points"`
}

type emittedDataPoint struct {
	Attributes map[string]string `json:"attributes,omitempty"`
	Value      *int64            `json:"value,omitempty"`
	Count      *uint64           `json:"count,omitempty"`
	Sum        *float64          `json:"sum,omitempty"`
}

func flushMetrics(stderr io.Writer, reader *sdkmetric.ManualReader, provider *sdkmetric.MeterProvider) {
	if reader == nil || provider == nil {
		return
	}
	var rm metricdata.ResourceMetrics
	collectErr := reader.Collect(context.Background(), &rm)
	_ = provider.Shutdown(context.Background())
	if collectErr != nil {
		return
	}
	line, err := json.Marshal(emittedMetricsEnvelope{Metrics: snapshotMetrics(&rm)})
	if err != nil {
		return
	}
	_, _ = fmt.Fprintf(stderr, "collector metrics: %s\n", line)
}

func snapshotMetrics(rm *metricdata.ResourceMetrics) []emittedMetric {
	out := make([]emittedMetric, 0)
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if !strings.HasPrefix(m.Name, cloudflareMetricPrefix) {
				continue
			}
			points := extractMetricPoints(m.Data)
			if len(points) == 0 {
				continue
			}
			out = append(out, emittedMetric{Name: m.Name, Points: points})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func extractMetricPoints(data metricdata.Aggregation) []emittedDataPoint {
	switch agg := data.(type) {
	case metricdata.Sum[int64]:
		points := make([]emittedDataPoint, 0, len(agg.DataPoints))
		for _, dp := range agg.DataPoints {
			v := dp.Value
			points = append(points, emittedDataPoint{
				Attributes: attributesMap(dp.Attributes),
				Value:      &v,
			})
		}
		return points
	case metricdata.Histogram[float64]:
		points := make([]emittedDataPoint, 0, len(agg.DataPoints))
		for _, dp := range agg.DataPoints {
			c := dp.Count
			s := dp.Sum
			points = append(points, emittedDataPoint{
				Attributes: attributesMap(dp.Attributes),
				Count:      &c,
				Sum:        &s,
			})
		}
		return points
	default:
		return nil
	}
}

func attributesMap(set attribute.Set) map[string]string {
	if set.Len() == 0 {
		return nil
	}
	out := make(map[string]string, set.Len())
	for _, kv := range set.ToSlice() {
		out[string(kv.Key)] = kv.Value.String()
	}
	return out
}

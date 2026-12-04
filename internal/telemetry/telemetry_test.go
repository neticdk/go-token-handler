package telemetry

import (
	"context"
	"io"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/metric/noop"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
)

var discard = slog.New(slog.NewTextHandler(io.Discard, nil))

func TestSetupIsOffUnlessConfigured(t *testing.T) {
	for _, env := range []map[string]string{
		{"OTEL_METRICS_EXPORTER": ""},
		{"OTEL_METRICS_EXPORTER": "none"},
		{"OTEL_METRICS_EXPORTER": "otlp", "OTEL_SDK_DISABLED": "true"},
	} {
		for k, v := range env {
			t.Setenv(k, v)
		}
		mp, shutdown, err := Setup(context.Background(), discard)
		require.NoError(t, err)
		assert.IsType(t, noop.MeterProvider{}, mp, env)
		assert.NoError(t, shutdown(context.Background()))
	}
}

func TestSetupConsole(t *testing.T) {
	t.Setenv("OTEL_METRICS_EXPORTER", "console")
	t.Setenv("OTEL_SDK_DISABLED", "")
	mp, shutdown, err := Setup(context.Background(), discard)
	require.NoError(t, err)
	assert.IsType(t, &sdkmetric.MeterProvider{}, mp)
	assert.NoError(t, shutdown(context.Background()))
}

func TestSetupOTLP(t *testing.T) {
	t.Setenv("OTEL_METRICS_EXPORTER", "otlp")
	t.Setenv("OTEL_SDK_DISABLED", "")
	// Nothing listens there; creating the exporter does not connect.
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:1")
	for _, protocol := range []string{"", "http/protobuf", "grpc"} {
		t.Setenv("OTEL_EXPORTER_OTLP_PROTOCOL", protocol)
		mp, _, err := Setup(context.Background(), discard)
		require.NoError(t, err, protocol)
		assert.IsType(t, &sdkmetric.MeterProvider{}, mp, protocol)
		// Shut down without exporting: there is no collector.
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_ = mp.(*sdkmetric.MeterProvider).Shutdown(ctx)
	}
}

func TestSetupRejectsUnsupported(t *testing.T) {
	t.Setenv("OTEL_SDK_DISABLED", "")
	for _, env := range []map[string]string{
		{"OTEL_METRICS_EXPORTER": "carrier-pigeon"},
		{"OTEL_METRICS_EXPORTER": "prometheus"},
		{"OTEL_METRICS_EXPORTER": "otlp", "OTEL_EXPORTER_OTLP_PROTOCOL": "http/json"},
	} {
		for k, v := range env {
			t.Setenv(k, v)
		}
		_, _, err := Setup(context.Background(), discard)
		assert.Error(t, err, env)
	}
}

func TestResourceServiceName(t *testing.T) {
	t.Setenv("OTEL_SERVICE_NAME", "")
	t.Setenv("OTEL_RESOURCE_ATTRIBUTES", "deployment.environment.name=test")
	res, err := newResource(context.Background())
	require.NoError(t, err)
	attrs := map[string]string{}
	for _, kv := range res.Attributes() {
		attrs[string(kv.Key)] = kv.Value.String()
	}
	assert.Equal(t, ServiceName, attrs["service.name"])
	assert.Equal(t, "test", attrs["deployment.environment.name"])

	t.Setenv("OTEL_SERVICE_NAME", "inventory-bff")
	res, err = newResource(context.Background())
	require.NoError(t, err)
	for _, kv := range res.Attributes() {
		if kv.Key == "service.name" {
			assert.Equal(t, "inventory-bff", kv.Value.String())
		}
	}
}

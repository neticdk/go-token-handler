// Package telemetry sets up the OpenTelemetry meter provider from the
// standard OTEL_* environment variables.
package telemetry

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"runtime/debug"
	"strings"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetricgrpc"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp"
	"go.opentelemetry.io/otel/exporters/stdout/stdoutmetric"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/metric/noop"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/resource"
	semconv "go.opentelemetry.io/otel/semconv/v1.45.0"
)

// ServiceName is service.name unless OTEL_SERVICE_NAME or
// OTEL_RESOURCE_ATTRIBUTES set it.
const ServiceName = "go-token-handler"

// Shutdown flushes and stops the meter provider.
type Shutdown func(context.Context) error

// Setup returns the meter provider configured by the environment.
//
// Metrics are off unless OTEL_METRICS_EXPORTER names an exporter: otlp or
// console. Unset, "none" or OTEL_SDK_DISABLED=true give a
// no-op provider, which exports nothing and logs nothing. The exporters
// read the rest of their settings, such as OTEL_EXPORTER_OTLP_ENDPOINT and
// OTEL_EXPORTER_OTLP_PROTOCOL, themselves.
func Setup(ctx context.Context, logger *slog.Logger) (metric.MeterProvider, Shutdown, error) {
	exporter := strings.TrimSpace(os.Getenv("OTEL_METRICS_EXPORTER"))
	if exporter == "" || exporter == "none" || strings.EqualFold(os.Getenv("OTEL_SDK_DISABLED"), "true") {
		return noop.NewMeterProvider(), func(context.Context) error { return nil }, nil
	}

	res, err := newResource(ctx)
	if err != nil {
		return nil, nil, err
	}
	reader, err := newReader(ctx, exporter)
	if err != nil {
		return nil, nil, fmt.Errorf("metric exporter %q: %w", exporter, err)
	}
	mp := sdkmetric.NewMeterProvider(
		sdkmetric.WithReader(reader),
		sdkmetric.WithResource(res),
	)
	otel.SetMeterProvider(mp)
	otel.SetErrorHandler(otel.ErrorHandlerFunc(func(err error) {
		logger.WarnContext(ctx, "telemetry", "error", err)
	}))
	logger.InfoContext(ctx, "exporting metrics", "exporter", exporter)
	return mp, mp.Shutdown, nil
}

// newReader returns a periodic reader for the exporter named by
// OTEL_METRICS_EXPORTER. The reader and exporters read their own
// OTEL_METRIC_EXPORT_* and OTEL_EXPORTER_OTLP_* variables.
func newReader(ctx context.Context, exporter string) (sdkmetric.Reader, error) {
	var (
		exp sdkmetric.Exporter
		err error
	)
	switch exporter {
	case "otlp":
		exp, err = newOTLPExporter(ctx)
	case "console":
		exp, err = stdoutmetric.New()
	default:
		return nil, errors.New("supported values are otlp, console and none")
	}
	if err != nil {
		return nil, err
	}
	return sdkmetric.NewPeriodicReader(exp), nil
}

// newOTLPExporter picks the transport from OTEL_EXPORTER_OTLP_METRICS_PROTOCOL
// or OTEL_EXPORTER_OTLP_PROTOCOL. The default is http/protobuf, as the
// specification says.
func newOTLPExporter(ctx context.Context) (sdkmetric.Exporter, error) {
	protocol := os.Getenv("OTEL_EXPORTER_OTLP_METRICS_PROTOCOL")
	if protocol == "" {
		protocol = os.Getenv("OTEL_EXPORTER_OTLP_PROTOCOL")
	}
	switch protocol {
	case "", "http/protobuf":
		return otlpmetrichttp.New(ctx)
	case "grpc":
		return otlpmetricgrpc.New(ctx)
	default:
		return nil, fmt.Errorf("OTLP protocol %q: supported values are http/protobuf and grpc", protocol)
	}
}

// newResource describes this process: service.name and service.version,
// overridden by OTEL_SERVICE_NAME and OTEL_RESOURCE_ATTRIBUTES.
func newResource(ctx context.Context) (*resource.Resource, error) {
	attrs := []attribute.KeyValue{semconv.ServiceName(ServiceName)}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		attrs = append(attrs, semconv.ServiceVersion(bi.Main.Version))
	}
	res, err := resource.New(ctx,
		resource.WithAttributes(attrs...),
		resource.WithTelemetrySDK(),
		resource.WithFromEnv(),
	)
	// A partial resource is still usable; the error says which detector
	// failed.
	if err != nil && !errors.Is(err, resource.ErrPartialResource) {
		return nil, fmt.Errorf("telemetry resource: %w", err)
	}
	return res, nil
}

package server

import (
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	semconv "go.opentelemetry.io/otel/semconv/v1.45.0"
	"go.opentelemetry.io/otel/semconv/v1.45.0/httpconv"
)

// meterName is the instrumentation scope of the handler's metrics.
const meterName = "github.com/neticdk/go-token-handler"

// UpstreamKey is the attribute naming the upstream of a proxied request.
const UpstreamKey = attribute.Key("token_handler.upstream")

// httpMetrics are the semantic convention HTTP server metrics.
type httpMetrics struct {
	duration httpconv.ServerRequestDuration
	active   httpconv.ServerActiveRequests
}

func newHTTPMetrics(mp metric.MeterProvider) (*httpMetrics, error) {
	m := mp.Meter(meterName)
	duration, err := httpconv.NewServerRequestDuration(m)
	if err != nil {
		return nil, err
	}
	active, err := httpconv.NewServerActiveRequests(m)
	if err != nil {
		return nil, err
	}
	return &httpMetrics{duration: duration, active: active}, nil
}

// knownMethods are the methods semantic conventions report as they are.
// Anything else becomes _OTHER, so a client cannot invent attribute values.
var knownMethods = map[string]bool{
	http.MethodConnect: true,
	http.MethodDelete:  true,
	http.MethodGet:     true,
	http.MethodHead:    true,
	http.MethodOptions: true,
	http.MethodPatch:   true,
	http.MethodPost:    true,
	http.MethodPut:     true,
	http.MethodTrace:   true,
}

func normaliseMethod(m string) string {
	if knownMethods[m] {
		return m
	}
	return semconv.HTTPRequestMethodOther.Value.AsString()
}

func scheme(r *http.Request) string {
	if r.TLS != nil {
		return "https"
	}
	return "http"
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// observe logs one line per request and records the HTTP server metrics.
// The log has method, path, route, status and time; query strings and
// headers are left out, since they can carry secrets. The metrics carry
// the route template instead of the path.
func observe(logger *slog.Logger, m *httpMetrics, rt *router, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		ctx := r.Context()
		method := normaliseMethod(r.Method)
		activeAttrs := attribute.NewSet(
			semconv.HTTPRequestMethodKey.String(method),
			semconv.URLScheme(scheme(r)),
		)
		m.active.AddSet(ctx, 1, activeAttrs)
		defer m.active.AddSet(ctx, -1, activeAttrs)

		sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(sw, r)
		elapsed := time.Since(start)

		template, upstream := rt.match(r.URL.Path)
		attrs := []attribute.KeyValue{
			semconv.HTTPRequestMethodKey.String(method),
			semconv.URLScheme(scheme(r)),
			semconv.HTTPResponseStatusCode(sw.status),
		}
		if template != "" {
			attrs = append(attrs, semconv.HTTPRoute(template))
		}
		if upstream != "" {
			attrs = append(attrs, UpstreamKey.String(upstream))
		}
		if sw.status >= http.StatusInternalServerError {
			attrs = append(attrs, semconv.ErrorTypeKey.String(strconv.Itoa(sw.status)))
		}
		m.duration.RecordSet(ctx, elapsed.Seconds(), attribute.NewSet(attrs...))

		logger.InfoContext(ctx, "request",
			"method", r.Method,
			"path", r.URL.Path,
			"route", template,
			"status", sw.status,
			"duration", elapsed,
			"user_agent", r.UserAgent(),
		)
	})
}

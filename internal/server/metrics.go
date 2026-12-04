package server

import (
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"time"

	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/propagation"
	tracenoop "go.opentelemetry.io/otel/trace/noop"
)

// instrument records the semantic convention HTTP server metrics with
// otelhttp. http.route is the ServeMux pattern that served the request,
// so a proxied request is reported as its upstream's prefix, such as
// /bff/api/, and never with an ID from the path.
//
// otelhttp takes server.address and server.port from the Host header
// unless it is given a server name, so the name comes from the
// configuration. Traces are not recorded, and no trace context is read
// from the request.
func instrument(cfg Config, mp metric.MeterProvider, next http.Handler) http.Handler {
	return otelhttp.NewHandler(next, "token-handler",
		otelhttp.WithMeterProvider(mp),
		otelhttp.WithTracerProvider(tracenoop.NewTracerProvider()),
		otelhttp.WithPropagators(propagation.NewCompositeTextMapPropagator()),
		otelhttp.WithServerName(serverName(cfg.RedirectURL)),
	)
}

// serverName is the host and port of the application's own URL. The port
// is always given, so the Host header cannot set server.port either.
func serverName(redirectURL string) string {
	u, err := url.Parse(redirectURL)
	if err != nil || u.Hostname() == "" {
		return ""
	}
	port := u.Port()
	if port == "" {
		port = "443"
		if u.Scheme == "http" {
			port = "80"
		}
	}
	return net.JoinHostPort(u.Hostname(), port)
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

// logRequests logs one line per request: method, path, the ServeMux
// pattern that served it, status and time. Query strings and headers are
// left out, since they can carry secrets.
func logRequests(logger *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(sw, r)
		logger.InfoContext(r.Context(), "request",
			"method", r.Method,
			"path", r.URL.Path,
			"pattern", r.Pattern,
			"status", sw.status,
			"duration", time.Since(start),
			"user_agent", r.UserAgent(),
		)
	})
}

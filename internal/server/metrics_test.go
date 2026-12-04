package server

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

func newMeteredHarness(t *testing.T, extra ...UpstreamConfig) (*harness, *sdkmetric.ManualReader) {
	t.Helper()
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { _ = mp.Shutdown(context.Background()) })
	h := newHarness(t, func(c *Config) {
		c.Upstreams = append(c.Upstreams, extra...)
	}, WithMeterProvider(mp))
	return h, reader
}

func collect(t *testing.T, reader *sdkmetric.ManualReader) map[string]metricdata.Metrics {
	t.Helper()
	var rm metricdata.ResourceMetrics
	require.NoError(t, reader.Collect(context.Background(), &rm))
	out := map[string]metricdata.Metrics{}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			out[m.Name] = m
		}
	}
	return out
}

// attrs turns an attribute set into a map for comparison.
func attrs(s attribute.Set) map[string]any {
	m := map[string]any{}
	for _, kv := range s.ToSlice() {
		m[string(kv.Key)] = kv.Value.AsInterface()
	}
	return m
}

// histogramCounts returns the number of recordings per attribute set.
func histogramCounts(t *testing.T, m metricdata.Metrics) map[string]uint64 {
	t.Helper()
	assert.Equal(t, "s", m.Unit)
	hist, ok := m.Data.(metricdata.Histogram[float64])
	require.True(t, ok, "%s is a float64 histogram", m.Name)
	out := map[string]uint64{}
	for _, dp := range hist.DataPoints {
		out[key(dp.Attributes)] += dp.Count
	}
	return out
}

func sumValues(t *testing.T, m metricdata.Metrics) map[string]int64 {
	t.Helper()
	sum, ok := m.Data.(metricdata.Sum[int64])
	require.True(t, ok, "%s is an int64 sum", m.Name)
	out := map[string]int64{}
	for _, dp := range sum.DataPoints {
		out[key(dp.Attributes)] = dp.Value
	}
	return out
}

// key renders an attribute set as "k=v,k=v", sorted by key.
func key(s attribute.Set) string {
	var parts []string
	for _, kv := range s.ToSlice() {
		parts = append(parts, string(kv.Key)+"="+kv.Value.String())
	}
	slices.Sort(parts)
	return strings.Join(parts, ",")
}

func TestMetrics(t *testing.T) {
	h, reader := newMeteredHarness(t)
	// Within oauth2's expiry margin, so the first proxied call refreshes.
	h.idp.firstExpiresIn = 5
	h.login()

	resp := h.do(http.MethodGet, "/bff/api/clusters/netic-prod-1/vulnerabilities?token=secret", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	resp = h.do(http.MethodGet, "/bff/api/clusters/netic-prod-1/workloads/w1", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode)

	// A failed login and a failed refresh.
	resp = h.do(http.MethodPut, "/bff/auths/no-such-state", map[string]string{"code": "x"})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	h.idp.firstExpiresIn = 5
	h.login()
	h.idp.mu.Lock()
	h.idp.refreshTokens = map[string]bool{}
	h.idp.mu.Unlock()
	resp = h.do(http.MethodGet, "/bff/api/customers/4711", nil)
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)

	ms := collect(t, reader)

	// Every request carries the same connection attributes, with the
	// server named by the configuration, not by the Host header.
	host, port, err := net.SplitHostPort(strings.TrimPrefix(h.app.URL, "https://"))
	require.NoError(t, err)
	conn := ",network.protocol.name=http,network.protocol.version=1.1,server.address=" + host + ",server.port=" + port + ",url.scheme=https"

	durations := histogramCounts(t, ms["http.server.request.duration"])
	assert.Equal(t, map[string]uint64{
		"http.request.method=POST,http.response.status_code=201,http.route=/bff/auths" + conn:     2,
		"http.request.method=PUT,http.response.status_code=200,http.route=/bff/auths/{id}" + conn: 2,
		"http.request.method=PUT,http.response.status_code=400,http.route=/bff/auths/{id}" + conn: 1,
		"http.request.method=GET,http.response.status_code=200,http.route=/bff/api/" + conn:       2,
		"http.request.method=GET,http.response.status_code=401,http.route=/bff/api/" + conn:       1,
	}, durations)
	assert.Contains(t, ms, "http.server.request.body.size")
	assert.Contains(t, ms, "http.server.response.body.size")

	assert.Equal(t, map[string]int64{
		"token_handler.login.outcome=started,token_handler.provider=netic":   2,
		"token_handler.login.outcome=completed,token_handler.provider=netic": 2,
		"error.type=unknown_login,token_handler.login.outcome=failed":        1,
	}, sumValues(t, ms["token_handler.logins"]))

	assert.Equal(t, map[string]int64{
		"token_handler.provider=netic":                          1,
		"error.type=invalid_grant,token_handler.provider=netic": 1,
	}, sumValues(t, ms["token_handler.token.refreshes"]))

	// No attribute anywhere carries an ID, a token or a query string.
	for name, m := range ms {
		for _, s := range dataPointSets(m) {
			for k, v := range attrs(s) {
				str, _ := v.(string)
				for _, bad := range []string{"netic-prod-1", "4711", "no-such-state", "secret", "?", "at-"} {
					assert.NotContains(t, str, bad, "%s %s", name, k)
				}
			}
		}
	}
}

func dataPointSets(m metricdata.Metrics) []attribute.Set {
	var out []attribute.Set
	switch d := m.Data.(type) {
	case metricdata.Histogram[float64]:
		for _, dp := range d.DataPoints {
			out = append(out, dp.Attributes)
		}
	case metricdata.Histogram[int64]:
		for _, dp := range d.DataPoints {
			out = append(out, dp.Attributes)
		}
	case metricdata.Sum[int64]:
		for _, dp := range d.DataPoints {
			out = append(out, dp.Attributes)
		}
	}
	return out
}

func TestHostHeaderDoesNotReachMetrics(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { _ = mp.Shutdown(context.Background()) })
	mux := http.NewServeMux()
	mux.HandleFunc("GET /bff/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	h := instrument(Config{RedirectURL: "https://inventory.example.com/callback"}, mp, mux)

	for _, host := range []string{"attacker.example:1234", "inventory.example.com", "x"} {
		r := httptest.NewRequest(http.MethodGet, "/bff/healthz", nil)
		r.Host = host
		h.ServeHTTP(httptest.NewRecorder(), r)
	}

	durations := histogramCounts(t, collect(t, reader)["http.server.request.duration"])
	assert.Equal(t, map[string]uint64{
		"http.request.method=GET,http.response.status_code=204,http.route=/bff/healthz,network.protocol.name=http,network.protocol.version=1.1,server.address=inventory.example.com,server.port=443,url.scheme=http": 3,
	}, durations)
}

func TestServerName(t *testing.T) {
	for in, want := range map[string]string{
		"https://inventory.example.com/callback": "inventory.example.com:443",
		"http://localhost/callback":              "localhost:80",
		"https://inventory.example.com:8443/cb":  "inventory.example.com:8443",
		"":                                       "",
	} {
		assert.Equal(t, want, serverName(in), in)
	}
}

func TestRequestLogHasPattern(t *testing.T) {
	var buf strings.Builder
	logger := slog.New(slog.NewTextHandler(&buf, nil))
	mux := http.NewServeMux()
	mux.HandleFunc("GET /bff/auths/{id}", func(http.ResponseWriter, *http.Request) {})
	h := logRequests(logger, cors(nil, http.NewCrossOriginProtection().Handler(mux)))

	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/bff/auths/abc?code=secret", nil))

	assert.Contains(t, buf.String(), `pattern="GET /bff/auths/{id}"`)
	assert.Contains(t, buf.String(), "path=/bff/auths/abc ")
	assert.NotContains(t, buf.String(), "secret")
}

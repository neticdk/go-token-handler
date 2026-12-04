package server

import (
	"context"
	"net/http"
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
		c.Upstreams[0].Name = "inventory"
		c.Upstreams[0].Routes = inventoryRoutes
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

	durations := histogramCounts(t, ms["http.server.request.duration"])
	assert.Equal(t, map[string]uint64{
		"http.request.method=POST,http.response.status_code=201,http.route=/bff/auths,url.scheme=https":                                                             2,
		"http.request.method=PUT,http.response.status_code=200,http.route=/bff/auths/{id},url.scheme=https":                                                         2,
		"http.request.method=PUT,http.response.status_code=400,http.route=/bff/auths/{id},url.scheme=https":                                                         1,
		"http.request.method=GET,http.response.status_code=200,http.route=/bff/api/clusters/{id}/vulnerabilities,token_handler.upstream=inventory,url.scheme=https": 1,
		"http.request.method=GET,http.response.status_code=200,http.route=/bff/api/*,token_handler.upstream=inventory,url.scheme=https":                             1,
		"http.request.method=GET,http.response.status_code=401,http.route=/bff/api/customers/{id},token_handler.upstream=inventory,url.scheme=https":                1,
	}, durations)

	active := sumValues(t, ms["http.server.active_requests"])
	assert.Equal(t, map[string]int64{
		"http.request.method=GET,url.scheme=https":  0,
		"http.request.method=POST,url.scheme=https": 0,
		"http.request.method=PUT,url.scheme=https":  0,
	}, active, "every request has ended")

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
	case metricdata.Sum[int64]:
		for _, dp := range d.DataPoints {
			out = append(out, dp.Attributes)
		}
	}
	return out
}

func TestServerErrorsHaveErrorType(t *testing.T) {
	// Nothing listens on port 1, so the proxy answers 502.
	h, reader := newMeteredHarness(t, UpstreamConfig{Path: "/down", URL: "http://127.0.0.1:1"})
	h.login()
	resp := h.do(http.MethodGet, "/bff/down/things/42", nil)
	require.Equal(t, http.StatusBadGateway, resp.StatusCode)

	durations := histogramCounts(t, collect(t, reader)["http.server.request.duration"])
	assert.Equal(t, uint64(1), durations["error.type=502,http.request.method=GET,http.response.status_code=502,http.route=/bff/down/*,token_handler.upstream=down,url.scheme=https"], durations)
}

func TestMethodNormalised(t *testing.T) {
	assert.Equal(t, "GET", normaliseMethod("GET"))
	assert.Equal(t, "_OTHER", normaliseMethod("get"))
	assert.Equal(t, "_OTHER", normaliseMethod("PROPFIND"))
}

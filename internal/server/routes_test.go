package server

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// inventoryRoutes are the shapes of the inventory API behind /bff/api.
var inventoryRoutes = []string{
	"/clusters",
	"/clusters/{id}",
	"/clusters/{id}/vulnerabilities",
	"/clusters/{id}/resources/{group}/{version}/{type}",
	"/customers/{id}",
	"/images",
}

func testRouter(t *testing.T) *router {
	t.Helper()
	rt, err := newRouter(Config{
		BasePath: "/bff",
		Upstreams: []UpstreamConfig{
			{Path: "/api", Routes: inventoryRoutes},
			{Path: "/api/v2", Name: "inventory-v2", Routes: []string{"/clusters/{id}", "/clusters/search", "/files/{path...}"}},
			{Path: "/other"},
		},
	})
	require.NoError(t, err)
	return rt
}

func TestRouterMatch(t *testing.T) {
	rt := testRouter(t)
	tests := []struct {
		path, route, upstream string
	}{
		{"/bff/auths", "/bff/auths", ""},
		{"/bff/auths/QWERTY123", "/bff/auths/{id}", ""},
		{"/bff/healthz", "/bff/healthz", ""},
		{"/bff/auths/a/b", "", ""},
		{"/bff/unknown", "", ""},
		{"/elsewhere", "", ""},

		{"/bff/api/clusters", "/bff/api/clusters", "api"},
		{"/bff/api/clusters/netic-prod-1", "/bff/api/clusters/{id}", "api"},
		{"/bff/api/clusters/netic-prod-1/vulnerabilities", "/bff/api/clusters/{id}/vulnerabilities", "api"},
		{"/bff/api/clusters/c1/resources/apps/v1/deployments", "/bff/api/clusters/{id}/resources/{group}/{version}/{type}", "api"},
		{"/bff/api/customers/4711", "/bff/api/customers/{id}", "api"},
		{"/bff/api/images", "/bff/api/images", "api"},

		// Unknown shapes fall back to the upstream's prefix.
		{"/bff/api/clusters/c1/workloads/w1", "/bff/api/*", "api"},
		{"/bff/api/clusters/", "/bff/api/*", "api"},
		{"/bff/api/", "/bff/api/*", "api"},
		{"/bff/api/users/jane@example.com", "/bff/api/*", "api"},
		{"/bff/other/anything/at/all", "/bff/other/*", "other"},

		// The longest upstream prefix wins, and a literal beats a wildcard.
		{"/bff/api/v2/clusters/c1", "/bff/api/v2/clusters/{id}", "inventory-v2"},
		{"/bff/api/v2/clusters/search", "/bff/api/v2/clusters/search", "inventory-v2"},
		{"/bff/api/v2/files/a/b/c", "/bff/api/v2/files/{path...}", "inventory-v2"},
		{"/bff/api/v2/files/", "/bff/api/v2/files/{path...}", "inventory-v2"},
		{"/bff/api/v2x/clusters", "/bff/api/*", "api"},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			route, upstream := rt.match(tt.path)
			assert.Equal(t, tt.route, route)
			assert.Equal(t, tt.upstream, upstream)
		})
	}
}

func TestRouteNeverContainsPathValues(t *testing.T) {
	rt := testRouter(t)
	ids := []string{"netic-prod-1", "4711", "c0ffee", "jane@example.com", "QWERTY123", "deployments"}
	for _, p := range []string{
		"/bff/auths/QWERTY123",
		"/bff/api/clusters/netic-prod-1",
		"/bff/api/clusters/c0ffee/vulnerabilities",
		"/bff/api/clusters/c0ffee/resources/apps/v1/deployments",
		"/bff/api/customers/4711",
		"/bff/api/customers/4711/contacts/jane@example.com",
		"/bff/api/v2/files/c0ffee/4711",
		"/bff/other/netic-prod-1",
	} {
		route, _ := rt.match(p)
		require.NotEmpty(t, route, p)
		for _, id := range ids {
			assert.NotContains(t, route, id, "route of %s", p)
		}
	}
}

func TestParseRoute(t *testing.T) {
	for _, tmpl := range []string{"/", "/a", "/a/{id}", "/a/{id}/b", "/a/{rest...}", "/{x}/{y}"} {
		_, err := parseRoute(tmpl)
		assert.NoError(t, err, tmpl)
	}
	for _, tmpl := range []string{"a", "", "/a//b", "/a/{}", "/a/x{id}", "/a/{rest...}/b", "/a/{{id}}"} {
		_, err := parseRoute(tmpl)
		assert.Error(t, err, tmpl)
	}
}

func TestValidateRejectsBadRoutes(t *testing.T) {
	cfg := Config{Upstreams: []UpstreamConfig{{Path: "/api", URL: "http://x", Routes: []string{"clusters"}}}}
	err := cfg.Validate()
	require.Error(t, err)
	assert.True(t, strings.Contains(err.Error(), `route "clusters" must start with /`), err.Error())
}

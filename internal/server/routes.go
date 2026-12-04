package server

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
)

// A route is a path template used as the http.route attribute. Its
// wildcards stand for path segments, so the attribute never carries an ID
// from the request.
type route struct {
	template string
	segments []segment
}

type segmentKind int

// The kinds are ordered from most to least specific.
const (
	literal segmentKind = iota
	wildcard
	rest
)

type segment struct {
	kind  segmentKind
	value string
}

// parseRoute parses a template such as "/clusters/{id}/resources/{rest...}".
// "{name}" matches one non-empty segment and a final "{name...}" matches the
// rest of the path, including nothing.
func parseRoute(template string) (route, error) {
	if !strings.HasPrefix(template, "/") {
		return route{}, fmt.Errorf("route %q must start with /", template)
	}
	parts := strings.Split(template[1:], "/")
	r := route{template: template}
	for i, p := range parts {
		switch {
		case strings.HasPrefix(p, "{") && strings.HasSuffix(p, "...}"):
			if i != len(parts)-1 {
				return route{}, fmt.Errorf("route %q: %s must be the last segment", template, p)
			}
			r.segments = append(r.segments, segment{kind: rest})
		case strings.HasPrefix(p, "{") && strings.HasSuffix(p, "}"):
			if len(p) == 2 || strings.ContainsAny(p[1:len(p)-1], "{}") {
				return route{}, fmt.Errorf("route %q: invalid wildcard %s", template, p)
			}
			r.segments = append(r.segments, segment{kind: wildcard})
		case strings.ContainsAny(p, "{}"):
			return route{}, fmt.Errorf("route %q: a wildcard must be a whole segment", template)
		case p == "" && i != len(parts)-1:
			return route{}, fmt.Errorf("route %q has an empty segment", template)
		default:
			r.segments = append(r.segments, segment{kind: literal, value: p})
		}
	}
	return r, nil
}

func (r route) matches(path []string) bool {
	for i, s := range r.segments {
		if s.kind == rest {
			return true
		}
		if i >= len(path) {
			return false
		}
		if s.kind == literal && s.value != path[i] || s.kind == wildcard && path[i] == "" {
			return false
		}
	}
	return len(path) == len(r.segments)
}

// moreSpecific reports whether r wins over o when both match: at the first
// segment where they differ in kind, a literal beats a wildcard and a
// wildcard beats a rest wildcard.
func (r route) moreSpecific(o route) bool {
	for i := range min(len(r.segments), len(o.segments)) {
		if r.segments[i].kind != o.segments[i].kind {
			return r.segments[i].kind < o.segments[i].kind
		}
	}
	return len(r.segments) > len(o.segments)
}

// routeGroup is the routes of one prefix: the handler's own endpoints or
// one upstream.
type routeGroup struct {
	prefix   string
	upstream string
	routes   []route
	// fallback is the route for paths below prefix that no route matches;
	// empty for none.
	fallback string
}

// router turns a request path into a route template and, for a proxied
// request, the upstream's name.
type router struct {
	groups []routeGroup
}

// newRouter builds the routes of cfg. Validate has checked the templates.
func newRouter(cfg Config) (*router, error) {
	own := routeGroup{prefix: cfg.BasePath}
	for _, t := range []string{"/auths", "/auths/{id}", "/healthz"} {
		r, err := parseRoute(t)
		if err != nil {
			return nil, err
		}
		own.routes = append(own.routes, r)
	}
	rt := &router{groups: []routeGroup{own}}
	for _, uc := range cfg.Upstreams {
		g := routeGroup{
			prefix:   cfg.BasePath + uc.Path,
			upstream: uc.name(),
			fallback: cfg.BasePath + uc.Path + "/*",
		}
		for _, t := range uc.Routes {
			r, err := parseRoute(t)
			if err != nil {
				return nil, fmt.Errorf("upstream %s: %w", uc.Path, err)
			}
			g.routes = append(g.routes, r)
		}
		rt.groups = append(rt.groups, g)
	}
	// The longest prefix wins, so an upstream below another upstream, or
	// any upstream below the handler's own endpoints, is tried first.
	slices.SortStableFunc(rt.groups, func(a, b routeGroup) int { return cmp.Compare(len(b.prefix), len(a.prefix)) })
	return rt, nil
}

// match returns the route template of path, or "" when no route matches,
// and the upstream that serves it. The template is built only from
// configuration, never from the path.
func (rt *router) match(path string) (template, upstream string) {
	for _, g := range rt.groups {
		rel, ok := strings.CutPrefix(path, g.prefix)
		if !ok || rel == "" || rel[0] != '/' {
			continue
		}
		segs := strings.Split(rel[1:], "/")
		var best *route
		for j := range g.routes {
			r := &g.routes[j]
			if r.matches(segs) && (best == nil || r.moreSpecific(*best)) {
				best = r
			}
		}
		switch {
		case best != nil:
			return g.prefix + best.template, g.upstream
		case g.upstream != "":
			return g.fallback, g.upstream
		default:
			return "", ""
		}
	}
	return "", ""
}

// Package passthrough serves a few path prefixes without authentication by
// reverse proxying them to a service on the same host.
//
// It exists for endpoints that must be reachable by something that cannot
// do the OAuth dance, such as a browser opening a one-time upload link
// handed out by the MCP server. The target decides for itself whether a
// request is allowed; the proxy only guarantees that such traffic stays on
// the loopback interface, carries no proxy credentials and is size-limited.
package passthrough

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"sort"
	"strings"

	"go.uber.org/zap"
)

// DefaultMaxBody is the request-body limit when none is configured.
const DefaultMaxBody int64 = 12 << 20

// reservedPrefixes belong to the proxy itself and can never be passed through.
var reservedPrefixes = []string{"/.auth/", "/.idp/", "/.well-known/", "/healthz"}

// Route sends every request whose path starts with Prefix to Target.
type Route struct {
	Prefix string
	Target *url.URL
}

// ParseRoutes parses PASSTHROUGH_ROUTES: comma-separated prefix=target pairs
// such as "/upload/=http://127.0.0.1:8082". The request path is forwarded
// unchanged, so the target serves the same prefix.
func ParseRoutes(spec string) ([]Route, error) {
	var routes []Route
	seen := map[string]bool{}
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		prefix, target, ok := strings.Cut(part, "=")
		if !ok {
			return nil, fmt.Errorf("%q: expected prefix=target", part)
		}
		prefix, target = strings.TrimSpace(prefix), strings.TrimSpace(target)
		if err := validatePrefix(prefix); err != nil {
			return nil, err
		}
		if seen[prefix] {
			return nil, fmt.Errorf("prefix %q is listed twice", prefix)
		}
		seen[prefix] = true
		u, err := parseTarget(target)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", prefix, err)
		}
		routes = append(routes, Route{Prefix: prefix, Target: u})
	}
	if len(routes) == 0 {
		return nil, errors.New("no routes given")
	}
	return routes, nil
}

func validatePrefix(prefix string) error {
	// A prefix must name a directory of its own: "/" or "/upload" would also
	// capture the MCP endpoint or unrelated paths such as /uploads-admin.
	if !strings.HasPrefix(prefix, "/") || !strings.HasSuffix(prefix, "/") || len(prefix) < 3 {
		return fmt.Errorf("prefix %q must start and end with / and name a path, e.g. /upload/", prefix)
	}
	if strings.ContainsAny(prefix, "?#%\\ ") || strings.Contains(prefix, "//") || hasDotSegment(prefix) {
		return fmt.Errorf("prefix %q contains characters that are not allowed", prefix)
	}
	for _, r := range reservedPrefixes {
		if strings.HasPrefix(prefix, r) || strings.HasPrefix(r, prefix) {
			return fmt.Errorf("prefix %q overlaps with the proxy's own %s", prefix, r)
		}
	}
	return nil
}

// parseTarget only accepts services on this host. Anything else would turn
// the unauthenticated prefix into an open relay into the network.
func parseTarget(target string) (*url.URL, error) {
	u, err := url.Parse(target)
	if err != nil {
		return nil, fmt.Errorf("invalid target %q: %w", target, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("target %q must be an http:// or https:// URL", target)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("target %q must not contain credentials, a query or a fragment", target)
	}
	host := u.Hostname()
	if host == "localhost" {
		return u, nil
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || !addr.Unmap().IsLoopback() {
		return nil, fmt.Errorf("target %q is not a loopback address (use 127.0.0.1, [::1] or localhost)", target)
	}
	return u, nil
}

// New returns next wrapped so that requests for a route's prefix are
// proxied to its target before they reach next, and thus before any
// authentication. trustedProxies (TRUSTED_PROXIES) decides whose
// X-Forwarded-* headers are passed on.
func New(routes []Route, maxBody int64, trustedProxies []string, logger *zap.Logger, next http.Handler) (http.Handler, error) {
	if maxBody <= 0 {
		maxBody = DefaultMaxBody
	}
	trusted, err := parseTrusted(trustedProxies)
	if err != nil {
		return nil, err
	}
	h := &handler{next: next, maxBody: maxBody}
	for _, rt := range routes {
		h.routes = append(h.routes, route{prefix: rt.Prefix, proxy: newReverseProxy(rt, trusted, logger)})
	}
	// Longest prefix first, so /upload/big/ wins over /upload/.
	sort.Slice(h.routes, func(i, j int) bool { return len(h.routes[i].prefix) > len(h.routes[j].prefix) })
	return h, nil
}

type route struct {
	prefix string
	proxy  http.Handler
}

type handler struct {
	next    http.Handler
	routes  []route
	maxBody int64
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var rt *route
	for i := range h.routes {
		if strings.HasPrefix(r.URL.Path, h.routes[i].prefix) {
			rt = &h.routes[i]
			break
		}
	}
	if rt == nil {
		h.next.ServeHTTP(w, r)
		return
	}

	// The target may resolve dot segments itself; refuse them so that a
	// passthrough prefix can never be used to address other paths there.
	if hasDotSegment(r.URL.Path) {
		http.Error(w, "invalid path", http.StatusBadRequest)
		return
	}
	if r.ContentLength > h.maxBody {
		http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, h.maxBody)
	rt.proxy.ServeHTTP(w, r)
}

func newReverseProxy(rt Route, trusted []netip.Prefix, logger *zap.Logger) http.Handler {
	return &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(rt.Target)
			fromTrustedProxy := isTrusted(trusted, pr.In.RemoteAddr)
			if fromTrustedProxy {
				pr.Out.Header["X-Forwarded-For"] = pr.In.Header["X-Forwarded-For"]
			}
			pr.SetXForwarded()
			if fromTrustedProxy {
				for _, name := range []string{"X-Forwarded-Host", "X-Forwarded-Proto"} {
					if v := pr.In.Header.Get(name); v != "" {
						pr.Out.Header.Set(name, v)
					}
				}
			} else {
				pr.Out.Header.Del("X-Forwarded-Port")
				pr.Out.Header.Del("X-Real-Ip")
			}
			// Credentials for the proxy or the MCP server are none of the
			// target's business.
			pr.Out.Header.Del("Authorization")
			pr.Out.Header.Del("Proxy-Authorization")
			pr.Out.Header.Del("Cookie")
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			var tooLarge *http.MaxBytesError
			if errors.As(err, &tooLarge) {
				http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
				return
			}
			// Log the prefix, not the path: upload links carry their
			// token in the path.
			logger.Warn("Passthrough target unavailable", zap.String("prefix", rt.Prefix), zap.Error(err))
			w.WriteHeader(http.StatusBadGateway)
		},
	}
}

func hasDotSegment(p string) bool {
	for _, seg := range strings.Split(p, "/") {
		if seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

// parseTrusted accepts the same forms as gin's SetTrustedProxies: CIDR
// ranges and single addresses.
func parseTrusted(entries []string) ([]netip.Prefix, error) {
	var prefixes []netip.Prefix
	for _, e := range entries {
		e = strings.TrimSpace(e)
		if e == "" {
			continue
		}
		if p, err := netip.ParsePrefix(e); err == nil {
			prefixes = append(prefixes, p)
			continue
		}
		addr, err := netip.ParseAddr(e)
		if err != nil {
			return nil, fmt.Errorf("invalid trusted proxy %q", e)
		}
		prefixes = append(prefixes, netip.PrefixFrom(addr, addr.BitLen()))
	}
	return prefixes, nil
}

func isTrusted(trusted []netip.Prefix, remoteAddr string) bool {
	host := remoteAddr
	if h, _, err := net.SplitHostPort(remoteAddr); err == nil {
		host = h
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	for _, p := range trusted {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

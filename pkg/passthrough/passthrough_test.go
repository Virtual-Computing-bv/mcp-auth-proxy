package passthrough

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

func TestParseRoutes(t *testing.T) {
	routes, err := ParseRoutes(" /upload/=http://127.0.0.1:8082 , /files/big/=http://[::1]:9000/base,/x/=https://localhost:8443 ")
	require.NoError(t, err)
	require.Len(t, routes, 3)
	require.Equal(t, "/upload/", routes[0].Prefix)
	require.Equal(t, "http://127.0.0.1:8082", routes[0].Target.String())
	require.Equal(t, "/files/big/", routes[1].Prefix)
	require.Equal(t, "[::1]:9000", routes[1].Target.Host)
	require.Equal(t, "localhost:8443", routes[2].Target.Host)

	invalid := map[string]string{
		"empty":                     "",
		"no target":                 "/upload/",
		"prefix without slash":      "upload/=http://127.0.0.1:8082",
		"prefix without trailing":   "/upload=http://127.0.0.1:8082",
		"root prefix":               "/=http://127.0.0.1:8082",
		"dot segment":               "/a/../=http://127.0.0.1:8082",
		"double slash":              "/a//b/=http://127.0.0.1:8082",
		"reserved auth":             "/.auth/x/=http://127.0.0.1:8082",
		"reserved idp":              "/.idp/=http://127.0.0.1:8082",
		"reserved well-known":       "/.well-known/=http://127.0.0.1:8082",
		"healthz":                   "/healthz/=http://127.0.0.1:8082",
		"duplicate":                 "/a/=http://127.0.0.1:1,/a/=http://127.0.0.1:2",
		"private network target":    "/upload/=http://10.0.0.5:8082",
		"public target":             "/upload/=http://example.com",
		"hostname target":           "/upload/=http://upload-service:8082",
		"all interfaces":            "/upload/=http://0.0.0.0:8082",
		"not http":                  "/upload/=ftp://127.0.0.1:21",
		"credentials in target":     "/upload/=http://user:pw@127.0.0.1:8082",
		"query in target":           "/upload/=http://127.0.0.1:8082/?a=b",
		"loopback-looking hostname": "/upload/=http://127.0.0.1.example.com:8082",
	}
	for name, spec := range invalid {
		t.Run(name, func(t *testing.T) {
			_, err := ParseRoutes(spec)
			require.Error(t, err, spec)
		})
	}
}

// recordedRequest is what the target saw.
type recordedRequest struct {
	path    string
	headers http.Header
	body    []byte
	host    string
}

func newTarget(t *testing.T) (*httptest.Server, *recordedRequest, *atomic.Int64) {
	t.Helper()
	var calls atomic.Int64
	seen := &recordedRequest{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		body, _ := io.ReadAll(r.Body)
		seen.path = r.URL.Path
		seen.headers = r.Header.Clone()
		seen.body = body
		seen.host = r.Host
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte("stored"))
	}))
	t.Cleanup(server.Close)
	return server, seen, &calls
}

// denyAll stands in for the authenticated router.
var denyAll = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusUnauthorized)
})

func newHandler(t *testing.T, spec string, maxBody int64, trusted []string) http.Handler {
	t.Helper()
	routes, err := ParseRoutes(spec)
	require.NoError(t, err)
	h, err := New(routes, maxBody, trusted, zap.NewNop(), denyAll)
	require.NoError(t, err)
	return h
}

func TestHandler_ForwardsWithoutAuthentication(t *testing.T) {
	target, seen, _ := newTarget(t)
	h := newHandler(t, "/upload/="+target.URL, 0, nil)

	req := httptest.NewRequest(http.MethodPost, "https://mcp.example.com/upload/abc123?x=1", strings.NewReader("pdf-bytes"))
	req.RemoteAddr = "203.0.113.7:5555"
	req.Header.Set("Authorization", "Bearer secret-token")
	req.Header.Set("Proxy-Authorization", "Basic abc")
	req.Header.Set("Cookie", "session=proxy-session")
	req.Header.Set("X-Forwarded-For", "198.51.100.66")
	req.Header.Set("X-Real-Ip", "198.51.100.66")
	req.Header.Set("Content-Type", "application/pdf")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)

	require.Equal(t, http.StatusCreated, w.Code)
	require.Equal(t, "stored", w.Body.String())
	require.Equal(t, "/upload/abc123", seen.path, "the path is forwarded unchanged")
	require.Equal(t, []byte("pdf-bytes"), seen.body)
	require.Equal(t, "application/pdf", seen.headers.Get("Content-Type"))
	require.Empty(t, seen.headers.Get("Authorization"))
	require.Empty(t, seen.headers.Get("Proxy-Authorization"))
	require.Empty(t, seen.headers.Get("Cookie"))
	require.Empty(t, seen.headers.Get("X-Real-Ip"))
	require.Equal(t, "203.0.113.7", seen.headers.Get("X-Forwarded-For"), "a spoofed X-Forwarded-For from an untrusted client is dropped")
	require.Equal(t, "mcp.example.com", seen.headers.Get("X-Forwarded-Host"))
	require.Equal(t, "https", seen.headers.Get("X-Forwarded-Proto"))
}

func TestHandler_OtherPathsGoToNext(t *testing.T) {
	target, _, calls := newTarget(t)
	h := newHandler(t, "/upload/="+target.URL, 0, nil)

	for _, path := range []string{"/mcp", "/upload", "/uploads/x", "/UPLOAD/x", "/.idp/token"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, path, nil))
		require.Equal(t, http.StatusUnauthorized, w.Code, path)
	}
	require.Zero(t, calls.Load())
}

func TestHandler_LongestPrefixWins(t *testing.T) {
	small, smallSeen, _ := newTarget(t)
	big, bigSeen, _ := newTarget(t)
	h := newHandler(t, "/upload/="+small.URL+",/upload/big/="+big.URL, 0, nil)

	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodPut, "/upload/big/1", strings.NewReader("x")))
	require.Equal(t, http.StatusCreated, w.Code)
	require.Equal(t, "/upload/big/1", bigSeen.path)
	require.Empty(t, smallSeen.path)
}

func TestHandler_TrustedProxyHeaders(t *testing.T) {
	target, seen, _ := newTarget(t)
	h := newHandler(t, "/upload/="+target.URL, 0, []string{"10.0.0.0/8", "192.168.1.1"})

	req := httptest.NewRequest(http.MethodPost, "http://mcp.internal/upload/t", strings.NewReader("x"))
	req.RemoteAddr = "10.1.2.3:4444"
	req.Header.Set("X-Forwarded-For", "203.0.113.7")
	req.Header.Set("X-Forwarded-Host", "mcp.example.com")
	req.Header.Set("X-Forwarded-Proto", "https")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)

	require.Equal(t, http.StatusCreated, w.Code)
	require.Equal(t, "203.0.113.7, 10.1.2.3", seen.headers.Get("X-Forwarded-For"))
	require.Equal(t, "mcp.example.com", seen.headers.Get("X-Forwarded-Host"))
	require.Equal(t, "https", seen.headers.Get("X-Forwarded-Proto"))

	// A single address in TRUSTED_PROXIES works too.
	req = httptest.NewRequest(http.MethodPost, "http://mcp.internal/upload/t", strings.NewReader("x"))
	req.RemoteAddr = "192.168.1.1:4444"
	req.Header.Set("X-Forwarded-For", "203.0.113.8")
	h.ServeHTTP(httptest.NewRecorder(), req)
	require.Equal(t, "203.0.113.8, 192.168.1.1", seen.headers.Get("X-Forwarded-For"))
}

func TestHandler_BodyLimit(t *testing.T) {
	target, seen, calls := newTarget(t)
	h := newHandler(t, "/upload/="+target.URL, 16, nil)

	t.Run("within limit", func(t *testing.T) {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/upload/t", strings.NewReader("0123456789abcdef")))
		require.Equal(t, http.StatusCreated, w.Code)
		require.Equal(t, "0123456789abcdef", string(seen.body))
	})

	t.Run("declared length over limit is refused up front", func(t *testing.T) {
		before := calls.Load()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/upload/t", strings.NewReader(strings.Repeat("x", 17))))
		require.Equal(t, http.StatusRequestEntityTooLarge, w.Code)
		require.Equal(t, before, calls.Load(), "the target is not contacted")
	})

	t.Run("streamed body over limit", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/upload/t", io.MultiReader(bytes.NewReader(bytes.Repeat([]byte("x"), 1<<20))))
		req.ContentLength = -1 // chunked upload, size unknown up front
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		require.Equal(t, http.StatusRequestEntityTooLarge, w.Code)
	})
}

func TestHandler_DefaultBodyLimit(t *testing.T) {
	target, _, _ := newTarget(t)
	h := newHandler(t, "/upload/="+target.URL, 0, nil)

	req := httptest.NewRequest(http.MethodPost, "/upload/t", nil)
	req.ContentLength = DefaultMaxBody + 1
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusRequestEntityTooLarge, w.Code)
}

func TestHandler_RejectsDotSegments(t *testing.T) {
	target, _, calls := newTarget(t)
	h := newHandler(t, "/upload/="+target.URL, 0, nil)

	for _, path := range []string{"/upload/../.idp/token", "/upload/%2e%2e/x", "/upload/./x"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		require.Equal(t, http.StatusBadRequest, w.Code, path)
	}
	require.Zero(t, calls.Load())
}

func TestHandler_TargetDown(t *testing.T) {
	target, _, _ := newTarget(t)
	url := target.URL
	target.Close()
	h := newHandler(t, "/upload/="+url, 0, nil)

	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/upload/t", nil))
	require.Equal(t, http.StatusBadGateway, w.Code)
}

func TestNew_InvalidTrustedProxy(t *testing.T) {
	routes, err := ParseRoutes("/upload/=http://127.0.0.1:1")
	require.NoError(t, err)
	_, err = New(routes, 0, []string{"not-an-ip"}, zap.NewNop(), denyAll)
	require.Error(t, err)
}

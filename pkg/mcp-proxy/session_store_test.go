package mcpproxy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-contrib/sessions"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestNewSessionStore_BrowserMaxAge(t *testing.T) {
	for _, tc := range []struct {
		ttl  time.Duration
		want string
	}{
		{12 * time.Hour, "Max-Age=600"}, // the browser keeps upstream's 10 minutes
		{5 * time.Minute, "Max-Age=300"},
	} {
		setCookie := saveSession(t, newSessionStore([]byte("0123456789abcdef0123456789abcdef"), tc.ttl, true))
		require.Contains(t, setCookie, tc.want)
		require.Contains(t, setCookie, "HttpOnly")
		require.Contains(t, setCookie, "Secure")
		require.Contains(t, setCookie, "SameSite=Lax")
	}
}

// The codec refuses a cookie older than the TTL, also when the client keeps
// sending it after the browser would have dropped it. Upstream accepted such
// a cookie for 30 days.
func TestNewSessionStore_ServerSideMaxAge(t *testing.T) {
	gin.SetMode(gin.TestMode)
	store := newSessionStore([]byte("0123456789abcdef0123456789abcdef"), time.Second, false)
	router := gin.New()
	router.Use(sessions.Sessions("session", store))
	router.GET("/set", func(c *gin.Context) {
		session := sessions.Default(c)
		session.Set("user", "alice")
		require.NoError(t, session.Save())
	})
	router.GET("/get", func(c *gin.Context) {
		user, _ := sessions.Default(c).Get("user").(string)
		c.String(http.StatusOK, user)
	})
	server := httptest.NewServer(router)
	defer server.Close()

	resp, err := http.Get(server.URL + "/set")
	require.NoError(t, err)
	resp.Body.Close()
	cookie := strings.SplitN(resp.Header.Get("Set-Cookie"), ";", 2)[0]
	require.NotEmpty(t, cookie)

	get := func() string {
		req, err := http.NewRequest(http.MethodGet, server.URL+"/get", nil)
		require.NoError(t, err)
		req.Header.Set("Cookie", cookie)
		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		return string(body)
	}
	require.Equal(t, "alice", get())
	time.Sleep(2100 * time.Millisecond)
	require.Empty(t, get(), "a cookie older than the TTL must not decode")
}

func saveSession(t *testing.T, store sessions.Store) string {
	t.Helper()
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(sessions.Sessions("session", store))
	router.GET("/", func(c *gin.Context) {
		session := sessions.Default(c)
		session.Set("k", "v")
		require.NoError(t, session.Save())
	})
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	return rec.Header().Get("Set-Cookie")
}

package auth

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-contrib/sessions"
	"github.com/gin-contrib/sessions/memstore"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"
)

// sessionServer serves authRouter's routes, a page behind RequireAuth, and
// two test-only routes: one that plants a login in the session (as an older
// version of the proxy, or a login made hours ago, would have left it) and
// one that reports the login keys.
type sessionServer struct {
	*httptest.Server
	served atomic.Int32 // how often the protected page was served
}

func newSessionServer(t *testing.T, authRouter *AuthRouter) *sessionServer {
	t.Helper()
	s := &sessionServer{}
	router := gin.New()
	router.Use(sessions.Sessions("session", memstore.NewStore([]byte("test-secret"))))
	authRouter.SetupRoutes(router)
	router.GET("/protected", authRouter.RequireAuth(), func(c *gin.Context) {
		s.served.Add(1)
		c.String(http.StatusOK, "authenticated")
	})
	router.GET("/test/plant", func(c *gin.Context) {
		session := sessions.Default(c)
		setLogin(session, c.Query("user"), c.Query("provider"))
		switch age := c.Query("age"); age {
		case "none":
			session.Delete(SessionKeyAuthAt)
		case "":
		default:
			d, err := time.ParseDuration(age)
			require.NoError(t, err)
			session.Set(SessionKeyAuthAt, time.Now().Add(-d).Unix())
		}
		require.NoError(t, session.Save())
	})
	router.GET("/test/session", func(c *gin.Context) {
		session := sessions.Default(c)
		keys := map[string]any{}
		for _, key := range append(loginKeys, SessionKeyRedirectURL) {
			if v := session.Get(key); v != nil {
				keys[key] = v
			}
		}
		c.JSON(http.StatusOK, keys)
	})
	s.Server = httptest.NewServer(router)
	t.Cleanup(s.Close)
	return s
}

func (s *sessionServer) plant(t *testing.T, client *http.Client, user, provider, age string) {
	t.Helper()
	q := url.Values{"user": {user}, "provider": {provider}, "age": {age}}
	resp, err := client.Get(s.URL + "/test/plant?" + q.Encode())
	require.NoError(t, err)
	resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
}

func (s *sessionServer) session(t *testing.T, client *http.Client) map[string]any {
	t.Helper()
	resp, err := client.Get(s.URL + "/test/session")
	require.NoError(t, err)
	defer resp.Body.Close()
	keys := map[string]any{}
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&keys))
	return keys
}

// get requests the protected page and returns the status, the redirect
// target and the body.
func (s *sessionServer) get(t *testing.T, client *http.Client) (int, string, string) {
	t.Helper()
	resp, err := client.Get(s.URL + "/protected")
	require.NoError(t, err)
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, resp.Header.Get("Location"), string(body)
}

func mustAuthRouter(t *testing.T, passwordHashes []string, providers ...Provider) *AuthRouter {
	t.Helper()
	r, err := NewAuthRouter(passwordHashes, false, nil, providers...)
	require.NoError(t, err)
	return r
}

func TestRequireAuth_SessionPolicy(t *testing.T) {
	allowlist := &stubReauthorizer{stubProvider: stubProvider{typ: "oidc"}, allowed: map[string]bool{"alice@example.com": true}}
	withPassword := func(t *testing.T) *AuthRouter { return mustAuthRouter(t, []string{"hash"}) }
	withOIDC := func(t *testing.T) *AuthRouter { return mustAuthRouter(t, nil, allowlist) }

	cases := []struct {
		name      string
		router    func(t *testing.T) *AuthRouter
		ttl       time.Duration
		validFrom time.Duration // relative to now; 0 = not set
		user      string
		provider  string
		age       string // how long ago the login was; "none" = no login time
		allowed   bool
	}{
		{name: "fresh password login", router: withPassword, user: PasswordUserID, provider: PasswordProvider, allowed: true},
		{name: "session without a login time, from before this check", router: withPassword, user: PasswordUserID, provider: PasswordProvider, age: "none"},
		{name: "login within SESSION_TTL", router: withPassword, ttl: time.Hour, user: PasswordUserID, provider: PasswordProvider, age: "59m", allowed: true},
		{name: "login older than SESSION_TTL", router: withPassword, ttl: time.Hour, user: PasswordUserID, provider: PasswordProvider, age: "61m"},
		{name: "login after TOKENS_GELDIG_VANAF", router: withPassword, validFrom: -time.Hour, user: PasswordUserID, provider: PasswordProvider, age: "59m", allowed: true},
		{name: "login before TOKENS_GELDIG_VANAF", router: withPassword, validFrom: -time.Hour, user: PasswordUserID, provider: PasswordProvider, age: "61m"},
		{name: "password session after the password was switched off", router: withOIDC, user: PasswordUserID, provider: PasswordProvider},
		{name: "oidc user still on the allowlist", router: withOIDC, user: "alice@example.com", provider: "oidc", allowed: true},
		{name: "oidc user removed from the allowlist", router: withOIDC, user: "bob@example.com", provider: "oidc"},
		{name: "provider no longer configured", router: withPassword, user: "alice@example.com", provider: "oidc"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			authRouter := tc.router(t)
			var validFrom time.Time
			if tc.validFrom != 0 {
				validFrom = time.Now().Add(tc.validFrom)
			}
			authRouter.SetSessionPolicy(tc.ttl, validFrom, nil)
			server := newSessionServer(t, authRouter)
			client := setupClient()
			server.plant(t, client, tc.user, tc.provider, tc.age)

			status, location, body := server.get(t, client)
			if tc.allowed {
				require.Equal(t, http.StatusOK, status)
				require.Equal(t, "authenticated", body)
				return
			}
			require.Equal(t, http.StatusFound, status)
			require.Equal(t, LoginEndpoint, location)
			require.NotContains(t, body, "authenticated", "the protected handler must not run")
			require.Zero(t, server.served.Load())

			// The login is forgotten, the page to return to is kept.
			keys := server.session(t, client)
			require.Equal(t, map[string]any{SessionKeyRedirectURL: "/protected"}, keys)
		})
	}
}

// While TOKENS_GELDIG_VANAF lies in the future a new login would be refused
// as well, so RequireAuth answers 403 instead of sending the user around the
// login (with a single OIDC provider and IdP SSO that would loop by itself).
func TestRequireAuth_ValidFromInTheFuture(t *testing.T) {
	authRouter := mustAuthRouter(t, []string{"hash"})
	authRouter.SetSessionPolicy(0, time.Now().Add(time.Hour), nil)
	server := newSessionServer(t, authRouter)
	client := setupClient()

	for _, age := range []string{"", "none"} {
		server.plant(t, client, PasswordUserID, PasswordProvider, age)
		status, _, body := server.get(t, client)
		require.Equal(t, http.StatusForbidden, status)
		require.Contains(t, body, "TOKENS_GELDIG_VANAF")
	}
	require.Zero(t, server.served.Load())
	require.Empty(t, server.session(t, client))

	// Also without any session.
	status, _, _ := server.get(t, setupClient())
	require.Equal(t, http.StatusForbidden, status)
}

func TestLoginRecordsLoginTime(t *testing.T) {
	hash, err := bcrypt.GenerateFromPassword([]byte("pw"), bcrypt.MinCost)
	require.NoError(t, err)
	authRouter := mustAuthRouter(t, []string{string(hash)})
	authRouter.SetSessionPolicy(time.Hour, time.Time{}, nil)
	server := newSessionServer(t, authRouter)
	client := setupClient()

	// A session left by another login is replaced as a whole.
	server.plant(t, client, "someone-else", "oidc", "30m")
	resp, err := client.PostForm(server.URL+LoginEndpoint, url.Values{"password": {"pw"}})
	require.NoError(t, err)
	resp.Body.Close()
	require.Equal(t, http.StatusFound, resp.StatusCode)

	keys := server.session(t, client)
	require.Equal(t, PasswordUserID, keys[SessionKeyUserID])
	require.Equal(t, PasswordProvider, keys[SessionKeyProvider])
	authAt, ok := keys[SessionKeyAuthAt].(float64)
	require.True(t, ok, "auth_at: %v", keys[SessionKeyAuthAt])
	require.InDelta(t, float64(time.Now().Unix()), authAt, 2)

	status, _, _ := server.get(t, client)
	require.Equal(t, http.StatusOK, status)

	// Logout forgets the whole login, not only the authorized flag.
	resp, err = client.Get(server.URL + LogoutEndpoint)
	require.NoError(t, err)
	resp.Body.Close()
	require.Empty(t, server.session(t, client))
}

func TestLoginTime(t *testing.T) {
	router := gin.New()
	router.Use(sessions.Sessions("session", memstore.NewStore([]byte("test-secret"))))
	var got time.Time
	var found bool
	router.GET("/", func(c *gin.Context) {
		session := sessions.Default(c)
		if v := c.Query("auth_at"); v != "" {
			n, err := strconv.ParseInt(v, 10, 64)
			require.NoError(t, err)
			session.Set(SessionKeyAuthAt, n)
		}
		got, found = LoginTime(session)
	})
	server := httptest.NewServer(router)
	defer server.Close()

	resp, err := http.Get(server.URL + "/?auth_at=1790000000")
	require.NoError(t, err)
	resp.Body.Close()
	require.True(t, found)
	require.True(t, got.Equal(time.Unix(1790000000, 0)))

	resp, err = http.Get(server.URL + "/")
	require.NoError(t, err)
	resp.Body.Close()
	require.False(t, found)
}

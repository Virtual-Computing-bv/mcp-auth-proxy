package idp

import (
	"context"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-contrib/sessions"
	"github.com/gin-contrib/sessions/cookie"
	"github.com/gin-gonic/gin"
	"github.com/sigbit/mcp-auth-proxy/v2/pkg/auth"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/oauth2"
)

// The tests in this file run the real login and authorization pages, with
// the browser's session cookie kept across a "restart" of the proxy under a
// new configuration. That is the scenario of the review finding (SEC-1): the
// cookie of a login made before the revocation started a new authorization
// without a login and came away with fresh tokens.

// restartableProxy serves one configuration at a time on a fixed URL, so the
// cookie jar keeps the session across a switch, as a browser does across a
// restart of the proxy.
type restartableProxy struct {
	*policyEnv
	server  *httptest.Server
	handler atomic.Value // http.Handler
}

func newRestartableProxy(t *testing.T) *restartableProxy {
	t.Helper()
	p := &restartableProxy{policyEnv: newPolicyEnv(t)}
	p.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.handler.Load().(http.Handler).ServeHTTP(w, r)
	}))
	t.Cleanup(p.server.Close)
	return p
}

// start (re)configures the proxy the way mcpproxy.Run wires it.
func (p *restartableProxy) start(t *testing.T, authRouter *auth.AuthRouter, policy TokenPolicy) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	authRouter.SetSessionPolicy(12*time.Hour, policy.ValidFrom, nil)
	router := gin.New()
	router.Use(sessions.Sessions("session", cookie.NewStore(p.secret)))
	authRouter.SetupRoutes(router)
	idpRouter, err := NewIDPRouterWithPolicy(p.repo, p.privKey, zap.NewNop(), "http://localhost:8080", p.secret, authRouter, policy)
	require.NoError(t, err)
	idpRouter.SetupRoutes(router)
	p.handler.Store(http.Handler(router))
}

func newBrowser(t *testing.T) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	require.NoError(t, err)
	return &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// authorize starts an authorization in the browser. It returns the code, or
// loginRequired when the proxy sends the browser to the login page instead.
func (p *restartableProxy) authorize(t *testing.T, browser *http.Client, reg registrationResponse) (code string, loginRequired bool) {
	t.Helper()
	config := &oauth2.Config{
		ClientID:    reg.ClientID,
		RedirectURL: "http://localhost:8080/callback",
		Endpoint:    oauth2.Endpoint{AuthURL: p.server.URL + AuthorizationEndpoint},
	}
	resp, err := browser.Get(config.AuthCodeURL("test-state"))
	require.NoError(t, err)
	resp.Body.Close()
	require.Equal(t, http.StatusFound, resp.StatusCode)
	confirm := p.server.URL + resp.Header.Get("Location")

	resp, err = browser.Get(confirm)
	require.NoError(t, err)
	resp.Body.Close()
	if resp.StatusCode == http.StatusFound {
		require.Equal(t, auth.LoginEndpoint, resp.Header.Get("Location"))
		return "", true
	}
	require.Equal(t, http.StatusOK, resp.StatusCode)

	resp, err = browser.Post(confirm, "application/x-www-form-urlencoded", nil)
	require.NoError(t, err)
	resp.Body.Close()
	require.Contains(t, []int{http.StatusFound, http.StatusSeeOther}, resp.StatusCode)
	callback, err := url.Parse(resp.Header.Get("Location"))
	require.NoError(t, err)
	code = callback.Query().Get("code")
	require.NotEmpty(t, code)
	return code, false
}

func (p *restartableProxy) exchange(t *testing.T, reg registrationResponse, code string) (*http.Response, map[string]any) {
	t.Helper()
	return postToken(t, p.server.URL, reg, url.Values{
		"grant_type":   {"authorization_code"},
		"code":         {code},
		"redirect_uri": {"http://localhost:8080/callback"},
	})
}

func (p *restartableProxy) passwordLogin(t *testing.T, browser *http.Client, password string) int {
	t.Helper()
	resp, err := browser.PostForm(p.server.URL+auth.LoginEndpoint, url.Values{"password": {password}})
	require.NoError(t, err)
	resp.Body.Close()
	return resp.StatusCode
}

func (p *restartableProxy) oidcLogin(t *testing.T, browser *http.Client, provider *loginProvider) {
	t.Helper()
	resp, err := browser.Get(p.server.URL + provider.AuthURL())
	require.NoError(t, err)
	resp.Body.Close()
	require.Equal(t, http.StatusFound, resp.StatusCode)
	resp, err = browser.Get(p.server.URL + provider.RedirectURL())
	require.NoError(t, err)
	resp.Body.Close()
	require.Equal(t, http.StatusFound, resp.StatusCode, "OIDC callback")
}

func passwordRouter(t *testing.T, password string) *auth.AuthRouter {
	t.Helper()
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	require.NoError(t, err)
	return newAuthRouter(t, []string{string(hash)})
}

// loginProvider is an OIDC-like provider that logs in user without an IdP
// and applies a changeable allowlist, at login and on Reauthorize.
type loginProvider struct {
	user    string
	allowed map[string]bool
}

func (p *loginProvider) Name() string        { return "Test OIDC" }
func (p *loginProvider) Type() string        { return "oidc" }
func (p *loginProvider) RedirectURL() string { return auth.OIDCCallbackEndpoint }
func (p *loginProvider) AuthURL() string     { return auth.OIDCAuthEndpoint }
func (p *loginProvider) AuthCodeURL(string) (string, error) {
	return "https://idp.example.com/authorize", nil
}
func (p *loginProvider) Exchange(*gin.Context, string) (*oauth2.Token, error) {
	return &oauth2.Token{AccessToken: "idp-token"}, nil
}
func (p *loginProvider) Authorization(context.Context, *oauth2.Token) (bool, string, map[string]any, error) {
	return p.allowed[p.user], p.user, map[string]any{"email": p.user}, nil
}
func (p *loginProvider) Reauthorize(userID string, _ map[string]any) bool {
	return p.allowed[userID]
}

func TestRevocation_TokensValidFromEndsBrowserSessions(t *testing.T) {
	proxy := newRestartableProxy(t)
	proxy.start(t, passwordRouter(t, "wachtwoord-een"), TokenPolicy{})
	reg := registerTestClient(t, proxy.server.URL)
	browser := newBrowser(t)

	_, loginRequired := proxy.authorize(t, browser, reg)
	require.True(t, loginRequired)
	require.Equal(t, http.StatusFound, proxy.passwordLogin(t, browser, "wachtwoord-een"))
	code, loginRequired := proxy.authorize(t, browser, reg)
	require.False(t, loginRequired)
	resp, body := proxy.exchange(t, reg, code)
	require.Equal(t, http.StatusOK, resp.StatusCode, "body: %v", body)

	// The cut-off must lie after the second of the login.
	time.Sleep(1100 * time.Millisecond)
	cutOff := time.Now()
	proxy.start(t, passwordRouter(t, "wachtwoord-twee"), TokenPolicy{ValidFrom: cutOff})

	// The old cookie no longer authorizes: before the fix this returned a
	// code, and its tokens passed the cut-off because they were new.
	_, loginRequired = proxy.authorize(t, browser, reg)
	require.True(t, loginRequired, "a session from before TOKENS_GELDIG_VANAF must log in again")
	require.Equal(t, http.StatusBadRequest, proxy.passwordLogin(t, browser, "wachtwoord-een"))

	require.Equal(t, http.StatusFound, proxy.passwordLogin(t, browser, "wachtwoord-twee"))
	code, loginRequired = proxy.authorize(t, browser, reg)
	require.False(t, loginRequired)
	resp, body = proxy.exchange(t, reg, code)
	require.Equal(t, http.StatusOK, resp.StatusCode, "body: %v", body)
	// The grant time is the new login.
	iat := jwtClaims(t, body["access_token"].(string))["iat"].(float64)
	require.GreaterOrEqual(t, iat, float64(cutOff.Truncate(time.Second).Unix()))
}

func TestRevocation_PasswordSwitchedOffEndsBrowserSessions(t *testing.T) {
	proxy := newRestartableProxy(t)
	proxy.start(t, passwordRouter(t, "wachtwoord"), TokenPolicy{})
	reg := registerTestClient(t, proxy.server.URL)
	browser := newBrowser(t)
	require.Equal(t, http.StatusFound, proxy.passwordLogin(t, browser, "wachtwoord"))
	_, loginRequired := proxy.authorize(t, browser, reg)
	require.False(t, loginRequired)

	// Restarted with OIDC, which switches the password off.
	oidc := &loginProvider{user: "alice@example.com", allowed: map[string]bool{"alice@example.com": true}}
	proxy.start(t, newAuthRouter(t, nil, oidc), TokenPolicy{})
	_, loginRequired = proxy.authorize(t, browser, reg)
	require.True(t, loginRequired, "a password session must not outlive password login")
}

func TestRevocation_AllowlistEndsBrowserSessionsAndCodes(t *testing.T) {
	proxy := newRestartableProxy(t)
	oidc := &loginProvider{user: "alice@example.com", allowed: map[string]bool{"alice@example.com": true}}
	proxy.start(t, newAuthRouter(t, nil, oidc), TokenPolicy{})
	reg := registerTestClient(t, proxy.server.URL)
	browser := newBrowser(t)
	proxy.oidcLogin(t, browser, oidc)

	code, loginRequired := proxy.authorize(t, browser, reg)
	require.False(t, loginRequired)
	pendingCode, loginRequired := proxy.authorize(t, browser, reg)
	require.False(t, loginRequired)
	resp, body := proxy.exchange(t, reg, code)
	require.Equal(t, http.StatusOK, resp.StatusCode, "body: %v", body)

	// Alice is taken off the allowlist and the proxy restarted.
	oidc.allowed["alice@example.com"] = false
	proxy.start(t, newAuthRouter(t, nil, oidc), TokenPolicy{})

	// A code issued before is refused at the token endpoint...
	resp, body = proxy.exchange(t, reg, pendingCode)
	requireRevoked(t, resp, body)
	// ...and her session no longer authorizes.
	_, loginRequired = proxy.authorize(t, browser, reg)
	require.True(t, loginRequired, "a session of a user off the allowlist must log in again")
}

// A code whose login predates TOKENS_GELDIG_VANAF is refused at the token
// endpoint, also when the authorization itself happened just before the
// restart: the grant time is the login, not the authorization.
func TestRevocation_CodeCarriesLoginTime(t *testing.T) {
	proxy := newRestartableProxy(t)
	proxy.start(t, passwordRouter(t, "wachtwoord"), TokenPolicy{})
	reg := registerTestClient(t, proxy.server.URL)
	browser := newBrowser(t)
	require.Equal(t, http.StatusFound, proxy.passwordLogin(t, browser, "wachtwoord"))
	loginTime := time.Now()

	time.Sleep(1100 * time.Millisecond)
	code, loginRequired := proxy.authorize(t, browser, reg)
	require.False(t, loginRequired)

	// The cut-off lies between the login and the authorization.
	proxy.start(t, passwordRouter(t, "wachtwoord"), TokenPolicy{ValidFrom: loginTime.Add(time.Second)})
	resp, body := proxy.exchange(t, reg, code)
	requireRevoked(t, resp, body)
}

// Control: a restart that revokes nothing keeps the session usable.
func TestRevocation_RestartWithoutRevocationKeepsSession(t *testing.T) {
	proxy := newRestartableProxy(t)
	proxy.start(t, passwordRouter(t, "wachtwoord"), TokenPolicy{})
	reg := registerTestClient(t, proxy.server.URL)
	browser := newBrowser(t)
	require.Equal(t, http.StatusFound, proxy.passwordLogin(t, browser, "wachtwoord"))

	proxy.start(t, passwordRouter(t, "wachtwoord"), TokenPolicy{})
	code, loginRequired := proxy.authorize(t, browser, reg)
	require.False(t, loginRequired)
	resp, body := proxy.exchange(t, reg, code)
	require.Equal(t, http.StatusOK, resp.StatusCode, "body: %v", body)
}

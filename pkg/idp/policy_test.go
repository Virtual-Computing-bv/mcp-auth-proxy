package idp

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gin-contrib/sessions"
	"github.com/gin-contrib/sessions/cookie"
	"github.com/gin-gonic/gin"
	"github.com/sigbit/mcp-auth-proxy/v2/pkg/auth"
	"github.com/sigbit/mcp-auth-proxy/v2/pkg/repository"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"golang.org/x/oauth2"
)

// policyEnv shares one store, key and secret between several IDP routers,
// so a test can issue tokens under one configuration and redeem them under
// another, as happens when the proxy restarts with new settings.
type policyEnv struct {
	repo    repository.Repository
	privKey *rsa.PrivateKey
	secret  []byte
}

func newPolicyEnv(t *testing.T) *policyEnv {
	t.Helper()
	repo, err := repository.NewKVSRepository(filepath.Join(t.TempDir(), "test.db"), "test")
	require.NoError(t, err)
	t.Cleanup(func() { repo.Close() })
	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	secret := sha256.Sum256([]byte("test_secret"))
	return &policyEnv{repo: repo, privKey: privKey, secret: secret[:]}
}

// login is what the fake login middleware puts in the session.
type login struct {
	userID   string
	provider string
}

func (e *policyEnv) server(t *testing.T, authRouter *auth.AuthRouter, policy TokenPolicy, who login) *httptest.Server {
	t.Helper()
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(sessions.Sessions("test_session", cookie.NewStore(e.secret)))
	router.Use(func(c *gin.Context) {
		session := sessions.Default(c)
		session.Set(auth.SessionKeyAuthorized, true)
		session.Set(auth.SessionKeyUserID, who.userID)
		if who.provider != "" {
			session.Set(auth.SessionKeyProvider, who.provider)
		}
		session.Set(auth.SessionKeyUserInfo, `{"email":"`+who.userID+`"}`)
		// The login happens once per browser session, like a real one.
		if session.Get(auth.SessionKeyAuthAt) == nil {
			session.Set(auth.SessionKeyAuthAt, time.Now().Unix())
		}
		require.NoError(t, session.Save())
		c.Next()
	})

	idpRouter, err := NewIDPRouterWithPolicy(e.repo, e.privKey, zap.NewNop(), "http://localhost:8080", e.secret, authRouter, policy)
	require.NoError(t, err)
	idpRouter.SetupRoutes(router)

	server := httptest.NewServer(router)
	t.Cleanup(server.Close)
	return server
}

// obtainTokens runs the authorization code flow and returns the token response.
func obtainTokens(t *testing.T, serverURL string, reg registrationResponse) (*http.Response, map[string]any) {
	t.Helper()
	config := &oauth2.Config{
		ClientID:    reg.ClientID,
		RedirectURL: "http://localhost:8080/callback",
		Endpoint:    oauth2.Endpoint{AuthURL: serverURL + AuthorizationEndpoint},
	}
	callbackURL := testAuthFlowWithURL(t, serverURL, config.AuthCodeURL("test-state"))
	return postToken(t, serverURL, reg, url.Values{
		"grant_type":   {"authorization_code"},
		"code":         {callbackURL.Query().Get("code")},
		"redirect_uri": {"http://localhost:8080/callback"},
	})
}

func refreshTokens(t *testing.T, serverURL string, reg registrationResponse, refreshToken string) (*http.Response, map[string]any) {
	t.Helper()
	return postToken(t, serverURL, reg, url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refreshToken},
	})
}

func postToken(t *testing.T, serverURL string, reg registrationResponse, form url.Values) (*http.Response, map[string]any) {
	t.Helper()
	form.Set("client_id", reg.ClientID)
	form.Set("client_secret", reg.ClientSecret)
	resp, err := http.PostForm(serverURL+TokenEndpoint, form)
	require.NoError(t, err)
	defer resp.Body.Close()
	var body map[string]any
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
	return resp, body
}

func jwtClaims(t *testing.T, token string) map[string]any {
	t.Helper()
	parts := strings.Split(token, ".")
	require.Len(t, parts, 3)
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)
	var claims map[string]any
	require.NoError(t, json.Unmarshal(payload, &claims))
	return claims
}

func requireRevoked(t *testing.T, resp *http.Response, body map[string]any) {
	t.Helper()
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, "body: %v", body)
	require.Equal(t, "invalid_grant", body["error"])
}

// allowlistProvider is an OIDC-like provider whose allowlist a test can change.
type allowlistProvider struct {
	allowed map[string]bool
}

func (p *allowlistProvider) Name() string        { return "Test OIDC" }
func (p *allowlistProvider) Type() string        { return "oidc" }
func (p *allowlistProvider) RedirectURL() string { return "/.auth/oidc/callback" }
func (p *allowlistProvider) AuthURL() string     { return "/.auth/oidc" }
func (p *allowlistProvider) AuthCodeURL(string) (string, error) {
	return "https://idp.example.com", nil
}
func (p *allowlistProvider) Exchange(*gin.Context, string) (*oauth2.Token, error) { return nil, nil }
func (p *allowlistProvider) Authorization(context.Context, *oauth2.Token) (bool, string, map[string]any, error) {
	return true, "", nil, nil
}
func (p *allowlistProvider) Reauthorize(userID string, _ map[string]any) bool {
	return p.allowed[userID]
}

func newAuthRouter(t *testing.T, passwordHashes []string, providers ...auth.Provider) *auth.AuthRouter {
	t.Helper()
	r, err := auth.NewAuthRouter(passwordHashes, false, nil, providers...)
	require.NoError(t, err)
	return r
}

func TestTokenPolicy_DefaultLifespans(t *testing.T) {
	env := newPolicyEnv(t)
	server := env.server(t, newAuthRouter(t, nil), TokenPolicy{}, login{userID: "alice@example.com"})
	reg := registerTestClient(t, server.URL)

	resp, body := obtainTokens(t, server.URL, reg)
	require.Equal(t, http.StatusOK, resp.StatusCode, "body: %v", body)
	require.InDelta(t, (24 * time.Hour).Seconds(), body["expires_in"], 5)
}

func TestTokenPolicy_AccessTokenLifespan(t *testing.T) {
	env := newPolicyEnv(t)
	server := env.server(t, newAuthRouter(t, nil), TokenPolicy{AccessTokenLifespan: 10 * time.Minute}, login{userID: "alice@example.com"})
	reg := registerTestClient(t, server.URL)

	resp, body := obtainTokens(t, server.URL, reg)
	require.Equal(t, http.StatusOK, resp.StatusCode, "body: %v", body)
	require.InDelta(t, (10 * time.Minute).Seconds(), body["expires_in"], 5)

	claims := jwtClaims(t, body["access_token"].(string))
	require.InDelta(t, float64(time.Now().Add(10*time.Minute).Unix()), claims["exp"], 5)

	// A refresh issues access tokens with the same lifespan.
	resp, body = refreshTokens(t, server.URL, reg, body["refresh_token"].(string))
	require.Equal(t, http.StatusOK, resp.StatusCode, "body: %v", body)
	require.InDelta(t, (10 * time.Minute).Seconds(), body["expires_in"], 5)
}

func TestTokenPolicy_RefreshTokenLifespan(t *testing.T) {
	env := newPolicyEnv(t)
	server := env.server(t, newAuthRouter(t, nil), TokenPolicy{RefreshTokenLifespan: time.Second}, login{userID: "alice@example.com"})
	reg := registerTestClient(t, server.URL)

	resp, body := obtainTokens(t, server.URL, reg)
	require.Equal(t, http.StatusOK, resp.StatusCode, "body: %v", body)

	time.Sleep(2 * time.Second)
	resp, body = refreshTokens(t, server.URL, reg, body["refresh_token"].(string))
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, "body: %v", body)
	require.Equal(t, "invalid_grant", body["error"])
}

func TestTokenPolicy_ValidFrom(t *testing.T) {
	env := newPolicyEnv(t)
	authRouter := newAuthRouter(t, nil)
	who := login{userID: "alice@example.com"}

	before := env.server(t, authRouter, TokenPolicy{}, who)
	reg := registerTestClient(t, before.URL)
	grantTime := time.Now()
	resp, tokens := obtainTokens(t, before.URL, reg)
	require.Equal(t, http.StatusOK, resp.StatusCode, "body: %v", tokens)
	refreshToken := tokens["refresh_token"].(string)

	t.Run("refresh token from a login before the cut-off is refused", func(t *testing.T) {
		after := env.server(t, authRouter, TokenPolicy{ValidFrom: grantTime.Add(2 * time.Second)}, who)
		resp, body := refreshTokens(t, after.URL, reg, refreshToken)
		requireRevoked(t, resp, body)
	})

	t.Run("refresh token from a login after the cut-off is accepted", func(t *testing.T) {
		after := env.server(t, authRouter, TokenPolicy{ValidFrom: grantTime.Add(-time.Hour)}, who)
		resp, body := refreshTokens(t, after.URL, reg, refreshToken)
		require.Equal(t, http.StatusOK, resp.StatusCode, "body: %v", body)
		// The grant time travels with the refresh, so the cut-off keeps
		// applying to tokens derived from the same login.
		claims := jwtClaims(t, body["access_token"].(string))
		require.InDelta(t, float64(grantTime.Unix()), claims["iat"], 2)
	})

	t.Run("authorization code issued before the cut-off is refused", func(t *testing.T) {
		future := env.server(t, authRouter, TokenPolicy{ValidFrom: time.Now().Add(time.Hour)}, who)
		resp, body := obtainTokens(t, future.URL, reg)
		requireRevoked(t, resp, body)
	})
}

func TestRefresh_RechecksAllowlist(t *testing.T) {
	env := newPolicyEnv(t)
	provider := &allowlistProvider{allowed: map[string]bool{"alice@example.com": true}}
	server := env.server(t, newAuthRouter(t, nil, provider), TokenPolicy{}, login{userID: "alice@example.com", provider: "oidc"})
	reg := registerTestClient(t, server.URL)

	resp, tokens := obtainTokens(t, server.URL, reg)
	require.Equal(t, http.StatusOK, resp.StatusCode, "body: %v", tokens)
	require.Equal(t, "oidc", jwtClaims(t, tokens["access_token"].(string))[ClaimAuthProvider])

	resp, tokens = refreshTokens(t, server.URL, reg, tokens["refresh_token"].(string))
	require.Equal(t, http.StatusOK, resp.StatusCode, "body: %v", tokens)

	// The user is taken off the allowlist: the next refresh fails.
	provider.allowed["alice@example.com"] = false
	resp, body := refreshTokens(t, server.URL, reg, tokens["refresh_token"].(string))
	requireRevoked(t, resp, body)

	// Refusing did not consume the refresh token.
	provider.allowed["alice@example.com"] = true
	resp, body = refreshTokens(t, server.URL, reg, tokens["refresh_token"].(string))
	require.Equal(t, http.StatusOK, resp.StatusCode, "body: %v", body)
}

func TestRefresh_PasswordGrantAfterPasswordDisabled(t *testing.T) {
	env := newPolicyEnv(t)
	who := login{userID: auth.PasswordUserID, provider: auth.PasswordProvider}

	withPassword := env.server(t, newAuthRouter(t, []string{"hash"}), TokenPolicy{}, who)
	reg := registerTestClient(t, withPassword.URL)
	resp, tokens := obtainTokens(t, withPassword.URL, reg)
	require.Equal(t, http.StatusOK, resp.StatusCode, "body: %v", tokens)

	// Restarted with OIDC configured, so the password is ignored.
	withOIDC := env.server(t, newAuthRouter(t, nil, &allowlistProvider{}), TokenPolicy{}, who)
	resp, body := refreshTokens(t, withOIDC.URL, reg, tokens["refresh_token"].(string))
	requireRevoked(t, resp, body)

	// Control: the same refresh token still works where the password is on.
	resp, body = refreshTokens(t, withPassword.URL, reg, tokens["refresh_token"].(string))
	require.Equal(t, http.StatusOK, resp.StatusCode, "body: %v", body)
}

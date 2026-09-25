package auth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-contrib/sessions"
	"github.com/gin-contrib/sessions/memstore"
	"github.com/gin-gonic/gin"
	"github.com/gobwas/glob"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/oauth2"
)

// stubProvider is a minimal Provider without Reauthorizer; stubReauthorizer
// adds it.
type stubProvider struct {
	typ string
}

func (p *stubProvider) Name() string                                         { return "Stub " + p.typ }
func (p *stubProvider) Type() string                                         { return p.typ }
func (p *stubProvider) RedirectURL() string                                  { return "/.auth/" + p.typ + "/callback" }
func (p *stubProvider) AuthURL() string                                      { return "/.auth/" + p.typ }
func (p *stubProvider) AuthCodeURL(string) (string, error)                   { return "https://idp.example.com", nil }
func (p *stubProvider) Exchange(*gin.Context, string) (*oauth2.Token, error) { return nil, nil }
func (p *stubProvider) Authorization(context.Context, *oauth2.Token) (bool, string, map[string]any, error) {
	return true, "", nil, nil
}

type stubReauthorizer struct {
	stubProvider
	allowed map[string]bool
}

func (p *stubReauthorizer) Reauthorize(userID string, _ map[string]any) bool {
	return p.allowed[userID]
}

func TestReauthorize(t *testing.T) {
	oidc := &stubReauthorizer{stubProvider: stubProvider{typ: "oidc"}, allowed: map[string]bool{"alice@example.com": true}}
	google := &stubProvider{typ: "google"}

	withPassword, err := NewAuthRouter([]string{"hash"}, false, nil, oidc, google)
	require.NoError(t, err)
	withoutPassword, err := NewAuthRouter(nil, false, nil, oidc, google)
	require.NoError(t, err)
	onlyOIDC, err := NewAuthRouter(nil, false, nil, oidc)
	require.NoError(t, err)

	cases := []struct {
		name     string
		router   *AuthRouter
		provider string
		userID   string
		want     bool
	}{
		{"password grant, password still enabled", withPassword, PasswordProvider, PasswordUserID, true},
		{"password grant, password now disabled", withoutPassword, PasswordProvider, PasswordUserID, false},
		{"oidc user still allowed", withoutPassword, "oidc", "alice@example.com", true},
		{"oidc user removed from allowlist", withoutPassword, "oidc", "bob@example.com", false},
		{"provider without Reauthorizer keeps its grants", withoutPassword, "google", "bob@example.com", true},
		{"provider no longer configured", onlyOIDC, "google", "bob@example.com", false},
		{"legacy password grant", withoutPassword, "", PasswordUserID, false},
		{"legacy grant, single provider", onlyOIDC, "", "bob@example.com", false},
		{"legacy grant, single provider, allowed", onlyOIDC, "", "alice@example.com", true},
		{"legacy grant, several providers", withoutPassword, "", "bob@example.com", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ok, reason := tc.router.Reauthorize(tc.provider, tc.userID, nil)
			require.Equal(t, tc.want, ok, reason)
			if !ok {
				require.NotEmpty(t, reason)
			}
		})
	}
}

func TestOIDCProviderReauthorize(t *testing.T) {
	mustGlobs := func(patterns ...string) []glob.Glob {
		var gs []glob.Glob
		for _, p := range patterns {
			gs = append(gs, glob.MustCompile(p))
		}
		return gs
	}

	cases := []struct {
		name     string
		provider *oidcProvider
		userID   string
		want     bool
	}{
		{"no restrictions", &oidcProvider{}, "anyone@example.org", true},
		{"exact user", &oidcProvider{allowedUsers: []string{"alice@klant.nl"}}, "alice@klant.nl", true},
		{"exact user removed", &oidcProvider{allowedUsers: []string{"alice@klant.nl"}}, "bob@klant.nl", false},
		{"glob match", &oidcProvider{allowedUsersGlob: mustGlobs("*@klant.nl")}, "bob@klant.nl", true},
		{"glob no longer matches", &oidcProvider{allowedUsersGlob: mustGlobs("*@klant.nl")}, "bob@ander.nl", false},
		{"attribute rules only cannot be re-checked", &oidcProvider{allowedAttributes: map[string][]string{"/groups": {"admins"}}}, "bob@ander.nl", true},
		{"user list plus attribute rules", &oidcProvider{allowedUsers: []string{"alice@klant.nl"}, allowedAttributes: map[string][]string{"/groups": {"admins"}}}, "bob@ander.nl", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, tc.provider.Reauthorize(tc.userID, nil))
		})
	}
}

func TestLoginRecordsProviderInSession(t *testing.T) {
	// newServer serves authRouter plus /provider, which reports the
	// provider stored in the session.
	newServer := func(t *testing.T, authRouter *AuthRouter) (*httptest.Server, func(client *http.Client) string) {
		var got string
		router := gin.New()
		router.Use(sessions.Sessions("session", memstore.NewStore([]byte("test-secret"))))
		authRouter.SetupRoutes(router)
		router.GET("/provider", func(c *gin.Context) {
			got, _ = sessions.Default(c).Get(SessionKeyProvider).(string)
		})
		server := httptest.NewServer(router)
		t.Cleanup(server.Close)
		return server, func(client *http.Client) string {
			resp, err := client.Get(server.URL + "/provider")
			require.NoError(t, err)
			resp.Body.Close()
			return got
		}
	}

	t.Run("password login", func(t *testing.T) {
		hash, err := bcrypt.GenerateFromPassword([]byte("pw"), bcrypt.MinCost)
		require.NoError(t, err)
		authRouter, err := NewAuthRouter([]string{string(hash)}, false, nil)
		require.NoError(t, err)

		server, readProvider := newServer(t, authRouter)
		client := setupClient()

		resp, err := client.PostForm(server.URL+LoginEndpoint, map[string][]string{"password": {"pw"}})
		require.NoError(t, err)
		resp.Body.Close()
		require.Equal(t, http.StatusFound, resp.StatusCode)

		require.Equal(t, PasswordProvider, readProvider(client))
	})

	t.Run("provider login", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		mockToken := &oauth2.Token{AccessToken: "test-token"}
		mockProvider := NewMockProvider(ctrl)
		mockProvider.EXPECT().Name().Return("test").AnyTimes()
		mockProvider.EXPECT().Type().Return("oidc").AnyTimes()
		mockProvider.EXPECT().AuthURL().Return("/.auth/test").AnyTimes()
		mockProvider.EXPECT().RedirectURL().Return("/.auth/test/callback").AnyTimes()
		mockProvider.EXPECT().AuthCodeURL(gomock.Any()).Return("https://example.com/oauth", nil)
		mockProvider.EXPECT().Exchange(gomock.Any(), gomock.Any()).Return(mockToken, nil)
		mockProvider.EXPECT().Authorization(gomock.Any(), mockToken).Return(true, "alice@example.com", nil, nil)

		authRouter, err := NewAuthRouter(nil, false, nil, mockProvider)
		require.NoError(t, err)

		server, readProvider := newServer(t, authRouter)
		client := setupClient()

		resp, err := client.Get(server.URL + "/.auth/test")
		require.NoError(t, err)
		resp.Body.Close()
		resp, err = client.Get(server.URL + "/.auth/test/callback")
		require.NoError(t, err)
		resp.Body.Close()
		require.Equal(t, http.StatusFound, resp.StatusCode)

		require.Equal(t, "oidc", readProvider(client))
	})
}

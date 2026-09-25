package proxy

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"
)

func TestProxyRouter_TokensValidFrom(t *testing.T) {
	privateKey, publicKey, err := generateRSAKeyPair()
	require.NoError(t, err)

	backend := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	cutoff := time.Date(2026, 9, 25, 12, 0, 0, 0, time.UTC)

	cases := []struct {
		name      string
		validFrom time.Time
		iat       any // nil leaves the claim out
		want      int
	}{
		{name: "check disabled", validFrom: time.Time{}, iat: cutoff.Add(-24 * time.Hour).Unix(), want: http.StatusOK},
		{name: "issued before cut-off", validFrom: cutoff, iat: cutoff.Add(-time.Second).Unix(), want: http.StatusUnauthorized},
		{name: "issued at cut-off", validFrom: cutoff, iat: cutoff.Unix(), want: http.StatusOK},
		{name: "issued after cut-off", validFrom: cutoff, iat: cutoff.Add(time.Hour).Unix(), want: http.StatusOK},
		{name: "same second as a fractional cut-off", validFrom: cutoff.Add(500 * time.Millisecond), iat: cutoff.Unix(), want: http.StatusOK},
		{name: "no iat while check enabled", validFrom: cutoff, iat: nil, want: http.StatusUnauthorized},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			proxyRouter, err := NewProxyRouter("https://example.com", backend, publicKey, http.Header{}, false, false, nil, "/userinfo")
			require.NoError(t, err)
			proxyRouter.SetTokensValidFrom(tc.validFrom)

			gin.SetMode(gin.TestMode)
			router := gin.New()
			proxyRouter.SetupRoutes(router)

			claims := jwt.MapClaims{
				"sub": "test-user",
				"exp": time.Now().Add(time.Hour).Unix(),
			}
			if tc.iat != nil {
				claims["iat"] = tc.iat
			}
			token, err := createJWT(privateKey, claims)
			require.NoError(t, err)

			req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
			req.Header.Set("Authorization", "Bearer "+token)
			w := httptest.NewRecorder()
			router.ServeHTTP(w, req)
			require.Equal(t, tc.want, w.Code)
		})
	}
}

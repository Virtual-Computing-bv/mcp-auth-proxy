package mcpproxy

import (
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"
)

func TestPasswordHashesFor(t *testing.T) {
	const existingHash = "$2a$10$abcdefghijklmnopqrstuuJ3rT6K2S9j1XoQ2aY2Kx8oUe7Wn0v5W"

	t.Run("no password configured", func(t *testing.T) {
		hashes, ignored, err := passwordHashesFor("", "", true, false)
		require.NoError(t, err)
		require.Empty(t, hashes)
		require.False(t, ignored, "nothing to ignore, so nothing to log")
	})

	t.Run("password only", func(t *testing.T) {
		hashes, ignored, err := passwordHashesFor("secret", "", false, false)
		require.NoError(t, err)
		require.False(t, ignored)
		require.Len(t, hashes, 1)
		require.NoError(t, bcrypt.CompareHashAndPassword([]byte(hashes[0]), []byte("secret")))
	})

	t.Run("password and hash without external provider", func(t *testing.T) {
		hashes, ignored, err := passwordHashesFor("secret", existingHash, false, false)
		require.NoError(t, err)
		require.False(t, ignored)
		require.Len(t, hashes, 2)
		require.Equal(t, existingHash, hashes[1])
	})

	t.Run("external provider switches the password off", func(t *testing.T) {
		hashes, ignored, err := passwordHashesFor("secret", existingHash, true, false)
		require.NoError(t, err)
		require.True(t, ignored)
		require.Empty(t, hashes)
	})

	t.Run("PASSWORD_MET_OIDC keeps the password next to the provider", func(t *testing.T) {
		hashes, ignored, err := passwordHashesFor("secret", "", true, true)
		require.NoError(t, err)
		require.False(t, ignored)
		require.Len(t, hashes, 1)
	})
}

func TestRun_RejectsInvalidPassthroughRoutes(t *testing.T) {
	err := Run(
		":0", ":0", false, "", "", false, "", "",
		t.TempDir(), "local", "",
		"http://localhost",
		"", "", nil, nil,
		"", "", "", "", nil, nil,
		"", "", "", nil, "", "", nil, nil, nil, nil, "",
		false, "", "", nil, nil, "", false,
		[]string{"http://example.com"}, false, nil, "/userinfo",
		Options{PassthroughRoutes: "/upload/=http://10.0.0.5:8082"},
	)
	require.Error(t, err)
	require.Contains(t, err.Error(), "invalid PASSTHROUGH_ROUTES")
	require.Contains(t, err.Error(), "loopback")
}

package mcpproxy

import (
	"errors"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestNewHTTPServer_Timeouts(t *testing.T) {
	srv := newHTTPServer(":8080", http.NotFoundHandler())
	require.Equal(t, ":8080", srv.Addr)
	require.Equal(t, 10*time.Second, srv.ReadHeaderTimeout)
	require.Equal(t, 2*time.Minute, srv.IdleTimeout)
	// Streaming responses and uploads must not be cut off.
	require.Zero(t, srv.ReadTimeout)
	require.Zero(t, srv.WriteTimeout)
}

// A client that never finishes its request headers (slowloris) is
// disconnected after ServerReadHeaderTimeout.
func TestNewHTTPServer_ClosesSlowHeaders(t *testing.T) {
	old := ServerReadHeaderTimeout
	ServerReadHeaderTimeout = 200 * time.Millisecond
	t.Cleanup(func() { ServerReadHeaderTimeout = old })

	srv := newHTTPServer("", http.NotFoundHandler())
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })

	conn, err := net.Dial("tcp", ln.Addr().String())
	require.NoError(t, err)
	defer conn.Close()
	_, err = conn.Write([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n")) // no final CRLF
	require.NoError(t, err)

	start := time.Now()
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
	_, err = io.ReadAll(conn)
	var netErr net.Error
	require.False(t, errors.As(err, &netErr) && netErr.Timeout(), "the server kept the connection open: %v", err)
	require.Less(t, time.Since(start), 3*time.Second)
}

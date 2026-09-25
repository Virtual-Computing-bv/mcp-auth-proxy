package backend

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/client"
	"github.com/mark3labs/mcp-go/client/transport"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

// The lifecycle tests start this test binary itself as the stdio backend;
// helperChildEnv names how that child behaves. It is a hand-written JSON-RPC
// loop instead of mcp-go's stdio server, because the tests need exact control
// over when the child exits relative to its last response.
const helperChildEnv = "MCP_AUTH_PROXY_HELPER_CHILD"

const (
	helperInstructions = "Call lookup before update."
	helperCallDuration = 500 * time.Millisecond
)

// TestHelperChild is not a test of its own: it only does something when the
// lifecycle tests start the binary as a child.
func TestHelperChild(t *testing.T) {
	mode := os.Getenv(helperChildEnv)
	if mode == "" {
		return
	}
	os.Exit(runHelperChild(mode))
}

// runHelperChild modes:
//   - graceful: exits by itself once stdin is closed and running calls are answered
//   - stubborn: keeps running after stdin is closed, exits cleanly on SIGTERM
//   - deaf: ignores a closed stdin and SIGTERM; only a kill stops it
//   - exit-after-init: exits with status 0 shortly after answering initialize
func runHelperChild(mode string) int {
	switch mode {
	case "stubborn":
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGTERM)
		go func() {
			<-sig
			os.Exit(0)
		}()
	case "deaf":
		signal.Ignore(syscall.SIGTERM, os.Interrupt)
	}

	var mu sync.Mutex
	send := func(msg map[string]any) {
		msg["jsonrpc"] = "2.0"
		b, _ := json.Marshal(msg)
		mu.Lock()
		defer mu.Unlock()
		_, _ = os.Stdout.Write(append(b, '\n'))
	}

	var calls sync.WaitGroup
	lists := 0
	in := bufio.NewScanner(os.Stdin)
	for in.Scan() {
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		if json.Unmarshal(in.Bytes(), &req) != nil || req.ID == nil {
			continue // notifications get no answer
		}
		switch req.Method {
		case "initialize":
			send(map[string]any{"id": req.ID, "result": map[string]any{
				"protocolVersion": mcp.LATEST_PROTOCOL_VERSION,
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]any{"name": "helper", "version": "1.0"},
				"instructions":    helperInstructions,
			}})
			if mode == "exit-after-init" {
				go func() {
					time.Sleep(200 * time.Millisecond)
					os.Exit(0)
				}()
			}
		case "tools/list":
			lists++
			send(map[string]any{"id": req.ID, "result": map[string]any{"tools": []any{
				map[string]any{
					"name":        "slow",
					"title":       "Slow tool",
					"inputSchema": map[string]any{"type": "object"},
					"_meta":       map[string]any{"list": lists},
				},
			}}})
		case "tools/call":
			calls.Add(1)
			go func(id json.RawMessage) {
				defer calls.Done()
				time.Sleep(helperCallDuration)
				send(map[string]any{"id": id, "result": map[string]any{
					"content": []any{map[string]any{"type": "text", "text": "done"}},
				}})
			}(req.ID)
		default:
			send(map[string]any{"id": req.ID, "error": map[string]any{"code": -32601, "message": "method not found"}})
		}
	}

	// stdin is closed: the proxy is stopping.
	if mode == "graceful" {
		calls.Wait()
		return 0
	}
	time.Sleep(time.Hour)
	return 1
}

type helperBackend struct {
	client *client.Client
	url    string // the proxy's front end, for raw requests
	cancel context.CancelFunc
	done   chan struct{} // closed when ProxyBackend.Wait has returned
	err    error         // what Wait returned; read only after done
}

// startHelperBackend runs the helper child behind a ProxyBackend and returns
// an MCP client that talks to the proxy's handler, as a real client would.
func startHelperBackend(t *testing.T, mode string) *helperBackend {
	t.Helper()
	t.Setenv(helperChildEnv, mode)
	exe, err := os.Executable()
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	pb := NewProxyBackend(zap.NewNop(), []string{exe, "-test.run=^TestHelperChild$"})
	handler, err := pb.Run(ctx)
	if err != nil {
		cancel()
		require.NoError(t, err)
	}

	h := &helperBackend{cancel: cancel, done: make(chan struct{})}
	go func() {
		h.err = pb.Wait()
		close(h.done)
	}()
	// Registered first, so it runs last: the child must not outlive the test.
	t.Cleanup(func() {
		cancel()
		select {
		case <-h.done:
		case <-time.After(ChildKillDelay + 5*time.Second):
			t.Error("helper child still running after the kill delay")
		}
	})

	front := httptest.NewServer(handler)
	t.Cleanup(front.Close)
	h.url = front.URL
	tr, err := transport.NewStreamableHTTP(front.URL + "/mcp")
	require.NoError(t, err)
	h.client = client.NewClient(tr)
	t.Cleanup(func() { h.client.Close() })
	require.NoError(t, h.client.Start(context.Background()))
	return h
}

// waitStopped waits for ProxyBackend.Wait and returns how long it took.
func (h *helperBackend) waitStopped(t *testing.T, since time.Time, limit time.Duration) time.Duration {
	t.Helper()
	select {
	case <-h.done:
		return time.Since(since)
	case <-time.After(limit):
		t.Fatalf("backend did not stop within %s", limit)
		return 0
	}
}

func setStopDelays(t *testing.T, terminate, kill time.Duration) {
	oldTerminate, oldKill := ChildTerminateDelay, ChildKillDelay
	ChildTerminateDelay, ChildKillDelay = terminate, kill
	t.Cleanup(func() { ChildTerminateDelay, ChildKillDelay = oldTerminate, oldKill })
}

// recordTerminate replaces terminateProcess. With forward set the real signal
// is still sent; otherwise the step is only recorded.
func recordTerminate(t *testing.T, forward bool) <-chan time.Time {
	calls := make(chan time.Time, 10)
	old := terminateProcess
	terminateProcess = func(p *os.Process) error {
		calls <- time.Now()
		if forward {
			return old(p)
		}
		return nil
	}
	t.Cleanup(func() { terminateProcess = old })
	return calls
}

func initializeRequest() mcp.InitializeRequest {
	return mcp.InitializeRequest{Params: mcp.InitializeParams{
		ProtocolVersion: mcp.LATEST_PROTOCOL_VERSION,
		ClientInfo:      mcp.Implementation{Name: "test", Version: "1.0"},
	}}
}

func TestSetupProxyForwardsInstructions(t *testing.T) {
	for _, tc := range []struct {
		name         string
		instructions string
	}{
		{"with instructions", "Call lookup before update."},
		{"without instructions", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()

			var opts []server.ServerOption
			if tc.instructions != "" {
				opts = append(opts, server.WithInstructions(tc.instructions))
			}
			backendServer := httptest.NewServer(server.NewStreamableHTTPServer(
				server.NewMCPServer("test", "1.0", opts...),
				server.WithEndpointPath("/mcp"),
				server.WithStateLess(true),
			))
			defer backendServer.Close()
			tr, err := transport.NewStreamableHTTP(backendServer.URL + "/mcp")
			require.NoError(t, err)

			c, handler, err := setupProxy(ctx, zap.NewNop(), tr)
			require.NoError(t, err)
			defer c.Close()

			// Ask the proxy's own server, not the backend: that is what a
			// client sees.
			front := httptest.NewServer(handler)
			defer front.Close()
			ftr, err := transport.NewStreamableHTTP(front.URL + "/mcp")
			require.NoError(t, err)
			fc := client.NewClient(ftr)
			defer fc.Close()
			require.NoError(t, fc.Start(ctx))
			init, err := fc.Initialize(ctx, initializeRequest())
			require.NoError(t, err)
			require.Equal(t, tc.instructions, init.Instructions)
			require.Equal(t, "test", init.ServerInfo.Name)
		})
	}
}

// A stop closes the child's stdin first: a call that is still running gets
// its answer, and a child that then exits by itself never sees a signal.
func TestProxyBackendStopClosesStdinFirst(t *testing.T) {
	setStopDelays(t, 3*time.Second, 6*time.Second)
	terminated := recordTerminate(t, true)
	h := startHelperBackend(t, "graceful")

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	init, err := h.client.Initialize(ctx, initializeRequest())
	require.NoError(t, err)
	require.Equal(t, helperInstructions, init.Instructions, "instructions of a stdio backend reach the client")

	type callResult struct {
		res *mcp.CallToolResult
		err error
	}
	result := make(chan callResult, 1)
	go func() {
		req := mcp.CallToolRequest{}
		req.Params.Name = "slow"
		res, err := h.client.CallTool(ctx, req)
		result <- callResult{res, err}
	}()
	time.Sleep(helperCallDuration / 3) // the call is now running in the child

	start := time.Now()
	h.cancel()

	r := <-result
	require.NoError(t, r.err, "the running call is answered during the stop")
	require.Len(t, r.res.Content, 1)
	text, ok := mcp.AsTextContent(r.res.Content[0])
	require.True(t, ok)
	require.Equal(t, "done", text.Text)

	elapsed := h.waitStopped(t, start, 5*time.Second)
	require.Less(t, elapsed, ChildTerminateDelay, "the child exits on its closed stdin")
	require.ErrorIs(t, h.err, context.Canceled)
	var exitErr *exec.ExitError
	require.False(t, errors.As(h.err, &exitErr), "the child exited by itself, not by a kill: %v", h.err)
	require.Empty(t, terminated, "no SIGTERM for a child that exits by itself")
}

// A child that ignores its closed stdin gets SIGTERM after
// ChildTerminateDelay and a kill at ChildKillDelay.
func TestProxyBackendStopTerminatesThenKills(t *testing.T) {
	setStopDelays(t, 300*time.Millisecond, 1500*time.Millisecond)
	terminated := recordTerminate(t, false) // record only: the child must reach the kill
	h := startHelperBackend(t, "deaf")

	start := time.Now()
	h.cancel()
	elapsed := h.waitStopped(t, start, 10*time.Second)

	select {
	case at := <-terminated:
		require.GreaterOrEqual(t, at.Sub(start), ChildTerminateDelay)
		require.Less(t, at.Sub(start), ChildKillDelay)
	default:
		t.Fatal("SIGTERM step was skipped")
	}
	require.Empty(t, terminated, "SIGTERM is sent once")
	require.GreaterOrEqual(t, elapsed, ChildKillDelay)
	var exitErr *exec.ExitError
	require.True(t, errors.As(h.err, &exitErr), "the child was killed: %v", h.err)
}

// The real signal: a child that keeps running after its stdin is closed stops
// cleanly on SIGTERM, long before the kill.
func TestProxyBackendStopSendsSIGTERM(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no SIGTERM")
	}
	setStopDelays(t, 300*time.Millisecond, 10*time.Second)
	h := startHelperBackend(t, "stubborn")

	start := time.Now()
	h.cancel()
	elapsed := h.waitStopped(t, start, 8*time.Second)

	require.GreaterOrEqual(t, elapsed, ChildTerminateDelay)
	require.Less(t, elapsed, ChildKillDelay/2)
	require.ErrorIs(t, h.err, context.Canceled)
	var exitErr *exec.ExitError
	require.False(t, errors.As(h.err, &exitErr), "the child exited on SIGTERM, not by a kill: %v", h.err)
}

// A child that exits with status 0 on its own must still end Wait; before,
// Wait blocked forever and the proxy kept serving a dead backend.
func TestProxyBackendWaitReturnsWhenChildExitsCleanly(t *testing.T) {
	h := startHelperBackend(t, "exit-after-init")
	h.waitStopped(t, time.Now(), 5*time.Second)
	require.Error(t, h.err)
	require.Contains(t, h.err.Error(), "exited")
}

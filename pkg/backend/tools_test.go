package backend

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/client/transport"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

// rawBackend is an MCP server written as plain JSON-RPC, so the test decides
// every byte of its answers, including fields mcp-go does not model.
type rawBackend struct {
	mu        sync.Mutex
	lists     int
	lastList  json.RawMessage // the result of the last tools/list
	lastCall  json.RawMessage // the result of the last successful tools/call
	backendID map[string]bool // ids the backend received
}

func (b *rawBackend) toolList(n int) json.RawMessage {
	tools := []any{map[string]any{
		"name":        "lookup",
		"title":       "Opzoeken",
		"description": "Looks <things> up & more",
		"inputSchema": map[string]any{
			"$schema":              "http://json-schema.org/draft-07/schema#",
			"type":                 "object",
			"description":          "Search arguments",
			"properties":           map[string]any{"q": map[string]any{"type": "string"}},
			"anyOf":                []any{map[string]any{"required": []any{"q"}}},
			"additionalProperties": false,
		},
		"outputSchema": map[string]any{"type": "object", "properties": map[string]any{"q": map[string]any{"type": "string"}}},
		"annotations":  map[string]any{"title": "Opzoeken", "readOnlyHint": true},
		"_meta":        map[string]any{"list": n},
	}}
	if n > 1 {
		// The backend describes its tools differently later on.
		tools = append(tools, map[string]any{"name": "added", "inputSchema": map[string]any{"type": "object"}})
	}
	return marshalRaw(map[string]any{"tools": tools, "nextCursor": "page-2"})
}

// marshalRaw encodes without HTML escaping, so the test can see whether the
// proxy adds any.
func marshalRaw(v any) json.RawMessage {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
	return bytes.TrimSpace(buf.Bytes())
}

func (b *rawBackend) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
		Params struct {
			Name      string `json:"name"`
			Arguments struct {
				Q string `json:"q"`
			} `json:"arguments"`
		} `json:"params"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if req.ID == nil {
		w.WriteHeader(http.StatusAccepted) // notification
		return
	}
	b.mu.Lock()
	if b.backendID == nil {
		b.backendID = map[string]bool{}
	}
	b.backendID[string(req.ID)] = true
	b.mu.Unlock()

	answer := map[string]any{"jsonrpc": "2.0", "id": req.ID}
	switch req.Method {
	case "initialize":
		answer["result"] = map[string]any{
			"protocolVersion": mcp.LATEST_PROTOCOL_VERSION,
			"capabilities":    map[string]any{"tools": map[string]any{"listChanged": true}},
			"serverInfo":      map[string]any{"name": "raw", "version": "1.0"},
		}
	case "tools/list":
		b.mu.Lock()
		b.lists++
		b.lastList = b.toolList(b.lists)
		answer["result"] = b.lastList
		b.mu.Unlock()
	case "tools/call":
		if req.Params.Name != "lookup" {
			answer["error"] = map[string]any{"code": -32602, "message": "Unknown tool: " + req.Params.Name, "data": map[string]any{"use": "lookup"}}
			break
		}
		time.Sleep(10 * time.Millisecond) // let concurrent calls overlap
		result, _ := json.Marshal(map[string]any{
			"content":           []any{map[string]any{"type": "text", "text": "echo:" + req.Params.Arguments.Q}},
			"structuredContent": map[string]any{"q": req.Params.Arguments.Q},
			"_meta":             map[string]any{"trace": "t-1"},
		})
		b.mu.Lock()
		b.lastCall = result
		b.mu.Unlock()
		answer["result"] = json.RawMessage(result)
	default:
		answer["error"] = map[string]any{"code": -32601, "message": "method not found"}
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(marshalRaw(answer))
}

type rpcReply struct {
	ID     json.RawMessage `json:"id"`
	Result json.RawMessage `json:"result"`
	Error  *struct {
		Code    int             `json:"code"`
		Message string          `json:"message"`
		Data    json.RawMessage `json:"data"`
	} `json:"error"`
}

// rpc posts one JSON-RPC message to the proxy's /mcp as a client would and
// returns the raw reply.
func rpc(t *testing.T, url, body string) rpcReply {
	t.Helper()
	reply, err := tryRPC(url, body)
	require.NoError(t, err)
	return reply
}

// tryRPC is rpc without the test's require, for use in other goroutines.
func tryRPC(url, body string) (rpcReply, error) {
	var reply rpcReply
	req, err := http.NewRequest(http.MethodPost, url+"/mcp", strings.NewReader(body))
	if err != nil {
		return reply, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return reply, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return reply, err
	}
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "application/json" {
		return reply, fmt.Errorf("status %d, content type %q: %s", resp.StatusCode, resp.Header.Get("Content-Type"), raw)
	}
	if err := json.Unmarshal(raw, &reply); err != nil {
		return reply, fmt.Errorf("%w: %s", err, raw)
	}
	return reply, nil
}

func startRawProxy(t *testing.T) (*rawBackend, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	backend := &rawBackend{}
	backendServer := httptest.NewServer(backend)
	t.Cleanup(backendServer.Close)
	tr, err := transport.NewStreamableHTTP(backendServer.URL + "/mcp")
	require.NoError(t, err)
	c, handler, err := setupProxy(ctx, zap.NewNop(), tr)
	require.NoError(t, err)
	t.Cleanup(func() { c.Close() })
	front := httptest.NewServer(handler)
	t.Cleanup(front.Close)
	return backend, front.URL
}

func TestToolPassthrough_AdvertisesNoListChanged(t *testing.T) {
	_, url := startRawProxy(t)
	reply := rpc(t, url, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"`+mcp.LATEST_PROTOCOL_VERSION+`","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`)
	var init struct {
		Capabilities map[string]json.RawMessage `json:"capabilities"`
	}
	require.NoError(t, json.Unmarshal(reply.Result, &init))
	require.Contains(t, init.Capabilities, "tools")
	// The backend says listChanged, but the proxy cannot pass the
	// notification on, so it must not promise it.
	require.JSONEq(t, `{}`, string(init.Capabilities["tools"]))
}

func TestToolPassthrough_ListIsRawAndLive(t *testing.T) {
	backend, url := startRawProxy(t)

	reply := rpc(t, url, `{"jsonrpc":"2.0","id":"list-1","method":"tools/list"}`)
	require.Nil(t, reply.Error)
	require.JSONEq(t, `"list-1"`, string(reply.ID))
	// Exactly what the backend sent: title, _meta, outputSchema and every
	// schema keyword, no "required": [] added, the cursor kept.
	require.JSONEq(t, string(backend.toolList(1)), string(reply.Result))
	require.Contains(t, string(reply.Result), `"title":"Opzoeken"`)
	require.Contains(t, string(reply.Result), `Looks <things> up & more`, "no HTML escaping")
	require.NotContains(t, string(reply.Result), `"required":[]`)

	// Not frozen: the next list is asked of the backend again.
	reply = rpc(t, url, `{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`)
	require.JSONEq(t, `2`, string(reply.ID))
	require.JSONEq(t, string(backend.toolList(2)), string(reply.Result))
	require.Contains(t, string(reply.Result), `"name":"added"`)
}

func TestToolPassthrough_CallIsRaw(t *testing.T) {
	backend, url := startRawProxy(t)

	reply := rpc(t, url, `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"lookup","arguments":{"q":"x"}}}`)
	require.Nil(t, reply.Error)
	require.JSONEq(t, `7`, string(reply.ID))
	backend.mu.Lock()
	lastCall := string(backend.lastCall)
	backend.mu.Unlock()
	require.JSONEq(t, lastCall, string(reply.Result))
	require.Contains(t, string(reply.Result), `"structuredContent"`)
	require.Contains(t, string(reply.Result), `"_meta":{"trace":"t-1"}`)

	// A tool the proxy never listed still reaches the backend, and the
	// backend's own error comes back with its code and data.
	reply = rpc(t, url, `{"jsonrpc":"2.0","id":"x","method":"tools/call","params":{"name":"use_administratie"}}`)
	require.NotNil(t, reply.Error)
	require.Equal(t, -32602, reply.Error.Code)
	require.Equal(t, "Unknown tool: use_administratie", reply.Error.Message)
	require.JSONEq(t, `{"use":"lookup"}`, string(reply.Error.Data))
}

// Clients choose their ids independently; the proxy must not mix up two
// requests that happen to use the same id.
func TestToolPassthrough_ConcurrentCallsWithTheSameID(t *testing.T) {
	backend, url := startRawProxy(t)

	const n = 20
	replies := make([]rpcReply, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			replies[i], errs[i] = tryRPC(url, fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"lookup","arguments":{"q":"%d"}}}`, i))
		}()
	}
	wg.Wait()
	for i, reply := range replies {
		require.NoError(t, errs[i])
		require.Nil(t, reply.Error)
		require.JSONEq(t, `1`, string(reply.ID))
		var result struct {
			StructuredContent struct{ Q string } `json:"structuredContent"`
		}
		require.NoError(t, json.Unmarshal(reply.Result, &result))
		require.Equal(t, fmt.Sprint(i), result.StructuredContent.Q)
	}
	backend.mu.Lock()
	defer backend.mu.Unlock()
	require.GreaterOrEqual(t, len(backend.backendID), 21, "every forwarded request gets its own id")
}

func TestToolPassthrough_OtherMessagesGoToTheServer(t *testing.T) {
	_, url := startRawProxy(t)
	reply := rpc(t, url, `{"jsonrpc":"2.0","id":3,"method":"ping"}`)
	require.Nil(t, reply.Error)
	require.JSONEq(t, `{}`, string(reply.Result))

	// A notification is accepted without an answer.
	req, err := http.NewRequest(http.MethodPost, url+"/mcp", bytes.NewReader([]byte(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	resp.Body.Close()
	require.Equal(t, http.StatusAccepted, resp.StatusCode)

	// Invalid JSON still gets mcp-go's parse error.
	req, err = http.NewRequest(http.MethodPost, url+"/mcp", strings.NewReader(`{not json`))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	resp, err = http.DefaultClient.Do(req)
	require.NoError(t, err)
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	require.Contains(t, string(body), fmt.Sprint(mcp.PARSE_ERROR))
}

// The same over a real stdio child: the list comes from the child on every
// request, with the fields mcp-go's Tool type does not know.
func TestToolPassthrough_StdioBackend(t *testing.T) {
	h := startHelperBackend(t, "graceful")
	for n := 1; n <= 2; n++ {
		reply := rpc(t, h.url, fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/list"}`, n))
		require.Nil(t, reply.Error)
		require.JSONEq(t, fmt.Sprintf(`{"tools":[{"name":"slow","title":"Slow tool","inputSchema":{"type":"object"},"_meta":{"list":%d}}]}`, n), string(reply.Result))
	}
}

func TestIsRequestID(t *testing.T) {
	for raw, want := range map[string]bool{
		`1`: true, `-3`: true, `1.5`: true, `"abc"`: true, `""`: true,
		``: false, `null`: false, `{}`: false, `[1]`: false, `true`: false, `"unterminated`: false,
	} {
		require.Equal(t, want, isRequestID(json.RawMessage(raw)), raw)
	}
}

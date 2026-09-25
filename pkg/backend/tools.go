package backend

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"sync/atomic"

	"github.com/mark3labs/mcp-go/client/transport"
	"github.com/mark3labs/mcp-go/mcp"
	"go.uber.org/zap"
)

// toolPassthrough forwards tools/list and tools/call to the stdio backend
// per request, as raw JSON, and hands everything else to the MCP server in
// front of it (initialize, ping, prompts, resources).
//
// Upstream listed the tools once at startup and registered them in mcp-go's
// own server, which answered tools/list from that copy. Three things went
// wrong with that:
//   - mcp.Tool is re-serialized, and it knows only some fields: the tool's
//     top-level title was lost, every schema got "required": [], and schema
//     keywords outside $defs/type/properties/required/additionalProperties
//     (such as a top-level anyOf or description) were dropped;
//   - the list was frozen at startup, while a backend may describe its tools
//     differently later (snelstart-mcp makes `administratie` required as soon
//     as a second administration is linked);
//   - registering tools made mcp-go advertise tools.listChanged, although the
//     proxy runs stateless and cannot forward notifications/tools/list_changed.
//
// Forwarding per request solves all three; tools/call goes along so that a
// tool the backend lists later can be called, the backend's own error for an
// unknown tool reaches the client, and results keep fields such as
// structuredContent and _meta byte for byte.
type toolPassthrough struct {
	next      http.Handler
	transport transport.Interface
	logger    *zap.Logger
	seq       atomic.Uint64
}

func newToolPassthrough(next http.Handler, tr transport.Interface, logger *zap.Logger) *toolPassthrough {
	return &toolPassthrough{next: next, transport: tr, logger: logger}
}

// rawRequest is what the passthrough needs from a JSON-RPC request.
type rawRequest struct {
	ID     json.RawMessage `json:"id"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params"`
}

type rawResponse struct {
	JSONRPC string                   `json:"jsonrpc"`
	ID      json.RawMessage          `json:"id"`
	Result  json.RawMessage          `json:"result,omitempty"`
	Error   *mcp.JSONRPCErrorDetails `json:"error,omitempty"`
}

func (p *toolPassthrough) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		p.next.ServeHTTP(w, r)
		return
	}
	// Anything that is not a single JSON request goes to the MCP server,
	// which answers it as before (including its errors).
	if mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mediaType != "application/json" {
		p.next.ServeHTTP(w, r)
		return
	}
	body, err := io.ReadAll(r.Body)
	r.Body.Close()
	if err != nil {
		writeRawResponse(w, http.StatusBadRequest, rawResponse{
			ID:    json.RawMessage("null"),
			Error: &mcp.JSONRPCErrorDetails{Code: mcp.PARSE_ERROR, Message: fmt.Sprintf("read request body error: %v", err)},
		})
		return
	}
	var req rawRequest
	if json.Unmarshal(body, &req) != nil || !isRequestID(req.ID) ||
		(req.Method != string(mcp.MethodToolsList) && req.Method != string(mcp.MethodToolsCall)) {
		r.Body = io.NopCloser(bytes.NewReader(body))
		r.ContentLength = int64(len(body))
		p.next.ServeHTTP(w, r)
		return
	}
	p.forward(w, r, req)
}

func (p *toolPassthrough) forward(w http.ResponseWriter, r *http.Request, req rawRequest) {
	// The backend gets an id of its own: two clients may both send id 1,
	// and mcp-go's client uses numeric ids on the same connection.
	out := transport.JSONRPCRequest{
		JSONRPC: mcp.JSONRPC_VERSION,
		ID:      mcp.NewRequestId(fmt.Sprintf("proxy-%d", p.seq.Add(1))),
		Method:  req.Method,
	}
	if params := bytes.TrimSpace(req.Params); len(params) > 0 && !bytes.Equal(params, []byte("null")) {
		out.Params = json.RawMessage(params)
	}
	res := rawResponse{ID: req.ID}
	resp, err := p.transport.SendRequest(r.Context(), out)
	switch {
	case err != nil:
		p.logger.Warn("MCP backend request failed", zap.String("method", req.Method), zap.Error(err))
		res.Error = &mcp.JSONRPCErrorDetails{Code: mcp.INTERNAL_ERROR, Message: fmt.Sprintf("MCP backend request failed: %v", err)}
	case resp.Error != nil:
		res.Error = resp.Error
	case len(resp.Result) == 0:
		res.Result = json.RawMessage("{}")
	default:
		res.Result = resp.Result
	}
	writeRawResponse(w, http.StatusOK, res)
}

func writeRawResponse(w http.ResponseWriter, status int, res rawResponse) {
	res.JSONRPC = mcp.JSONRPC_VERSION
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	// Keep the backend's JSON as it is; the default escapes <, > and &.
	enc.SetEscapeHTML(false)
	if err := enc.Encode(res); err != nil {
		http.Error(w, "failed to encode response", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

// isRequestID reports whether raw is a JSON-RPC request id (a string or a
// number). A message without one is a notification or a response.
func isRequestID(raw json.RawMessage) bool {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return false
	}
	switch c := raw[0]; {
	case c == '"':
		var s string
		return json.Unmarshal(raw, &s) == nil
	case c == '-' || (c >= '0' && c <= '9'):
		var n json.Number
		return json.Unmarshal(raw, &n) == nil
	}
	return false
}

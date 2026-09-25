package backend

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"github.com/mark3labs/mcp-go/client"
	"github.com/mark3labs/mcp-go/client/transport"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	"go.uber.org/zap"
)

var MCPClientInitTimeout = 1 * time.Minute

// Stopping the stdio backend follows the shutdown order of the MCP stdio
// transport: close the child's stdin, then SIGTERM, then SIGKILL. Upstream
// killed the child at once, which cut off tool calls that were still
// running, such as a write to an external API whose outcome was then unknown.
var (
	// ChildTerminateDelay is how long the child may keep running after its
	// stdin is closed before it gets SIGTERM. A server with nothing else
	// running finishes its in-flight requests and exits by itself; one that
	// keeps something open (an HTTP listener, a timer) needs the signal.
	ChildTerminateDelay = 5 * time.Second

	// ChildKillDelay is how long after the stop began a child that is still
	// running gets killed (exec.Cmd.WaitDelay). docker stop kills the whole
	// container after 10 seconds by default; give the container a longer
	// stop timeout to let this order run to the end.
	ChildKillDelay = 10 * time.Second
)

// terminateProcess sends SIGTERM. It is a variable so tests can observe the
// step. Windows has no SIGTERM: Signal fails there and the child is killed
// after ChildKillDelay instead.
var terminateProcess = func(p *os.Process) error {
	return p.Signal(syscall.SIGTERM)
}

type ProxyBackend struct {
	logger *zap.Logger
	cmd    []string
	errCh  chan error
	client *client.Client
}

func NewProxyBackend(logger *zap.Logger, cmd []string) Backend {
	return &ProxyBackend{
		logger: logger,
		cmd:    cmd,
		errCh:  nil,
	}
}

func (p *ProxyBackend) Run(ctx context.Context) (http.Handler, error) {
	if p.errCh != nil {
		return nil, fmt.Errorf("proxy backend is already running")
	}
	execCmd := exec.CommandContext(ctx, p.cmd[0], p.cmd[1:]...)
	// A plain pipe instead of StdoutPipe: Wait closes a StdoutPipe as soon as
	// the child has exited, which can drop the last responses a child writes
	// just before it exits, and a graceful stop produces exactly that. This
	// read end delivers everything the child wrote before it reports EOF.
	stdout, stdoutW, err := os.Pipe()
	if err != nil {
		return nil, fmt.Errorf("failed to create stdout pipe: %w", err)
	}
	execCmd.Stdout = stdoutW
	stdin, err := execCmd.StdinPipe()
	if err != nil {
		stdout.Close()
		stdoutW.Close()
		return nil, fmt.Errorf("failed to get stdin pipe: %w", err)
	}
	execCmd.Stderr = os.Stderr
	exited := make(chan struct{})
	execCmd.Cancel = func() error {
		p.logger.Info("stopping MCP backend: closing its stdin")
		_ = stdin.Close()
		go func() {
			timer := time.NewTimer(ChildTerminateDelay)
			defer timer.Stop()
			select {
			case <-exited:
			case <-timer.C:
				p.logger.Info("MCP backend still running after its stdin was closed; sending SIGTERM")
				if err := terminateProcess(execCmd.Process); err != nil && !errors.Is(err, os.ErrProcessDone) {
					p.logger.Warn("could not send SIGTERM to MCP backend; it is killed after the kill delay", zap.Error(err))
				}
			}
		}()
		return nil
	}
	execCmd.WaitDelay = ChildKillDelay
	err = execCmd.Start()
	// The child holds its own copy of the write end. Ours has to go, or the
	// read end never reports EOF after the child has exited.
	stdoutW.Close()
	if err != nil {
		stdout.Close()
		return nil, fmt.Errorf("failed to start exec command: %w", err)
	}
	// Buffered: the process watcher and the MCP setup can both report an
	// error while Run takes only the first; neither may block forever.
	p.errCh = make(chan error, 2)
	done := make(chan struct{})
	go func() {
		err := execCmd.Wait()
		close(exited)
		if err == nil {
			// A clean exit still ends the backend. Without an error here
			// Wait blocks forever and the proxy keeps serving a dead backend.
			p.errCh <- fmt.Errorf("exec command exited: %s", strings.Join(p.cmd, " "))
			return
		}
		p.errCh <- fmt.Errorf("exec command failed: %s: %w", strings.Join(p.cmd, " "), err)
	}()
	var handler http.Handler
	go func() {
		tr := transport.NewIO(stdout, stdin, os.Stderr)
		transport.WithCommandLogger(&zapLogger{p.logger})(tr)
		_client, _handler, err := setupProxy(ctx, p.logger, tr)
		if err != nil {
			p.errCh <- err
			return
		}
		p.client = _client
		handler = _handler
		done <- struct{}{}
	}()
	select {
	case err := <-p.errCh:
		return nil, err
	case <-done:
		return handler, nil
	}
}

func (p *ProxyBackend) Wait() error {
	if p.errCh == nil {
		return nil
	}
	return <-p.errCh
}

func (p *ProxyBackend) Close() error {
	if p.client != nil {
		return p.client.Close()
	}
	return nil
}

func setupProxy(ctx context.Context, logger *zap.Logger, tr transport.BidirectionalInterface) (*client.Client, http.Handler, error) {
	c := client.NewClient(tr)
	if err := c.Start(ctx); err != nil {
		return nil, nil, fmt.Errorf("failed to start MCP client: %w", err)
	}
	initCtx, cancel := context.WithTimeout(ctx, MCPClientInitTimeout)
	defer cancel()

	initRequest := mcp.InitializeRequest{
		Params: mcp.InitializeParams{
			ProtocolVersion: mcp.LATEST_PROTOCOL_VERSION,
			ClientInfo: mcp.Implementation{
				Name:    "mcp-auth-proxy",
				Version: "dev",
			},
		},
	}
	init, err := c.Initialize(initCtx, initRequest)
	if err != nil {
		c.Close()
		return nil, nil, fmt.Errorf("failed to initialize MCP client: %w", err)
	}
	// Pass the backend's instructions on. The client only sees this server's
	// initialize response, and instructions are the one place where a server
	// explains how its tools belong together.
	opts := []server.ServerOption{server.WithInstructions(init.Instructions)}
	if init.Capabilities.Tools != nil {
		// Tools are not registered here but forwarded per request; see
		// toolPassthrough. listChanged stays false: the proxy runs stateless
		// and never forwards notifications/tools/list_changed, so a client
		// sees a changed list when it lists again.
		opts = append(opts, server.WithToolCapabilities(false))
	}
	s := server.NewMCPServer(init.ServerInfo.Name, init.ServerInfo.Version, opts...)
	if init.Capabilities.Prompts != nil {
		prompts, err := c.ListPrompts(ctx, mcp.ListPromptsRequest{})
		if err != nil {
			c.Close()
			return nil, nil, fmt.Errorf("failed to list prompts: %w", err)
		}
		for _, prompt := range prompts.Prompts {
			s.AddPrompt(prompt, c.GetPrompt)
		}
	}
	if init.Capabilities.Resources != nil {
		resources, err := c.ListResources(ctx, mcp.ListResourcesRequest{})
		if err != nil {
			c.Close()
			return nil, nil, fmt.Errorf("failed to list resources: %w", err)
		}
		for _, resource := range resources.Resources {
			s.AddResource(resource, func(ctx context.Context, request mcp.ReadResourceRequest) ([]mcp.ResourceContents, error) {
				res, err := c.ReadResource(ctx, request)
				if err != nil {
					return nil, err
				}
				return res.Contents, nil
			})
		}
	}
	var handler http.Handler = server.NewStreamableHTTPServer(
		s,
		server.WithEndpointPath("/mcp"),
		server.WithStateLess(true),
		server.WithLogger(&zapLogger{logger}),
	)
	if init.Capabilities.Tools != nil {
		handler = newToolPassthrough(handler, tr, logger)
	}
	return c, handler, nil
}

type zapLogger struct {
	logger *zap.Logger
}

func (l *zapLogger) Infof(format string, v ...any) {
	l.logger.Info(fmt.Sprintf(format, v...))
}

func (l *zapLogger) Errorf(format string, v ...any) {
	l.logger.Error(fmt.Sprintf(format, v...))
}

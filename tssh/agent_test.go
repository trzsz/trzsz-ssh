/*
MIT License

Copyright (c) 2023-2026 The Trzsz SSH Authors.

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
*/

package tssh

import (
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newAgentParamForTest creates an SSH parameter with the supplied SSH options.
func newAgentParamForTest(options map[string]string) *sshParam {
	args := &sshArgs{
		Destination: "myhost",
	}
	args.Option.options = make(map[string][]string, len(options))
	for key, value := range options {
		args.Option.options[key] = []string{value}
	}

	return &sshParam{args: args}
}

// unsetAgentEnvForTest temporarily unsets an environment variable and restores
// its original value when the test finishes.
func unsetAgentEnvForTest(t *testing.T, name string) {
	t.Helper()

	oldValue, existed := os.LookupEnv(name)
	require.NoError(t, os.Unsetenv(name))

	t.Cleanup(func() {
		var err error
		if existed {
			err = os.Setenv(name, oldValue)
		} else {
			err = os.Unsetenv(name)
		}
		if err != nil {
			t.Errorf("restore environment variable %s failed: %v", name, err)
		}
	})
}

func TestIsAgentForwardEnabled(t *testing.T) {
	defer setUserConfigForTest(&tsshConfig{})()

	withOption := func(value string) *sshArgs {
		args := &sshArgs{Destination: "myhost"}
		args.Option.options = map[string][]string{
			"forwardagent": {value},
		}
		return args
	}

	tests := []struct {
		name string
		args *sshArgs
		want bool
	}{
		{
			name: "disabled by default",
			args: &sshArgs{Destination: "myhost"},
			want: false,
		},
		{
			name: "enabled by command line",
			args: &sshArgs{Destination: "myhost", ForwardAgent: true},
			want: true,
		},
		{
			name: "disabled overrides command line",
			args: &sshArgs{
				Destination:    "myhost",
				ForwardAgent:   true,
				NoForwardAgent: true,
			},
			want: false,
		},
		{name: "config yes", args: withOption("yes"), want: true},
		{name: "config Yes", args: withOption("Yes"), want: true},
		{name: "config no", args: withOption("no"), want: false},
		{name: "config No", args: withOption("No"), want: false},
		{name: "explicit socket path", args: withOption("/tmp/agent.sock"), want: true},
		{name: "legacy environment variable", args: withOption("$AAA"), want: true},
		{name: "braced environment variable", args: withOption("${AAA}"), want: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, isAgentForwardEnabled(tt.args))
		})
	}

	args := withOption("yes")
	args.NoForwardAgent = true
	assert.False(t, isAgentForwardEnabled(args))
}

func TestValidAgentEnvName(t *testing.T) {
	tests := []struct {
		label string
		value string
		want  bool
	}{
		{label: "empty", value: "", want: false},
		{label: "letters", value: "AAA", want: true},
		{label: "leading underscore", value: "_AAA", want: true},
		{label: "leading digits", value: "123AAA", want: true},
		{label: "digits only", value: "123", want: true},
		{label: "underscore only", value: "_", want: true},
		{label: "hyphen", value: "AA-BB", want: false},
		{label: "dot", value: "AA.BB", want: false},
		{label: "embedded space", value: "AA BB", want: false},
	}

	for _, tt := range tests {
		t.Run(tt.label, func(t *testing.T) {
			assert.Equal(t, tt.want, validAgentEnvName(tt.value))
		})
	}
}

func TestExpandBracedAgentEnv(t *testing.T) {
	option := "IdentityAgent"

	t.Run("single variable", func(t *testing.T) {
		t.Setenv("TSSH_AGENT_A", "/tmp/agent.sock")

		got, err := expandBracedAgentEnv("${TSSH_AGENT_A}", option)
		require.NoError(t, err)
		assert.Equal(t, "/tmp/agent.sock", got)
	})

	t.Run("variable in path", func(t *testing.T) {
		t.Setenv("TSSH_AGENT_DIR", "/tmp")
		t.Setenv("TSSH_AGENT_FILE", "agent.sock")

		got, err := expandBracedAgentEnv(
			"${TSSH_AGENT_DIR}/${TSSH_AGENT_FILE}", option)
		require.NoError(t, err)
		assert.Equal(t, "/tmp/agent.sock", got)
	})

	t.Run("multiple variables", func(t *testing.T) {
		t.Setenv("TSSH_AGENT_A", "/tmp")
		t.Setenv("TSSH_AGENT_B", "/agent.sock")

		got, err := expandBracedAgentEnv(
			"${TSSH_AGENT_A}${TSSH_AGENT_B}", option)
		require.NoError(t, err)
		assert.Equal(t, "/tmp/agent.sock", got)
	})

	t.Run("unbraced variable is unchanged", func(t *testing.T) {
		t.Setenv("TSSH_AGENT_A", "/tmp/agent.sock")

		got, err := expandBracedAgentEnv("$TSSH_AGENT_A", option)
		require.NoError(t, err)
		assert.Equal(t, "$TSSH_AGENT_A", got)
	})

	t.Run("does not recursively expand environment values", func(t *testing.T) {
		t.Setenv("TSSH_AGENT_A", "${TSSH_AGENT_B}")
		t.Setenv("TSSH_AGENT_B", "/tmp/agent.sock")

		got, err := expandBracedAgentEnv("${TSSH_AGENT_A}", option)
		require.NoError(t, err)
		assert.Equal(t, "${TSSH_AGENT_B}", got)
	})

	t.Run("name is not restricted by legacy syntax rules", func(t *testing.T) {
		t.Setenv("TSSH-AGENT-NAME", "/tmp/agent.sock")

		got, err := expandBracedAgentEnv("${TSSH-AGENT-NAME}", option)
		require.NoError(t, err)
		assert.Equal(t, "/tmp/agent.sock", got)
	})

	t.Run("unterminated reference", func(t *testing.T) {
		_, err := expandBracedAgentEnv("${TSSH_AGENT_A", option)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "unterminated")
	})

	t.Run("empty variable name", func(t *testing.T) {
		_, err := expandBracedAgentEnv("${}", option)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "empty")
	})

	t.Run("undefined variable", func(t *testing.T) {
		unsetAgentEnvForTest(t, "TSSH_AGENT_UNDEFINED")

		_, err := expandBracedAgentEnv("${TSSH_AGENT_UNDEFINED}", option)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "not set")
	})

	t.Run("empty variable value", func(t *testing.T) {
		t.Setenv("TSSH_AGENT_EMPTY", "")

		_, err := expandBracedAgentEnv("${TSSH_AGENT_EMPTY}", option)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "empty")
	})
}

func TestExpandAgentSocketPath(t *testing.T) {
	defer setUserConfigForTest(&tsshConfig{})()

	param := newAgentParamForTest(nil)

	t.Run("legacy variable", func(t *testing.T) {
		t.Setenv("TSSH_AGENT_A", "/tmp/agent.sock")

		got, err := expandAgentSocketPath("$TSSH_AGENT_A", param, "IdentityAgent")
		require.NoError(t, err)
		assert.Equal(t, "/tmp/agent.sock", got)
	})

	t.Run("braced variable", func(t *testing.T) {
		t.Setenv("TSSH_AGENT_A", "/tmp/agent.sock")

		got, err := expandAgentSocketPath("${TSSH_AGENT_A}", param, "IdentityAgent")
		require.NoError(t, err)
		assert.Equal(t, "/tmp/agent.sock", got)
	})

	t.Run("unbraced variable in path is unchanged", func(t *testing.T) {
		t.Setenv("TSSH_AGENT_A", "/tmp/agent.sock")

		got, err := expandAgentSocketPath("/tmp/$TSSH_AGENT_A", param, "IdentityAgent")
		require.NoError(t, err)
		assert.Equal(t, "/tmp/$TSSH_AGENT_A", got)
	})

	t.Run("environment value is not recursively expanded", func(t *testing.T) {
		t.Setenv("TSSH_AGENT_A", "${TSSH_AGENT_B}")
		t.Setenv("TSSH_AGENT_B", "/tmp/agent.sock")

		got, err := expandAgentSocketPath("${TSSH_AGENT_A}", param, "IdentityAgent")
		require.NoError(t, err)
		assert.Equal(t, "${TSSH_AGENT_B}", got)
	})

	t.Run("legacy environment variable is unset", func(t *testing.T) {
		unsetAgentEnvForTest(t, "TSSH_AGENT_UNDEFINED")

		_, err := expandAgentSocketPath("$TSSH_AGENT_UNDEFINED", param, "IdentityAgent")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "not set")
	})

	t.Run("empty path", func(t *testing.T) {
		_, err := expandAgentSocketPath("", param, "IdentityAgent")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "empty")
	})

	home := t.TempDir()
	defer setUserHomeDirForTest(home)()

	t.Run("braced variable value resolves home", func(t *testing.T) {
		t.Setenv("TSSH_AGENT_A", "~/agent.sock")

		got, err := expandAgentSocketPath(
			"${TSSH_AGENT_A}", param, "IdentityAgent")
		require.NoError(t, err)
		assert.Equal(t, filepath.Join(home, "agent.sock"), got)
	})

	t.Run("legacy variable value resolves home", func(t *testing.T) {
		t.Setenv("TSSH_AGENT_A", "~/agent.sock")

		got, err := expandAgentSocketPath(
			"$TSSH_AGENT_A", param, "IdentityAgent")
		require.NoError(t, err)
		assert.Equal(t, filepath.Join(home, "agent.sock"), got)
	})
}

func TestGetLocalAgentAddr(t *testing.T) {
	home := t.TempDir()
	defer setUserHomeDirForTest(home)()
	defer setUserConfigForTest(&tsshConfig{})()

	t.Run("explicit socket path", func(t *testing.T) {
		param := newAgentParamForTest(map[string]string{
			"identityagent": "/tmp/identity-agent.sock",
		})

		got, err := getLocalAgentAddr(param)
		require.NoError(t, err)
		assert.Equal(t, "/tmp/identity-agent.sock", got)
	})

	t.Run("none", func(t *testing.T) {
		t.Setenv("SSH_AUTH_SOCK", "/tmp/default-agent.sock")

		param := newAgentParamForTest(map[string]string{
			"identityagent": "none",
		})

		got, err := getLocalAgentAddr(param)
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	t.Run("IdentityAgent uses SSH_AUTH_SOCK and resolves home", func(t *testing.T) {
		t.Setenv("SSH_AUTH_SOCK", "~/agent.sock")

		param := newAgentParamForTest(map[string]string{
			"identityagent": "SSH_AUTH_SOCK",
		})

		got, err := getLocalAgentAddr(param)
		require.NoError(t, err)
		assert.Equal(t, filepath.Join(home, "agent.sock"), got)
	})

	t.Run("default SSH_AUTH_SOCK resolves home", func(t *testing.T) {
		t.Setenv("SSH_AUTH_SOCK", "~/agent.sock")

		param := newAgentParamForTest(nil)

		got, err := getLocalAgentAddr(param)
		require.NoError(t, err)
		assert.Equal(t, filepath.Join(home, "agent.sock"), got)
	})

	t.Run("IdentityAgent braced variable", func(t *testing.T) {
		t.Setenv("TSSH_IDENTITY_AGENT", "/tmp/identity-agent.sock")

		param := newAgentParamForTest(map[string]string{
			"identityagent": "${TSSH_IDENTITY_AGENT}",
		})

		got, err := getLocalAgentAddr(param)
		require.NoError(t, err)
		assert.Equal(t, "/tmp/identity-agent.sock", got)
	})

	t.Run("IdentityAgent legacy variable", func(t *testing.T) {
		t.Setenv("TSSH_IDENTITY_AGENT", "/tmp/identity-agent.sock")

		param := newAgentParamForTest(map[string]string{
			"identityagent": "$TSSH_IDENTITY_AGENT",
		})

		got, err := getLocalAgentAddr(param)
		require.NoError(t, err)
		assert.Equal(t, "/tmp/identity-agent.sock", got)
	})

	t.Run("IdentityAgent refers to unset SSH_AUTH_SOCK", func(t *testing.T) {
		unsetAgentEnvForTest(t, "SSH_AUTH_SOCK")

		param := newAgentParamForTest(map[string]string{
			"identityagent": "SSH_AUTH_SOCK",
		})

		_, err := getLocalAgentAddr(param)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "not set")
	})

	t.Run("IdentityAgent refers to empty SSH_AUTH_SOCK", func(t *testing.T) {
		t.Setenv("SSH_AUTH_SOCK", "")

		param := newAgentParamForTest(map[string]string{
			"identityagent": "SSH_AUTH_SOCK",
		})

		_, err := getLocalAgentAddr(param)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "empty")
	})
}

func TestGetForwardAgentAddr(t *testing.T) {
	defer setUserConfigForTest(&tsshConfig{})()

	t.Run("disabled by default", func(t *testing.T) {
		param := newAgentParamForTest(nil)

		got, err := getForwardAgentAddr(param)
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	t.Run("disabled by config", func(t *testing.T) {
		param := newAgentParamForTest(map[string]string{
			"forwardagent": "no",
		})

		got, err := getForwardAgentAddr(param)
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	t.Run("disabled by command line", func(t *testing.T) {
		param := newAgentParamForTest(map[string]string{
			"forwardagent": "/tmp/agent.sock",
		})
		param.args.NoForwardAgent = true

		got, err := getForwardAgentAddr(param)
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	t.Run("yes uses SSH_AUTH_SOCK", func(t *testing.T) {
		t.Setenv("SSH_AUTH_SOCK", "/tmp/default-agent.sock")

		param := newAgentParamForTest(map[string]string{
			"forwardagent": "yes",
		})

		got, err := getForwardAgentAddr(param)
		require.NoError(t, err)
		assert.Equal(t, "/tmp/default-agent.sock", got)
	})

	t.Run("explicit ForwardAgent path takes precedence", func(t *testing.T) {
		t.Setenv("SSH_AUTH_SOCK", "/tmp/default-agent.sock")
		param := newAgentParamForTest(map[string]string{
			"identityagent": "/tmp/identity-agent.sock",
			"forwardagent":  "/tmp/forward-agent.sock",
		})

		got, err := getForwardAgentAddr(param)
		require.NoError(t, err)
		assert.Equal(t, "/tmp/forward-agent.sock", got)
	})

	t.Run("ForwardAgent legacy variable", func(t *testing.T) {
		t.Setenv("TSSH_FORWARD_AGENT", "/tmp/forward-agent.sock")
		param := newAgentParamForTest(map[string]string{
			"forwardagent": "$TSSH_FORWARD_AGENT",
		})

		got, err := getForwardAgentAddr(param)
		require.NoError(t, err)
		assert.Equal(t, "/tmp/forward-agent.sock", got)
	})

	t.Run("ForwardAgent braced variable", func(t *testing.T) {
		t.Setenv("TSSH_FORWARD_AGENT", "/tmp/forward-agent.sock")
		param := newAgentParamForTest(map[string]string{
			"forwardagent": "${TSSH_FORWARD_AGENT}",
		})

		got, err := getForwardAgentAddr(param)
		require.NoError(t, err)
		assert.Equal(t, "/tmp/forward-agent.sock", got)
	})

	t.Run("yes uses IdentityAgent", func(t *testing.T) {
		param := newAgentParamForTest(map[string]string{
			"identityagent": "/tmp/identity-agent.sock",
			"forwardagent":  "yes",
		})

		got, err := getForwardAgentAddr(param)
		require.NoError(t, err)
		assert.Equal(t, "/tmp/identity-agent.sock", got)
	})

	t.Run("command line A uses IdentityAgent", func(t *testing.T) {
		param := newAgentParamForTest(map[string]string{
			"identityagent": "/tmp/identity-agent.sock",
		})
		param.args.ForwardAgent = true

		got, err := getForwardAgentAddr(param)
		require.NoError(t, err)
		assert.Equal(t, "/tmp/identity-agent.sock", got)
	})

	t.Run("yes with IdentityAgent none returns error", func(t *testing.T) {
		param := newAgentParamForTest(map[string]string{
			"identityagent": "none",
			"forwardagent":  "yes",
		})

		_, err := getForwardAgentAddr(param)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "address is not set")
	})

	t.Run("enabled but variable is undefined", func(t *testing.T) {
		unsetAgentEnvForTest(t, "TSSH_FORWARD_UNDEFINED")
		param := newAgentParamForTest(map[string]string{
			"forwardagent": "$TSSH_FORWARD_UNDEFINED",
		})

		_, err := getForwardAgentAddr(param)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "not set")
	})
}

// acceptAgentConnection waits for a connection to the test agent socket.
func acceptAgentConnection(t *testing.T, listener net.Listener) net.Conn {
	t.Helper()

	type acceptResult struct {
		conn net.Conn
		err  error
	}

	resultCh := make(chan acceptResult, 1)
	go func() {
		conn, err := listener.Accept()
		resultCh <- acceptResult{conn: conn, err: err}
	}()

	select {
	case result := <-resultCh:
		require.NoError(t, result.err)
		return result.conn
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for agent connection")
		return nil
	}
}

// assertAgentConnectionClosed verifies that the agent client connection
// has been closed by cleanupAfterLogin.
func assertAgentConnectionClosed(t *testing.T, conn net.Conn) {
	t.Helper()

	require.NoError(t, conn.SetReadDeadline(time.Now().Add(time.Second)))

	buf := make([]byte, 1)
	_, err := conn.Read(buf)
	require.ErrorIs(t, err, io.EOF)
}

func TestGetAgentClientUsesAgentPerHop(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires Unix domain agent sockets")
	}

	// keep the socket path short: unix socket paths are limited to ~104 bytes on macOS
	home, err := os.MkdirTemp("", "tssh-")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(home) })
	defer setUserHomeDirForTest(home)()
	defer setUserConfigForTest(&tsshConfig{})()

	var agentIdx atomic.Int32
	listenAgent := func() (net.Listener, string) {
		t.Helper()

		idx := agentIdx.Add(1)
		path := filepath.Join(home, fmt.Sprintf("agent-%d.sock", idx))
		listener, err := net.Listen("unix", path)
		require.NoError(t, err)
		t.Cleanup(func() { _ = listener.Close() })

		return listener, path
	}

	listener1, addr1 := listenAgent()
	listener2, addr2 := listenAgent()

	// Ensure agent connections are closed even if the test fails.
	cleaned := false
	t.Cleanup(func() {
		if !cleaned {
			cleanupAfterLogin()
		}
	})

	param1 := newAgentParamForTest(map[string]string{
		"identityagent": addr1,
	})
	param2 := newAgentParamForTest(map[string]string{
		"identityagent": addr2,
	})

	// Each SSH hop must connect to its own IdentityAgent socket.
	client1 := getAgentClient(param1)
	require.NotNil(t, client1)

	conn1 := acceptAgentConnection(t, listener1)
	defer func() { _ = conn1.Close() }()

	client2 := getAgentClient(param2)
	require.NotNil(t, client2)

	conn2 := acceptAgentConnection(t, listener2)
	defer func() { _ = conn2.Close() }()

	assert.NotSame(t, client1, client2)

	// Closing the login-scoped agent clients must close both connections.
	cleanupAfterLogin()
	cleaned = true

	assertAgentConnectionClosed(t, conn1)
	assertAgentConnectionClosed(t, conn2)
}

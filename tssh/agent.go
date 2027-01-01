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
	"errors"
	"fmt"
	"os"
	"strings"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// getAgentClient connects to the local agent selected for the current SSH hop.
// The connection is closed after the login is completed.
func getAgentClient(param *sshParam) agent.ExtendedAgent {
	addr, err := getLocalAgentAddr(param)
	if err != nil {
		warning("get agent addr failed: %v", err)
		return nil
	}
	if addr == "" {
		debug("ssh agent address is not set")
		return nil
	}

	conn, err := dialAgent(addr)
	if err != nil {
		debug("dial ssh agent [%s] failed: %v", addr, err)
		return nil
	}

	client := agent.NewClient(conn)
	debug("new ssh agent client [%s] success", addr)

	addAfterLoginFunc(func() { _ = conn.Close() })
	return client
}

// getLocalAgentAddr returns the local agent socket selected by IdentityAgent,
// SSH_AUTH_SOCK, or the platform default.
func getLocalAgentAddr(param *sshParam) (string, error) {
	if addr := getOptionConfig(param.args, "IdentityAgent"); addr != "" {
		if strings.EqualFold(addr, "none") {
			return "", nil
		}

		if addr == "SSH_AUTH_SOCK" {
			addr, ok := os.LookupEnv("SSH_AUTH_SOCK")
			if !ok {
				return "", errors.New("IdentityAgent refers to SSH_AUTH_SOCK, but it is not set")
			}
			if addr == "" {
				return "", errors.New("IdentityAgent refers to SSH_AUTH_SOCK, but it is empty")
			}
			return resolveHomeDir(addr), nil
		}

		return expandAgentSocketPath(addr, param, "IdentityAgent")
	}

	if addr := os.Getenv("SSH_AUTH_SOCK"); addr != "" {
		return resolveHomeDir(addr), nil
	}

	return getDefaultAgentAddr()
}

// getForwardAgentAddr returns the agent socket to use for forwarding.
// An explicit ForwardAgent path takes precedence over IdentityAgent
// and SSH_AUTH_SOCK. Otherwise, the locally selected agent is used.
func getForwardAgentAddr(param *sshParam) (string, error) {
	args := param.args
	if args.NoForwardAgent {
		return "", nil
	}

	addr := getOptionConfig(args, "ForwardAgent")
	if !args.ForwardAgent && (addr == "" || strings.EqualFold(addr, "no")) {
		return "", nil
	}

	if addr != "" && !strings.EqualFold(addr, "yes") && !strings.EqualFold(addr, "no") {
		// An explicit ForwardAgent socket path overrides IdentityAgent and SSH_AUTH_SOCK.
		return expandAgentSocketPath(addr, param, "ForwardAgent")
	}

	// ForwardAgent=yes or -A uses the agent selected by IdentityAgent or SSH_AUTH_SOCK.
	addr, err := getLocalAgentAddr(param)
	if err != nil {
		return "", err
	}
	if addr == "" {
		return "", errors.New("agent socket address is not set")
	}
	return addr, nil
}

// isAgentForwardEnabled reports whether agent forwarding is requested by the command line or the config.
func isAgentForwardEnabled(args *sshArgs) bool {
	if args.NoForwardAgent {
		return false
	}
	if args.ForwardAgent {
		return true
	}

	addr := getOptionConfig(args, "ForwardAgent")
	return addr != "" && !strings.EqualFold(addr, "no")
}

// validAgentEnvName reports whether name contains only alphanumeric
// characters and underscores, matching OpenSSH's legacy $VAR syntax.
func validAgentEnvName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if (c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			c == '_' {
			continue
		}
		return false
	}
	return true
}

// expandBracedAgentEnv expands ${VAR} environment variable references.
// Unbraced references such as $VAR are left unchanged.
func expandBracedAgentEnv(addr, option string) (string, error) {
	var b strings.Builder

	for i := 0; i < len(addr); {
		if addr[i] != '$' || i+1 >= len(addr) || addr[i+1] != '{' {
			b.WriteByte(addr[i])
			i++
			continue
		}

		end := strings.IndexByte(addr[i+2:], '}')
		if end < 0 {
			return "", fmt.Errorf("%s has an unterminated environment variable reference in [%s]", option, addr)
		}
		end += i + 2

		name := addr[i+2 : end]
		if name == "" {
			return "", fmt.Errorf("%s contains an empty environment variable reference", option)
		}

		value, ok := os.LookupEnv(name)
		if !ok {
			return "", fmt.Errorf("%s environment variable [%s] is not set", option, name)
		}
		if value == "" {
			return "", fmt.Errorf("%s environment variable [%s] is empty", option, name)
		}

		b.WriteString(value)
		i = end + 1
	}

	return b.String(), nil
}

// expandAgentSocketPath expands an agent socket path, including OpenSSH
// tokens, ${VAR} environment references, and the legacy $VAR syntax.
func expandAgentSocketPath(addr string, param *sshParam, option string) (string, error) {
	if addr == "" {
		return "", fmt.Errorf("%s socket address is empty", option)
	}

	expandedAddr, err := expandTokens(addr, param, "%CdhijkLlnpru")
	if err != nil {
		return "", fmt.Errorf("expand %s [%s] failed: %v", option, addr, err)
	}

	expandedAddr, err = expandBracedAgentEnv(expandedAddr, option)
	if err != nil {
		return "", err
	}

	// Support the legacy syntax only when the entire value is $VAR.
	// Do not expand unbraced variables embedded in a path.
	if strings.HasPrefix(expandedAddr, "$") && !strings.HasPrefix(expandedAddr, "${") {
		name := expandedAddr[1:]
		if !validAgentEnvName(name) {
			return "", fmt.Errorf("%s has an invalid environment variable name [%s]", option, expandedAddr)
		}

		value, ok := os.LookupEnv(name)
		if !ok {
			return "", fmt.Errorf("%s environment variable [%s] is not set", option, name)
		}
		if value == "" {
			return "", fmt.Errorf("%s environment variable [%s] is empty", option, name)
		}
		expandedAddr = value
	}

	return resolveHomeDir(expandedAddr), nil
}

// ensureAgentForwardHandler registers the agent channel handler on the SSH client
// if it has not already been registered. The handler uses the socket address
// from the first registration for the lifetime of the SSH transport.
func ensureAgentForwardHandler(client SshClient, addr string) {
	channels := client.HandleChannelOpen(kAgentChannelType)
	if channels == nil {
		return
	}

	go func() {
		for ch := range channels {
			channel, reqs, err := ch.Accept()
			if err != nil {
				warning("agent forwarding accept failed: %v", err)
				continue
			}

			go ssh.DiscardRequests(reqs)
			go forwardAgentRequest(channel, addr)
		}
	}()
}

// forwardAgentRequest connects an incoming agent channel to the local agent
// socket and forwards data between the SSH channel and the agent connection.
func forwardAgentRequest(channel ssh.Channel, addr string) {
	conn, err := dialAgent(addr)
	if err != nil {
		debug("ssh agent dial [%s] failed: %v", addr, err)
		_ = channel.Close()
		return
	}
	forwardChannel(channel, conn)
}

// prepareAgentForwarding prepares agent forwarding on the SSH client.
// It returns false if forwarding is disabled, or registers the agent channel
// handler and returns true if a session-level forwarding request should be sent.
func prepareAgentForwarding(client SshClient, param *sshParam) (bool, error) {
	addr, err := getForwardAgentAddr(param)
	if err != nil {
		return false, fmt.Errorf("get forward agent addr failed: %v", err)
	}

	if addr == "" {
		return false, nil
	}

	ensureAgentForwardHandler(client, addr)
	return true, nil
}

func sshAgentForward(sshConn *sshConnection) {
	var request bool
	param := sshConn.param

	if param.controlClient {
		if !sshConn.param.tsshMaster {
			// The OpenSSH backend has already established agent forwarding through
			// setupAgentForwardingViaPassenger before opening the session.
			// No additional agent forwarding request is needed here.
			return
		}

		// In tssh proxy mode, this client only sends the session-level request.
		// The request is handled by the tssh control master, which resolves the
		// ForwardAgent address and registers the agent channel handler using
		// its own connection parameters.
		request = isAgentForwardEnabled(param.args)
	} else {
		// In direct SSH mode, this client owns the SSH transport and the local
		// agent connection. Resolve the agent address and register the channel
		// handler before requesting forwarding for the session.
		var err error
		request, err = prepareAgentForwarding(sshConn.client, param)
		if err != nil {
			warning("prepare agent forwarding failed: %v", err)
			return
		}
	}

	if !request {
		return
	}

	// Agent channel handlers are registered per SSH transport, but agent
	// forwarding must be requested separately for each session.
	ok, err := sshConn.session.SendRequest(kAgentRequestName, true, nil)
	if err != nil {
		warning("request agent forwarding failed: %v", err)
		return
	}
	if !ok {
		warning("The agent forwarding request was denied. Check [AllowAgentForwarding, DisableForwarding] in [/etc/ssh/sshd_config] on the server.")
		return
	}

	if !param.udpTransport {
		debug("request agent forwarding success")
	}
}

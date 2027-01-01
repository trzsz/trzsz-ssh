//go:build !windows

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
	"net"
	"os"
	"time"
)

func getDefaultAgentAddr() (string, error) {
	return "", nil
}

func dialAgent(addr string) (net.Conn, error) {
	return net.DialTimeout("unix", addr, time.Second)
}

// setupAgentForwardingViaPassenger initializes the shared agent forwarding
// endpoint on an OpenSSH control master before opening a proxy session.
// The endpoint is shared by subsequent sessions on the same SSH connection,
// so the temporary passenger can exit after agent forwarding is enabled.
func setupAgentForwardingViaPassenger(sshConn *sshConnection) {
	param := sshConn.param
	if !isAgentForwardEnabled(param.args) {
		return
	}

	mc, err := dialMuxMaster(param.ctrlSocket, time.Second)
	if err != nil {
		warning("dial OpenSSH control master [%s] for agent forwarding failed: %v", param.ctrlSocket, err)
		return
	}
	defer mc.Close()

	// Do not attach the temporary passenger to the user's terminal.
	stdin, err := os.Open(os.DevNull)
	if err != nil {
		warning("open null device for agent forwarding failed: %v", err)
		return
	}
	defer func() { _ = stdin.Close() }()

	stdout, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		warning("open null device for agent forwarding failed: %v", err)
		return
	}
	defer func() { _ = stdout.Close() }()

	stderr, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		warning("open null device for agent forwarding failed: %v", err)
		return
	}
	defer func() { _ = stderr.Close() }()

	req := &muxNewSessionRequest{
		wantAgent:  true,
		escapeChar: kMuxEscapeCharNone,
	}

	// The temporary session is only used to warm up agent forwarding.
	// Bound the entire operation so a stalled OpenSSH control master
	// cannot block login indefinitely.
	if err := mc.conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		debug("set agent forwarding warm-up deadline failed: %v", err)
		return
	}

	sid, err := mc.newSession(req, stdin, stdout, stderr)
	if err != nil {
		warning("open temporary passenger for agent forwarding failed: %v", err)
		return
	}

	code := mc.waitExit(sid, func() {})

	debug("requested agent forwarding through OpenSSH control master [%s] code (%d)", param.ctrlSocket, code)
}

// requestAgentForward prepares agent forwarding on the control master and requests it for the passenger session.
func (m *muxMaster) requestAgentForward(session SshSession) (bool, error) {
	request, err := prepareAgentForwarding(m.client, m.param)
	if err != nil {
		return false, err
	}
	if !request {
		warning("control master: agent forwarding is not enabled; mux client agent forwarding request is ignored")
		return false, nil
	}

	return session.SendRequest(kAgentRequestName, true, nil)
}

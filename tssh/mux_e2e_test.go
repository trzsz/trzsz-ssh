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
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

// testSshServer is a minimal SSH server listening on a loopback port. It counts
// transport connections and session channels to verify that all multiplexed
// clients share the control master's single connection.
type testSshServer struct {
	listener      net.Listener
	handshakes    atomic.Int32
	sessions      atomic.Int32
	passwordAuths atomic.Int32
	execMu        sync.RWMutex
	execHandler   func(string) (string, int, bool)
}

func (s *testSshServer) setExecHandler(handler func(string) (string, int, bool)) {
	s.execMu.Lock()
	s.execHandler = handler
	s.execMu.Unlock()
}

func (s *testSshServer) runExecHandler(command string) (string, int, bool) {
	s.execMu.RLock()
	handler := s.execHandler
	s.execMu.RUnlock()

	if handler == nil {
		return "", 0, false
	}

	return handler(command)
}

func startTestSshServer(t *testing.T) *testSshServer {
	return startTestSshServerWithPassword(t, "")
}

func startTestSshServerWithPassword(t *testing.T, password string) *testSshServer {
	t.Helper()

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	signer, err := ssh.NewSignerFromKey(priv)
	require.NoError(t, err)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	s := &testSshServer{listener: listener}

	config := &ssh.ServerConfig{
		NoClientAuth: password == "",
	}
	if password != "" {
		config.PasswordCallback = func(conn ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if conn.User() != "e2e" || string(pass) != password {
				return nil, fmt.Errorf("invalid password")
			}
			s.passwordAuths.Add(1)
			return nil, nil
		}
	}
	config.AddHostKey(signer)

	t.Cleanup(func() { _ = listener.Close() })

	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go s.handleConn(conn, config)
		}
	}()

	return s
}

func (s *testSshServer) handleConn(conn net.Conn, config *ssh.ServerConfig) {
	sconn, chans, reqs, err := ssh.NewServerConn(conn, config)
	if err != nil {
		_ = conn.Close()
		return
	}
	defer func() { _ = sconn.Close() }()
	s.handshakes.Add(1)
	go ssh.DiscardRequests(reqs)

	for newChannel := range chans {
		switch newChannel.ChannelType() {
		case "session":
			s.sessions.Add(1)
			channel, requests, err := newChannel.Accept()
			if err != nil {
				continue
			}
			go s.handleSession(channel, requests)
		case "direct-tcpip":
			var payload sshDirectTcpipPayload
			if err := ssh.Unmarshal(newChannel.ExtraData(), &payload); err != nil {
				_ = newChannel.Reject(ssh.ConnectionFailed, err.Error())
				continue
			}
			target, err := net.DialTimeout("tcp", net.JoinHostPort(payload.RAddr, strconv.Itoa(int(payload.RPort))), 3*time.Second)
			if err != nil {
				_ = newChannel.Reject(ssh.ConnectionFailed, err.Error())
				continue
			}
			channel, requests, err := newChannel.Accept()
			if err != nil {
				_ = target.Close()
				continue
			}
			go ssh.DiscardRequests(requests)
			go func() {
				_, _ = io.Copy(channel, target)
				_ = channel.CloseWrite()
				_ = target.Close()
				_ = channel.Close()
			}()
			go func() {
				_, _ = io.Copy(target, channel)
				if tcpConn, ok := target.(*net.TCPConn); ok {
					_ = tcpConn.CloseWrite() // half close so the echo reply can still be read
				}
			}()
		default:
			_ = newChannel.Reject(ssh.UnknownChannelType, "unknown channel type")
		}
	}
}

// handleSession answers an exec request with "ran: <command>" and exit status 0.
func (s *testSshServer) handleSession(channel ssh.Channel, requests <-chan *ssh.Request) {
	defer func() { _ = channel.Close() }()

	for req := range requests {
		switch req.Type {
		case "exec":
			var payload sshExecPayload
			if err := ssh.Unmarshal(req.Payload, &payload); err != nil {
				_ = req.Reply(false, nil)
				return
			}
			if err := req.Reply(true, nil); err != nil {
				return
			}

			output, status, handled := s.runExecHandler(payload.Command)
			if !handled {
				if code, err := strconv.Atoi(strings.TrimPrefix(payload.Command, "exit ")); err == nil {
					status = code // "exit N" ends the command with no output
				} else {
					output = fmt.Sprintf("ran: %s\n", payload.Command)
				}
			}

			if output != "" {
				_, _ = io.WriteString(channel, output)
			}
			_, _ = channel.SendRequest("exit-status", false, ssh.Marshal(&sshExitStatusPayload{Status: uint32(status)}))
			return

		case "shell":
			if err := req.Reply(true, nil); err != nil {
				return
			}

			// Keep the initial OpenSSH master session alive until stdin receives EOF.
			_, _ = io.Copy(io.Discard, channel)
			_, _ = channel.SendRequest("exit-status", false, ssh.Marshal(&sshExitStatusPayload{Status: 0}))
			return

		case "pty-req", "env":
			_ = req.Reply(true, nil)

		default:
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		}
	}
}

// startTestEchoServer returns the address of a tcp echo server used as a forwarding target.
func startTestEchoServer(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				_, _ = io.Copy(conn, conn)
				_ = conn.Close()
			}()
		}
	}()
	return listener.Addr().String()
}

func runCommand(t *testing.T, client SshClient, cmd string) string {
	t.Helper()
	session, err := client.NewSession()
	require.NoError(t, err)
	defer func() { _ = session.Close() }()
	output, err := session.Output(cmd)
	require.NoError(t, err)
	return string(output)
}

// TestMuxEndToEnd starts a control master against a loopback SSH server and
// attaches clients through the control socket using the production login code.
// It verifies that the server sees exactly one connection carrying all sessions.
func TestMuxEndToEnd(t *testing.T) {
	defer suppressStderr(t)()
	server := startTestSshServer(t)
	echoAddr := startTestEchoServer(t)

	// the control master logs in over TCP and starts serving the control socket
	tcpConn, err := net.DialTimeout("tcp", server.listener.Addr().String(), 5*time.Second)
	require.NoError(t, err)
	sshConn, chans, reqs, err := ssh.NewClientConn(tcpConn, server.listener.Addr().String(),
		&ssh.ClientConfig{User: "e2e", HostKeyCallback: ssh.InsecureIgnoreHostKey()})
	require.NoError(t, err)
	master := sshNewClient(sshConn, chans, reqs)
	defer func() { _ = master.Close() }()
	assert.Equal(t, "ran: master\n", runCommand(t, master, "master"))

	terminated := make(chan struct{}, 1)
	m, socket := newTestMuxMaster(t, master, func() { terminated <- struct{}{} })
	// Advertise UDP to exercise the client's handling of UDP transport metadata;
	// the test backend still uses a loopback TCP connection.
	m.serverInfo.Transport = kMuxTsshTransportUDP

	// Slaves attach through handleControlMultiplexing, as they do during login.
	const slaveCount = 3
	slaves := make([]SshClient, 0, slaveCount)
	for i := 0; i < slaveCount; i++ {
		args := &sshArgs{
			Destination: "e2e-target",
			ControlPath: socket,
			Option:      sshOption{options: map[string][]string{"controlmaster": {"no"}}},
		}
		param := &sshParam{args: args, serverHost: "127.0.0.1", serverPort: 22, loginUser: "e2e", udpMode: kUdpModeYes}
		client, err := handleControlMultiplexing(param)
		require.NoError(t, err)
		require.NotNil(t, client, "slave %d failed to attach to the control socket", i)
		defer func() { _ = client.Close() }()
		assert.True(t, param.udpTransport, "slave %d did not recognize the tssh control master in UDP mode", i)
		slaves = append(slaves, client)

		cmd := fmt.Sprintf("slave-%d", i)
		assert.Equal(t, "ran: "+cmd+"\n", runCommand(t, client, cmd))
	}

	// a local forward through a slave is dialed by the control master's connection
	fwd, err := slaves[0].DialTimeout("tcp", echoAddr, 5*time.Second)
	require.NoError(t, err)
	_, err = fwd.Write([]byte("through the master"))
	require.NoError(t, err)
	buf := make([]byte, len("through the master"))
	_, err = io.ReadFull(fwd, buf)
	require.NoError(t, err)
	assert.Equal(t, "through the master", string(buf))
	_ = fwd.Close()

	// one transport connection, one session per client
	assert.Equal(t, int32(1), server.handshakes.Load(), "slaves must not open their own connections")
	assert.Equal(t, int32(1+slaveCount), server.sessions.Load())
	for i, slave := range slaves {
		wrapper, ok := slave.(*sshClientWrapper)
		require.True(t, ok)
		assert.Equal(t, "unix", wrapper.client.RemoteAddr().Network(), "slave %d is not connected via the control socket", i)
	}
	assert.Equal(t, slaveCount, m.clientCount())

	// control commands
	assert.Equal(t, 0, muxControlCommand(socket, "check"))
	assert.Equal(t, 0, muxControlCommand(socket, "exit"))
	select {
	case <-terminated:
	case <-time.After(5 * time.Second):
		t.Fatal("exit request did not terminate the control master")
	}

	for _, slave := range slaves {
		_ = slave.Close()
	}
	waitFor(t, "slaves disconnected", func() bool { return m.clientCount() == 0 })
	assert.Equal(t, int32(1), server.handshakes.Load())
}

// TestHandleControlMultiplexingUDP covers UDP control-master selection
// when no usable control master is already connected.
func TestHandleControlMultiplexingUDP(t *testing.T) {
	defer disableWarningForTest()()
	defer setUserConfigForTest(&tsshConfig{})()

	dir, err := os.MkdirTemp("", "tsshmux")
	require.NoError(t, err)
	defer func() { _ = os.RemoveAll(dir) }()
	socket := filepath.Join(dir, "ctl")

	newParam := func(masterFlag bool, controlMaster string) *sshParam {
		args := &sshArgs{
			Destination:   "e2e-target",
			ControlPath:   socket,
			ControlMaster: masterFlag,
			Option:        sshOption{options: map[string][]string{"controlmaster": {controlMaster}}},
		}
		return &sshParam{
			args:       args,
			serverHost: "127.0.0.1",
			serverPort: 22,
			loginUser:  "e2e",
			udpMode:    kUdpModeYes,
		}
	}
	createStaleSocket := func() {
		listener, err := net.Listen("unix", socket)
		require.NoError(t, err)
		listener.(*net.UnixListener).SetUnlinkOnClose(false)
		require.NoError(t, listener.Close())
		require.True(t, isFileExist(socket))
	}
	check := func(param *sshParam) {
		client, err := handleControlMultiplexing(param)
		require.NoError(t, err)
		assert.Nil(t, client)
	}

	// -M without a socket: become the control master.
	param := newParam(true, "")
	check(param)
	assert.True(t, param.asMuxMaster)
	assert.False(t, param.controlClient)

	// -M with an existing socket: disable multiplexing without removing it.
	createStaleSocket()
	param = newParam(true, "")
	check(param)
	assert.False(t, param.asMuxMaster)
	require.True(t, isFileExist(socket))
	require.NoError(t, os.Remove(socket))

	// ControlMaster=auto without a socket: become the control master.
	param = newParam(false, "auto")
	check(param)
	assert.True(t, param.asMuxMaster)

	// ControlMaster=auto with a stale socket: remove it and become the control master.
	createStaleSocket()
	param = newParam(false, "auto")
	check(param)
	assert.True(t, param.asMuxMaster)
	assert.False(t, isFileExist(socket))

	// ControlMaster=no without a socket: continue without multiplexing.
	param = newParam(false, "no")
	check(param)
	assert.False(t, param.asMuxMaster)
}

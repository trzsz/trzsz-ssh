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
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/creack/pty"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

// passengerFiles holds the client ends of the pipes a passenger hands to the control master.
type passengerFiles struct {
	stdinW  *os.File // test writes the passenger's input here
	stdoutR *os.File // test reads the passenger's output here
	stderrR *os.File
	stdin   *os.File // passed to the control master
	stdout  *os.File
	stderr  *os.File
}

func newPassengerFiles(t *testing.T) *passengerFiles {
	t.Helper()
	var f passengerFiles
	var err error
	f.stdin, f.stdinW, err = os.Pipe()
	require.NoError(t, err)
	f.stdoutR, f.stdout, err = os.Pipe()
	require.NoError(t, err)
	f.stderrR, f.stderr, err = os.Pipe()
	require.NoError(t, err)
	t.Cleanup(func() {
		for _, file := range []*os.File{f.stdinW, f.stdoutR, f.stderrR, f.stdin, f.stdout, f.stderr} {
			_ = file.Close()
		}
	})
	return &f
}

func readAllWithTimeout(t *testing.T, r io.Reader, want int) string {
	t.Helper()
	buf := make([]byte, want)
	done := make(chan error, 1)
	go func() {
		_, err := io.ReadFull(r, buf)
		done <- err
	}()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("timeout reading passenger output")
	}
	return string(buf)
}

func TestMuxFdRoundTrip(t *testing.T) {
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	require.NoError(t, err)

	fileA := os.NewFile(uintptr(fds[0]), "a")
	fileB := os.NewFile(uintptr(fds[1]), "b")
	connA, err := net.FileConn(fileA)
	require.NoError(t, err)
	connB, err := net.FileConn(fileB)
	require.NoError(t, err)
	_ = fileA.Close()
	_ = fileB.Close()
	defer func() { _ = connA.Close(); _ = connB.Close() }()

	r, w, err := os.Pipe()
	require.NoError(t, err)
	defer func() { _ = r.Close() }()

	require.NoError(t, muxSendFd(connA.(*net.UnixConn), int(w.Fd())))
	_ = w.Close()

	func() {
		received, err := muxRecvFd(connB.(*net.UnixConn), "received")
		require.NoError(t, err)
		defer func() { _ = received.Close() }()

		fdFlags, err := unix.FcntlInt(received.Fd(), unix.F_GETFD, 0)
		require.NoError(t, err)
		assert.NotZero(t, fdFlags&unix.FD_CLOEXEC,
			"received fd must be close-on-exec")

		_, err = received.Write([]byte("via fd"))
		require.NoError(t, err)
	}()

	data, err := io.ReadAll(r)
	require.NoError(t, err)
	assert.Equal(t, "via fd", string(data))
}

func TestMuxPassengerExecExitStatus(t *testing.T) {
	defer setUserConfigForTest(&tsshConfig{})()
	backend := newFakeSshClient()
	m, socket := newTestMuxMaster(t, backend, nil)
	m.param.args.Option = sshOption{options: map[string][]string{"sendenv": {"FOO_*"}}}

	client, err := dialMuxMaster(socket, time.Second)
	require.NoError(t, err)
	defer client.Close()
	assert.True(t, client.tsshMaster)
	pid, err := client.aliveCheck()
	require.NoError(t, err)
	assert.Equal(t, uint32(os.Getpid()), pid)

	files := newPassengerFiles(t)
	req := &muxNewSessionRequest{command: "ls -l", escapeChar: kMuxEscapeCharNone, term: "xterm",
		envs: []string{"FOO_BAR=1", "SECRET=2"}}
	sessionID, err := client.newSession(req, files.stdin, files.stdout, files.stderr)
	require.NoError(t, err)
	waitFor(t, "one passenger", func() bool { return m.clientCount() == 1 })

	fs := backend.session(0)
	require.NotNil(t, fs)
	fs.waitStarted(t)
	assert.Equal(t, "ls -l", fs.cmd)
	assert.Equal(t, "1", fs.envs["FOO_BAR"])
	_, secretSent := fs.envs["SECRET"]
	assert.False(t, secretSent, "env not matching SendEnv must not be sent")
	assert.Equal(t, "", fs.term, "no pty was requested")

	// stdin reaches the remote command
	_, err = files.stdinW.Write([]byte("input"))
	require.NoError(t, err)
	buf := make([]byte, 5)
	_, err = io.ReadFull(fs.stdinR, buf)
	require.NoError(t, err)
	assert.Equal(t, "input", string(buf))

	_, err = fs.stdoutW.Write([]byte("hello\n"))
	require.NoError(t, err)
	_, err = fs.stderrW.Write([]byte("warn\n"))
	require.NoError(t, err)
	assert.Equal(t, "hello\n", readAllWithTimeout(t, files.stdoutR, 6))
	assert.Equal(t, "warn\n", readAllWithTimeout(t, files.stderrR, 5))

	fs.finish(3)
	assert.Equal(t, 3, client.waitExit(sessionID, nil))
	waitFor(t, "passenger gone", func() bool { return m.clientCount() == 0 })
	waitFor(t, "backend session closed", func() bool {
		fs.mu.Lock()
		defer fs.mu.Unlock()
		return fs.closed
	})
}

func TestMuxPassengerPtyAndWindowChange(t *testing.T) {
	defer setUserConfigForTest(&tsshConfig{})()
	backend := newFakeSshClient()
	m, socket := newTestMuxMaster(t, backend, nil)

	ptmx, tty, err := pty.Open()
	require.NoError(t, err)
	defer func() { _ = ptmx.Close(); _ = tty.Close() }()
	require.NoError(t, pty.Setsize(ptmx, &pty.Winsize{Rows: 24, Cols: 80}))

	client, err := dialMuxMaster(socket, time.Second)
	require.NoError(t, err)
	defer client.Close()

	req := &muxNewSessionRequest{wantTTY: true, term: "xterm-256color", escapeChar: kMuxEscapeCharNone}
	sessionID, err := client.newSession(req, tty, tty, tty)
	require.NoError(t, err)

	fs := backend.session(0)
	require.NotNil(t, fs)
	fs.waitStarted(t)
	assert.True(t, fs.shell)
	assert.Equal(t, "xterm-256color", fs.term)
	assert.Equal(t, 24, fs.rows)
	assert.Equal(t, 80, fs.cols)
	assert.Empty(t, fs.winChanges, "initial size is already sent with RequestPty")

	// the passenger client relays SIGWINCH to the control master process
	require.NoError(t, pty.Setsize(ptmx, &pty.Winsize{Rows: 40, Cols: 120}))
	require.NoError(t, syscall.Kill(os.Getpid(), syscall.SIGWINCH))
	waitFor(t, "window change", func() bool {
		fs.mu.Lock()
		defer fs.mu.Unlock()
		return len(fs.winChanges) > 0 && fs.winChanges[len(fs.winChanges)-1] == [2]int{40, 120}
	})

	// output written by the remote shows up on the terminal
	_, err = fs.stdoutW.Write([]byte("$ "))
	require.NoError(t, err)
	assert.Equal(t, "$ ", readAllWithTimeout(t, ptmx, 2))

	fs.finish(0)
	assert.Equal(t, 0, client.waitExit(sessionID, nil))
	waitFor(t, "passenger gone", func() bool { return m.clientCount() == 0 })
}

type rejectPtySshClient struct {
	SshClient
}

func (c rejectPtySshClient) NewSession() (SshSession, error) {
	session, err := c.SshClient.NewSession()
	if err != nil {
		return nil, err
	}
	return rejectPtySshSession{SshSession: session}, nil
}

type rejectPtySshSession struct {
	SshSession
}

func (rejectPtySshSession) RequestPty(string, int, int, ssh.TerminalModes) error {
	return errors.New("pty allocation failed")
}

func TestMuxPassengerTtyAllocFail(t *testing.T) {
	defer setUserConfigForTest(&tsshConfig{})()
	backend := rejectPtySshClient{SshClient: newFakeSshClient()}
	_, socket := newTestMuxMaster(t, backend, nil)
	client, err := dialMuxMaster(socket, time.Second)
	require.NoError(t, err)
	defer client.Close()

	files := newPassengerFiles(t)
	req := &muxNewSessionRequest{wantTTY: true, command: "true", escapeChar: kMuxEscapeCharNone}
	sessionID, err := client.newSession(req, files.stdin, files.stdout, files.stderr)
	require.NoError(t, err)

	fs := backend.SshClient.(*fakeSshClient).session(0)
	require.NotNil(t, fs)
	fs.waitStarted(t)

	assert.Equal(t, "", fs.term)
	fs.finish(0)

	ttyFail := false
	assert.Equal(t, 0, client.waitExit(sessionID, func() { ttyFail = true }))
	assert.True(t, ttyFail)
}

func TestMuxPassengerStdioForward(t *testing.T) {
	defer setUserConfigForTest(&tsshConfig{})()
	backend := newFakeSshClient()
	var dialed string
	backend.dialFn = func(network, addr string) (net.Conn, error) {
		dialed = addr
		local, remote := net.Pipe()
		go func() {
			_, _ = io.Copy(remote, remote)
			_ = remote.Close()
		}()
		return local, nil
	}
	m, socket := newTestMuxMaster(t, backend, nil)
	client, err := dialMuxMaster(socket, time.Second)
	require.NoError(t, err)
	defer client.Close()

	files := newPassengerFiles(t)
	_, err = client.stdioForward("10.0.0.1", 22, files.stdin, files.stdout)
	require.NoError(t, err)
	assert.Equal(t, "10.0.0.1:22", dialed)
	// a running stdio forward is a connected client
	waitFor(t, "one stdio forward client", func() bool { return m.clientCount() == 1 })
	_, err = files.stdinW.Write([]byte("SSH-2.0-test"))
	require.NoError(t, err)
	assert.Equal(t, "SSH-2.0-test", readAllWithTimeout(t, files.stdoutR, 12))

	client.Close()
	waitFor(t, "stdio forward client gone", func() bool { return m.clientCount() == 0 })
}

func TestMuxMasterCloseEndsStdioForward(t *testing.T) {
	defer setUserConfigForTest(&tsshConfig{})()
	backend := newFakeSshClient()
	backend.dialFn = func(network, addr string) (net.Conn, error) {
		local, remote := net.Pipe()
		go func() {
			_, _ = io.Copy(io.Discard, remote)
			_ = remote.Close()
		}()
		return local, nil
	}
	m, socket := newTestMuxMaster(t, backend, nil)
	client, err := dialMuxMaster(socket, time.Second)
	require.NoError(t, err)
	defer client.Close()

	files := newPassengerFiles(t)
	_, err = client.stdioForward("10.0.0.1", 22, files.stdin, files.stdout)
	require.NoError(t, err)
	waitFor(t, "one stdio forward client", func() bool { return m.clientCount() == 1 })

	// closing the control master tears the forwarding down: the client sees EOF
	m.Close()
	assert.Equal(t, 0, m.clientCount())
	buf := make([]byte, 1)
	_ = client.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err = client.conn.Read(buf)
	assert.ErrorIs(t, err, io.EOF)
}

func freeLocalPort(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := listener.Addr().(*net.TCPAddr).Port
	_ = listener.Close()
	return port
}

func TestMuxPassengerOpenAndCloseForward(t *testing.T) {
	defer setUserConfigForTest(&tsshConfig{})()
	backend := newFakeSshClient()
	backend.dialFn = func(network, addr string) (net.Conn, error) {
		local, remote := net.Pipe()
		go func() {
			_, _ = remote.Write([]byte("fwd:" + addr))
			_ = remote.Close()
		}()
		return local, nil
	}
	_, socket := newTestMuxMaster(t, backend, nil)
	client, err := dialMuxMaster(socket, time.Second)
	require.NoError(t, err)
	defer client.Close()

	port := freeLocalPort(t)
	host := "127.0.0.1"
	req := &muxForwardRequest{ftype: kMuxFwdLocal, listenHost: host, listenPort: uint32(port), connectHost: "db", connectPort: 5432}
	_, err = client.openForward(req)
	require.NoError(t, err)
	_, err = client.openForward(req)
	require.NoError(t, err)

	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), time.Second)
	require.NoError(t, err)
	data, err := io.ReadAll(conn)
	require.NoError(t, err)
	assert.Equal(t, "fwd:db:5432", string(data))
	_ = conn.Close()

	require.NoError(t, client.closeForward(req))
	assert.Error(t, client.closeForward(req))
	_, err = net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), 500*time.Millisecond)
	assert.Error(t, err, "listener must be closed after cancel")

	// remote forwardings register a listener on the backend
	remote := &muxForwardRequest{ftype: kMuxFwdRemote, listenHost: "0.0.0.0", listenPort: 9000, connectHost: "localhost", connectPort: 80}
	bindPort, err := client.openForward(remote)
	require.NoError(t, err)
	assert.Equal(t, uint32(9000), bindPort)
	assert.NotNil(t, backend.listener("tcp|0.0.0.0:9000"))

	remote = &muxForwardRequest{ftype: kMuxFwdRemote, listenHost: "0.0.0.0", listenPort: 0, connectHost: "localhost", connectPort: 80}
	bindPort1, err := client.openForward(remote)
	require.NoError(t, err)
	assert.NotZero(t, bindPort1)
	bindPort2, err := client.openForward(remote)
	require.NoError(t, err)
	assert.Equal(t, bindPort1, bindPort2)

	// Close using the original port 0, not the allocated port.
	require.NoError(t, client.closeForward(remote))
	listener := backend.listener("tcp|" + joinHostPort("0.0.0.0", int(bindPort1)))
	require.NotNil(t, listener)
	select {
	case <-listener.done:
		// Listener is closed.
	default:
		t.Fatal("listener was not closed")
	}
}

func TestMuxPassengerEligibility(t *testing.T) {
	tests := []struct {
		name         string
		param        *sshParam
		tsshMaster   bool
		udpTransport bool
		want         bool
	}{
		{
			name:  "regular session",
			param: &sshParam{args: &sshArgs{allowPassenger: true}, udpMode: kUdpModeNo},
			want:  true,
		},
		{
			name:  "passenger not allowed",
			param: &sshParam{args: &sshArgs{}, udpMode: kUdpModeNo},
		},
		{
			name:  "jump host",
			param: &sshParam{args: &sshArgs{allowPassenger: true}, udpMode: kUdpModeNo, asProxy: true},
		},
		{
			name: "UDP without tssh control master",
			param: &sshParam{
				args: &sshArgs{allowPassenger: true}, udpMode: kUdpModeYes,
			},
		},
		{
			name: "UDP without UDP transport",
			param: &sshParam{
				args: &sshArgs{allowPassenger: true}, udpMode: kUdpModeYes,
			},
			tsshMaster: true,
		},
		{
			name: "UDP through tssh control master",
			param: &sshParam{
				args: &sshArgs{allowPassenger: true}, udpMode: kUdpModeYes,
			},
			tsshMaster:   true,
			udpTransport: true,
			want:         true,
		},
		{
			name: "UDP attach mode",
			param: &sshParam{
				args: &sshArgs{allowPassenger: true}, udpMode: kUdpModeYes, attachMode: true,
			},
			tsshMaster:   true,
			udpTransport: true,
		},
		{
			name: "file upload",
			param: &sshParam{args: &sshArgs{
				allowPassenger: true, UploadFile: multiStr{values: []string{"file"}},
			}, udpMode: kUdpModeNo},
		},
		{
			name:  "install trzsz",
			param: &sshParam{args: &sshArgs{allowPassenger: true, InstallTrzsz: true}, udpMode: kUdpModeNo},
		},
		{
			name:  "install tsshd",
			param: &sshParam{args: &sshArgs{allowPassenger: true, InstallTsshd: true}, udpMode: kUdpModeNo},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, muxPassengerEligible(tt.param, tt.tsshMaster, tt.udpTransport))
		})
	}
}

// TestRunAsMuxPassenger runs a login as a passenger of a tssh control master
// using this process's standard streams.
func TestRunAsMuxPassenger(t *testing.T) {
	defer setUserConfigForTest(&tsshConfig{})()
	backend := newFakeSshClient()
	m, socket := newTestMuxMaster(t, backend, nil)

	// Replace the process stdio with pipes for the duration of the test.
	oriStdin, oriStdout, oriStderr := os.Stdin, os.Stdout, os.Stderr
	files := newPassengerFiles(t)
	os.Stdin, os.Stdout, os.Stderr = files.stdin, files.stdout, files.stderr
	defer func() { os.Stdin, os.Stdout, os.Stderr = oriStdin, oriStdout, oriStderr }()

	args := &sshArgs{
		Destination:    "e2e-target",
		Command:        "uname",
		ControlPath:    socket,
		allowPassenger: true,
		Option: sshOption{options: map[string][]string{
			"controlmaster": {"no"},
			"forwardx11":    {"no"},
			"forwardagent":  {"no"},
			"enabletrzsz":   {"no"},
		}},
	}
	param, err := getSshParam(args, false)
	require.NoError(t, err)

	type result struct {
		code    int
		handled bool
		err     error
	}
	done := make(chan result, 1)
	go func() {
		param.ctrlSocket = socket
		mc, err := dialMuxMaster(socket, time.Second)
		if err != nil {
			done <- result{err: err}
			return
		}
		runAsMuxPassenger(mc, param)
		done <- result{code: param.muxExitCode, handled: param.muxHandled}
	}()

	waitFor(t, "one passenger", func() bool { return m.clientCount() == 1 })

	fs := backend.session(0)
	require.NotNil(t, fs)
	fs.waitStarted(t)
	assert.Equal(t, "uname", fs.cmd)
	assert.Empty(t, fs.term)

	// stdin reaches the remote command.
	input := []byte("input")
	_, err = files.stdinW.Write(input)
	require.NoError(t, err)

	got := make([]byte, len(input))
	_, err = io.ReadFull(fs.stdinR, got)
	require.NoError(t, err)
	assert.Equal(t, input, got)

	// Remote stdout and stderr reach the corresponding local streams.
	_, err = fs.stdoutW.Write([]byte("Darwin\n"))
	require.NoError(t, err)
	_, err = fs.stderrW.Write([]byte("warning\n"))
	require.NoError(t, err)

	assert.Equal(t, "Darwin\n", readAllWithTimeout(t, files.stdoutR, len("Darwin\n")))
	assert.Equal(t, "warning\n", readAllWithTimeout(t, files.stderrR, len("warning\n")))

	// Closing local stdin must deliver EOF to the remote command.
	require.NoError(t, files.stdinW.Close())

	type readResult struct {
		data []byte
		err  error
	}
	stdinDone := make(chan readResult, 1)
	go func() {
		data, err := io.ReadAll(fs.stdinR)
		stdinDone <- readResult{data: data, err: err}
	}()

	select {
	case r := <-stdinDone:
		require.NoError(t, r.err)
		assert.Empty(t, r.data)
	case <-time.After(5 * time.Second):
		_ = fs.stdinR.Close()
		t.Fatal("timeout waiting for remote stdin EOF")
	}

	fs.finish(5)

	select {
	case r := <-done:
		require.NoError(t, r.err)
		require.True(t, r.handled)
		assert.Equal(t, 5, r.code)
	case <-time.After(5 * time.Second):
		t.Fatal("passenger did not finish")
	}

	waitFor(t, "passenger gone", func() bool { return m.clientCount() == 0 })

	// A jump-host hop cannot use passenger mode.
	param.asProxy, param.muxHandled = true, false
	mc, err := dialMuxMaster(socket, time.Second)
	require.NoError(t, err)

	runAsMuxPassenger(mc, param)
	assert.False(t, param.muxHandled)

	// The ineligible request must not create another remote session.
	assert.Nil(t, backend.session(1))
	waitFor(t, "passenger gone", func() bool { return m.clientCount() == 0 })
}

func TestMuxPassengerClientClose(t *testing.T) {
	tests := []struct {
		name            string
		req             *muxNewSessionRequest
		checkExitStatus bool
	}{
		{
			name: "shell",
			req: &muxNewSessionRequest{
				escapeChar: kMuxEscapeCharNone,
			},
		},
		{
			name: "command",
			req: &muxNewSessionRequest{
				command:    "sleep",
				escapeChar: kMuxEscapeCharNone,
			},
			checkExitStatus: true,
		},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			defer setUserConfigForTest(&tsshConfig{})()

			backend := newFakeSshClient()
			m, socket := newTestMuxMaster(t, backend, nil)

			client, err := dialMuxMaster(socket, time.Second)
			require.NoError(t, err)
			defer client.Close()

			files := newPassengerFiles(t)
			sessionID, err := client.newSession(
				tt.req, files.stdin, files.stdout, files.stderr,
			)
			require.NoError(t, err)

			fs := backend.session(0)
			require.NotNil(t, fs)
			fs.waitStarted(t)
			waitFor(t, "one passenger", func() bool {
				return m.clientCount() == 1
			})

			// Closing the passenger's mux connection must close its remote session.
			client.Close()

			waitFor(t, "backend session closed", func() bool {
				fs.mu.Lock()
				defer fs.mu.Unlock()
				return fs.closed
			})
			waitFor(t, "passenger gone", func() bool {
				return m.clientCount() == 0
			})

			if tt.checkExitStatus {
				// A disconnected client cannot receive the session exit status.
				assert.Equal(t, 255, client.waitExit(sessionID, nil))
			}
		})
	}
}

func TestMuxPassengerAgentAndX11Requests(t *testing.T) {
	defer setUserConfigForTest(&tsshConfig{})()

	backend := newFakeSshClient()
	m, socket := newTestMuxMaster(t, backend, nil)

	// Enable forwarding on the control master.
	m.param.args.Option = sshOption{options: map[string][]string{
		"forwardagent": {"yes"},
		"forwardx11":   {"yes"},
	}}

	// Use a non-existent agent socket to verify that forwarding setup
	// does not connect to the socket before an agent channel is opened.
	agentSocket := filepath.Join(t.TempDir(), "agent")
	t.Setenv("SSH_AUTH_SOCK", agentSocket)
	t.Setenv("DISPLAY", "")

	client, err := dialMuxMaster(socket, time.Second)
	require.NoError(t, err)
	defer client.Close()

	files := newPassengerFiles(t)
	req := &muxNewSessionRequest{
		command:    "true",
		wantAgent:  true,
		wantX11:    true,
		escapeChar: kMuxEscapeCharNone,
	}
	sessionID, err := client.newSession(req, files.stdin, files.stdout, files.stderr)
	require.NoError(t, err)

	fs := backend.session(0)
	require.NotNil(t, fs)
	fs.waitStarted(t)

	fs.mu.Lock()
	requests := append([]string(nil), fs.requests...)
	fs.mu.Unlock()

	// Agent forwarding is requested and its channel handler is registered,
	// even though the local agent socket is not available yet.
	assert.Contains(t, requests, kAgentRequestName)
	assert.NotNil(t, backend.channel(kAgentChannelType),
		"agent channels must be handled on the control master connection")

	// X11 forwarding is unavailable without DISPLAY, but the session still runs.
	assert.NotContains(t, requests, kX11RequestName)
	assert.Nil(t, backend.channel(kX11ChannelType))

	fs.finish(0)
	assert.Equal(t, 0, client.waitExit(sessionID, nil))
}

type muxSessionOpenedGateWriter struct {
	conn   *net.UnixConn
	opened chan struct{}
	resume chan struct{}
}

func (w *muxSessionOpenedGateWriter) Write(data []byte) (int, error) {
	n, err := w.conn.Write(data)
	if err == nil && n == len(data) && len(data) >= 8 &&
		binary.BigEndian.Uint32(data[4:8]) == kMuxSSessionOpened {
		close(w.opened)
		<-w.resume
	}
	return n, err
}

func TestMuxPassengerTerminalModes(t *testing.T) {
	defer setUserConfigForTest(&tsshConfig{})()

	backend := newFakeSshClient()
	m, _ := newTestMuxMaster(t, backend, nil)
	m.param.args.Option = sshOption{
		options: map[string][]string{"enabletrzsz": {"no"}},
	}

	// Create a Unix socket pair so the test can pause the master after it
	// writes MUX_S_SESSION_OPENED but before it continues starting the session.
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	require.NoError(t, err)

	serverFile := os.NewFile(uintptr(fds[0]), "server")
	clientFile := os.NewFile(uintptr(fds[1]), "client")
	serverRaw, err := net.FileConn(serverFile)
	require.NoError(t, err)
	clientRaw, err := net.FileConn(clientFile)
	require.NoError(t, err)
	_ = serverFile.Close()
	_ = clientFile.Close()

	serverConn, ok := serverRaw.(*net.UnixConn)
	require.True(t, ok)
	clientConn, ok := clientRaw.(*net.UnixConn)
	require.True(t, ok)
	defer func() {
		_ = serverConn.Close()
		_ = clientConn.Close()
	}()

	ptmx, tty, err := pty.Open()
	require.NoError(t, err)
	defer func() {
		_ = ptmx.Close()
		_ = tty.Close()
	}()

	files := newPassengerFiles(t)

	gate := &muxSessionOpenedGateWriter{
		conn:   serverConn,
		opened: make(chan struct{}),
		resume: make(chan struct{}),
	}
	released := false
	release := func() {
		if !released {
			close(gate.resume)
			released = true
		}
	}
	defer release()

	beforeModes := ssh.TerminalModes{
		ssh.ECHO:          1,
		ssh.TTY_OP_ISPEED: 9600,
	}
	afterModes := ssh.TerminalModes{
		ssh.ECHO:          0,
		ssh.TTY_OP_ISPEED: 115200,
	}

	oldGetTerminalModes := getTerminalModes
	getTerminalModes = func(uintptr) (ssh.TerminalModes, error) {
		select {
		case <-gate.opened:
			return afterModes, nil
		default:
			return beforeModes, nil
		}
	}
	t.Cleanup(func() {
		getTerminalModes = oldGetTerminalModes
	})

	rid := uint32(1)
	body := muxBuildMessage(
		kMuxCNewSession, rid, "",
		muxBool(true), muxBool(false), muxBool(false), muxBool(false),
		uint32(kMuxEscapeCharNone), "xterm-256color", "true",
	)[8:]

	writer := &muxPacketWriter{w: gate}
	handlerDone := make(chan struct{})
	go func() {
		m.handleNewSession(serverConn, &muxTsshInfo{}, writer, os.Getpid(), rid, body)
		close(handlerDone)
	}()

	// Pass a terminal as stdin and pipes as stdout/stderr.
	for _, file := range []*os.File{tty, files.stdout, files.stderr} {
		require.NoError(t, muxSendFd(clientConn, int(file.Fd())))
	}

	// Wait until the master has actually written MUX_S_SESSION_OPENED.
	msgType, replyBody, err := muxReadMessage(clientConn)
	require.NoError(t, err)
	require.Equal(t, kMuxSSessionOpened, msgType)

	replyID, ok := muxReadUint32(&replyBody)
	require.True(t, ok)
	require.Equal(t, rid, replyID)
	_, ok = muxReadUint32(&replyBody)
	require.True(t, ok)

	select {
	case <-gate.opened:
	case <-time.After(5 * time.Second):
		t.Fatal("master did not write MUX_S_SESSION_OPENED")
	}

	// Match the real passenger client: switch the terminal to raw mode
	// after receiving MUX_S_SESSION_OPENED.
	state, err := term.MakeRaw(int(tty.Fd()))
	require.NoError(t, err)
	defer func() {
		_ = term.Restore(int(tty.Fd()), state)
	}()

	// Allow the master to continue and request the remote pty.
	release()

	fs := backend.session(0)
	require.NotNil(t, fs)
	fs.waitStarted(t)

	fs.mu.Lock()
	gotModes := make(ssh.TerminalModes, len(fs.modes))
	for k, v := range fs.modes {
		gotModes[k] = v
	}
	fs.mu.Unlock()

	fs.finish(0)

	select {
	case <-handlerDone:
	case <-time.After(5 * time.Second):
		t.Fatal("passenger handler did not exit")
	}

	assert.Equal(t, beforeModes, gotModes, "RequestPty must receive the terminal modes read before MUX_S_SESSION_OPENED")
}

func TestMuxPassengerInitialResize(t *testing.T) {
	defer setUserConfigForTest(&tsshConfig{})()

	oldStdin, oldIsTerminal := os.Stdin, isTerminal
	oldWatcher := onTerminalResize
	oldWidth := currentTerminalWidth.Load()
	t.Cleanup(func() {
		os.Stdin = oldStdin
		isTerminal = oldIsTerminal
		onTerminalResize = oldWatcher
		currentTerminalWidth.Store(oldWidth)
	})

	ptmx, tty, err := pty.Open()
	require.NoError(t, err)
	defer func() {
		_ = ptmx.Close()
		_ = tty.Close()
	}()

	const width, height = 80, 24
	require.NoError(t, pty.Setsize(ptmx, &pty.Winsize{
		Rows: height,
		Cols: width,
	}))

	os.Stdin = tty
	isTerminal = true

	backend := newFakeSshClient()
	m, socket := newTestMuxMaster(t, backend, nil)
	m.param.args.Option = sshOption{
		options: map[string][]string{"enabletrzsz": {"no"}},
	}

	mc, err := dialMuxMaster(socket, time.Second)
	require.NoError(t, err)
	defer mc.Close()

	var notifyCount int
	sessIO, err := newPassengerSessionIO(os.Getpid(), true, true, func() error {
		notifyCount++
		return nil
	})
	require.NoError(t, err)
	defer sessIO.Close()

	// Verify the initial size is applied to both the pty and the cached state.
	gotWidth, gotHeight, ok := sessIO.terminalSize()
	require.True(t, ok)
	assert.Equal(t, width, gotWidth)
	assert.Equal(t, height, gotHeight)

	gotWidth, gotHeight, err = term.GetSize(int(sessIO.passengerMaster.Fd()))
	require.NoError(t, err)
	assert.Equal(t, width, gotWidth)
	assert.Equal(t, height, gotHeight)

	// Simulate the initial terminal resize notification synchronously.
	var resizeFn func(int, int)
	onTerminalResize = func(fn func(int, int)) {
		resizeFn = fn
		fn(width, height)
	}

	param := &sshParam{
		args:          &sshArgs{Destination: "test-host"},
		requestTTY:    true,
		remoteCommand: "sleep",
	}

	_, err = openMuxPassengerSession(mc, param, sessIO, nil)
	require.NoError(t, err)

	fs := backend.session(0)
	require.NotNil(t, fs)
	fs.waitStarted(t)
	waitFor(t, "one passenger", func() bool { return m.clientCount() == 1 })

	// The initial size must not cause an unnecessary SIGWINCH notification.
	assert.Equal(t, 0, notifyCount)
	assert.Equal(t, int32(width), currentTerminalWidth.Load())

	require.NotNil(t, resizeFn)

	// An actual size change must update the pty and notify the control master.
	resizeFn(width+1, height)
	assert.Equal(t, 1, notifyCount)

	gotWidth, gotHeight, ok = sessIO.terminalSize()
	require.True(t, ok)
	assert.Equal(t, width+1, gotWidth)
	assert.Equal(t, height, gotHeight)

	gotWidth, gotHeight, err = term.GetSize(int(sessIO.passengerMaster.Fd()))
	require.NoError(t, err)
	assert.Equal(t, width+1, gotWidth)
	assert.Equal(t, height, gotHeight)

	mc.Close()
	waitFor(t, "backend session closed", func() bool {
		fs.mu.Lock()
		defer fs.mu.Unlock()
		return fs.closed
	})
	waitFor(t, "passenger gone", func() bool {
		return m.clientCount() == 0
	})
}

func TestMuxPassengerPtyStdoutEOFOnExit(t *testing.T) {
	defer setUserConfigForTest(&tsshConfig{})()
	backend := newFakeSshClient()
	m, socket := newTestMuxMaster(t, backend, nil)

	ptmx, tty, err := pty.Open()
	require.NoError(t, err)
	defer func() {
		_ = ptmx.Close()
		_ = tty.Close()
	}()
	require.NoError(t, pty.Setsize(ptmx, &pty.Winsize{Rows: 24, Cols: 80}))

	client, err := dialMuxMaster(socket, time.Second)
	require.NoError(t, err)
	defer client.Close()

	req := &muxNewSessionRequest{
		wantTTY:    true,
		term:       "xterm-256color",
		escapeChar: kMuxEscapeCharNone,
	}
	sessionID, err := client.newSession(req, tty, tty, tty)
	require.NoError(t, err)

	// Match real passenger behavior (activatePassengerPTY): close the local slave
	// reference once the control master has received it, leaving only the master's
	// FDs keeping the PTY slave alive.
	require.NoError(t, tty.Close())

	fs := backend.session(0)
	require.NotNil(t, fs)
	fs.waitStarted(t)

	// Ensure stdio forwarding is active without writing anything to ptmx
	// (no Enter keystroke), so the control master's stdin goroutine stays
	// blocked in Read().
	_, err = fs.stdoutW.Write([]byte("ready"))
	require.NoError(t, err)
	assert.Equal(t, "ready", readAllWithTimeout(t, ptmx, 5))

	eofCh := make(chan error, 1)
	go func() {
		buf := make([]byte, 64)
		for {
			_, err := ptmx.Read(buf)
			if err != nil {
				eofCh <- err
				return
			}
		}
	}()

	fs.finish(0)
	assert.Equal(t, 0, client.waitExit(sessionID, nil))
	waitFor(t, "passenger gone", func() bool { return m.clientCount() == 0 })

	select {
	case err := <-eofCh:
		// macOS/BSD returns io.EOF; Linux returns EIO when the last slave FD closes.
		assert.True(t, errors.Is(err, io.EOF) || errors.Is(err, syscall.EIO),
			"expected EOF or EIO on ptmx after session exit, got: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for pty stdout EOF after session exit (slave fd still open in master)")
	}
}

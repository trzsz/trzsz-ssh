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
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/muesli/cancelreader"
	"golang.org/x/crypto/ssh"
	"golang.org/x/term"
)

// muxNewSessionRequest is the body of MUX_C_NEW_SESSION.
type muxNewSessionRequest struct {
	wantTTY    bool
	wantX11    bool
	wantAgent  bool
	subsystem  bool
	escapeChar uint32
	term       string
	command    string
	envs       []string
	trzszOpts  *trzszOptions
}

func parseMuxNewSessionRequest(body []byte) (*muxNewSessionRequest, error) {
	req := &muxNewSessionRequest{}
	if _, ok := muxReadString(&body); !ok { // reserved
		return nil, errors.New("missing reserved field")
	}

	var flags [4]uint32
	for i := range flags {
		v, ok := muxReadUint32(&body)
		if !ok {
			return nil, errors.New("missing session flags")
		}
		flags[i] = v
	}
	req.wantTTY, req.wantX11, req.wantAgent, req.subsystem = flags[0] != 0, flags[1] != 0, flags[2] != 0, flags[3] != 0

	var ok bool
	if req.escapeChar, ok = muxReadUint32(&body); !ok {
		return nil, errors.New("missing escape char")
	}
	if req.term, ok = muxReadString(&body); !ok {
		return nil, errors.New("missing terminal type")
	}
	if req.command, ok = muxReadString(&body); !ok {
		return nil, errors.New("missing command")
	}

	for len(body) > 0 {
		env, ok := muxReadString(&body)
		if !ok {
			return nil, errors.New("invalid environment string")
		}

		if strings.HasPrefix(env, kMuxTrzszOptionsEnvPrefix) {
			if req.trzszOpts != nil {
				return nil, errors.New("duplicate trzsz options")
			}
			var opts trzszOptions
			if err := json.Unmarshal([]byte(env[len(kMuxTrzszOptionsEnvPrefix):]), &opts); err != nil {
				return nil, fmt.Errorf("parse trzsz options failed: %v", err)
			}
			req.trzszOpts = &opts
			continue
		}

		req.envs = append(req.envs, env)
	}

	return req, nil
}

// muxPassenger is one passenger mode session: a remote session running on the
// file descriptors received from the client.
type muxPassenger struct {
	master    *muxMaster
	id        uint32
	pid       int
	conn      *net.UnixConn
	writer    *muxPacketWriter
	stdin     *os.File
	stdout    *os.File
	stderr    *os.File
	session   SshSession
	tty       atomic.Bool
	subsystem bool

	stdinReader  io.Reader
	cancelReader cancelreader.CancelReader

	// clientInfo contains the tssh metadata advertised by the mux client.
	// It is nil when the client does not advertise a tssh extension.
	clientInfo *muxTsshInfo

	// escapeChar is the escape char requested by the mux client.
	// kMuxEscapeCharNone disables the console escape sequence.
	escapeChar uint32

	// io manages this passenger's I/O streams and terminal resize callbacks.
	io    *sessionIO
	ioMu  sync.Mutex
	ioFwd *stdioForwarder

	// trzszOpts contains trzsz settings supplied by the mux client.
	trzszOpts *trzszOptions

	// isTerminal indicates whether the stdin file descriptor received from the mux client is a terminal.
	isTerminal bool

	closed    atomic.Bool
	closeOnce sync.Once
	done      chan struct{}
}

// recvMuxFds receives one file descriptor per name from the client.
func recvMuxFds(conn *net.UnixConn, names ...string) ([]*os.File, error) {
	if err := conn.SetReadDeadline(time.Now().Add(kMuxHandshakeTimeout)); err != nil {
		return nil, fmt.Errorf("set receive fd deadline failed: %v", err)
	}

	files := make([]*os.File, 0, len(names))

	closeFiles := func() {
		for _, file := range files {
			_ = file.Close()
		}
	}

	for _, name := range names {
		file, err := muxRecvFd(conn, name)
		if err != nil {
			closeFiles()
			return nil, err
		}
		files = append(files, file)
	}

	if err := conn.SetReadDeadline(time.Time{}); err != nil {
		closeFiles()
		return nil, fmt.Errorf("clear receive fd deadline failed: %v", err)
	}

	return files, nil
}

func (m *muxMaster) nextPassengerID() uint32 {
	return m.passengerSeq.Add(1)
}

// muxPassengerInput exposes the passenger input as a terminal file
// while preserving the passenger's cancelable reader.
type muxPassengerInput struct {
	reader io.Reader
	file   *os.File
}

// Ensure muxPassengerInput implements both terminal and cancelreader file interfaces.
var _ cancelreader.File = (*muxPassengerInput)(nil)

func (r *muxPassengerInput) Read(p []byte) (int, error) {
	return r.reader.Read(p)
}

func (r *muxPassengerInput) Write(p []byte) (int, error) {
	return r.file.Write(p)
}

// Close does not close the underlying reader or file, which are owned by muxPassenger.
func (r *muxPassengerInput) Close() error {
	return nil
}

func (r *muxPassengerInput) Fd() uintptr {
	return r.file.Fd()
}

func (r *muxPassengerInput) Name() string {
	return r.file.Name()
}

// handleNewSession serves MUX_C_NEW_SESSION on conn.
func (m *muxMaster) handleNewSession(conn *net.UnixConn, clientInfo *muxTsshInfo, writer *muxPacketWriter, pid int, rid uint32, body []byte) {
	req, err := parseMuxNewSessionRequest(body)
	if err != nil {
		debug("control master: parse session request failed: %v", err)
		_ = writer.writeMuxMessage(kMuxSFailure, rid, fmt.Sprintf("invalid session request: %v", err))
		return
	}

	files, err := recvMuxFds(conn, "mux-stdin", "mux-stdout", "mux-stderr")
	if err != nil {
		debug("control master: receive fd failed: %v", err)
		_ = writer.writeMuxMessage(kMuxSFailure, rid, err.Error())
		return
	}

	p := &muxPassenger{
		master:     m,
		id:         m.nextPassengerID(),
		pid:        pid,
		conn:       conn,
		writer:     writer,
		stdin:      files[0],
		stdout:     files[1],
		stderr:     files[2],
		clientInfo: clientInfo,
		trzszOpts:  req.trzszOpts,
		escapeChar: req.escapeChar,
		isTerminal: isTerminalFd(files[0].Fd()),
		done:       make(chan struct{}),
	}

	p.stdinReader = p.stdin
	if cr, err := cancelreader.NewReader(p.stdin); err == nil {
		p.stdinReader, p.cancelReader = cr, cr
	} else {
		debug("control master: passenger [%d] init cancel reader failed: %v", p.id, err)
	}

	// Open the remote session and prepare its streams and features.
	ttyFail, err := p.openRemoteSession(req)
	if err != nil {
		_ = writer.writeMuxMessage(kMuxSFailure, rid, err.Error())
		p.closePassenger()
		return
	}

	// Register the passenger before acknowledging the session so the master can track it during shutdown.
	if !m.addPassenger(p, conn) {
		_ = writer.writeMuxMessage(kMuxSFailure, rid, "control master closed")
		p.closePassenger()
		return
	}
	defer m.removePassenger(p)

	// Notify the client that the session has been opened.
	if err := writer.writeMuxMessage(kMuxSSessionOpened, rid, p.id); err != nil {
		p.closePassenger()
		return
	}

	// A PTY allocation failure is non-fatal; report it separately after the session-open reply.
	if ttyFail {
		_ = p.writer.writeMuxMessage(kMuxSTtyAllocFail, p.id)
	}

	p.runPassengerSession(req)
}

// openRemoteSession opens the remote session, prepares its streams and environment,
// configures forwarding, and requests a pty if needed.
func (p *muxPassenger) openRemoteSession(req *muxNewSessionRequest) (ttyFail bool, err error) {
	// new session
	session, err := p.master.client.NewSession()
	if err != nil {
		return false, fmt.Errorf("new session failed: %v", err)
	}
	p.session = session

	// session input and output
	serverOut, err := session.StdoutPipe()
	if err != nil {
		return false, fmt.Errorf("stdout pipe failed: %v", err)
	}
	serverErr, err := session.StderrPipe()
	if err != nil {
		return false, fmt.Errorf("stderr pipe failed: %v", err)
	}
	serverIn, err := session.StdinPipe()
	if err != nil {
		return false, fmt.Errorf("stdin pipe failed: %v", err)
	}

	p.io = newSessionIO(p.pid, serverIn, serverOut, serverErr, p.isTerminal, func() {
		if err := session.RedrawScreen(true); err != nil {
			debug("redraw screen failed: %v", err)
		}
	})

	param := p.master.param
	args := param.args

	// The control master provides agent and X11 forwarding to passenger sessions, as OpenSSH does.
	if req.wantAgent {
		ok, err := p.master.requestAgentForward(session)
		if err != nil {
			debug("control master: passenger [%d] agent forwarding failed: %v", p.id, err)
		} else if !ok {
			debug("control master: passenger [%d] agent forwarding is unavailable", p.id)
		}
	}
	if req.wantX11 {
		if isX11ForwardEnabled(args) {
			if err := requestX11Forward(param, p.master.client, session); err != nil {
				debug("control master: passenger [%d] %v", p.id, err)
			}
		} else {
			warning("control master: X11 forwarding is not enabled; passenger [%d] X11 forwarding request is ignored", p.id)
		}
	}

	// Apply the master's SendEnv rules to environment variables supplied by the passenger.
	rules, err := getSendEnvRules(args)
	if err != nil {
		return false, err
	}
	for _, env := range req.envs {
		name, value, _ := strings.Cut(env, "=")
		if !rules.permit(name) {
			debug("control master: passenger [%d] ignored env: %s", p.id, name)
			continue
		}
		if err := session.Setenv(name, value); err != nil {
			debug("control master: passenger [%d] set env [%s] failed: %v", p.id, name, err)
		}
	}

	setEnvs, err := getSetEnvs(args)
	if err != nil {
		return false, err
	}
	for _, env := range setEnvs {
		if err := session.Setenv(env.name, env.value); err != nil {
			debug("control master: passenger [%d] set env [%s] failed: %v", p.id, env.name, err)
		}
	}

	if !req.wantTTY {
		return false, nil
	}

	// Request the pty before acknowledging the mux session so the client's terminal
	// modes are captured before it switches the bridge pty to raw mode.
	var width, height int
	termModes := ssh.TerminalModes{}
	if p.isTerminal {
		var err error
		width, height, err = term.GetSize(int(p.stdin.Fd()))
		if err != nil {
			debug("control master: get terminal size failed: %v", err)
		} else {
			// Cache the initial size so the subsequent resize check doesn't send a redundant WindowChange.
			p.io.notifyTerminalResize(width, height)
		}

		termModes, err = getTerminalModes(p.stdin.Fd())
		if err != nil {
			debug("control master: get terminal modes failed: %v", err)
		}
	}

	termType := req.term
	if termType == "" {
		termType = os.Getenv("TERM")
		if termType == "" {
			termType = "xterm-256color"
		}
	}
	if err := p.session.RequestPty(termType, height, width, termModes); err != nil {
		debug("control master: passenger [%d] request pty failed: %v", p.id, err)
		return true, nil
	}

	p.tty.Store(true)

	// Track subsequent terminal size changes after the initial pty size has been applied.
	if p.isTerminal {
		p.io.onTerminalResize(func(width, height int) {
			_ = p.session.WindowChange(height, width)
		}, false) // RequestPty already sets the initial terminal size, so no immediate WindowChange is needed.

		// Recheck the size in case the terminal was resized while the pty was being allocated.
		p.checkWindowChange()
	}

	return false, nil
}

// runPassengerSession starts the remote operation, sets up session features,
// forwards stdio, and waits for the session to exit.
func (p *muxPassenger) runPassengerSession(req *muxNewSessionRequest) {
	// Start the requested shell, command, or subsystem.
	if err := p.startRemoteSession(req); err != nil {
		debug("control master: passenger [%d] start remote session failed: %v", p.id, err)
		p.closePassenger()
		return
	}

	// Initialize tssh-specific session features.
	if err := p.setupSessionFeatures(req); err != nil {
		debug("control master: passenger [%d] setup session features failed: %v", p.id, err)
		p.closePassenger()
		return
	}

	// Monitor the client connection.
	go p.monitorClientDisconnect()

	// Forward standard I/O.
	p.forwardSessionStdio()

	// Wait for the remote session to exit, drain pending output, and report its exit status.
	p.waitForSessionExit()
}

// startRemoteSession requests a pty if needed and starts the requested
// shell, command, or subsystem.
func (p *muxPassenger) startRemoteSession(req *muxNewSessionRequest) error {
	switch {
	case req.subsystem:
		p.subsystem = true
		return p.session.RequestSubsystem(req.command)

	case req.command != "":
		return p.session.Start(req.command)

	default:
		if err := p.session.Shell(); err != nil {
			if errors.Is(err, io.EOF) {
				debug("shell request reached EOF before reply, continuing")
				return nil
			}
			return err
		}
		return nil
	}
}

// setupSessionFeatures initializes tssh-specific features for the passenger session.
func (p *muxPassenger) setupSessionFeatures(req *muxNewSessionRequest) error {
	if req.subsystem {
		return nil
	}

	if p.tty.Load() && p.isTerminal {
		opts := p.trzszOpts
		if opts == nil {
			// OpenSSH clients omit per-session trzsz options, so use the options
			// configured for the tssh control master for these passenger sessions.
			opts = getTrzszOptions(p.master.param.args, p.tty.Load() && p.isTerminal, true)
		}

		if err := setupTrzszFilter(p.master.param, p.io, opts, p.master.client.DialTimeout); err != nil {
			return err
		}
	}

	// TODO: Show reconnect status to each passenger, discard passenger input while
	// the UDP connection is unavailable, and redraw its session after reconnection.

	return nil
}

// checkWindowChange re-reads the passenger terminal size and notifies the remote on change.
func (p *muxPassenger) checkWindowChange() {
	if !p.tty.Load() || !p.isTerminal || p.closed.Load() {
		return
	}

	width, height, err := term.GetSize(int(p.stdin.Fd()))
	if err != nil {
		return
	}

	p.io.notifyTerminalResize(width, height)
}

// monitorClientDisconnect closes the passenger when its mux client disconnects.
func (p *muxPassenger) monitorClientDisconnect() {
	buf := make([]byte, 64)
	for {
		if _, err := p.conn.Read(buf); err != nil {
			break
		}
	}

	if !p.closed.Load() {
		debug("control master: passenger [%d] disconnected", p.id)
	}
	p.closePassenger()
}

// forwardSessionStdio starts forwarding stdio between the passenger and its remote session.
func (p *muxPassenger) forwardSessionStdio() {
	tty := p.tty.Load()
	escapeChar, escapeTime := byte(0), time.Duration(0)
	if p.isTerminal && tty && p.escapeChar <= 0xff {
		escapeChar, escapeTime = byte(p.escapeChar), getConsoleEscapeTime(p.master.param.args)
	}

	f := &stdioForwarder{
		localStdin:  &muxPassengerInput{reader: p.stdinReader, file: p.stdin},
		localStdout: p.stdout,
		localStderr: p.stderr,

		sessIO:     p.io,
		requestTTY: tty,

		// The passenger manages foreground checks and raw mode in its own process.
		// The control master cannot access the client's terminal.
		fgRawCtrl: nil,

		escapeChar: escapeChar,
		escapeTime: escapeTime,

		// OpenSSH mux clients cannot be safely suspended with Ctrl+Z.
		disableSuspend: p.clientInfo == nil,

		// The passenger session cannot be detached from this console.
		allowDetach: false,

		forceExitFn: func(bool, string) {
			debug("control master: passenger [%d] force exit requested", p.id)
			p.closePassenger()
		},

		isClosed: func() bool {
			return p.closed.Load()
		},

		logPrefix: fmt.Sprintf("control master: passenger [%d] session", p.id),
	}

	p.ioMu.Lock()
	if p.closed.Load() {
		p.ioMu.Unlock()
		return
	}

	f.forwardStdio()
	p.ioFwd = f

	p.ioMu.Unlock()
}

// waitForSessionExit waits for the remote operation to finish, drains pending output,
// sends the exit message, and releases the passenger resources.
func (p *muxPassenger) waitForSessionExit() {
	code := 0
	if p.subsystem {
		// TODO: Remove this workaround once golang/go#35025 is fixed.
		// RequestSubsystem does not mark the session as started, so Session.Wait
		// cannot be used. Wait for forwarded output to finish and report exit code 0.
		select {
		case <-p.waitForOutput():
		case <-p.done:
			return
		}
	} else {
		// Wait for the remote session to finish, or for the passenger to disconnect.
		waited := make(chan struct{})
		go func() {
			_ = p.session.Wait()
			close(waited)
		}()

		select {
		case <-waited:
		case <-p.done:
			return
		}

		// Drain pending output before reporting the exit status.
		select {
		case <-p.waitForOutput():
		case <-time.After(kMuxOutputDrainTimeout):
			debug("control master: passenger [%d] output drain timeout", p.id)
		}

		code = p.session.GetExitCode()
	}

	if !p.closed.Load() {
		_ = p.writer.writeMuxMessage(kMuxSExitMessage, p.id, uint32(code))
	}

	p.closePassenger()
}

// waitForOutput returns a channel that is closed when all forwarded output has been delivered.
func (p *muxPassenger) waitForOutput() <-chan struct{} {
	p.ioMu.Lock()
	ioFwd := p.ioFwd
	p.ioMu.Unlock()

	done := make(chan struct{})
	go func() {
		if ioFwd != nil {
			ioFwd.waitOutput()
		}
		close(done)
	}()
	return done
}

// closePassenger closes the passenger session and releases its resources.
func (p *muxPassenger) closePassenger() {
	p.closeOnce.Do(func() {
		p.closed.Store(true)
		close(p.done)

		if p.io != nil {
			p.io.Close()
		}
		if p.session != nil {
			_ = p.session.Close()
		}

		if p.cancelReader != nil {
			p.cancelReader.Cancel()

			p.ioMu.Lock()
			ioFwd := p.ioFwd
			p.ioMu.Unlock()
			if ioFwd != nil {
				ioFwd.waitInput()
			}

			_ = p.cancelReader.Close()
		}

		for _, f := range []*os.File{p.stdin, p.stdout, p.stderr} {
			if f != nil {
				_ = f.Close()
			}
		}

		_ = p.conn.Close()
	})
}

// notifyMuxPassengersConnLost displays a connection-lost status in each passenger
// session served by a control master that uses this client. The status remains
// until the connection is restored or the passenger disconnects.
func notifyMuxPassengersConnLost(client *sshUdpClient) {
	muxMastersMu.Lock()
	masters := append([]*muxMaster(nil), muxMasters...)
	muxMastersMu.Unlock()

	for _, m := range masters {
		if m.client != SshClient(client) {
			continue
		}

		m.connMu.Lock()
		passengers := make([]*muxPassenger, 0, len(m.passengers))
		for _, p := range m.passengers {
			passengers = append(passengers, p)
		}
		m.connMu.Unlock()

		for _, p := range passengers {
			if p.tty.Load() {
				go writeConnLostStatus(p.stderr, client, func() bool { return !p.closed.Load() })
			}
		}
	}
}

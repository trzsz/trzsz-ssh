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
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// muxClient is a connection to a control master speaking the mux protocol.
type muxClient struct {
	conn    *net.UnixConn
	closed  atomic.Bool
	nextRid atomic.Uint32

	// tsshMaster indicates whether the control master advertised the tssh hello extension.
	tsshMaster bool

	// udpTransport indicates whether the tssh control master uses UDP for its upstream connection.
	udpTransport bool

	// masterPID is the process ID reported by the control master via ALIVE_CHECK.
	masterPID uint32
}

// dialMuxMaster connects to the control socket and completes the mux hello exchange.
func dialMuxMaster(socket string, timeout time.Duration) (*muxClient, error) {
	conn, err := net.DialTimeout("unix", socket, timeout)
	if err != nil {
		return nil, err
	}

	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		_ = conn.Close()
		return nil, errors.New("control socket is not a unix socket")
	}

	c := &muxClient{conn: unixConn}
	_ = conn.SetDeadline(time.Now().Add(kMuxHandshakeTimeout))
	if err := c.hello(); err != nil {
		_ = conn.Close()
		return nil, err
	}

	c.masterPID, err = c.aliveCheck()
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("control master alive check failed: %v", err)
	}

	_ = conn.SetDeadline(time.Time{})
	return c, nil
}

func (c *muxClient) Close() {
	if !c.closed.CompareAndSwap(false, true) {
		return
	}
	_ = c.conn.Close()
}

func (c *muxClient) rid() uint32 {
	return c.nextRid.Add(1)
}

// hello exchanges mux hello messages and records the tssh metadata advertised
// by the control master.
func (c *muxClient) hello() error {
	clientInfo := &muxTsshInfo{Version: kMuxTsshProtocolVersion}
	infoJson, err := json.Marshal(clientInfo)
	if err != nil {
		return fmt.Errorf("marshal tssh info [%#v] failed: %v", clientInfo, err)
	}

	if err := muxWriteMessage(c.conn, kMuxMsgHello, kMuxProtocolVersion, kMuxHelloExtTssh, string(infoJson)); err != nil {
		return fmt.Errorf("write mux hello failed: %v", err)
	}

	msgType, body, err := muxReadMessage(c.conn)
	if err != nil {
		return fmt.Errorf("read mux hello failed: %v", err)
	}
	if msgType != kMuxMsgHello {
		return fmt.Errorf("expected mux hello, got 0x%08x", msgType)
	}
	version, ok := muxReadUint32(&body)
	if !ok {
		return errors.New("mux hello missing protocol version")
	}
	if version != kMuxProtocolVersion {
		return fmt.Errorf("unsupported mux protocol version %d", version)
	}

	var tsshInfoSeen bool
	for len(body) > 0 {
		name, ok := muxReadString(&body)
		if !ok {
			return errors.New("invalid mux hello extension name")
		}
		value, ok := muxReadString(&body)
		if !ok {
			return errors.New("invalid mux hello extension value")
		}

		if name != kMuxHelloExtTssh {
			continue
		}

		if tsshInfoSeen {
			return errors.New("duplicate tssh mux hello extension")
		}
		tsshInfoSeen = true

		var serverInfo muxTsshInfo
		if err := json.Unmarshal([]byte(value), &serverInfo); err != nil {
			return fmt.Errorf("unmarshal tssh info [%s] failed: %v", value, err)
		}
		if serverInfo.Version == 0 {
			return errors.New("tssh mux hello extension missing version")
		}

		switch serverInfo.Transport {
		case kMuxTsshTransportTCP:
			c.udpTransport = false
		case kMuxTsshTransportUDP:
			c.udpTransport = true
		default:
			return fmt.Errorf("unknown tssh transport %q", serverInfo.Transport)
		}

		c.tsshMaster = true
	}

	return nil
}

// request sends one mux request and returns the reply type and the body following the request id.
func (c *muxClient) request(msgType uint32, fields ...any) (uint32, []byte, error) {
	rid := c.rid()
	if err := muxWriteMessage(c.conn, msgType, append([]any{rid}, fields...)...); err != nil {
		return 0, nil, fmt.Errorf("write mux request failed: %v", err)
	}
	return c.readReply(rid)
}

// readReply reads the reply for rid and returns its type and the body following the request id.
func (c *muxClient) readReply(rid uint32) (uint32, []byte, error) {
	replyType, body, err := muxReadMessage(c.conn)
	if err != nil {
		return 0, nil, fmt.Errorf("read mux reply failed: %w", err)
	}
	gotRid, ok := muxReadUint32(&body)
	if !ok || gotRid != rid {
		return 0, nil, errors.New("unexpected request id in mux reply")
	}
	return replyType, body, nil
}

// muxReplyError turns a failure or permission denied reply into an error.
func muxReplyError(replyType uint32, body []byte) error {
	switch replyType {
	case kMuxSFailure, kMuxSPermissionDenied:
		reason, ok := muxReadString(&body)
		if !ok || reason == "" {
			return errors.New("invalid mux failure response: missing reason")
		}
		return errors.New(reason)
	default:
		return fmt.Errorf("unexpected mux reply 0x%08x", replyType)
	}
}

// aliveCheck returns the PID of the control master process.
func (c *muxClient) aliveCheck() (uint32, error) {
	replyType, body, err := c.request(kMuxCAliveCheck)
	if err != nil {
		return 0, err
	}

	if replyType != kMuxSAlive {
		return 0, muxReplyError(replyType, body)
	}

	pid, ok := muxReadUint32(&body)
	if !ok {
		return 0, errors.New("invalid alive check response: missing master PID")
	}

	return pid, nil
}

// openForward asks the control master to open a forwarding (MUX_C_OPEN_FWD). For a remote
// forwarding with port 0 it returns the port allocated by the server.
func (c *muxClient) openForward(req *muxForwardRequest) (uint32, error) {
	replyType, body, err := c.request(kMuxCOpenFwd, req.ftype, req.listenHost, req.listenPort, req.connectHost, req.connectPort)
	if err != nil {
		return 0, err
	}

	switch replyType {
	case kMuxSOk:
		return req.listenPort, nil
	case kMuxSRemotePort:
		port, ok := muxReadUint32(&body)
		if !ok {
			return 0, errors.New("invalid remote port response: missing port")
		}
		return port, nil
	default:
		return 0, muxReplyError(replyType, body)
	}
}

// closeForward asks the control master to close a forwarding (MUX_C_CLOSE_FWD).
func (c *muxClient) closeForward(req *muxForwardRequest) error {
	replyType, body, err := c.request(kMuxCCloseFwd, req.ftype, req.listenHost, req.listenPort, req.connectHost, req.connectPort)
	if err != nil {
		return err
	}
	if replyType != kMuxSOk {
		return muxReplyError(replyType, body)
	}
	return nil
}

// muxBool converts a flag to its mux wire representation.
func muxBool(b bool) uint32 {
	if b {
		return 1
	}
	return 0
}

// newSession asks the control master to run a session on the given files and returns the session ID.
func (c *muxClient) newSession(req *muxNewSessionRequest, stdin, stdout, stderr *os.File) (uint32, error) {
	rid := c.rid()
	fields := []any{rid, "", muxBool(req.wantTTY), muxBool(req.wantX11), muxBool(req.wantAgent), muxBool(req.subsystem),
		req.escapeChar, req.term, req.command}
	for _, env := range req.envs {
		fields = append(fields, env)
	}

	if req.trzszOpts != nil {
		data, err := json.Marshal(req.trzszOpts)
		if err != nil {
			return 0, fmt.Errorf("marshal trzsz options failed: %v", err)
		}
		fields = append(fields, kMuxTrzszOptionsEnvPrefix+string(data))
	}

	if err := muxWriteMessage(c.conn, kMuxCNewSession, fields...); err != nil {
		return 0, fmt.Errorf("write session request failed: %v", err)
	}
	for _, f := range []*os.File{stdin, stdout, stderr} {
		if err := muxSendFd(c.conn, int(f.Fd())); err != nil {
			return 0, err
		}
	}

	return c.readSessionOpened(rid)
}

// stdioForward asks the control master to connect host:port and pump it to the given files (`ssh -W`).
func (c *muxClient) stdioForward(host string, port uint32, stdin, stdout *os.File) (uint32, error) {
	rid := c.rid()
	if err := muxWriteMessage(c.conn, kMuxCNewStdioFwd, rid, "", host, port); err != nil {
		return 0, fmt.Errorf("write stdio forward request failed: %v", err)
	}
	for _, f := range []*os.File{stdin, stdout} {
		if err := muxSendFd(c.conn, int(f.Fd())); err != nil {
			return 0, err
		}
	}
	return c.readSessionOpened(rid)
}

// readSessionOpened reads the reply to a session request and returns the session id.
func (c *muxClient) readSessionOpened(rid uint32) (uint32, error) {
	replyType, body, err := c.readReply(rid)
	if err != nil {
		return 0, err
	}
	if replyType != kMuxSSessionOpened {
		return 0, muxReplyError(replyType, body)
	}

	sessionID, ok := muxReadUint32(&body)
	if !ok {
		return 0, errors.New("invalid session opened response: missing session ID")
	}
	return sessionID, nil
}

// waitExit waits for the session to end and returns its exit status.
// onTtyFail is called if the remote pty allocation fails.
// A connection closed without an exit message yields 255, like OpenSSH.
func (c *muxClient) waitExit(sessionID uint32, onTtyFail func()) int {
	for {
		msgType, body, err := muxReadMessage(c.conn)
		if err != nil {
			return 255
		}

		id, ok := muxReadUint32(&body)
		if !ok || id != sessionID {
			continue
		}

		switch msgType {
		case kMuxSTtyAllocFail:
			if onTtyFail != nil {
				onTtyFail()
			}
		case kMuxSExitMessage:
			code, ok := muxReadUint32(&body)
			if !ok {
				debug("invalid mux exit message")
				return 255
			}
			return int(code)
		}
	}
}

// muxPassengerEligible reports whether this login can use passenger mode with
// the existing control master. The control master opens the session over its
// existing connection, while this process waits for the session to finish.
func muxPassengerEligible(param *sshParam, tsshMaster, udpTransport bool) bool {
	if param.asProxy {
		debug("passenger mode disabled: this hop is acting as a jump host")
		return false
	}

	args := param.args
	if !args.allowPassenger {
		debug("passenger mode disabled: SshLogin API exposes the SSH client to the caller")
		return false
	}

	if param.udpMode != kUdpModeNo {
		if param.attachMode {
			debug("passenger mode disabled: UDP session attachment requires its own tsshd session")
			return false
		}
		if !tsshMaster {
			debug("passenger mode disabled: UDP mode requires a tssh control master")
			return false
		}
		if !udpTransport {
			debug("passenger mode disabled: UDP mode is not enabled on the tssh control master")
			return false
		}
	}

	if len(args.UploadFile.values) > 0 {
		debug("passenger mode disabled: file upload runs in a short-lived session")
		return false
	}

	// Keep these checks in sync with execRemoteTools. These operations require multiple sessions.
	if args.InstallTrzsz {
		debug("passenger mode disabled: installing trzsz requires multiple sessions")
		return false
	}
	if args.InstallTsshd {
		debug("passenger mode disabled: installing tsshd requires multiple sessions")
		return false
	}

	return true
}

// passengerEnvs returns the SendEnv and SetEnv variables as NAME=VALUE strings for the control master.
func passengerEnvs(args *sshArgs) ([]string, string, error) {
	sendEnvs, err := getSendEnvs(args)
	if err != nil {
		return nil, "", err
	}
	setEnvs, err := getSetEnvs(args)
	if err != nil {
		return nil, "", err
	}

	var envs []string
	term := ""
	for _, env := range append(sendEnvs, setEnvs...) {
		envs = append(envs, env.name+"="+env.value)
	}
	for _, env := range setEnvs {
		if env.name == "TERM" {
			term = env.value
		}
	}
	if term == "" {
		term = os.Getenv("TERM")
		if term == "" {
			term = "xterm-256color"
		}
	}
	return envs, term, nil
}

// waitMuxMasterClosed blocks until the control master closes the connection or a termination signal arrives.
func waitMuxMasterClosed(mc *muxClient) int {
	closed := make(chan struct{})
	go func() {
		buf := make([]byte, 64)
		for {
			if _, err := mc.conn.Read(buf); err != nil {
				break
			}
		}
		close(closed)
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(sigCh)
	select {
	case <-closed:
		return 0
	case <-sigCh:
		return kExitCodeSignalKill
	}
}

// runAsMuxPassenger attempts to take over the login using the mux connection.
// It sets param.muxHandled when passenger mode takes responsibility for the
// login, even if opening or running the session fails.
func runAsMuxPassenger(mc *muxClient, param *sshParam) {
	defer mc.Close()

	if !muxPassengerEligible(param, mc.tsshMaster, mc.udpTransport) {
		return
	}

	param.muxHandled = true
	sshLoginSuccess.Store(true)

	param.tsshMaster, param.udpTransport = mc.tsshMaster, mc.udpTransport
	debugControlMasterLogin(param, true, mc.masterPID)

	// Request the port forwardings.
	muxPassengerForwards(mc, param)

	// Execute LocalCommand synchronously.
	execLocalCommand(param)

	// Handle stdio forwarding (-W).
	args := param.args
	if args.StdioForward != "" {
		param.muxExitCode = stdioForwardViaMuxMaster(args, mc)
		return
	}

	// Keep the connection alive for forwarding-only mode (-N).
	// No remote session channel is opened in this mode.
	if args.NoCommand {
		param.muxExitCode = waitMuxMasterClosed(mc)
		return
	}

	// Handle termination signals.
	stopSignalHandler := startMuxPassengerSignalHandler(mc)
	defer stopSignalHandler()

	// Prepare the passenger I/O bridge and session features before opening the mux session.
	sessIO, trzszOpts, err := prepareMuxPassengerSession(mc, param)
	if err != nil {
		warning("prepare mux passenger session failed: %v", err)
		param.muxExitCode = kExitCodeOpenSession
		return
	}
	defer sessIO.Close()

	// Open the requested remote session through the control master.
	sessionID, err := openMuxPassengerSession(mc, param, sessIO, trzszOpts)
	if err != nil {
		warning("open mux passenger session failed: %v", err)
		param.muxExitCode = kExitCodeOpenSession
		return
	}

	// Run after-open callbacks now that the session is ready.
	sessIO.runAfterOpen()

	// Configure foreground-aware raw-mode handling.
	fgRawCtrl, err := setupMuxPassengerForegroundRaw(param, sessIO)
	if err != nil {
		warning("setup passenger foreground and raw-mode handling failed: %v", err)
		mc.Close()
		param.muxExitCode = kExitCodeOpenSession
		return
	}

	// Forward local standard I/O through the passenger bridge.
	ioFwd := forwardPassengerStdio(mc, param, sessIO, fgRawCtrl)

	// Wait for the mux session to exit, restoring the local terminal if pty allocation fails.
	param.muxExitCode = mc.waitExit(sessionID, func() {
		if fgRawCtrl != nil {
			fgRawCtrl.Close()
		}
	})

	debug("mux passenger exit with code %d", param.muxExitCode)

	// Wait for pending output to be delivered.
	ioFwd.waitOutput()
	debug("mux passenger output wait completed")
}

// prepareMuxPassengerSession initializes the local I/O pipeline and
// session features before opening the mux passenger session.
func prepareMuxPassengerSession(mc *muxClient, param *sshParam) (*sessionIO, *trzszOptions, error) {
	args := param.args
	sessIO, err := newPassengerSessionIO(os.Getpid(), param.requestTTY, isTerminal, func() error {
		return syscall.Kill(int(mc.masterPID), syscall.SIGWINCH)
	})
	if err != nil {
		return nil, nil, err
	}

	// Subsystems skip tssh-specific features.
	if args.Subsystem {
		return sessIO, nil, nil
	}

	// Set the local terminal title for an interactive command session.
	if strings.EqualFold(userConfig.setTerminalTitle, "yes") ||
		strings.EqualFold(userConfig.setTerminalTitle, "true") {
		setTerminalTitle(args.Destination)
	}

	// Remote tools are not supported in passenger mode.

	// Prepare Waypipe before creating the session because it modifies
	// the remote command and establishes a remote socket forwarding.
	waypipeForward, err := enableWaypipeViaMuxMaster(mc, param)
	if err != nil {
		warning("waypipe may not be working properly: %v", err)
	}
	if waypipeForward != nil {
		sessIO.addCleanup(func() { closeWaypipeForward(param.ctrlSocket, waypipeForward) })
	}

	// Prepare Expect interactions to run after the mux session is opened.
	if err := prepareExpectInteractions(param, sessIO); err != nil {
		sessIO.Close()
		return nil, nil, fmt.Errorf("initialize passenger expect failed: %v", err)
	}

	// Prepare trzsz options for this passenger session.
	opts := getTrzszOptions(param.args, isTerminal && param.requestTTY, false)

	if !mc.tsshMaster {
		// OpenSSH does not support the tssh session options extension,
		// so the trzsz filter must run in this passenger process.
		var err error
		var client SshClient
		var initOnce sync.Once
		dialFn := func(network, addr string, timeout time.Duration) (net.Conn, error) {
			initOnce.Do(func() {
				client, err = connectViaControlPath(param)
				if err == nil {
					sessIO.addCleanup(func() { _ = client.Close() })
				}
			})
			if err != nil {
				return nil, err
			}
			return client.DialTimeout(network, addr, timeout)
		}

		if err := setupTrzszFilter(param, sessIO, opts, dialFn); err != nil {
			sessIO.Close()
			return nil, nil, fmt.Errorf("initialize passenger trzsz failed: %v", err)
		}
	}

	return sessIO, opts, nil
}

// openMuxPassengerSession opens a session through the control master and passes the prepared I/O descriptors.
func openMuxPassengerSession(mc *muxClient, param *sshParam, sessIO *sessionIO, trzszOpts *trzszOptions) (uint32, error) {
	args := param.args

	envs, term, err := passengerEnvs(args)
	if err != nil {
		return 0, fmt.Errorf("prepare passenger environment failed: %v", err)
	}

	req := &muxNewSessionRequest{
		wantTTY:    isTerminal && param.requestTTY || param.forceTTY,
		wantX11:    isX11ForwardEnabled(args),
		wantAgent:  isAgentForwardEnabled(args),
		escapeChar: kMuxEscapeCharNone, // The passenger handles the console escape character locally.
		subsystem:  args.Subsystem,
		term:       term,
		command:    param.remoteCommand,
		envs:       envs,
	}

	if mc.tsshMaster {
		req.trzszOpts = trzszOpts
	}

	stdin, stdout, stderr := sessIO.muxFiles()
	if stdin == nil || stdout == nil || stderr == nil {
		return 0, errors.New("passenger I/O files are unavailable")
	}

	sessionID, err := mc.newSession(req, stdin, stdout, stderr)
	if err != nil {
		return 0, err
	}

	// Switch the bridge pty to raw mode after the control master has captured its terminal modes.
	if err := sessIO.activatePassengerPTY(); err != nil {
		return 0, fmt.Errorf("activate passenger pty failed: %v", err)
	}

	// Close the local descriptor copies after the control master has received them.
	sessIO.releaseMuxFiles()

	// Register the base terminal resize handler and start watching the local terminal
	// now that the mux session is open.
	if isTerminal && param.requestTTY {
		if width, _, ok := sessIO.terminalSize(); ok {
			currentTerminalWidth.Store(int32(width))
		}
		sessIO.onTerminalResize(func(width, height int) {
			currentTerminalWidth.Store(int32(width))
			if err := sessIO.setPassengerTerminalSize(width, height); err != nil {
				debug("set passenger terminal size failed: %v", err)
			}
		}, false) // The initial size is already set in initPassengerPTY; avoid a redundant resize notification.

		onTerminalResize(sessIO.notifyTerminalResize)
	}

	return sessionID, nil
}

// setupMuxPassengerForegroundRaw configures foreground-aware handling for
// the passenger's local stdin and enables raw mode when a remote pty is requested.
func setupMuxPassengerForegroundRaw(param *sshParam, sessIO *sessionIO) (*foregroundRawController, error) {
	if !isTerminal {
		return nil, nil
	}

	fgRawCtrl, err := newForegroundRawController(param.requestTTY)
	if err != nil {
		return nil, err
	}

	if fgRawCtrl == nil {
		return nil, nil
	}

	// Restore the local terminal when the session I/O is closed.
	sessIO.addCleanup(fgRawCtrl.Close)

	if param.requestTTY {
		fgRawCtrl.setOnForeground(func() {
			debug("redrawing screen upon returning to foreground")
			sessIO.redrawScreen()
		})
	}

	return fgRawCtrl, nil
}

// forwardPassengerStdio forwards local standard I/O through the passenger I/O bridge.
func forwardPassengerStdio(mc *muxClient, param *sshParam, sessIO *sessionIO, fgRawCtrl *foregroundRawController) *stdioForwarder {
	args := param.args

	escapeChar, escapeTime := getEscapeConfig(param)

	var stdin io.Reader = os.Stdin
	if args.NoStdin {
		stdin = nil
	}

	f := &stdioForwarder{
		localStdin:  stdin,
		localStdout: os.Stdout,
		localStderr: os.Stderr,

		sessIO: sessIO,

		requestTTY: param.requestTTY,
		fgRawCtrl:  fgRawCtrl,

		escapeChar: escapeChar,
		escapeTime: escapeTime,

		// Passenger sessions are not attachable, so this console does not offer detaching.
		allowDetach: false,
		forceExitFn: func(detach bool, cause string) {
			warning("Exited due to %s", cause)
			mc.Close()
		},

		isClosed: func() bool {
			return mc.closed.Load()
		},

		logPrefix: "passenger session",
	}

	f.forwardStdio()

	return f
}

// startMuxPassengerSignalHandler closes the mux connection when the passenger
// receives SIGINT, SIGTERM, or SIGHUP.
// The returned function stops signal delivery and the handler goroutine.
func startMuxPassengerSignalHandler(mc *muxClient) func() {
	done := make(chan struct{})
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)

	go func() {
		select {
		case sig := <-sigCh:
			warning("Exited due to signal [%v] from the operating system", sig)
			mc.Close()
		case <-done:
		}
	}()

	return func() {
		signal.Stop(sigCh)
		close(done)
	}
}

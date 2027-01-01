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
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/creack/pty"
	"golang.org/x/crypto/ssh"
)

const kOpenSSH = "ssh"

type controlMaster struct {
	path    string
	socket  string
	args    []string
	cmd     *exec.Cmd
	ptmx    *os.File
	stdin   io.Closer
	stdout  io.ReadCloser
	stderr  io.ReadCloser
	exited  atomic.Bool
	success atomic.Bool
	persist bool
	waitErr error
}

func (c *controlMaster) closeStdin() {
	if c.stdin != nil {
		_ = c.stdin.Close()
	}
}

func (c *controlMaster) closePtmx() {
	if c.ptmx != nil {
		_ = c.ptmx.Close()
	}
}

func (c *controlMaster) handleStderr(startupDone <-chan struct{}) {
	go func() {
		defer func() { _ = c.stderr.Close() }()
		var lastOutput string
		scanner := bufio.NewScanner(c.stderr)
		for scanner.Scan() {
			out := scanner.Text()
			if !c.success.Load() && !strings.HasPrefix(out, "debug") {
				lastOutput = out
			}
			debug("[OpenSSH] %s", out)
		}

		// Wait until the control master startup result is known.
		<-startupDone

		if !c.success.Load() && lastOutput != "" {
			warning("OpenSSH control master stderr: %s", lastOutput)
		}
	}()
}

func (c *controlMaster) handleStdout() {
	go func() {
		defer func() { _ = c.stdout.Close() }()
		buf := make([]byte, 4096)
		for {
			n, err := c.stdout.Read(buf)
			if n > 0 && enableDebugLogging {
				debug("OpenSSH control master stdout: %s", strconv.QuoteToASCII(string(buf[:n])))
			}
			if err != nil {
				return
			}
		}
	}()
}

func (c *controlMaster) fillPassword(param *sshParam, expectCount int) (cancel context.CancelFunc) {
	var ctx context.Context
	expectTimeout := getExpectTimeout(param.args, "Ctrl")
	if expectTimeout > 0 {
		ctx, cancel = context.WithTimeout(context.Background(), time.Duration(expectTimeout)*time.Second)
	} else {
		ctx, cancel = context.WithCancel(context.Background())
	}

	expect := &sshExpect{
		param: param,
		ctx:   ctx,
		pre:   "Ctrl",
		out:   make(chan []byte, 100),
	}
	go expect.wrapOutput(c.ptmx, nil, expect.out)
	go func() {
		expect.execInteractions(c.ptmx, expectCount)
		if ctx.Err() == context.DeadlineExceeded {
			warning("expect timeout after %d seconds", expectTimeout)
		}
	}()
	return
}

func (c *controlMaster) checkExit() <-chan struct{} {
	exitCh := make(chan struct{})
	go func() {
		defer close(exitCh)

		c.waitErr = c.cmd.Wait()
		c.exited.Store(true)

		c.closePtmx()
		c.closeStdin()
	}()
	return exitCh
}

func (c *controlMaster) start(param *sshParam) (err error) {
	defer func() {
		if err != nil {
			c.closePtmx()
			c.closeStdin()
		}
	}()

	c.cmd = exec.Command(c.path, c.args...)
	expectCount := getExpectCount(param.args, "Ctrl")
	if expectCount > 0 {
		c.cmd.SysProcAttr = &syscall.SysProcAttr{
			Setsid:  true,
			Setctty: true,
		}
		ptyFile, ttyFile, err := pty.Open()
		if err != nil {
			return fmt.Errorf("open pty failed: %v", err)
		}
		defer func() { _ = ttyFile.Close() }()
		c.cmd.Stdin = ttyFile
		c.ptmx = ptyFile
		cancel := c.fillPassword(param, expectCount)
		defer cancel()
	} else if !c.persist {
		// Non-persistent masters use a temporary shell session to keep the
		// OpenSSH process in the foreground until tssh closes this pipe.
		c.stdin, err = c.cmd.StdinPipe()
		if err != nil {
			return fmt.Errorf("stdin pipe failed: %v", err)
		}
	}

	stderrReader, stderrWriter, err := os.Pipe()
	if err != nil {
		return fmt.Errorf("stderr pipe failed: %v", err)
	}
	defer func() { _ = stderrWriter.Close() }() // Close the parent's write end to allow EOF.
	c.stderr, c.cmd.Stderr = stderrReader, stderrWriter

	if enableDebugLogging {
		stdoutReader, stdoutWriter, err := os.Pipe()
		if err != nil {
			_ = c.stderr.Close()
			return fmt.Errorf("stdout pipe failed: %v", err)
		}
		defer func() { _ = stdoutWriter.Close() }() // Close the parent's write end to allow EOF.
		c.stdout, c.cmd.Stdout = stdoutReader, stdoutWriter
	}

	if err := c.cmd.Start(); err != nil {
		if c.stdout != nil {
			_ = c.stdout.Close()
		}
		_ = c.stderr.Close()
		return fmt.Errorf("OpenSSH control master start failed: %v", err)
	}

	intCh := make(chan os.Signal, 1)
	signal.Notify(intCh, os.Interrupt)
	defer func() { signal.Stop(intCh); close(intCh) }()

	if c.stdout != nil {
		c.handleStdout()
	}

	startupDone := make(chan struct{})
	defer close(startupDone)
	c.handleStderr(startupDone)

	exitCh := c.checkExit()
	defer func() {
		if !c.success.Load() {
			c.abort(exitCh)
			return
		}
		if !c.persist && !c.exited.Load() {
			addOnExitFunc(func() { c.stop(exitCh) })
		}
	}()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	readyCh := make(chan struct{})
	readyCheckStarted := false
	startReadyCheck := func() {
		if readyCheckStarted {
			return
		}
		readyCheckStarted = true

		go func() {
			ticker := time.NewTicker(100 * time.Millisecond)
			defer ticker.Stop()

			for {
				select {
				case <-ticker.C:
					if !isFileExist(c.socket) {
						continue
					}

					// The socket file may appear before the OpenSSH control master is ready to complete the mux
					// hello exchange. Keep retrying until the handshake succeeds or the context is canceled.
					client, err := dialMuxMaster(c.socket, time.Second)
					if err != nil {
						debug("OpenSSH control socket [%s] is not ready yet: %v", c.socket, err)
						continue
					}

					// The hello exchange succeeded, so the control socket is ready.
					_ = client.conn.Close()
					if ctx.Err() == nil {
						close(readyCh)
					}
					return

				case <-ctx.Done():
					return
				}
			}
		}()
	}

	// Non-persistent masters remain in the foreground, so check readiness
	// while waiting for the SSH process to exit.
	if !c.persist {
		startReadyCheck()
	}

	var timeoutCh <-chan time.Time
	for {
		select {
		case <-exitCh:
			// A closed channel remains readable, so handle it only once.
			exitCh = nil

			if c.waitErr != nil {
				return fmt.Errorf("OpenSSH control master process exited before its control socket became ready: %v", c.waitErr)
			}
			if !c.persist {
				return errors.New("OpenSSH control master process exited before its control socket became ready")
			}

			// With ControlPersist and -N, the foreground process exits after
			// daemonizing. Start checking the background master only now.
			startReadyCheck()
			timeoutCh = time.After(5 * time.Second)

		case <-intCh:
			return errors.New("interrupted while starting OpenSSH control master")

		case <-timeoutCh:
			return errors.New("OpenSSH control master socket did not become ready after daemonization")

		case <-readyCh:
			c.success.Store(true)
			return nil
		}
	}
}

// stopHelperSession sends EOF to the session used to start the OpenSSH control master.
// OpenSSH then manages the control master's lifetime based on whether mux
// sessions are active and on the configured ControlPersist setting.
func (c *controlMaster) stopHelperSession() {
	if c.persist {
		return
	}

	if c.ptmx != nil {
		// Send VEOF to the pty slave through its master.
		// Keep the pty master open until the OpenSSH process exits.
		_, _ = c.ptmx.Write([]byte{0x04})
		return
	}

	c.closeStdin()
}

func (c *controlMaster) stop(exitCh <-chan struct{}) {
	if c.exited.Load() {
		return
	}

	intCh := make(chan os.Signal, 1)
	signal.Notify(intCh, os.Interrupt)
	defer signal.Stop(intCh)

	c.stopHelperSession()

	select {
	case <-exitCh:
		return
	case <-intCh:
		warning("terminating OpenSSH control master")
		c.abort(exitCh)
		return
	case <-time.After(time.Second):
	}

	warning("OpenSSH control master is still running, possibly serving other multiplexed sessions. " +
		"Waiting for those sessions to finish. Press Ctrl+C to terminate it.")

	select {
	case <-exitCh:
		return
	case <-intCh:
		warning("terminating OpenSSH control master")
		c.abort(exitCh)
	}
}

func (c *controlMaster) abort(exitCh <-chan struct{}) {
	if c.exited.Load() {
		return
	}

	_ = c.cmd.Process.Signal(syscall.SIGINT)

	select {
	case <-exitCh:
	case <-time.After(500 * time.Millisecond):
		_ = c.cmd.Process.Kill()
		<-exitCh
	}
}

// passedControlMasterOptionKeys lists SSH options that must be passed
// to the OpenSSH control master because they affect connection setup,
// authentication, or subsequent mux operations.
var passedControlMasterOptionKeys = []string{
	// Connection and routing.
	"addressfamily",
	"bindaddress",
	"bindinterface",
	"canonicaldomains",
	"canonicalizefallbacklocal",
	"canonicalizehostname",
	"canonicalizemaxdots",
	"canonicalizepermittedcnames",
	"connectionattempts",
	"hostname",
	"ipqos",
	"port",
	"proxycommand",
	"proxyjump",
	"proxyusefdpass",
	"user",

	// Host key verification.
	"casignaturealgorithms",
	"checkhostip",
	"globalknownhostsfile",
	"hostkeyalgorithms",
	"hostkeyalias",
	"knownhostscommand",
	"nohostauthenticationforlocalhost",
	"revokedhostkeys",
	"stricthostkeychecking",
	"updatehostkeys",
	"userknownhostsfile",
	"verifyhostkeydns",

	// User authentication.
	"addkeystoagent",
	"batchmode",
	"certificatefile",
	"enablesshkeysign",
	"gssapiauthentication",
	"gssapiclientidentity",
	"gssapidelegatecredentials",
	"gssapikeyexchange",
	"gssapikexalgorithms",
	"gssapirenewalforcesrekey",
	"gssapiserveridentity",
	"gssapitrustdns",
	"hostbasedacceptedalgorithms",
	"hostbasedauthentication",
	"hostbasedkeytypes",
	"identitiesonly",
	"identityagent",
	"identityfile",
	"kbdinteractiveauthentication",
	"kbdinteractivedevices",
	"numberofpasswordprompts",
	"passwordauthentication",
	"pkcs11provider",
	"preferredauthentications",
	"pubkeyacceptedalgorithms",
	"pubkeyacceptedkeytypes",
	"pubkeyauthentication",
	"securitykeyprovider",

	// Encryption and key exchange.
	"ciphers",
	"compression",
	"kexalgorithms",
	"macs",
	"rekeylimit",
	"requiredrsasize",

	// Connection lifetime and keepalives.
	"channeltimeout",
	"controlpersist",
	"serveralivecountmax",
	"serveraliveinterval",
	"tcpkeepalive",

	// Options used by the OpenSSH control master when handling forwarding requests.
	"gatewayports",
	"permitremoteopen",
	"streamlocalbindmask",
	"streamlocalbindunlink",

	// Options used by the OpenSSH control master when handling passenger sessions.
	"forwardagent",
	"forwardx11",
	"forwardx11timeout",
	"forwardx11trusted",
	"xauthlocation",
	"sendenv",
}

func startControlMaster(param *sshParam) error {
	sshPath, majorVersion, minorVersion, err := getOpenSSH()
	if err != nil {
		return fmt.Errorf("can't find openssh program: %v", err)
	}

	args := param.args
	cmdArgs := make([]string, 0, 20)

	cmdArgs = append(cmdArgs,
		"-T",
		"-M",
		"-S", param.ctrlSocket,
		"-oPermitLocalCommand=no",
		"-oClearAllForwardings=yes",
		"-oConnectTimeout="+strconv.Itoa(int(getConnectTimeout(args)/time.Second)),
	)

	persist, _ := getControlPersist(args)
	if persist {
		// Let OpenSSH own the lifetime of a persistent master. With -N,
		// ControlPersist daemonizes the master directly instead of creating
		// a temporary shell session tied to tssh's lifetime.
		cmdArgs = append(cmdArgs, "-N")
	} else if majorVersion > 8 || majorVersion == 8 && minorVersion >= 7 {
		cmdArgs = append(cmdArgs,
			"-oStdinNull=no",
			"-oSessionType=default",
			"-oForkAfterAuthentication=no",
		)
	}
	if majorVersion > 7 || majorVersion == 7 && minorVersion >= 6 {
		cmdArgs = append(cmdArgs, "-oRemoteCommand=none")
	}

	if args.Debug {
		switch strings.ToLower(getOptionConfig(args, "LogLevel")) {
		case "debug3":
			cmdArgs = append(cmdArgs, "-vvv")
		case "debug2":
			cmdArgs = append(cmdArgs, "-vv")
		default:
			cmdArgs = append(cmdArgs, "-v")
		}
	}

	if args.IPv4Only {
		cmdArgs = append(cmdArgs, "-4")
	}
	if args.IPv6Only {
		cmdArgs = append(cmdArgs, "-6")
	}
	if args.Gateway {
		cmdArgs = append(cmdArgs, "-g")
	}

	if args.NoForwardAgent {
		cmdArgs = append(cmdArgs, "-a")
	} else if args.ForwardAgent {
		cmdArgs = append(cmdArgs, "-A")
	}
	if args.NoX11Forward {
		cmdArgs = append(cmdArgs, "-x")
	} else {
		if args.X11Forward {
			cmdArgs = append(cmdArgs, "-X")
		}
		if args.X11Trusted {
			cmdArgs = append(cmdArgs, "-Y")
		}
	}

	if args.LoginName != "" {
		cmdArgs = append(cmdArgs, "-l", args.LoginName)
	}
	if args.Port != 0 {
		cmdArgs = append(cmdArgs, "-p", strconv.Itoa(args.Port))
	}
	if args.CipherSpec != "" {
		cmdArgs = append(cmdArgs, "-c", args.CipherSpec)
	}
	if args.ConfigFile != "" {
		cmdArgs = append(cmdArgs, "-F", args.ConfigFile)
	}
	if args.ProxyJump != "" {
		cmdArgs = append(cmdArgs, "-J", args.ProxyJump)
	}
	for _, identity := range args.Identity.values {
		cmdArgs = append(cmdArgs, "-i", identity)
	}

	for key, values := range args.Option.options {
		if slices.Contains(passedControlMasterOptionKeys, key) {
			for _, value := range values {
				cmdArgs = append(cmdArgs, fmt.Sprintf("-o%s=%s", key, value))
			}
		}
	}

	cmdArgs = append(cmdArgs, args.originalDest)

	if enableDebugLogging {
		debug("OpenSSH control master: %s %s", sshPath, strings.Join(cmdArgs, " "))
	}

	return (&controlMaster{path: sshPath, socket: param.ctrlSocket, args: cmdArgs, persist: persist}).start(param)
}

// execControlCmd handles multiplexing control commands (`tssh -O <ctl_cmd>`).
// It handles `check`, `exit`, `stop`, `forward`, and `cancel` itself using the
// OpenSSH mux protocol, and delegates all other commands to the OpenSSH client.
func execControlCmd(args *sshArgs) int {
	switch ctlCmd := strings.ToLower(args.ControlCmd); ctlCmd {
	case "check", "exit", "stop", "forward", "cancel":
		param, err := getSshParam(args, false)
		if err != nil {
			warning("parse login param failed: %v", err)
			return kExitCodeToolsError
		}
		socket, err := resolveControlSocket(param)
		if err != nil {
			warning("resolve control socket failed: %v", err)
			return kExitCodeToolsError
		}
		if socket == "" {
			warning("no ControlPath specified for [%s]", args.Destination)
			return kExitCodeToolsError
		}
		if ctlCmd == "forward" || ctlCmd == "cancel" {
			return muxForwardCommand(socket, param, ctlCmd == "cancel")
		}
		return muxControlCommand(socket, ctlCmd)
	}

	return execOpenSSH(args, "control command")
}

var ctrlExpectObsoleteOnce sync.Once

// warnObsoleteCtrlExpect warns once when the host still has `Ctrl`-prefixed expect options.
// These options were used for the OpenSSH control master's password prompt and are now ignored.
func warnObsoleteCtrlExpect(args *sshArgs) {
	if getExOptionConfig(args, "CtrlExpectCount") == "" {
		return
	}
	ctrlExpectObsoleteOnce.Do(func() {
		warning("CtrlExpect* options are ignored by the tssh control master. " +
			"Use Expect* options instead, or set ControlMasterBackend to openssh.")
	})
}

// debugControlMasterLogin logs how the current SSH hop uses a control master,
// including the login mode, control master backend, and transport protocol.
func debugControlMasterLogin(param *sshParam, asPassenger bool, masterPid uint32) {
	if !enableDebugLogging {
		return
	}

	master := "OpenSSH"
	if param.tsshMaster {
		master = "tssh TCP"
		if param.udpTransport {
			master = "tssh UDP"
		}
	}

	if asPassenger {
		debug("login to [%s] as a passenger of the %s control master [%s] (pid %d)", param.args.Destination, master, param.ctrlSocket, masterPid)
	} else {
		debug("login to [%s] via proxy mode using the %s control master [%s] (pid %d)", param.args.Destination, master, param.ctrlSocket, masterPid)
	}
}

// connectViaControlPath connects to the control master and returns a client
// that shares the control master's upstream connection.
func connectViaControlPath(param *sshParam) (SshClient, error) {
	conn, err := net.DialTimeout("unix", param.ctrlSocket, time.Second)
	if err != nil {
		return nil, fmt.Errorf("dial [%s] failed: %v", param.ctrlSocket, err)
	}

	ncc, chans, reqs, err := ssh.NewControlClientConn(conn)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("new conn from control path [%s] failed: %v", param.ctrlSocket, err)
	}

	client := sshNewClient(ncc, chans, reqs)

	if enableDebugLogging {
		dest := param.args.Destination
		go func() {
			// Log the underlying connection error for diagnosing EOF from channel operations.
			err := client.Wait()
			debug("connection to [%s] terminated: %T: %v", dest, err, err)
		}()
	}

	return client, nil
}

// handleControlMultiplexing resolves ControlPath and connects to an existing control
// master or starts a new control master. It returns a control client when proxy
// mode is required and handles passenger sessions, storing their exit codes in param.
func handleControlMultiplexing(param *sshParam) (SshClient, error) {
	var err error
	param.ctrlSocket, err = resolveControlSocket(param)
	if err != nil {
		return nil, err
	}
	if param.ctrlSocket == "" {
		// ControlPath=none explicitly disables multiplexing for this SSH hop.
		return nil, nil
	}

	master, auto := getControlMasterMode(param.args)

	if isFileExist(param.ctrlSocket) {
		// The parent checks and cleans the target socket before starting a
		// persist helper. If the socket exists now, another process may have
		// claimed the path. Do not attach to it or remove it from the helper.
		if muxPersistNotify != nil && !param.asProxy {
			return nil, fmt.Errorf("control socket [%s] became occupied while starting the persistent control master", param.ctrlSocket)
		}

		// ControlMaster=yes: never reuse an existing control master or remove its socket.
		if master {
			warning("control socket [%s] already exists, disabling multiplexing", param.ctrlSocket)
			return nil, nil
		}

		// ControlMaster=auto/no
		mc, err := dialMuxMaster(param.ctrlSocket, time.Second)
		if err != nil {
			debug("control socket mux handshake with [%s] failed: %v", param.ctrlSocket, err)
		} else {
			// Prefer a passenger session when this hop can be handled by the control master.
			if runAsMuxPassenger(mc, param); param.muxHandled {
				return nil, nil
			}

			// If passenger mode is unavailable, try using the control master as a proxy.
			if client, err := connectViaControlPath(param); err == nil {
				param.controlClient, param.tsshMaster, param.udpTransport = true, mc.tsshMaster, mc.udpTransport
				debugControlMasterLogin(param, false, mc.masterPID)
				return client, nil
			} else {
				warning("login to [%s] via control path failed: %v", param.args.Destination, err)
			}
		}

		// ControlMaster=auto: remove the socket only if it is confirmed stale.
		if auto && !removeStaleMuxSocket(param.ctrlSocket) {
			warning("control socket [%s] is not usable, disabling multiplexing", param.ctrlSocket)
			return nil, nil
		}
	}

	// ControlMaster=no: use an existing control master if available, but never create a new one.
	if !master && !auto {
		return nil, nil
	}

	// Start a control master according to the selected backend and persistence mode.
	if param.udpMode == kUdpModeNo && strings.EqualFold(getExOptionConfig(param.args, "ControlMasterBackend"), "openssh") {
		// OpenSSH backend: start an independent OpenSSH control master process.
		if err := startControlMaster(param); err != nil {
			warning("start OpenSSH control master [%s] failed: %v", param.ctrlSocket, err)
			return nil, nil
		}
		debug("started OpenSSH control master for [%s] on [%s]", param.args.Destination, param.ctrlSocket)
	} else if muxPersistNotify != nil {
		// The persist helper hosts tssh control masters for its proxy chain instead of spawning nested tssh helpers.
		// Hops configured to use OpenSSH are handled by the OpenSSH branch above.
		param.asMuxMaster = true
		warnObsoleteCtrlExpect(param.args)
		return nil, nil
	} else if persist, _ := getControlPersist(param.args); persist {
		// tssh backend with ControlPersist: start a separate persist helper to host the tssh control master.
		code, err := spawnMuxPersistMaster(param)
		if err != nil {
			if code != 0 {
				// The helper has already reported its login failure through stderr.
				param.muxHandled = true
				param.muxExitCode = code
				return nil, nil
			}
			warning("start persistent tssh control master [%s] failed: %v", param.ctrlSocket, err)
			return nil, nil
		}
		debug("tssh control master for [%s] is running in background on [%s]", param.args.Destination, param.ctrlSocket)
	} else {
		// tssh backend without ControlPersist: let the current process become the tssh control master as part of its normal SSH login.
		param.asMuxMaster = true
		warnObsoleteCtrlExpect(param.args)
		return nil, nil
	}

	// An independent control master has been started. Use it as a passenger or as a proxy client, just like an existing control master.
	mc, err := dialMuxMaster(param.ctrlSocket, time.Second)
	if err != nil {
		warning("control master [%s] started but mux handshake failed: %v; continuing without multiplexing", param.ctrlSocket, err)
		return nil, nil
	}
	if runAsMuxPassenger(mc, param); param.muxHandled {
		return nil, nil
	}

	if client, err := connectViaControlPath(param); err == nil {
		param.controlClient, param.tsshMaster, param.udpTransport = true, mc.tsshMaster, mc.udpTransport
		debugControlMasterLogin(param, false, mc.masterPID)
		return client, nil
	} else {
		warning("login to [%s] via control path failed: %v", param.args.Destination, err)
	}

	return nil, nil
}

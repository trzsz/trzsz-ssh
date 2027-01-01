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
	"io"
	"os"
	"os/exec"
	"os/signal"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/mattn/go-isatty"
	"github.com/trzsz/go-arg"
	"github.com/trzsz/tsshd/tsshd"
	"golang.org/x/crypto/ssh"
)

func background(args *sshArgs) (bool, error) {
	if v := os.Getenv("TRZSZ-SSH-BACKGROUND"); v == "TRUE" {
		_ = os.Unsetenv("TRZSZ-SSH-BACKGROUND")
		return false, nil
	}

	monitor := false
	if v := os.Getenv("TRZSZ-SSH-BG-MONITOR"); v == "TRUE" {
		_ = os.Unsetenv("TRZSZ-SSH-BG-MONITOR")
		monitor = true
	}
	env := os.Environ()
	if args.Reconnect && !monitor {
		env = append(env, "TRZSZ-SSH-BG-MONITOR=TRUE")
	} else {
		env = append(env, "TRZSZ-SSH-BACKGROUND=TRUE")
	}

	newArgs, err := replaceOrAppendDest(os.Args, args.cmdLineDest, args.Destination, []string{"--reconnect"})
	if err != nil {
		return true, err
	}

	sleepTime := time.Duration(0)
	for {
		cmd := exec.Command(getExePath(newArgs[0]), newArgs[1:]...)
		cmd.Args, cmd.Env, cmd.Stderr = newArgs, env, os.Stderr

		if err := cmd.Start(); err != nil {
			return true, fmt.Errorf("run in background failed: %v", err)
		}
		if !monitor {
			return true, nil
		}

		beginTime := time.Now()
		_ = cmd.Wait()
		if time.Since(beginTime) < 10*time.Second {
			if sleepTime < 10*time.Second {
				sleepTime += time.Second
			}
			time.Sleep(sleepTime)
		} else {
			sleepTime = 0
		}
	}
}

func getExePath(defaultPath string) string {
	if path, err := os.Executable(); err == nil {
		return path
	}
	return defaultPath
}

// replaceOrAppendDest returns a copy of args with the destination replaced by newDest, or appended if oldDest is empty.
// Exact arguments listed in exclude are removed before the destination is updated.
func replaceOrAppendDest(args []string, oldDest, newDest string, exclude []string) ([]string, error) {
	for _, x := range exclude {
		if len(x) == 2 && x[0] == '-' && x[1] != '-' {
			return nil, errors.New("cannot exclude a short option because short options may be combined")
		}
	}

	newArgs := make([]string, 0, len(args)+1)
	for _, a := range args {
		if slices.Contains(exclude, a) {
			continue
		}
		newArgs = append(newArgs, a)
	}

	if oldDest == "" {
		// No existing destination, append the new one
		if newDest != "" {
			newArgs = append(newArgs, newDest)
		}
	} else if oldDest != newDest {
		// Replace old destination
		idx := -1
		count := 0
		for i, arg := range newArgs {
			if arg == oldDest {
				idx = i
				count++
			}
		}
		if count != 1 {
			return nil, fmt.Errorf("don't know how to replace the destination: %s => %s", oldDest, newDest)
		}
		newArgs[idx] = newDest
	}

	return newArgs, nil
}

func runWithReconnect(args *sshArgs) error {
	newArgs, err := replaceOrAppendDest(os.Args, args.cmdLineDest, args.Destination, []string{"--reconnect"})
	if err != nil {
		return err
	}

	for {
		cmd := exec.Command(getExePath(newArgs[0]), newArgs[1:]...)
		cmd.Args, cmd.Stdin, cmd.Stdout, cmd.Stderr = newArgs, os.Stdin, os.Stdout, os.Stderr

		if err := cmd.Start(); err != nil {
			return fmt.Errorf("start child process failed: %v", err)
		}

		sigChan := make(chan os.Signal, 1)
		signal.Notify(sigChan, syscall.SIGTERM, syscall.SIGHUP, os.Interrupt)
		go func() {
			for sig := range sigChan {
				if cmd.Process != nil {
					_ = cmd.Process.Signal(sig)
				}
			}
		}()

		_ = cmd.Wait()
		signal.Stop(sigChan)
		close(sigChan)

		if !waitForEnter(cmd.ProcessState.ExitCode()) {
			return nil
		}
	}
}

func waitForEnter(code int) bool {
	color := "\033[32m"
	if code != 0 {
		color = "\033[31m"
	}

	fmt.Printf("%s[tssh child process exited with code %d]\033[0m\r\n"+
		"Press Enter to restart and log in again, or Ctrl+C to exit.\r\n",
		color, code)

	state, err := makeStdinRaw()
	if err != nil {
		_, _ = fmt.Scanln()
		return true
	}
	defer resetStdin(state)

	var buf [1]byte
	for {
		n, err := os.Stdin.Read(buf[:])
		if err != nil || n == 0 {
			return false
		}
		switch buf[0] {
		case '\r', '\n':
			return true
		case '\x03':
			return false
		}
	}
}

var onExitFuncs []func()
var onExitMutex sync.Mutex

func cleanupOnExit() {
	onExitMutex.Lock()
	defer onExitMutex.Unlock()
	for i := len(onExitFuncs) - 1; i >= 0; i-- { // close proxy clients in order
		onExitFuncs[i]()
	}
	onExitFuncs = nil
}

func addOnExitFunc(f func()) {
	onExitMutex.Lock()
	defer onExitMutex.Unlock()
	onExitFuncs = append(onExitFuncs, f)
}

func isTerminalFd(fd uintptr) bool {
	return isatty.IsTerminal(fd) || isatty.IsCygwinTerminal(fd)
}

var isTerminal bool = isTerminalFd(os.Stdin.Fd())

// TrzMain is the main function of tssh program.
func TsshMain(argv []string) int {
	// parse ssh args
	var args sshArgs
	parser, err := arg.NewParser(arg.Config{HideLongOptions: true, Out: os.Stderr, Exit: os.Exit}, &args)
	if err != nil {
		fmt.Fprintf(os.Stderr, "new arg parser failed: %v\r\n", err)
		return kExitCodeArgsInvalid
	}

	if err := parser.Parse(argv); err != nil {
		if err == arg.ErrHelp {
			parser.WriteHelp(os.Stdout)
			return 0
		}
		if err == arg.ErrVersion {
			return printVersionShort()
		}
		parser.WriteUsage(os.Stderr)
		fmt.Fprintf(os.Stderr, "error: %v\r\n", err)
		return kExitCodeArgsInvalid
	}

	if args.VerDetailed {
		return printVersionDetailed()
	}

	// debug log
	if args.Debug || args.DebugFile != "" {
		args.Debug = true
		enableDebugLogging = true
		if args.DebugFile != "" {
			debugLogPath = args.DebugFile
			initDebugLogFile()
		}
		debug("tssh version: %s", getTsshVersion())
	}

	// cleanup on exit
	defer cleanupOnExit()

	// print message after stdin reset
	defer func() {
		if err != nil {
			fmt.Fprintf(os.Stderr, "%v\r\n", err)
		}
	}()

	// init user config
	if err = initUserConfig(args.ConfigFile, args.ExConfigFile); err != nil {
		return kExitCodeUserConfig
	}

	// setup virtual terminal on Windows
	if isTerminal {
		if err = setupVirtualTerminal(); err != nil {
			return kExitCodeSetupWinVT
		}
	}

	// execute local tools if necessary
	if code, quit := execLocalTools(&args); quit {
		return code
	}

	// choose ssh alias
	dest := ""
	quit := false
	dest, quit, err = chooseOrPredictDest(&args)
	if quit {
		err = nil
		return kExitCodeCanceled
	}
	args.cmdLineDest = args.Destination
	args.Destination = dest

	// multiplexing control command
	if args.ControlCmd != "" {
		return execControlCmd(&args)
	}

	// check dest before startup
	if err != nil || dest == "" {
		if err == nil {
			err = errors.New("missing destination host")
		}
		return kExitCodeNoDestHost
	}

	// show the host configuration
	if args.ShowConfig {
		// TODO: print tssh-specific configuration
		return execOpenSSH(&args, "show config")
	}

	// validate argument combinations and apply implied options.
	if err = validateAndNormalizeArgs(&args); err != nil {
		return kExitCodeArgsInvalid
	}

	// initialize multiplexing before background() handles the -f option.
	if err = initControlMultiplexing(&args); err != nil {
		return kExitCodeMuxFailed
	}

	// run as background
	if args.Background {
		var parent bool
		parent, err = background(&args)
		if err != nil {
			return kExitCodeBackground
		}
		if parent {
			return 0
		}
	}

	// prompt user to restart the program after exit
	if args.Reconnect && isTerminal {
		err = runWithReconnect(&args)
		if err != nil {
			return kExitCodeReconnect
		}
		return 0
	}

	// custom DNS server
	if args.DNS != "" {
		setDNS(args.DNS)
	} else if userConfig.customDnsServer != "" {
		setDNS(userConfig.customDnsServer)
	}

	// start ssh program
	var code int
	code, err = sshStart(&args)
	return code
}

func sshStart(args *sshArgs) (int, error) {
	// ssh login
	sshConn, err := sshConnect(args)
	if sshConn != nil && sshConn.param != nil && sshConn.param.muxHandled {
		return sshConn.param.muxExitCode, err
	}
	if err != nil {
		return kExitCodeLoginFailed, err
	}
	defer func() {
		// Keep the control master alive while multiplexed clients are still connected.
		waitMuxMasterClients(sshConn)

		sshConn.Close()
	}()

	// Handle termination signals
	handleExitSignals(sshConn)

	// one-shot file uploads
	if len(args.UploadFile.values) > 0 {
		return execTrzUpload(sshConn)
	}

	// Start local, remote, and dynamic port forwardings before LocalCommand so it can use them.
	sshPortForward(sshConn)

	// Execute LocalCommand synchronously.
	execLocalCommand(sshConn.param)

	// Handle stdio forwarding (-W).
	if args.StdioForward != "" {
		if err = stdioForward(args, sshConn.client, args.StdioForward); err != nil {
			return kExitCodeIoFwFailed, err
		}
		return 0, nil
	}

	// Keep the connection alive for forwarding-only mode (-N).
	// No remote session channel is opened in this mode.
	if args.NoCommand {
		_ = sshConn.client.Wait()
		return 0, nil
	}

	// OpenSSH mux proxy sessions cannot request agent forwarding themselves.
	// Initialize the control master's shared agent forwarding endpoint
	// through a temporary passenger before opening the proxy session.
	if sshConn.param.controlClient && !sshConn.param.tsshMaster {
		setupAgentForwardingViaPassenger(sshConn)
	}

	// Open the session channel.
	if err = openSession(sshConn); err != nil {
		return kExitCodeOpenSession, err
	}

	// Request X11 and agent forwarding before the remote command starts.
	sshX11Forward(sshConn)
	sshAgentForward(sshConn)

	// Start the requested remote operation.
	// This handles either a subsystem request or a normal command/shell session.
	if code, startErr := startRemoteSession(sshConn); startErr != nil {
		return code, startErr
	}

	// Configure foreground-aware raw-mode handling for local stdin.
	if err = setupSessionForegroundRaw(sshConn); err != nil {
		return kExitCodeStdinFailed, err
	}
	if sshConn.fgRawCtrl != nil {
		defer sshConn.fgRawCtrl.Close()
	}

	// Initialize tssh-specific I/O features for the session.
	if err = setupSessionFeatures(sshConn); err != nil {
		return kExitCodeTrzszFailed, err
	}

	// Forward standard input, output, and error.
	ioFwd := forwardSessionStdio(sshConn)

	// Wait for the session to exit.
	code := sshConn.waitUntilExit()
	if args.Background {
		_ = sshConn.client.Wait()
	}

	// Wait for pending output to be delivered.
	ioFwd.waitOutput()
	debug("session output wait completed")
	return code, nil
}

func execLocalCommand(param *sshParam) {
	if !strings.EqualFold(getOptionConfig(param.args, "PermitLocalCommand"), "yes") {
		return
	}
	localCmd := getOptionConfig(param.args, "LocalCommand")
	if localCmd == "" {
		return
	}
	expandedCmd, err := expandTokens(localCmd, param, "%CdfHhIijKkLlnprTtu")
	if err != nil {
		warning("expand LocalCommand [%s] failed: %v", localCmd, err)
		return
	}
	resolvedCmd := resolveHomeDir(expandedCmd)
	debug("exec local command: %s", resolvedCmd)

	argv, err := splitCommandLine(resolvedCmd)
	if err != nil || len(argv) == 0 {
		warning("split local command [%s] failed: %v", resolvedCmd, err)
		return
	}
	if enableDebugLogging {
		for i, arg := range argv {
			debug("local command argv[%d] = %s", i, arg)
		}
	}
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		warning("exec local command [%s] failed: %v", resolvedCmd, err)
	}
}

func openSession(sshConn *sshConnection) error {
	// new session
	args := sshConn.param.args
	session, err := sshConn.client.NewSession()
	if err != nil {
		return fmt.Errorf("new session for [%s] failed: %v", args.Destination, err)
	}
	sshConn.session = session

	// session input and output
	serverOut, err := sshConn.session.StdoutPipe()
	if err != nil {
		return fmt.Errorf("stdout pipe for [%s] failed: %v", args.Destination, err)
	}
	serverErr, err := sshConn.session.StderrPipe()
	if err != nil {
		return fmt.Errorf("stderr pipe for [%s] failed: %v", args.Destination, err)
	}
	serverIn, err := sshConn.session.StdinPipe()
	if err != nil {
		return fmt.Errorf("stdin pipe for [%s] failed: %v", args.Destination, err)
	}
	sshConn.io = newSessionIO(os.Getpid(), serverIn, serverOut, serverErr, isTerminal, func() {
		if err := session.RedrawScreen(true); err != nil {
			debug("redraw screen failed: %v", err)
		}
	})

	// send and set env
	termType, err := sendAndSetEnv(args, sshConn.session)
	if err != nil {
		return err
	}

	// A forced pty request does not require stdin to be a terminal.
	if !sshConn.param.requestTTY || (!isTerminal && !sshConn.param.forceTTY) {
		return nil
	}

	// Read terminal dimensions and modes when stdin is a terminal. A forced
	// request without a terminal uses zero dimensions and empty terminal modes.
	var width, height int
	var termModes ssh.TerminalModes
	if isTerminal {
		width, height, err = getTerminalSize()
		if err != nil {
			debug("get terminal size failed: %v", err)
		} else {
			// Cache the initial size before requesting the pty so later handlers can use it
			// and the first resize notification won't trigger a redundant WindowChange.
			sshConn.io.notifyTerminalResize(width, height)
		}
		termModes, err = getTerminalModes(os.Stdin.Fd())
		if err != nil {
			debug("get terminal modes failed: %v", err)
		}
	}
	if err := sshConn.session.RequestPty(termType, height, width, termModes); err != nil {
		return fmt.Errorf("request pty for [%s] failed: %v", sshConn.param.args.Destination, err)
	}

	// Start tracking terminal size before session features register resize callbacks.
	if isTerminal {
		if width, _, ok := sshConn.io.terminalSize(); ok {
			currentTerminalWidth.Store(int32(width))
		}
		sshConn.io.onTerminalResize(func(width, height int) {
			currentTerminalWidth.Store(int32(width))
			if err := sshConn.session.WindowChange(height, width); err != nil {
				debug("set session terminal size failed: %v", err)
			}
		}, false) // RequestPty already sets the initial terminal size, so no immediate WindowChange is needed.

		onTerminalResize(sshConn.io.notifyTerminalResize)
	}

	return nil
}

// startRemoteSession starts the requested remote operation.
// Subsystems skip tssh-specific features.
func startRemoteSession(sshConn *sshConnection) (int, error) {
	cmd := sshConn.param.remoteCommand
	if sshConn.param.args.Subsystem {
		if cmd == "" {
			return kExitCodeSubFwFailed, errors.New("no subsystem specified")
		}
		if err := sshConn.session.RequestSubsystem(cmd); err != nil {
			return kExitCodeSubFwFailed, fmt.Errorf("request subsystem [%s] failed: %v", cmd, err)
		}
		return 0, nil
	}

	// set the terminal title for an interactive command session.
	if strings.EqualFold(userConfig.setTerminalTitle, "yes") ||
		strings.EqualFold(userConfig.setTerminalTitle, "true") {
		setTerminalTitle(sshConn.param.args.Destination)
	}

	// execute remote tools before starting the remote command.
	execRemoteTools(sshConn)

	// enable Waypipe before starting the session because it modifies
	// the remote command and establishes a remote socket forwarding.
	if err := enableWaypipe(sshConn); err != nil {
		warning("waypipe may not be working properly: %v", err)
	}

	// start the remote command, attach to an existing session, or start a shell.
	if sess, ok := sshConn.session.(*tsshd.SshUdpSession); ok && udpAttachSessionID > 0 {
		if err := sess.Attach(udpAttachSessionID); err != nil {
			wantExit.Store(true)
			if sshConn.param.requestTTY {
				var te *tsshd.Error
				if errors.As(err, &te) && te.Code == tsshd.ErrNotPty {
					wantExit.Store(false)
				}
			}
			return kExitCodeAttachFail, fmt.Errorf("attach session [%d] failed: %v", udpAttachSessionID, err)
		}
	} else if cmd := sshConn.param.remoteCommand; cmd != "" {
		if err := sshConn.session.Start(cmd); err != nil {
			return kExitCodeStartFailed, fmt.Errorf("start command [%s] failed: %v", cmd, err)
		}
	} else {
		if err := sshConn.session.Shell(); err != nil {
			if !errors.Is(err, io.EOF) {
				return kExitCodeShellFailed, fmt.Errorf("start shell failed: %v", err)
			}
			debug("shell request reached EOF before reply, continuing")
			sshConn.startEOF = true
		}
	}

	// handle login prompts before forwarding user input.
	execExpectInteractions(sshConn)

	return 0, nil
}

// setupSessionForegroundRaw configures foreground-aware handling for local stdin.
// It enables raw mode when the session requests a remote pty.
func setupSessionForegroundRaw(sshConn *sshConnection) error {
	if !isTerminal {
		return nil
	}

	tty := sshConn.param.requestTTY
	fgRawCtrl, err := newForegroundRawController(tty)
	if err != nil {
		return err
	}

	if fgRawCtrl == nil {
		return nil
	}

	sshConn.fgRawCtrl = fgRawCtrl

	addOnExitFunc(fgRawCtrl.Close)

	if tty {
		fgRawCtrl.setOnForeground(func() {
			debug("redrawing screen upon returning to foreground")
			if err := sshConn.session.RedrawScreen(false); err != nil {
				debug("redraw screen failed: %v", err)
			}
		})
	}

	return nil
}

// setupSessionFeatures initializes tssh-specific I/O features.
func setupSessionFeatures(sshConn *sshConnection) error {
	param := sshConn.param
	if param.args.Subsystem {
		return nil
	}

	// enable trzsz (trz/tsz) file transfers.
	trzszOpts := getTrzszOptions(param.args, isTerminal && param.requestTTY, false)
	if err := setupTrzszFilter(param, sshConn.io, trzszOpts, sshConn.client.DialTimeout); err != nil {
		return fmt.Errorf("initialize trzsz filter failed: %v", err)
	}

	// setup notifications for temporary UDP connection loss.
	setupUdpNotification(sshConn)

	return nil
}

func handleExitSignals(sshConn *sshConnection) {
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan,
		syscall.SIGTERM, // Default signal for the kill command
		syscall.SIGHUP,  // Terminal closed (System reboot/shutdown)
		os.Interrupt,    // Ctrl+C signal
	)
	go func() {
		for sig := range sigChan {
			if enableDebugLogging && debugCleanuped.Load() {
				_, _ = os.Stderr.WriteString("\r\n")
				os.Exit(kExitCodeSignalKill)
			}
			if isRunningOnOldWindows.Load() && sig.String() == "interrupt" {
				continue
			}
			sshConn.forceExit(kExitCodeSignalKill, fmt.Sprintf("signal [%v] from the operating system", sig))
			break
		}
	}()
}

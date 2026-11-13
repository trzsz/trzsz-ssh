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
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/mattn/go-isatty"
	"github.com/trzsz/go-arg"
	"github.com/trzsz/tsshd/tsshd"
	"golang.org/x/crypto/ssh"
)

func background(args *sshArgs, dest string) (bool, error) {
	if v := os.Getenv("TRZSZ-SSH-BACKGROUND"); v == "TRUE" {
		return false, nil
	}

	monitor := false
	if v := os.Getenv("TRZSZ-SSH-BG-MONITOR"); v == "TRUE" {
		monitor = true
	}
	env := os.Environ()
	if args.Reconnect && !monitor {
		env = append(env, "TRZSZ-SSH-BG-MONITOR=TRUE")
	} else {
		env = append(env, "TRZSZ-SSH-BACKGROUND=TRUE")
	}

	newArgs, err := replaceOrAppendDest(os.Args, args.Destination, dest)
	if err != nil {
		return true, err
	}
	exePath := getExePath(newArgs[0])

	sleepTime := time.Duration(0)
	for {
		cmd := exec.Command(exePath, newArgs[1:]...)
		cmd.Args = newArgs
		cmd.Env = env
		cmd.Stderr = os.Stderr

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

// replaceOrAppendDest returns a new args slice where the destination is replaced or appended.
// Returns an error if it cannot safely replace the existing destination.
func replaceOrAppendDest(args []string, oldDest, newDest string) ([]string, error) {
	newArgs := make([]string, len(args))
	copy(newArgs, args)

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

func runWithReconnect(args *sshArgs, dest string) (err error) {
	var newArgs []string
	for _, arg := range os.Args {
		if arg == "--reconnect" {
			continue // skip --reconnect in child process
		}
		newArgs = append(newArgs, arg)
	}

	newArgs, err = replaceOrAppendDest(newArgs, args.Destination, dest)
	if err != nil {
		return err
	}
	exePath := getExePath(newArgs[0])

	for {
		cmd := exec.Command(exePath, newArgs[1:]...)
		cmd.Args = newArgs
		cmd.Stdin = os.Stdin
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr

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

var onCloseFuncs []func()
var onCloseMutex sync.Mutex

func cleanupOnClose() {
	onCloseMutex.Lock()
	defer onCloseMutex.Unlock()
	for i := len(onCloseFuncs) - 1; i >= 0; i-- {
		onCloseFuncs[i]()
	}
	onCloseFuncs = nil
}

func addOnCloseFunc(f func()) {
	onCloseMutex.Lock()
	defer onCloseMutex.Unlock()
	onCloseFuncs = append(onCloseFuncs, f)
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
	if args.Debug {
		enableDebugLogging = true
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
	if err = initUserConfig(args.ConfigFile); err != nil {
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

	// multiplexing control command
	if args.ControlCmd != "" {
		return execControlCmd(&args, dest)
	}

	// check dest before startup
	if err != nil || dest == "" {
		if err == nil {
			err = errors.New("missing destination host")
		}
		return kExitCodeNoDestHost
	}

	// run as background
	if args.Background {
		var parent bool
		parent, err = background(&args, dest)
		if err != nil {
			return kExitCodeBackground
		}
		if parent {
			return 0
		}
	}

	// prompt user to restart the program after exit
	if args.Reconnect && isTerminal {
		err = runWithReconnect(&args, dest)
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
	args.Destination = dest
	var code int
	code, err = sshStart(&args)
	return code
}

func sshStart(args *sshArgs) (int, error) {
	// init ssh param
	param, err := getSshParam(args, false)
	if err != nil {
		return kExitCodeLoginFailed, err
	}

	// init log level before the passenger and persist paths, which skip sshConnectWithParam
	_ = setupLogLevel(args)

	// run as the background control master for ControlPersist
	if isMuxPersistMaster() {
		return runMuxPersistMaster(param)
	}

	// attach to a running tssh control master if possible
	if code, ok := runAsMuxPassenger(param); ok {
		return code, nil
	}

	// start a background control master for ControlPersist and attach to it
	if code, ok := startMuxPersistMaster(param); ok {
		return code, nil
	}

	// ssh login
	sshConn, err := sshConnectWithParam(param)
	if err != nil {
		return kExitCodeLoginFailed, err
	}
	defer func() {
		// keep the control master alive while multiplexed clients are still connected
		waitMuxMasterClients(sshConn)

		cleanupOnClose()
		sshConn.Close()
	}()

	// execute local command if necessary
	execLocalCommand(sshConn.param)

	// handle signals
	handleExitSignals(sshConn)

	// stdio forward
	if args.StdioForward != "" {
		if err = stdioForward(args, sshConn.client, args.StdioForward); err != nil {
			return kExitCodeIoFwFailed, err
		}
		return 0, nil
	}

	// request subsystem
	if args.Subsystem {
		if err = subsystemForward(sshConn.client, sshConn.cmd); err != nil {
			return kExitCodeSubFwFailed, err
		}
		return 0, nil
	}

	// ssh port forwarding
	if !sshConn.param.controlClient {
		sshPortForward(sshConn)
	}

	// not executing remote command
	if args.NoCommand {
		_ = sshConn.client.Wait()
		return 0, nil
	}

	// open ssh session
	if err = openSession(sshConn); err != nil {
		return kExitCodeOpenSession, err
	}

	// ssh agent forward
	if !sshConn.param.controlClient {
		sshAgentForward(sshConn)
	}

	// x11 forward
	sshX11Forward(sshConn)

	// set terminal title
	if strings.EqualFold(userConfig.setTerminalTitle, "yes") || strings.EqualFold(userConfig.setTerminalTitle, "true") {
		setTerminalTitle(args.Destination)
	}

	// execute remote tools if necessary
	if code, quit := execRemoteTools(sshConn); quit {
		return code, nil
	}

	// enable waypipe
	if err := enableWaypipe(sshConn); err != nil {
		warning("waypipe may not be working properly: %v", err)
	}

	// run command or start shell
	if sess, ok := sshConn.session.(*tsshd.SshUdpSession); ok && udpAttachSessionID > 0 {
		if err := sess.Attach(udpAttachSessionID); err != nil {
			wantExit.Store(true)
			if sshConn.tty {
				var te *tsshd.Error
				if errors.As(err, &te) && te.Code == tsshd.ErrNotPty {
					wantExit.Store(false)
				}
			}
			return kExitCodeAttachFail, fmt.Errorf("attach session [%d] failed: %v", udpAttachSessionID, err)
		}
	} else if sshConn.cmd != "" {
		if err := sshConn.session.Start(sshConn.cmd); err != nil {
			return kExitCodeStartFailed, fmt.Errorf("start command [%s] failed: %v", sshConn.cmd, err)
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

	// execute expect interactions if necessary
	execExpectInteractions(sshConn)

	// make stdin raw
	if isTerminal {
		sshConn.terminal, err = newTerminalController(sshConn.tty)
		if err != nil {
			return kExitCodeStdinFailed, err
		}

		if sshConn.terminal != nil {
			addOnExitFunc(sshConn.terminal.Close)
			defer sshConn.terminal.Close()

			if sshConn.tty {
				sshConn.terminal.setOnForeground(func() {
					debug("redrawing screen upon returning to foreground")
					if err := sshConn.session.RedrawScreen(false); err != nil {
						debug("redraw screen failed: %v", err)
					}
				})
			}
		}
	}

	// setup trzsz filter if necessary
	if err := setupTrzszFilter(sshConn); err != nil {
		return kExitCodeTrzszFailed, err
	}

	// setup udp notification if necessary
	setupUdpNotification(sshConn)

	// forward standard input output
	forwardStdio(sshConn)

	// cleanup and wait for exit
	code := sshConn.waitUntilExit()
	if args.Background {
		_ = sshConn.client.Wait()
	}

	// wait for the output
	outputWaitGroup.Wait()
	debug("ssh session output wait completed")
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

func openSession(sshConn *sshConnection) (err error) {
	// new session
	sshConn.session, err = sshConn.client.NewSession()
	if err != nil {
		return fmt.Errorf("new session for [%s] failed: %v", sshConn.param.args.Destination, err)
	}

	// session input and output
	sshConn.serverIn, err = sshConn.session.StdinPipe()
	if err != nil {
		return fmt.Errorf("stdin pipe for [%s] failed: %v", sshConn.param.args.Destination, err)
	}
	sshConn.serverOut, err = sshConn.session.StdoutPipe()
	if err != nil {
		return fmt.Errorf("stdout pipe for [%s] failed: %v", sshConn.param.args.Destination, err)
	}
	sshConn.serverErr, err = sshConn.session.StderrPipe()
	if err != nil {
		return fmt.Errorf("stderr pipe for [%s] failed: %v", sshConn.param.args.Destination, err)
	}

	// send and set env
	term, err := sendAndSetEnv(sshConn.param.args, sshConn.session)
	if err != nil {
		return err
	}

	// pty is not needed if not tty in terminal
	if !isTerminal || !sshConn.tty {
		return nil
	}

	// request pty
	width, height, err := getTerminalSize()
	if err != nil {
		return fmt.Errorf("get terminal size for [%s] failed: %v", sshConn.param.args.Destination, err)
	}
	if err := sshConn.session.RequestPty(term, height, width, ssh.TerminalModes{}); err != nil {
		return fmt.Errorf("request pty for [%s] failed: %v", sshConn.param.args.Destination, err)
	}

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

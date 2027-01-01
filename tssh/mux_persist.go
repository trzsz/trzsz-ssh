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
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// kMuxPersistEnv marks the background tssh control master process. The starting
// process receives the login result through the pipe on file descriptor 3.
const kMuxPersistEnv = "TRZSZ-SSH-MUX-PERSIST-MASTER"

const kMuxPersistReady = "ok\n"

// muxPersistNotify is the startup notification pipe inherited as fd 3 by a
// tssh persist helper. A non-nil value identifies helper mode even after the
// pipe has been closed.
var muxPersistNotify *os.File

// getControlPersist reports whether ControlPersist is enabled and how long the
// control master stays alive. The timeout starts after the last client disconnects;
// 0 means the control master stays alive until an exit request.
func getControlPersist(args *sshArgs) (bool, time.Duration) {
	persist := getOptionConfig(args, "ControlPersist")
	switch strings.ToLower(persist) {
	case "", "no", "false":
		return false, 0
	case "yes", "true":
		return true, 0
	}
	seconds, err := convertSshTime(persist)
	if err != nil {
		warning("ControlPersist [%s] is invalid: %v", persist, err)
		return false, 0
	}
	return true, time.Duration(seconds) * time.Second
}

// spawnMuxPersistMaster starts a separate tssh persist helper for this SSH hop.
// It waits for the child to report that the tssh control socket is ready or
// exit before becoming ready.
func spawnMuxPersistMaster(param *sshParam) (int, error) {
	args := param.args
	var newArgs []string
	if param.asProxy {
		newArgs = []string{os.Args[0]}
		if enableDebugLogging {
			newArgs = append(newArgs, "--debug")
			if debugLogPath != "" {
				newArgs = append(newArgs, "--debug-file", debugLogPath)
			}
		}
		if param.udpMode != param.configUdpMode {
			switch param.udpMode {
			case kUdpModeYes:
				newArgs = append(newArgs, "--udp")
			case kUdpModeKcp:
				newArgs = append(newArgs, "--kcp")
			case kUdpModeQuic:
				newArgs = append(newArgs, "--quic")
			}
		}
		if args.ConfigFile != "" {
			newArgs = append(newArgs, "-F", args.ConfigFile)
		}
		if args.ExConfigFile != "" {
			newArgs = append(newArgs, "--ex-config", args.ExConfigFile)
		}
		if args.DNS != "" {
			newArgs = append(newArgs, "--dns", args.DNS)
		}
		newArgs = append(newArgs, args.originalDest)
	} else {
		// keep the original command-line options for the main target.
		var err error
		newArgs, err = replaceOrAppendDest(os.Args, args.cmdLineDest, args.originalDest, []string{"--reconnect"})
		if err != nil {
			return 0, err
		}
	}

	reader, writer, err := os.Pipe()
	if err != nil {
		return 0, err
	}
	defer func() { _ = reader.Close() }()

	cmd := exec.Command(getExePath(newArgs[0]), newArgs[1:]...)
	cmd.Args = newArgs
	cmd.Env = append(os.Environ(), kMuxPersistEnv+"=TRUE")
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.ExtraFiles = []*os.File{writer}

	err = cmd.Start()
	_ = writer.Close() // Close the parent's write end to allow EOF.
	if err != nil {
		return 0, err
	}

	// read the ready line only: a subprocess of the login may still hold the pipe open
	result := make(chan string, 1)
	go func() {
		line, _ := bufio.NewReader(reader).ReadString('\n')
		result <- line
	}()

	// Ctrl+C reaches the background control master as well while it is logging in
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(sigCh)

	select {
	case msg := <-result:
		if msg == kMuxPersistReady {
			_ = cmd.Process.Release()
			return 0, nil
		}
	case sig := <-sigCh:
		_ = cmd.Process.Signal(sig)
	}

	err = cmd.Wait()
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) && exitErr.ExitCode() > 0 {
		return exitErr.ExitCode(), fmt.Errorf("background control master exited with code %d", exitErr.ExitCode())
	}
	return kExitCodeLoginFailed, fmt.Errorf("background control master exited: %v", err)
}

// initControlMultiplexing initializes process-wide multiplexing state.
// It must run before background() so a persist helper can disable an
// inherited -f option before the generic background launcher handles it.
func initControlMultiplexing(args *sshArgs) error {
	if os.Getenv(kMuxPersistEnv) == "TRUE" {
		// Remove the marker before starting any child processes, such as ProxyCommand.
		_ = os.Unsetenv(kMuxPersistEnv)

		muxPersistNotify = os.NewFile(3, "mux-persist")
		if muxPersistNotify == nil {
			return errors.New("tssh control master started without notify pipe")
		}
		addOnExitFunc(func() { _ = muxPersistNotify.Close() })

		// Prevent child processes from inheriting the notification pipe.
		syscall.CloseOnExec(int(muxPersistNotify.Fd()))

		// The persist helper is already running in a separate process.
		// Disable background mode to avoid spawning another child process.
		args.Background = false
	}

	// Allow the top-level login to be completed through a passenger session.
	args.allowPassenger = true
	return nil
}

// runMuxPersistMaster takes ownership of the established SSH connection in a
// persist helper. It detaches the helper, notifies the parent that the tssh
// control socket is ready, and serves mux clients until the control master exits.
// It does nothing in ordinary client processes.
func runMuxPersistMaster(sshConn *sshConnection) error {
	if muxPersistNotify == nil {
		return nil
	}

	defer sshConn.Close()

	sshConn.param.muxHandled = true

	if !sshConn.param.asMuxMaster {
		sshConn.param.muxExitCode = kExitCodeMuxPersist
		return errors.New("persist helper did not become the tssh control master")
	}

	m := findMuxMaster(sshConn.param.ctrlSocket)
	if m == nil {
		sshConn.param.muxExitCode = kExitCodeMuxPersist
		return errors.New("tssh control master is not listening")
	}

	if err := detachFromTerminal(); err != nil {
		sshConn.param.muxExitCode = kExitCodeMuxPersist
		return fmt.Errorf("detach persist helper from terminal failed: %v", err)
	}
	if _, err := muxPersistNotify.WriteString(kMuxPersistReady); err != nil {
		sshConn.param.muxExitCode = kExitCodeMuxPersist
		return err
	}
	_ = muxPersistNotify.Close()

	_, timeout := getControlPersist(sshConn.param.args)
	m.persist(sshConn, timeout)
	return nil
}

func findMuxMaster(socket string) *muxMaster {
	muxMastersMu.Lock()
	defer muxMastersMu.Unlock()
	for _, m := range muxMasters {
		if m.socket == socket {
			return m
		}
	}
	return nil
}

// detachFromTerminal starts a new session without a controlling terminal and redirects
// stdin and stdout to /dev/null. It also redirects stderr unless debug logging is enabled,
// in which case the inherited stderr is preserved for debug output.
func detachFromTerminal() error {
	if _, err := syscall.Setsid(); err != nil {
		return err
	}

	devNull, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer func() { _ = devNull.Close() }()

	for _, fd := range []int{0, 1} {
		if err := unix.Dup2(int(devNull.Fd()), fd); err != nil {
			return err
		}
	}

	if !enableDebugLogging {
		if err := unix.Dup2(int(devNull.Fd()), 2); err != nil {
			return err
		}
	}

	isTerminal = false
	return nil
}

// persist keeps the background control master running while its upstream
// connection remains active. It exits when the upstream connection closes,
// an exit request or termination signal is received, or the socket stops
// listening and no clients remain. It also exits when the idle timeout
// expires with no clients (0 disables the idle timeout).
func (m *muxMaster) persist(sshConn *sshConnection, timeout time.Duration) {
	lost := make(chan struct{})
	go func() {
		_ = sshConn.client.Wait()
		close(lost)
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(sigCh)

	// the idle timer is (re)started each time the last client leaves
	idleTimer := time.NewTimer(time.Hour)
	idleTimer.Stop()

	m.wakePersist() // check the initial state
	for {
		select {
		case <-lost:
			debug("control master: connection closed")
			return
		case sig := <-sigCh:
			debug("control master: exit on signal [%v]", sig)
			return
		case <-m.persistCh:
			if m.closed.Load() {
				return
			}
			if m.clientCount() > 0 {
				continue
			}
			if !m.listening.Load() {
				debug("control master: stopped listening and the last client left")
				return
			}
			if timeout > 0 {
				idleTimer.Reset(timeout)
			}
		case <-idleTimer.C:
			if m.clientCount() > 0 { // a client connected in the meantime
				continue
			}
			debug("control master: no client for %v, exiting", timeout)
			return
		}
	}
}

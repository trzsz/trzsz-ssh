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
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/google/shlex"
	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

var isRunningOnOldWindows atomic.Bool

const kMaxFgRawFailures = 100

type stdinState struct {
	fd    int
	state *term.State
}

func setupVirtualTerminal() error {
	return nil
}

func makeStdinRaw() (*stdinState, error) {
	fd := int(os.Stdin.Fd())
	state, err := term.MakeRaw(fd)
	if err != nil {
		return nil, fmt.Errorf("make stdin raw mode failed: %v", err)
	}
	return &stdinState{fd, state}, nil
}

func resetStdin(s *stdinState) {
	if s != nil && s.state != nil {
		_ = term.Restore(s.fd, s.state)
		s.state = nil
	}
}

var onTerminalResize = func(setTerminalSize func(int, int)) {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGWINCH)
	go func() {
		for range ch {
			if width, height, err := getTerminalSize(); err == nil {
				setTerminalSize(width, height)
			}
		}
	}()
	ch <- syscall.SIGWINCH
}

func getKeyboardInput() (*os.File, func(), error) {
	if isTerminal {
		return os.Stdin, func() {}, nil
	}

	file, err := os.Open("/dev/tty")
	if err != nil {
		return nil, nil, err
	}

	return file, func() { _ = file.Close() }, nil
}

func getStderrOutput() (*os.File, func(), error) {
	if isTerminal {
		return os.Stderr, func() {}, nil
	}

	file, err := os.OpenFile("/dev/tty", os.O_WRONLY, 0)
	if err != nil {
		return nil, nil, err
	}

	return file, func() { _ = file.Close() }, nil
}

func isSshTmuxEnv() bool {
	if _, tmux := os.LookupEnv("TMUX"); !tmux {
		return false
	}

	cmd := exec.Command("tmux", "display-message", "-p", "#{client_pid}")
	cmd.Stdin = os.Stdin
	out, err := cmd.Output()
	if err != nil {
		return false
	}

	pid, err := strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil {
		return false
	}

	return isRemoteSshEnv(pid)
}

func splitCommandLine(command string) ([]string, error) {
	return shlex.Split(command)
}

func suspendProcess(pid int) {
	if pid <= 0 {
		warning("suspend process failed: invalid PID %d", pid)
		return
	}
	if err := syscall.Kill(pid, syscall.SIGTSTP); err != nil {
		warning("suspend process [%d] failed: %v", pid, err)
		return
	}

	debug("sent SIGTSTP to process [%d]", pid)
}

type foregroundRawController struct {
	fd  int
	raw bool

	mu sync.Mutex

	// state is the original terminal state to restore on exit.
	// It is preserved across SIGCONT and foreground transitions.
	state *stdinState

	// rawActive indicates whether raw mode has been applied since the
	// last SIGCONT or since foreground readiness was lost.
	rawActive bool
	// fgReady indicates that the process is confirmed in the foreground and
	// raw mode is active when requested.
	fgReady   bool
	fgReadyCh chan struct{}
	closed    bool

	// fgReadyErr records the error that stopped foreground recovery.
	fgReadyErr error
	// fgCheckFails counts consecutive failures to check the foreground process group.
	fgCheckFails int
	// rawModeFails counts consecutive failures to reapply raw mode during monitoring.
	rawModeFails int

	contCh    chan os.Signal
	wakeCh    chan struct{}
	doneCh    chan struct{}
	loopDone  chan struct{}
	closeOnce sync.Once

	// onForeground runs when foreground input becomes ready.
	onForeground    func()
	callbackPending bool

	// Optional hooks for tests.
	checkForeground func() (bool, error)
	makeRaw         func() (*stdinState, error)
	restore         func(*stdinState)

	interval time.Duration
	resetSig bool
}

func newForegroundRawController(raw bool) (*foregroundRawController, error) {
	if !isTerminal {
		return nil, nil
	}

	// Ignore SIGTTIN so reads from the controlling terminal return EIO instead of
	// stopping this process when its process group is in the background. The
	// foreground monitor waits until reads can resume.
	signal.Ignore(syscall.SIGTTIN)

	t := &foregroundRawController{
		fd:        int(os.Stdin.Fd()),
		raw:       raw,
		fgReadyCh: make(chan struct{}),
		contCh:    make(chan os.Signal, 1),
		wakeCh:    make(chan struct{}, 1),
		doneCh:    make(chan struct{}),
		loopDone:  make(chan struct{}),
		interval:  100 * time.Millisecond,
		resetSig:  true,
	}

	// Register for SIGCONT before checking the initial foreground status.
	signal.Notify(t.contCh, syscall.SIGCONT)

	if err := t.start(); err != nil {
		signal.Stop(t.contCh)
		signal.Reset(syscall.SIGTTIN)
		return nil, err
	}

	return t, nil
}

func (t *foregroundRawController) setOnForeground(fn func()) {
	t.mu.Lock()
	t.onForeground = fn
	t.mu.Unlock()
}

func (t *foregroundRawController) start() error {
	t.mu.Lock()

	fg, err := t.isForegroundLocked()
	if err != nil {
		t.mu.Unlock()
		return fmt.Errorf("terminal foreground process group query failed: %v", err)
	}

	if fg {
		if err := t.enterRawLocked(); err != nil {
			t.mu.Unlock()
			return err
		}
	}

	t.setFgReadyLocked(fg)
	t.mu.Unlock()

	go t.run()
	return nil
}

// isForegroundLocked reports whether this process group is the terminal's foreground group.
func (t *foregroundRawController) isForegroundLocked() (bool, error) {
	if t.checkForeground != nil {
		fg, err := t.checkForeground()
		if err == nil {
			t.fgCheckFails = 0
		}
		return fg, err
	}

	for {
		pgid, err := unix.IoctlGetInt(t.fd, unix.TIOCGPGRP)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			return false, err
		}

		t.fgCheckFails = 0

		return pgid == syscall.Getpgrp(), nil
	}
}

func (t *foregroundRawController) setFgReadyErrorLocked(err error) {
	if !t.closed && t.fgReadyErr == nil {
		t.fgReadyErr = err
		t.notifyWaitersLocked()
	}
}

// enterRawLocked applies raw mode when it is not already active.
//
// The original terminal state is saved only once. A later MakeRaw call may
// capture the already-raw state, which must not replace the original.
func (t *foregroundRawController) enterRawLocked() error {
	if !t.raw || t.rawActive {
		return nil
	}

	var (
		state *stdinState
		err   error
	)

	if t.makeRaw != nil {
		state, err = t.makeRaw()
	} else {
		state, err = makeStdinRaw()
	}

	if err != nil {
		return err
	}

	if state == nil {
		return errors.New("stdin raw mode setup returned a nil state")
	}

	if t.state == nil {
		t.state = state
	}

	t.rawActive = true
	t.rawModeFails = 0
	return nil
}

// setFgReadyLocked updates whether foreground input can safely resume.
func (t *foregroundRawController) setFgReadyLocked(ready bool) {
	if !ready {
		// If raw mode is enabled, it must be reapplied before foreground input can resume.
		// Do not clear t.state: it remains the original terminal state.
		t.rawActive = false
	}

	if t.fgReady == ready {
		return
	}

	t.fgReady = ready
	t.notifyWaitersLocked()

	if ready {
		t.requestForegroundCallbackLocked()
	}
}

func (t *foregroundRawController) notifyWaitersLocked() {
	close(t.fgReadyCh)
	t.fgReadyCh = make(chan struct{})
}

// requestForegroundCallbackLocked schedules at most one callback at a time.
//
// The callback runs asynchronously because redrawing the screen may take time.
// Further requests while it is running are coalesced.
func (t *foregroundRawController) requestForegroundCallbackLocked() {
	if t.closed || t.onForeground == nil || t.callbackPending {
		return
	}

	fn := t.onForeground
	t.callbackPending = true

	go func() {
		defer func() {
			t.mu.Lock()
			t.callbackPending = false
			t.mu.Unlock()
		}()

		t.mu.Lock()
		closed := t.closed
		t.mu.Unlock()

		if !closed {
			fn()
		}
	}()
}

func (t *foregroundRawController) wake() {
	select {
	case <-t.doneCh:
		return
	default:
	}

	select {
	case t.wakeCh <- struct{}{}:
	default:
	}
}

// handleSIGCONT rechecks the terminal foreground process group and reapplies
// raw mode after SIGCONT.
//
// SIGCONT does not necessarily mean that the process has returned to the
// foreground. It may also be delivered to a process that was already running.
func (t *foregroundRawController) handleSIGCONT() (bool, error) {
	t.mu.Lock()
	defer t.mu.Unlock()

	if t.closed {
		return false, nil
	}

	wasReady := t.fgReady

	// The shell may have restored the terminal attributes while this process
	// was stopped. Keep t.state as the original state to restore on exit.
	// Mark raw mode inactive so it can be applied again.
	t.rawActive = false

	fg, err := t.isForegroundLocked()
	if err != nil {
		t.setFgReadyLocked(false)
		return false, err
	}

	if !fg {
		t.setFgReadyLocked(false)
		return false, nil
	}

	if err := t.enterRawLocked(); err != nil {
		t.setFgReadyLocked(false)
		return false, err
	}

	t.setFgReadyLocked(true)

	// If the process was already marked ready, setFgReadyLocked does not
	// trigger the callback. SIGCONT may still require a screen redraw.
	//
	// If another goroutine has already requested a redraw, the request is
	// coalesced by callbackPending.
	if wasReady {
		t.requestForegroundCallbackLocked()
	}

	return true, nil
}

func (t *foregroundRawController) run() {
	defer close(t.loopDone)

	interval := t.interval
	if interval <= 0 {
		interval = 100 * time.Millisecond
	}

	var (
		timer         *time.Timer
		timerC        <-chan time.Time
		fgWarned      bool
		rawModeWarned bool
		sigcontWarned bool
	)

	// The timer is owned exclusively by this goroutine.
	// A nil timerC disables the corresponding select case.
	//
	// Only one monitor timer is allowed at a time. Polling continues while
	// foreground recovery is pending and stops once foreground status is
	// confirmed and any requested raw mode is active.
	startMonitor := func() {
		if timer != nil {
			return
		}

		timer = time.NewTimer(interval)
		timerC = timer.C
	}

	stopMonitor := func() {
		if timer == nil {
			return
		}

		// Stop the timer and drain its channel if it has already fired.
		// This prevents a stale timer event from being processed later.
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}

		timer = nil
		timerC = nil
	}

	// start() has already checked the initial foreground status.
	// Poll only if foreground input is not ready yet.
	t.mu.Lock()
	if !t.closed && !t.fgReady {
		startMonitor()
	}
	t.mu.Unlock()

	// Ensure the timer is stopped when the controller exits.
	defer stopMonitor()

	for {
		select {
		case <-t.doneCh:
			// Close() requested shutdown.
			return

		case <-t.contCh:
			// SIGCONT does not necessarily mean that the process has returned
			// to the foreground. Recheck the actual foreground process group
			// and reapply raw mode if necessary.
			ready, err := t.handleSIGCONT()
			if err != nil {
				// Avoid repeatedly logging the same consecutive error.
				if !sigcontWarned {
					warning("SIGCONT handling failed: %v", err)
					sigcontWarned = true
				}
			} else {
				sigcontWarned = false
			}

			if ready {
				// Foreground input is ready, so no monitoring is needed.
				fgWarned = false
				rawModeWarned = false
				stopMonitor()
			} else {
				// The process is still in the background, or foreground recovery
				// failed. Keep monitoring until input can safely resume.
				startMonitor()
			}

		case <-t.wakeCh:
			// A waiter has requested that monitoring be updated, for example
			// after a background stdin read failed or a foreground check failed.
			// Read the current state under the mutex rather than relying on
			// the state that existed when the wake-up was sent.
			t.mu.Lock()
			ready := t.fgReady
			closed := t.closed
			t.mu.Unlock()

			if closed || ready {
				stopMonitor()
			} else {
				startMonitor()
			}

		case <-timerC:
			// The timer has fired. Retire it before checking the state.
			// If monitoring must continue, start a new timer explicitly.
			timer = nil
			timerC = nil

			t.mu.Lock()

			// Foreground input may have become ready, or the controller may
			// have been closed, since this timer was started. In either case,
			// this polling event is no longer needed.
			if t.closed || t.fgReady {
				t.mu.Unlock()
				continue
			}

			fg, err := t.isForegroundLocked()
			if err != nil {
				// A failed check cannot confirm that the process is in the
				// foreground. Keep input unready and retry after another interval.
				t.fgCheckFails++
				if t.fgCheckFails >= kMaxFgRawFailures {
					checkErr := fmt.Errorf("terminal foreground process group check failed after %d consecutive attempts: %v", t.fgCheckFails, err)
					t.setFgReadyErrorLocked(checkErr)
					t.mu.Unlock()
					warning("foreground recovery after repeated attempts failed: %v", checkErr)
					return
				}

				t.mu.Unlock()

				if !fgWarned {
					warning("terminal foreground process group check failed: %v", err)
					fgWarned = true
				}

				startMonitor()
				continue
			}

			fgWarned = false
			sigcontWarned = false

			if !fg {
				// The process is still in the background.
				// Keep raw mode inactive because the shell may have restored
				// the terminal attributes while this process was stopped.
				t.setFgReadyLocked(false)
				t.mu.Unlock()

				// No raw mode reapplication was needed, so allow a future
				// raw mode failure to be reported again.
				rawModeWarned = false
				startMonitor()
				continue
			}

			// The process has returned to the foreground. Reapply raw mode
			// before notifying waiters that input forwarding can resume.
			if err := t.enterRawLocked(); err != nil {
				// Do not mark foreground input as ready until raw mode has been
				// successfully applied.
				t.rawModeFails++
				if t.rawModeFails >= kMaxFgRawFailures {
					rawErr := fmt.Errorf("stdin raw mode reapplication failed after %d consecutive attempts: %v", t.rawModeFails, err)
					t.setFgReadyErrorLocked(rawErr)
					t.mu.Unlock()
					warning("foreground recovery after repeated attempts failed: %v", rawErr)
					return
				}

				t.setFgReadyLocked(false)
				t.mu.Unlock()

				if !rawModeWarned {
					warning("stdin raw mode reapplication after returning to foreground failed: %v", err)
					rawModeWarned = true
				}

				// Keep polling so raw mode can be reapplied.
				startMonitor()
				continue
			}
			rawModeWarned = false

			// This marks foreground input as ready, wakes waiters and requests
			// the foreground callback. The monitor timer remains stopped.
			t.setFgReadyLocked(true)
			t.mu.Unlock()
		}
	}
}

// waitUntilFgReady waits until this process is in the terminal's foreground
// process group and any requested raw mode is active. It reports whether the
// caller had to wait for foreground recovery.
func (t *foregroundRawController) waitUntilFgReady() (bool, error) {
	waited := false

	for {
		t.mu.Lock()

		if t.closed {
			t.mu.Unlock()
			return waited, errors.New("terminal controller is closed")
		}

		if t.fgReadyErr != nil {
			err := t.fgReadyErr
			t.mu.Unlock()
			return waited, err
		}

		// Always check independently instead of trusting a notification.
		// A notification only indicates that foreground status may have
		// changed; check the actual process group again before resuming input.
		fg, err := t.isForegroundLocked()
		if err != nil {
			// A failed check cannot confirm that we are in the foreground.
			// Mark foreground input as not ready so the monitor can retry.
			waited = true
			t.setFgReadyLocked(false)

			// Capture the channel after updating the state. If the state
			// changed, setFgReadyLocked may have closed the old channel.
			ch := t.fgReadyCh
			t.mu.Unlock()

			// Let the monitor retry the foreground check.
			// This also ensures monitoring is active if a previous monitor
			// check failed and its timer is no longer running.
			t.wake()

			select {
			case <-t.doneCh:
				return waited, errors.New("terminal controller is closed")
			case <-ch:
				// The monitor may have detected a state change.
				// Recheck the actual foreground process group.
				continue
			}
		}

		if fg {
			if err := t.enterRawLocked(); err != nil {
				// We cannot resume input forwarding until raw mode has been
				// successfully applied.
				waited = true
				t.setFgReadyLocked(false)

				// Capture the channel after updating foreground readiness.
				ch := t.fgReadyCh
				t.mu.Unlock()

				// Let the monitor retry entering raw mode.
				t.wake()

				select {
				case <-t.doneCh:
					return waited, errors.New("terminal controller is closed")
				case <-ch:
					// Wait for the monitor to successfully reapply raw mode,
					// then recheck the actual foreground state.
					continue
				}
			}

			t.setFgReadyLocked(true)
			t.mu.Unlock()

			// The monitor may still have a timer from the background state.
			// Wake it so it can stop polling promptly.
			t.wake()
			return waited, nil
		}

		// The process is confirmed to be in the background.
		// setFgReadyLocked(false) also marks raw mode inactive because
		// the shell may restore terminal attributes while we are stopped.
		waited = true
		t.setFgReadyLocked(false)

		// Capture the notification channel while holding the mutex to avoid
		// missing a foreground transition between checking the state and
		// starting to wait.
		ch := t.fgReadyCh

		t.mu.Unlock()

		// Ensure foreground polling is active, including after a previous
		// monitor check failed. If monitoring is already active, this is a
		// harmless wake-up.
		t.wake()

		select {
		case <-t.doneCh:
			return waited, errors.New("terminal controller is closed")

		case <-ch:
			// Recheck the actual foreground process group instead of assuming
			// that the notification means we are now in the foreground.
		}
	}
}

func (t *foregroundRawController) Close() {
	if t == nil {
		return
	}

	t.closeOnce.Do(func() {
		t.mu.Lock()
		t.closed = true
		t.notifyWaitersLocked()
		t.mu.Unlock()

		if t.resetSig {
			signal.Stop(t.contCh)
		}

		close(t.doneCh)
		<-t.loopDone

		t.mu.Lock()

		if t.state != nil {
			// Restore terminal attributes only when this process is confirmed
			// to be in the foreground. Restoring them in the background may
			// generate SIGTTOU.
			fg, err := t.isForegroundLocked()
			if err == nil && fg {
				if t.restore != nil {
					t.restore(t.state)
				} else {
					resetStdin(t.state)
				}
			} else if err != nil {
				debug("terminal restore skipped because foreground process group check failed: %v", err)
			}

			t.state = nil
		}

		t.rawActive = false
		t.mu.Unlock()

		if t.resetSig {
			signal.Reset(syscall.SIGTTIN)
		}
	})
}

func isBackgroundReadError(err error) bool {
	return errors.Is(err, syscall.EIO)
}

func injectConsoleSpace() error {
	return nil
}

func windowsDnsServers() []dnsServer {
	return nil
}

func getTerminalSizeFallback() (int, int, error) {
	return 0, 0, errors.New("no terminal screen buffer available")
}

var getTerminalModes = func(fd uintptr) (ssh.TerminalModes, error) {
	// TODO Convert termios from fd (matching OpenSSH behavior) into ssh.TerminalModes.
	return ssh.TerminalModes{}, nil
}

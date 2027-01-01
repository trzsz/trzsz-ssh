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
	"sync"
	"time"

	"github.com/creack/pty"
	"golang.org/x/term"
)

var errSessionIOClosed = errors.New("session I/O is closed")

// closeOnceWriteCloser prevents a data race in the underlying
// writer when multiple cleanup paths call Close concurrently.
type closeOnceWriteCloser struct {
	io.WriteCloser
	once sync.Once
	err  error
}

func (w *closeOnceWriteCloser) Close() error {
	w.once.Do(func() {
		w.err = w.WriteCloser.Close()
	})
	return w.err
}

// nonClosingWriteCloser wraps a shared writer without taking ownership
// of the underlying writer.
type nonClosingWriteCloser struct {
	io.Writer
}

func (w *nonClosingWriteCloser) Close() error {
	return nil
}

// sessionIO manages the session stream pipeline, mux bridge descriptors,
// and session-scoped callbacks.
type sessionIO struct {

	// pid is the process ID of the local client process associated with this session.
	pid int

	// mu protects mutable fields and the closed state.
	mu     sync.Mutex
	closed bool

	// Streams between the local filters and the remote session.
	serverIn  io.WriteCloser
	serverOut io.Reader
	serverErr io.Reader

	// redrawFn requests the remote terminal to redraw its screen.
	redrawFn func()

	// Whether a remote pty is requested.
	requestTTY bool

	// stdinIsTerminal indicates whether the session's stdin file descriptor is a terminal.
	stdinIsTerminal bool

	// mux file descriptors.
	muxStdin  *os.File
	muxStdout *os.File
	muxStderr *os.File

	// passengerMaster is the local pty master used by the passenger I/O bridge.
	passengerMaster *os.File

	// passengerSlave is kept until the control master has captured its terminal modes.
	passengerSlave *os.File

	// notifyMasterResize signals the control master to re-read the passenger's terminal size.
	notifyMasterResize func() error

	// muxFilesToClose contains the local FD copies passed to the control master.
	// They are closed after the mux request has been sent successfully.
	muxFilesToClose []*os.File

	// localFiles contains the local FD endpoints used by the session I/O pipeline.
	localFiles []*os.File

	// Whether the passenger I/O bridge has been initialized.
	bridgeReady bool

	// Terminal resize callbacks and the last known terminal size.
	resizeCallbacks  []func(int, int)
	lastResizeWidth  int
	lastResizeHeight int
	hasResizeSize    bool

	// resizeDispatchMu serializes terminal resize callbacks.
	resizeDispatchMu sync.Mutex

	// Cleanup callbacks are executed in reverse registration order.
	cleanup []func()

	// Operations to run after the remote session has been opened.
	afterOpen []func()

	closeOnce sync.Once
}

// newSessionIO creates an I/O manager for an established session.
func newSessionIO(pid int, serverIn io.WriteCloser, serverOut, serverErr io.Reader, stdinIsTerminal bool, redrawFn func()) *sessionIO {
	return &sessionIO{
		pid:             pid,
		serverIn:        &closeOnceWriteCloser{WriteCloser: serverIn},
		serverOut:       serverOut,
		serverErr:       serverErr,
		stdinIsTerminal: stdinIsTerminal,
		redrawFn:        redrawFn,
	}
}

// newPassengerSessionIO creates an I/O bridge for a mux passenger.
func newPassengerSessionIO(pid int, requestTTY, stdinIsTerminal bool, notifyMasterResize func() error) (*sessionIO, error) {
	sessIO := &sessionIO{
		pid:                pid,
		requestTTY:         requestTTY,
		stdinIsTerminal:    stdinIsTerminal,
		notifyMasterResize: notifyMasterResize,
	}

	if requestTTY && stdinIsTerminal && notifyMasterResize != nil {
		sessIO.redrawFn = sessIO.redrawPassengerScreen
	}

	if err := sessIO.initPassengerBridge(); err != nil {
		return nil, fmt.Errorf("initialize passenger I/O bridge failed: %v", err)
	}

	return sessIO, nil
}

// redrawPassengerScreen forces the remote terminal to redraw by briefly changing the passenger pty bridge size.
func (s *sessionIO) redrawPassengerScreen() {
	s.mu.Lock()
	if s.closed || !s.hasResizeSize {
		s.mu.Unlock()
		return
	}
	width, height := s.lastResizeWidth, s.lastResizeHeight
	s.mu.Unlock()

	if err := s.setPassengerTerminalSize(width+1, height); err != nil {
		debug("set passenger terminal size for redraw failed: %v", err)
	}

	// Allow the control master to observe the temporary width before restoring it.
	time.Sleep(10 * time.Millisecond)

	if err := s.setPassengerTerminalSize(width, height); err != nil {
		debug("restore passenger terminal size after redraw failed: %v", err)
	}
}

// initPassengerBridge initializes the passenger I/O bridge.
func (s *sessionIO) initPassengerBridge() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return errSessionIOClosed
	}
	if s.bridgeReady {
		return nil
	}

	var err error
	if s.requestTTY && s.stdinIsTerminal {
		err = s.initPassengerPTY()
	} else {
		if err = s.initPassengerStdinPipe(); err == nil {
			err = s.initPassengerOutputPipe()
		}
	}

	if err != nil {
		s.rollbackPassengerBridge()
		return err
	}

	s.bridgeReady = true
	return nil
}

// rollbackPassengerBridge closes resources created during bridge initialization.
func (s *sessionIO) rollbackPassengerBridge() {
	for _, file := range s.muxFilesToClose {
		_ = file.Close()
	}
	s.muxFilesToClose = nil

	for _, file := range s.localFiles {
		_ = file.Close()
	}
	s.localFiles = nil

	s.muxStdin = nil
	s.muxStdout = nil
	s.muxStderr = nil

	s.serverIn = nil
	s.serverOut = nil
	s.serverErr = nil

	s.bridgeReady = false
}

// initPassengerPTY initializes the passenger pty.
func (s *sessionIO) initPassengerPTY() error {
	master, slave, err := pty.Open()
	if err != nil {
		return fmt.Errorf("open passenger pty failed: %v", err)
	}

	if s.stdinIsTerminal {
		state, err := term.GetState(int(os.Stdin.Fd()))
		if err != nil {
			_ = master.Close()
			_ = slave.Close()
			return fmt.Errorf("get terminal state failed: %v", err)
		}
		if err := term.Restore(int(slave.Fd()), state); err != nil {
			_ = master.Close()
			_ = slave.Close()
			return fmt.Errorf("initialize passenger pty failed: %v", err)
		}
		width, height, err := getTerminalSize()
		if err != nil {
			_ = master.Close()
			_ = slave.Close()
			return fmt.Errorf("get terminal size failed: %v", err)
		}
		if err := pty.Setsize(slave, &pty.Winsize{Rows: uint16(height), Cols: uint16(width)}); err != nil {
			_ = master.Close()
			_ = slave.Close()
			return fmt.Errorf("initialize passenger pty size failed: %v", err)
		}
		s.lastResizeWidth, s.lastResizeHeight, s.hasResizeSize = width, height, true
	}

	s.muxStdin, s.muxStdout, s.muxStderr = slave, slave, slave
	s.serverIn, s.serverOut, s.serverErr = &nonClosingWriteCloser{master}, master, nil
	s.passengerMaster, s.passengerSlave = master, slave
	s.localFiles = append(s.localFiles, master)

	return nil
}

// initPassengerStdinPipe initializes the passenger stdin pipe.
func (s *sessionIO) initPassengerStdinPipe() error {
	reader, writer, err := os.Pipe()
	if err != nil {
		return fmt.Errorf("create passenger stdin pipe failed: %v", err)
	}

	s.muxStdin, s.serverIn = reader, writer
	s.muxFilesToClose = append(s.muxFilesToClose, reader)
	s.localFiles = append(s.localFiles, writer)

	return nil
}

// initPassengerOutputPipe initializes the passenger stdout and stderr pipes.
func (s *sessionIO) initPassengerOutputPipe() error {
	stdoutReader, stdoutWriter, err := os.Pipe()
	if err != nil {
		return fmt.Errorf("create passenger stdout pipe failed: %v", err)
	}

	stderrReader, stderrWriter, err := os.Pipe()
	if err != nil {
		_ = stdoutReader.Close()
		_ = stdoutWriter.Close()
		return fmt.Errorf("create passenger stderr pipe failed: %v", err)
	}

	s.muxStdout, s.muxStderr = stdoutWriter, stderrWriter
	s.serverOut, s.serverErr = stdoutReader, stderrReader
	s.muxFilesToClose = append(s.muxFilesToClose, stdoutWriter, stderrWriter)
	s.localFiles = append(s.localFiles, stdoutReader, stderrReader)

	return nil
}

// activatePassengerPTY switches the bridge pty to raw mode after
// the control master has captured its initial terminal modes.
func (s *sessionIO) activatePassengerPTY() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return errSessionIOClosed
	}

	slave := s.passengerSlave
	if slave == nil {
		return nil
	}

	if _, err := term.MakeRaw(int(slave.Fd())); err != nil {
		return fmt.Errorf("set passenger pty to raw mode failed: %v", err)
	}

	s.passengerSlave = nil
	return slave.Close()
}

// replaceServerStreams replaces the specified server streams and returns the
// previous streams. A nil argument leaves the corresponding stream unchanged.
func (s *sessionIO) replaceServerStreams(serverIn io.WriteCloser, serverOut io.Reader,
	serverErr io.Reader) (io.WriteCloser, io.Reader, io.Reader, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return nil, nil, nil, errSessionIOClosed
	}

	oldIn := s.serverIn
	oldOut := s.serverOut
	oldErr := s.serverErr

	// A nil argument leaves the corresponding stream unchanged.
	if serverIn != nil {
		s.serverIn = serverIn
	}
	if serverOut != nil {
		s.serverOut = serverOut
	}
	if serverErr != nil {
		s.serverErr = serverErr
	}

	return oldIn, oldOut, oldErr, nil
}

// muxFiles returns the file descriptors to pass to the control master.
func (s *sessionIO) muxFiles() (*os.File, *os.File, *os.File) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return nil, nil, nil
	}

	if !s.bridgeReady {
		// No filter has replaced the streams. Pass the original FDs directly.
		return os.Stdin, os.Stdout, os.Stderr
	}

	return s.muxStdin, s.muxStdout, s.muxStderr
}

// releaseMuxFiles closes the local descriptor copies after the control master has received them.
func (s *sessionIO) releaseMuxFiles() {
	s.mu.Lock()
	defer s.mu.Unlock()

	for _, file := range s.muxFilesToClose {
		_ = file.Close()
	}
	s.muxFilesToClose = nil

	s.muxStdin, s.muxStdout, s.muxStderr = nil, nil, nil
}

// onTerminalResize registers a callback for terminal size changes.
// If callImmediately is true and a size is already cached, fn is
// invoked with the cached size before this method returns.
func (s *sessionIO) onTerminalResize(fn func(width, height int), callImmediately bool) {
	if fn == nil {
		return
	}

	s.resizeDispatchMu.Lock()
	defer s.resizeDispatchMu.Unlock()

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}

	s.resizeCallbacks = append(s.resizeCallbacks, fn)
	width, height, hasSize := s.lastResizeWidth, s.lastResizeHeight, s.hasResizeSize

	s.mu.Unlock()

	if callImmediately && hasSize {
		fn(width, height)
	}
}

// notifyTerminalResize updates the cached terminal size and notifies all callbacks.
func (s *sessionIO) notifyTerminalResize(width, height int) {
	s.resizeDispatchMu.Lock()
	defer s.resizeDispatchMu.Unlock()

	s.mu.Lock()
	if s.closed || (s.hasResizeSize && s.lastResizeWidth == width && s.lastResizeHeight == height) {
		s.mu.Unlock()
		return
	}

	s.lastResizeWidth, s.lastResizeHeight, s.hasResizeSize = width, height, true
	callbacks := make([]func(int, int), len(s.resizeCallbacks))
	copy(callbacks, s.resizeCallbacks)

	s.mu.Unlock()

	for _, fn := range callbacks {
		fn(width, height)
	}
}

// setPassengerTerminalSize updates the passenger's pty bridge size and notifies the control master.
func (s *sessionIO) setPassengerTerminalSize(width, height int) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return errSessionIOClosed
	}

	ptyFile := s.passengerMaster
	notifyFn := s.notifyMasterResize
	s.mu.Unlock()

	if ptyFile == nil {
		return nil
	}

	if err := pty.Setsize(ptyFile, &pty.Winsize{Rows: uint16(height), Cols: uint16(width)}); err != nil {
		return fmt.Errorf("set pty size failed: %v", err)
	}

	if notifyFn != nil {
		return notifyFn()
	}

	return nil
}

// addCleanup registers a callback to release a session-scoped resource.
func (s *sessionIO) addCleanup(fn func()) {
	if fn == nil {
		return
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()

		// The session is already closed, so clean up immediately.
		fn()
		return
	}

	s.cleanup = append(s.cleanup, fn)
	s.mu.Unlock()
}

// addAfterOpen registers a callback to run after the mux session is opened.
func (s *sessionIO) addAfterOpen(fn func()) {
	if fn == nil {
		return
	}

	s.mu.Lock()
	if !s.closed {
		s.afterOpen = append(s.afterOpen, fn)
	}
	s.mu.Unlock()
}

// runAfterOpen runs callbacks registered for the successful session-open transition.
func (s *sessionIO) runAfterOpen() {
	s.mu.Lock()
	if s.closed {
		s.afterOpen = nil
		s.mu.Unlock()
		return
	}

	callbacks := s.afterOpen
	s.afterOpen = nil

	s.mu.Unlock()

	for _, fn := range callbacks {
		fn()
	}
}

// redrawScreen asks the remote terminal to redraw its contents.
func (s *sessionIO) redrawScreen() {
	s.resizeDispatchMu.Lock()
	defer s.resizeDispatchMu.Unlock()

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	redrawFn := s.redrawFn
	s.mu.Unlock()

	if redrawFn != nil {
		redrawFn()
	}
}

// terminalSize returns the most recently observed terminal dimensions.
func (s *sessionIO) terminalSize() (width, height int, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastResizeWidth, s.lastResizeHeight, s.hasResizeSize
}

// Close releases the session I/O resources and runs the registered cleanup callbacks.
func (s *sessionIO) Close() {
	s.closeOnce.Do(func() {
		// Wait for any in-progress resize callback before closing filters.
		s.resizeDispatchMu.Lock()

		s.mu.Lock()
		s.closed = true
		s.resizeCallbacks = nil

		cleanup := s.cleanup
		s.cleanup = nil

		slave := s.passengerSlave
		s.passengerSlave = nil

		serverIn := s.serverIn

		muxFilesToClose := s.muxFilesToClose
		s.muxFilesToClose = nil

		localFiles := s.localFiles
		s.localFiles = nil

		s.muxStdin = nil
		s.muxStdout = nil
		s.muxStderr = nil

		s.afterOpen = nil
		s.mu.Unlock()

		s.resizeDispatchMu.Unlock()

		// Close filters and wrappers before their underlying streams.
		for i := len(cleanup) - 1; i >= 0; i-- {
			cleanup[i]()
		}

		if slave != nil {
			_ = slave.Close()
		}

		if serverIn != nil {
			_ = serverIn.Close()
		}

		for _, file := range muxFilesToClose {
			_ = file.Close()
		}

		for _, file := range localFiles {
			_ = file.Close()
		}
	})
}

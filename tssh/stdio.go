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
	"bytes"
	"io"
	"os"
	"runtime"
	"sync"
	"time"
)

// stdioForwarder copies data between local I/O endpoints and a session,
// applying session-specific terminal and input handling.
type stdioForwarder struct {
	// localStdin, localStdout, and localStderr are the local I/O endpoints.
	localStdin  io.Reader
	localStdout io.Writer
	localStderr io.Writer

	// sessIO provides the session streams and terminal state.
	sessIO *sessionIO

	// requestTTY indicates whether the remote session uses a pty.
	requestTTY bool

	// fgRawCtrl manages foreground-aware stdin reads and local raw mode.
	fgRawCtrl *foregroundRawController

	// escapeChar and escapeTime configure the local tssh console escape sequence.
	escapeChar byte
	escapeTime time.Duration

	// disableSuspend hides the Ctrl+Z action when the mux client cannot safely
	// suspend and resume its local terminal.
	disableSuspend bool

	// allowDetach controls whether the console offers the detach action.
	allowDetach bool

	// forceExitFn terminates or detaches the owning session.
	forceExitFn func(detach bool, cause string)

	// logPrefix identifies this forwarding session in log messages.
	logPrefix string

	// isClosed reports whether the owning session has already closed.
	isClosed func() bool

	// outputMu protects terminal output from concurrent console rendering.
	outputMu sync.RWMutex

	inputWG  sync.WaitGroup
	outputWG sync.WaitGroup
}

// waitInput waits for the session's stdin forwarding to complete.
func (f *stdioForwarder) waitInput() {
	if f != nil {
		f.inputWG.Wait()
	}
}

// waitOutput waits for the session's stdout and stderr forwarding to complete.
func (f *stdioForwarder) waitOutput() {
	if f != nil {
		f.outputWG.Wait()
	}
}

func writeAll(dst io.Writer, data []byte) error {
	m := 0
	l := len(data)
	for m < l {
		n, err := dst.Write(data[m:])
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		m += n
	}
	return nil
}

func (f *stdioForwarder) forwardInput(win bool) {
	writer := f.sessIO.serverIn
	defer func() {
		_ = writer.Close()
		debug("%s stdin forward completed", f.logPrefix)
	}()

	if f.localStdin == nil {
		return
	}

	var foregroundEIO bool
	var enterPressedFlag bool
	var enterPressedTime time.Time

	buffer := make([]byte, 32*1024)

	for {
		n, err := f.localStdin.Read(buffer)
		if n > 0 {
			foregroundEIO = false
			if enableDebugLogging {
				if ch := stdinInputChan.Load(); ch != nil {
					*ch <- append([]byte(nil), buffer[:n]...)
					continue
				}
			}

			if f.escapeTime > 0 { // enter tssh console ?
				if n == 1 && buffer[0] == '\r' {
					enterPressedFlag = true
					enterPressedTime = time.Now()
				} else if enterPressedFlag && n == 1 && buffer[0] == f.escapeChar && time.Since(enterPressedTime) <= f.escapeTime {
					f.outputMu.Lock()
					f.runConsole()
					f.outputMu.Unlock()
					continue
				} else {
					enterPressedFlag = false
				}
			}

			buf := buffer[:n]
			if win && !f.requestTTY {
				buf = bytes.ReplaceAll(buf, []byte("\r\n"), []byte("\n"))
			}
			if err := writeAll(writer, buf); err != nil {
				if f.isClosed == nil || !f.isClosed() {
					warning("wrap input write failed: %v", err)
				}
				return
			}
		}
		if err == io.EOF {
			if win && f.sessIO.stdinIsTerminal && f.requestTTY {
				_, _ = writer.Write([]byte{0x1A})  // ctrl + z
				time.Sleep(100 * time.Millisecond) // give it a break just in case of real EOF
				continue
			}
			return
		}
		if err != nil {
			if f.fgRawCtrl != nil && isBackgroundReadError(err) {
				debug("stdin read failed with EIO; checking foreground status: %v", err)

				waited, waitErr := f.fgRawCtrl.waitUntilFgReady()
				if waitErr != nil {
					warning("wait for foreground recovery failed: %v", waitErr)
					return
				}

				if !waited {
					// The process was already in the foreground when checked.
					// Allow one retry in case the background read error raced
					// with the transition back to the foreground.
					if foregroundEIO {
						warning("stdin read failed with EIO while already in the foreground: %v", err)
						return
					}

					foregroundEIO = true
					debug("stdin read failed with EIO while already in foreground; retrying once")
				} else {
					// The process was confirmed to be in the background, or
					// recovery required waiting for the foreground monitor.
					foregroundEIO = false
					debug("stdin forwarding resumed after foreground recovery")
				}

				continue
			}
			return
		}
	}
}

func (f *stdioForwarder) forwardOutput(reader io.Reader, writer io.Writer, win bool) {
	// Don't close os.Stdout and os.Stderr here.
	// There may be some debugging message that needs to be output.
	// The process is about to exit, so let the operating system close os.Stdout and os.Stderr.

	defer func() {
		if cr, ok := reader.(interface{ CloseRead() error }); ok {
			_ = cr.CloseRead()
		}
	}()

	if writer == nil {
		return
	}

	buffer := make([]byte, 32*1024)
	for {
		n, err := reader.Read(buffer)

		if n > 0 {
			buf := buffer[:n]
			if win && !f.requestTTY {
				buf = bytes.ReplaceAll(buf, []byte("\n"), []byte("\r\n"))
			}

			f.outputMu.RLock()
			if err := writeAll(writer, buf); err != nil {
				f.outputMu.RUnlock()
				warning("wrap output write failed: %v", err)
				return
			}
			f.outputMu.RUnlock()
		}

		if err != nil {
			return
		}
	}
}

func (f *stdioForwarder) forwardStdio() {
	win := runtime.GOOS == "windows"

	if f.sessIO.serverIn != nil {
		f.inputWG.Go(func() {
			f.forwardInput(win && isTerminalStream(f.localStdin))
		})
	}

	if f.sessIO.serverOut != nil {
		f.outputWG.Go(func() {
			f.forwardOutput(f.sessIO.serverOut, f.localStdout, win && isTerminalStream(f.localStdout))
			debug("%s stdout forward completed", f.logPrefix)
		})
	}

	if f.sessIO.serverErr != nil {
		f.outputWG.Go(func() {
			f.forwardOutput(f.sessIO.serverErr, f.localStderr, win && isTerminalStream(f.localStderr))
			debug("%s stderr forward completed", f.logPrefix)
		})
	}
}

// isTerminalStream reports whether stream is backed by a terminal file descriptor.
func isTerminalStream(stream any) bool {
	file, ok := stream.(interface{ Fd() uintptr })
	return ok && isTerminalFd(file.Fd())
}

// forwardSessionStdio starts forwarding local standard I/O for the session.
func forwardSessionStdio(sshConn *sshConnection) *stdioForwarder {
	param := sshConn.param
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

		sessIO:     sshConn.io,
		requestTTY: param.requestTTY,
		fgRawCtrl:  sshConn.fgRawCtrl,

		escapeChar: escapeChar,
		escapeTime: escapeTime,

		allowDetach: param.attachMode,

		forceExitFn: func(detach bool, cause string) {
			if detach {
				sshConn.forceExit(kExitCodeUdpDetach, cause)
			} else {
				wantExit.Store(true)
				sshConn.forceExit(kExitCodeConsoleKill, cause)
			}
		},

		isClosed: func() bool {
			return sshConn.closed.Load()
		},

		logPrefix: "ssh session",
	}

	f.forwardStdio()

	return f
}

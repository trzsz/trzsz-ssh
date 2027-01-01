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
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"
	"golang.org/x/term"
)

const (
	kExitCodeArgsInvalid = 11
	kExitCodeUserConfig  = 12
	kExitCodeSetupWinVT  = 13
	kExitCodeNoDestHost  = 14
	kExitCodeBackground  = 15
	kExitCodeLoginFailed = 16
	kExitCodeIoFwFailed  = 17
	kExitCodeSubFwFailed = 18
	kExitCodeStartFailed = 19
	kExitCodeShellFailed = 20
	kExitCodeStdinFailed = 21
	kExitCodeTrzszFailed = 22
	kExitCodeOpenSession = 23
	kExitCodeReconnect   = 24
	kExitCodeAttachFail  = 25
	kExitCodeCanceled    = 26
	kExitCodeMuxFailed   = 27
	kExitCodeMuxPersist  = 28

	kExitCodeToolsError  = 101
	kExitCodeTrzPreError = 102
	kExitCodeTrzRunError = 103
	kExitCodeTrzRetError = 104
	kExitCodeJsonMarshal = 105

	kExitCodeUdpCtrlC    = 201
	kExitCodeUdpTimeout  = 202
	kExitCodeConsoleKill = 203
	kExitCodeForceExit   = 204
	kExitCodeKeepAlive   = 205
	kExitCodeSignalKill  = 206
	kExitCodeTmuxDetach  = 207
	kExitCodeUdpDetach   = 208
	kExitCodeMasterExit  = 209
)

var debugLogPath string
var debugLogFile *os.File
var debugLogFileName string
var maxHostNameLength int
var debugStderrWriter *os.File
var debugWriteMutex sync.Mutex
var debugFileAttempted atomic.Bool

var tmuxDebugPaneID string
var tmuxDebugPaneInited atomic.Bool
var tmuxDebugPaneWriter atomic.Pointer[os.File]

var debugCleanuped atomic.Bool
var debugCleanupMu sync.Mutex
var debugCleanupWG sync.WaitGroup
var stdinInputChan atomic.Pointer[chan []byte]

var enableDebugLogging bool = false
var enableWarningLogging bool = true
var currentTerminalWidth atomic.Int32

func initDebugLogFile() bool {
	debugWriteMutex.Lock()
	if debugLogFile != nil {
		debugWriteMutex.Unlock()
		return true
	}

	if !debugFileAttempted.CompareAndSwap(false, true) {
		debugWriteMutex.Unlock()
		return false
	}

	var err error
	if debugLogPath != "" {
		path := strings.ReplaceAll(debugLogPath, "{pid}", strconv.Itoa(os.Getpid()))
		debugLogFile, err = os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
		if err == nil {
			debugLogFileName = path
		}
	} else {
		debugLogFile, err = os.CreateTemp("", "tssh_debug_*.log")
		if debugLogFile != nil {
			debugLogFileName = debugLogFile.Name()
		}
	}

	debugWriteMutex.Unlock()

	if err != nil {
		debug("create debug log file failed: %v", err)
		return false
	} else if debugLogPath == "" {
		fmt.Fprintf(os.Stderr, "\r\033[0;36mdebug:\033[0m debug logs are written to \x1b[0;35m%s\x1b[0m\033[K\r\n", debugLogFileName)
	}

	addOnExitFunc(cleanupDebugResources)
	return true
}

func closeDebugLogFile() {
	debugWriteMutex.Lock()
	defer debugWriteMutex.Unlock()

	if debugLogFile == nil {
		return
	}

	_ = debugLogFile.Close()
	debugLogFile = nil
}

func writeDebugLog(msec int64, host, log string) {
	if !enableDebugLogging {
		return
	}

	initDebugLogFile()

	line := fmt.Sprintf("%s | %-*s | %s\n", time.UnixMilli(msec).Format("15:04:05.000"), maxHostNameLength, host, log)

	ok, err := func() (bool, error) {
		debugWriteMutex.Lock()
		defer debugWriteMutex.Unlock()
		if debugLogFile == nil {
			return false, nil
		}
		if _, err := debugLogFile.WriteString(line); err != nil {
			return false, fmt.Errorf("write debug log to [%s] failed: %v", debugLogFileName, err)
		}
		return true, nil
	}()

	if err != nil {
		writeDebugMsg(err.Error())
	}
	if !ok {
		writeDebugMsg(line[:len(line)-1])
	}
}

func initTmuxDebugPane() {
	if os.Getenv("TMUX") == "" {
		return
	}

	if !initDebugLogFile() {
		return
	}

	debugCleanupMu.Lock()
	defer debugCleanupMu.Unlock()

	if debugCleanuped.Load() {
		return
	}

	out, err := exec.Command("tmux", "split-window", "-h", "-d", "-p", "33", "-P", "-F", "#{pane_id}|#{pane_tty}",
		"tail", "-f", debugLogFileName).Output()
	if err != nil {
		debug("tmux split pane failed: %v", err)
		return
	}

	tokens := strings.Split(strings.TrimSpace(string(out)), "|")
	if len(tokens) != 2 || tokens[0] == "" || tokens[1] == "" {
		debug("tmux split pane result is not as expected: %v", tokens)
		return
	}

	tty := tokens[1]
	tmuxDebugPaneID = tokens[0]
	writer, err := os.OpenFile(tty, os.O_WRONLY, 0)
	if err != nil {
		debug("open tmux tty [%s] failed: %v", tty, err)
		return
	}

	if !tmuxDebugPaneWriter.CompareAndSwap(nil, writer) {
		_ = writer.Close()
	}
}

func cleanupDebugResources() {
	debugCleanupMu.Lock()
	defer debugCleanupMu.Unlock()
	if !debugCleanuped.CompareAndSwap(false, true) {
		return
	}

	debugCleanupWG.Add(1)
	defer debugCleanupWG.Done()

	if debugLogPath != "" && tmuxDebugPaneID == "" {
		closeDebugLogFile()
		return
	}

	// It’s possible that only the first hop has debug enabled while the following hops don’t.
	// Setting debug to true here ensures that data read by the stdin forwarding goroutine can be forwarded to this channel.
	enableDebugLogging = true
	ch := make(chan []byte, 10)
	stdinInputChan.Store(&ch)

	if isTerminal && runtime.GOOS == "windows" && !isRunningOnOldWindows.Load() {
		if err := injectConsoleSpace(); err != nil {
			debug("inject console space failed: %v", err)
		}
		// give the stdin forwarding goroutine time to read the injected space
		time.Sleep(10 * time.Millisecond)
	}

	stdin, closeStdin, err := getKeyboardInput()
	if err != nil {
		debug("get keyboard input failed: %v", err)
		return
	}
	defer closeStdin()

	stderr, closeStderr, err := getStderrOutput()
	if err != nil {
		debug("get stderr output failed: %v", err)
		return
	}
	defer closeStderr()

	go func() {
		buffer := make([]byte, 128)
		for {
			n, err := stdin.Read(buffer)
			if n > 0 {
				ch <- append([]byte(nil), buffer[:n]...)
			}
			if err != nil {
				break
			}
		}
	}()

	var inputBuffer []byte
	readLineFromStdin := func() (string, error) {
		for {
			data, ok := <-ch
			if !ok {
				if len(inputBuffer) > 0 {
					return string(inputBuffer), nil
				}
				return "", io.EOF
			}
			inputBuffer = append(inputBuffer, data...)
			if idx := bytes.IndexByte(inputBuffer, '\n'); idx >= 0 {
				line := string(inputBuffer[:idx])
				inputBuffer = inputBuffer[idx+1:]
				return line, nil
			}
		}
	}

	confirm := func(question string, defaultYes bool) bool {
		suffix := "[yes/No]:"
		if defaultYes {
			suffix = "[Yes/no]:"
		}
		prompt := fmt.Sprintf("%s %s ", question, suffix)
		for {
			_, _ = stderr.WriteString(prompt)
			input, err := readLineFromStdin()
			if err != nil {
				debug("read input failed: %v", err)
				return defaultYes
			}

			input = strings.ToLower(strings.TrimSpace(input))
			switch input {
			case "":
				return defaultYes
			case "y", "yes":
				return true
			case "n", "no":
				return false
			default:
				_, _ = stderr.WriteString("Please enter yes (y) or no (n).\r\n")
			}
		}
	}

	debugWriteMutex.Lock()
	if writer := tmuxDebugPaneWriter.Swap(nil); writer != nil {
		_ = writer.Close()
	}
	debugWriteMutex.Unlock()

	if tmuxDebugPaneID != "" && confirm("Do you want to close the debug pane?", true) {
		_ = exec.Command("tmux", "kill-pane", "-t", tmuxDebugPaneID).Run()
	}

	closeDebugLogFile()

	if debugLogPath == "" && debugLogFileName != "" {
		var deleteLogFile bool
		if stat, err := os.Stat(debugLogFileName); err == nil {
			if stat.Size() == 0 {
				deleteLogFile = true
			} else if confirm(fmt.Sprintf("Do you want to delete the debug log [%s]?", debugLogFileName), false) {
				deleteLogFile = true
			}
		}

		if deleteLogFile {
			if err := os.Remove(debugLogFileName); err != nil {
				debug("delete log file [%s] failed: %v", debugLogFileName, err)
			}
		}
	}
}

func debug(format string, a ...any) {
	if !enableDebugLogging {
		return
	}

	msg := fmt.Sprintf(format, a...)

	if (debugLogPath != "" || sshLoginSuccess.Load()) && initDebugLogFile() {
		line := fmt.Sprintf("%s | %s\n", time.Now().Format("15:04:05.000"), msg)

		var err error
		var written bool
		debugWriteMutex.Lock()
		if debugLogFile != nil {
			if _, err = debugLogFile.WriteString(line); err == nil {
				written = true
			}
		}
		debugWriteMutex.Unlock()

		if written {
			return
		}
		if err != nil {
			writeDebugMsg(fmt.Sprintf("write debug log to [%s] failed: %v", debugLogFileName, err))
		}
	}

	writeDebugMsg(msg)
}

func writeDebugMsg(msg string) {
	buf := fmt.Appendf(nil, "\r\033[0;36mdebug:\033[0m %s\033[K\r\n", msg)

	if isRunningTmuxIntegration() {
		paneId, _ := getTmuxPaneIdAndColumns()
		if logToTmuxIntegration(buf, paneId) {
			return
		}
	}

	if tmuxDebugPaneInited.CompareAndSwap(false, true) {
		initTmuxDebugPane()
	}

	debugWriteMutex.Lock()
	defer debugWriteMutex.Unlock()
	if writer := tmuxDebugPaneWriter.Load(); writer != nil {
		if n, err := writer.Write(buf); err == nil && n == len(buf) {
			return
		}
	}

	if debugStderrWriter == nil {
		var err error
		debugStderrWriter, _, err = getStderrOutput()
		if err != nil {
			fmt.Fprintf(os.Stderr, "\r\033[0;36mdebug:\033[0m get stderr output failed: %v\033[K\r\n", err)
			debugStderrWriter = os.Stderr
		}
	}
	_, _ = debugStderrWriter.Write(buf)
}

func warning(format string, a ...any) {
	if !enableWarningLogging {
		return
	}

	if enableDebugLogging {
		debug("warning: "+format, a...)
	}

	msg := "Warning: " + fmt.Sprintf(format, a...)

	terminalWidth := int(currentTerminalWidth.Load())
	if terminalWidth <= 0 {
		fmt.Fprintf(os.Stderr, "\r\033[0;33m%s\033[0m\033[K\r\n", msg)
		return
	}

	var paneId string
	tmux := isRunningTmuxIntegration()
	if tmux {
		paneId, terminalWidth = getTmuxPaneIdAndColumns()
		if terminalWidth <= 0 {
			terminalWidth = int(currentTerminalWidth.Load())
		}
	}

	msgWidth := ansi.StringWidth(msg)
	if msgWidth > terminalWidth {
		msg = lipgloss.NewStyle().Foreground(blackColor).Background(yellowColor).Render(ansi.Truncate(msg, terminalWidth, ""))
	} else {
		msg = lipgloss.NewStyle().Foreground(blackColor).Width(terminalWidth).Background(yellowColor).Render(msg)
	}
	var buf bytes.Buffer
	buf.WriteString(ansi.SaveCurrentCursorPosition)
	buf.WriteString(ansi.CursorHomePosition)
	buf.WriteString(msg)
	buf.WriteString(ansi.EraseLineRight)
	buf.WriteString(ansi.RestoreCurrentCursorPosition)

	if tmux && logToTmuxIntegration(buf.Bytes(), paneId) {
		return
	}

	_, _ = os.Stderr.Write(buf.Bytes())
}

// delayWarning delays printing the warning message to improve its visibility.
// In some cases a warning message may be printed on the first line at the top
// and immediately followed by other output, causing the warning message to be
// scrolled out of view. Delaying the emission may help mitigate this issue and
// improve warning visibility during subsequent scroll output.
func delayWarning(delayTime time.Duration, format string, a ...any) {
	if !enableWarningLogging {
		return
	}

	go func() {
		time.Sleep(delayTime)
		warning(format, a...)
	}()
}

func isFileExist(path string) bool {
	stat, _ := os.Stat(path)
	if stat == nil {
		return false
	}
	return !stat.IsDir()
}

func isDirExist(path string) bool {
	stat, _ := os.Stat(path)
	if stat == nil {
		return false
	}
	return stat.IsDir()
}

func canReadFile(path string) bool {
	file, err := os.Open(path)
	if err != nil {
		return false
	}
	_ = file.Close()
	return true
}

func doWithTimeout[T any](task func() (T, error), timeout time.Duration) (T, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	done := make(chan struct {
		ret T
		err error
	}, 1)
	go func() {
		ret, err := task()
		done <- struct {
			ret T
			err error
		}{ret, err}
		close(done)
	}()
	select {
	case <-ctx.Done():
		var ret T
		return ret, fmt.Errorf("timeout exceeded %v", timeout)
	case res := <-done:
		return res.ret, res.err
	}
}

var runningInRemoteSshOnce sync.Once
var runningInRemoteSshFlag atomic.Bool

func isRunningInRemoteSsh() bool {
	runningInRemoteSshOnce.Do(func() {
		runningInRemoteSshFlag.Store(isRemoteSshEnv(os.Getpid()))
	})
	return runningInRemoteSshFlag.Load()
}

func convertSshTime(str string) (uint32, error) {
	if str == "" {
		return 0, errors.New("empty time string")
	}

	var total uint32
	for i := 0; i < len(str); {
		start := i
		// parse integer
		for i < len(str) && str[i] >= '0' && str[i] <= '9' {
			i++
		}
		if start == i {
			return 0, fmt.Errorf("invalid char '%c' at position %d", str[i], i)
		}

		val64, err := strconv.ParseUint(str[start:i], 10, 32)
		if err != nil {
			return 0, fmt.Errorf("value overflow at position %d", start)
		}
		val := uint32(val64)

		// determine multiplier
		multiplier := uint32(1)
		if i < len(str) {
			switch str[i] {
			case 's', 'S':
				multiplier = 1
			case 'm', 'M':
				multiplier = 60
			case 'h', 'H':
				multiplier = 60 * 60
			case 'd', 'D':
				multiplier = 24 * 60 * 60
			case 'w', 'W':
				multiplier = 7 * 24 * 60 * 60
			default:
				return 0, fmt.Errorf("invalid time unit '%c'", str[i])
			}
			i++
		}

		// check overflow
		if val != 0 && multiplier > math.MaxUint32/val {
			return 0, errors.New("time value overflow")
		}
		val *= multiplier
		if total > math.MaxUint32-val {
			return 0, errors.New("total seconds overflow")
		}
		total += val
	}

	return total, nil
}

func formatSshTime(seconds uint32) string {
	if seconds == 0 {
		return "0s"
	}

	units := []struct {
		suffix byte
		value  uint32
	}{
		{'w', 7 * 24 * 60 * 60},
		{'d', 24 * 60 * 60},
		{'h', 60 * 60},
		{'m', 60},
		{'s', 1},
	}

	// Estimate the maximum length (e.g., "1w2d3h4m5s" is only about 10 characters).
	// Appending directly to a byte slice is faster than using strings.Builder or fmt.Sprintf.
	var buf []byte

	for _, u := range units {
		if seconds >= u.value {
			val := seconds / u.value
			seconds %= u.value
			buf = strconv.AppendUint(buf, uint64(val), 10)
			buf = append(buf, u.suffix)
		}
	}

	return string(buf)
}

var (
	openSshOnce  sync.Once
	openSshPath  string
	openSshMajor int
	openSshMinor int
	openSshErr   error
)

// getOpenSSH returns a usable OpenSSH binary path and its (major, minor) version.
func getOpenSSH() (string, int, int, error) {
	openSshOnce.Do(func() {
		openSshPath, openSshMajor, openSshMinor, openSshErr = findOpenSSH()
	})
	return openSshPath, openSshMajor, openSshMinor, openSshErr
}

func findOpenSSH() (string, int, int, error) {
	re := regexp.MustCompile(`OpenSSH.*?_(\d+)\.(\d+)`)

	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {

		sshPath := filepath.Join(dir, kOpenSSH)

		info, err := os.Stat(sshPath)
		if err != nil || info.IsDir() {
			continue
		}

		out, err := exec.Command(sshPath, "-V").CombinedOutput()
		if err != nil {
			continue
		}

		matches := re.FindStringSubmatch(string(out))
		if len(matches) > 2 {
			majorVersion, minorVersion := -1, -1
			if v, err := strconv.ParseUint(matches[1], 10, 32); err == nil {
				majorVersion = int(v)
			}
			if v, err := strconv.ParseUint(matches[2], 10, 32); err == nil {
				minorVersion = int(v)
			}

			return sshPath, majorVersion, minorVersion, nil
		}
	}

	return "", 0, 0, errors.New("no usable ssh found in PATH")
}

// execOpenSSH delegates the current command (with destination resolved) to the OpenSSH client.
func execOpenSSH(args *sshArgs, action string) int {
	cmdArgs, err := replaceOrAppendDest(os.Args[1:], args.cmdLineDest, args.Destination, nil)
	if err != nil {
		warning("replace or append destination failed: %v", err)
		return kExitCodeToolsError
	}

	sshPath, _, _, err := getOpenSSH()
	if err != nil {
		warning("can't find openssh program: %v", err)
		return kExitCodeToolsError
	}

	cmd := exec.Command(sshPath, cmdArgs...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr

	if enableDebugLogging {
		debug("%s: %s %s", action, sshPath, strings.Join(cmdArgs, " "))
	}

	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitCode()
		}
		warning("%s: %v failed: %v", action, cmdArgs, err)
		return kExitCodeToolsError
	}

	return 0
}

func lookupHostWithTimeout(host string, timeout time.Duration) ([]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	addrs, err := net.DefaultResolver.LookupHost(ctx, host)
	if err != nil {
		return nil, err
	}
	return addrs, nil
}

func wildcardToRegexp(pattern string) string {
	var buf strings.Builder
	for _, c := range pattern {
		switch c {
		case '*':
			buf.WriteString(".*")
		case '?':
			buf.WriteByte('.')
		case '(', ')', '[', ']', '{', '}', '.', '+', ',', '-', '^', '$', '|', '\\':
			buf.WriteByte('\\')
			buf.WriteRune(c)
		default:
			buf.WriteRune(c)
		}
	}
	return buf.String()
}

// newFileUnlinker returns a thread-safe, idempotent cleanup function
// that closes the provided resource and safely unlinks the Unix socket file.
func newFileUnlinker(path string, closer io.Closer) func() (bool, error) {
	var once sync.Once
	var removed bool
	var closeErr error

	// Snapshot the file information at creation time to prevent
	// accidental unlinking if the file is replaced later.
	createdInfo, err := os.Stat(path)
	if err != nil {
		warning("stat created file [%s] failed: %v", path, err)
	}

	// Disable automatic unlinking so cleanup can verify the file identity first.
	if unixListener, ok := closer.(*net.UnixListener); ok && unixListener != nil {
		unixListener.SetUnlinkOnClose(false)
	}

	cleanup := func() (bool, error) {
		once.Do(func() {
			// 1. Close the resource first.
			if closer != nil {
				closeErr = closer.Close()
			}

			// 2. If we couldn't get the initial stat, it's unsafe to unlink.
			if createdInfo == nil {
				return
			}

			// 3. Verify the file identity (Inode check) before unlinking.
			currentInfo, err := os.Stat(path)
			if err != nil { // File might already be gone, which is fine.
				return
			}
			if !os.SameFile(createdInfo, currentInfo) {
				debug("file [%s] replaced since creation; skipping unlink", path)
				return
			}

			// 4. Perform the actual unlinking.
			if err := os.Remove(path); err != nil {
				warning("unlink file [%s] failed: %v", path, err)
				return
			}
			removed = true
			debug("unlink file [%s] successful", path)
		})
		return removed, closeErr
	}

	// Return the cleanup function to be used with defer.
	return cleanup
}

func ptr[T any](v T) *T {
	return &v
}

func getTerminalSize() (width, height int, err error) {
	var lastErr error

	for _, file := range []*os.File{os.Stdout, os.Stderr, os.Stdin} {
		if !isTerminalFd(file.Fd()) {
			continue
		}

		width, height, err = term.GetSize(int(file.Fd()))
		if err == nil && width > 0 && height > 0 {
			return width, height, nil
		}
		if err != nil {
			lastErr = err
		}
	}

	// Try platform-specific fallbacks after all standard handles fail.
	width, height, err = getTerminalSizeFallback()
	if err == nil && width > 0 && height > 0 {
		return width, height, nil
	}
	if lastErr != nil {
		return 0, 0, lastErr
	}
	if err != nil {
		return 0, 0, err
	}
	return 0, 0, errors.New("no terminal screen buffer available")
}

func isLiteralIP(host string) bool {
	_, err := netip.ParseAddr(host)
	return err == nil
}

//go:build !windows

/*
MIT License

Copyright (c) 2023-2024 The Trzsz SSH Authors.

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
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// captureWarnings runs fn with os.Stderr redirected and returns what was written to it.
func captureWarnings(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	require.NoError(t, err)
	oldStderr, oldWidth, oldWarning := os.Stderr, currentTerminalWidth.Load(), enableWarningLogging
	os.Stderr, enableWarningLogging = w, true
	currentTerminalWidth.Store(0)
	defer func() {
		os.Stderr, enableWarningLogging = oldStderr, oldWarning
		currentTerminalWidth.Store(oldWidth)
	}()
	fn()
	require.NoError(t, w.Close())
	out, err := io.ReadAll(r)
	require.NoError(t, err)
	return string(out)
}

func TestWarnObsoleteCtrlExpect(t *testing.T) {
	defer setUserHomeDirForTest(t.TempDir())()
	defer setUserConfigForTest(&tsshConfig{})()

	ctrlExpectObsoleteOnce = sync.Once{}
	defer func() { ctrlExpectObsoleteOnce = sync.Once{} }()

	withoutCtrl := &sshArgs{Destination: "test-host"}
	assert.Empty(t, captureWarnings(t, func() { warnObsoleteCtrlExpect(withoutCtrl) }))

	withCtrl := &sshArgs{Destination: "test-host"}
	withCtrl.Option.options = map[string][]string{"ctrlexpectcount": {"1"}}
	output := captureWarnings(t, func() { warnObsoleteCtrlExpect(withCtrl) })
	assert.Contains(t, output, "Warning: CtrlExpect* options are ignored by the tssh control master")
	assert.Contains(t, output, "Use Expect* options instead, or set ControlMasterBackend to openssh")

	// only once per process
	assert.Empty(t, captureWarnings(t, func() { warnObsoleteCtrlExpect(withCtrl) }))
}

const (
	openSSHControlMasterHelperEnv   = "TSSH_TEST_OPENSSH_MASTER_HELPER"
	openSSHControlMasterSocketEnv   = "TSSH_TEST_OPENSSH_MASTER_SOCKET"
	openSSHControlMasterPortEnv     = "TSSH_TEST_OPENSSH_MASTER_PORT"
	openSSHControlMasterPersistEnv  = "TSSH_TEST_OPENSSH_MASTER_PERSIST"
	openSSHControlMasterReadyEnv    = "TSSH_TEST_OPENSSH_MASTER_READY"
	openSSHControlMasterExitEnv     = "TSSH_TEST_OPENSSH_MASTER_EXIT"
	openSSHControlMasterDebugEnv    = "TSSH_TEST_OPENSSH_MASTER_DEBUG"
	openSSHControlMasterPasswordEnv = "TSSH_TEST_OPENSSH_MASTER_PASSWORD_HELPER"
)

const openSSHControlMasterTestPassword = "tssh-test-password"

func configureOpenSSHControlMasterPassword(t *testing.T, args *sshArgs) {
	t.Helper()

	encrypted, err := encodeSecret([]byte(openSSHControlMasterTestPassword))
	require.NoError(t, err)

	config := fmt.Sprintf(
		"Host %s\n"+
			"    CtrlExpectCount 1\n"+
			"    CtrlExpectTimeout 10\n"+
			"    CtrlExpectPattern1 *assword:*\n"+
			"    CtrlExpectSendPass1 %s\n",
		args.Destination,
		encrypted,
	)

	configPath := filepath.Join(t.TempDir(), "password")
	require.NoError(t, os.WriteFile(configPath, []byte(config), 0600))

	userConfig = &tsshConfig{
		exConfigPath: configPath,
	}
}

type openSSHTestProcess struct {
	cmd  *exec.Cmd
	done chan struct{}
	err  error
}

func watchOpenSSHTestProcess(cmd *exec.Cmd) *openSSHTestProcess {
	p := &openSSHTestProcess{
		cmd:  cmd,
		done: make(chan struct{}),
	}

	go func() {
		p.err = cmd.Wait()
		close(p.done)
	}()

	return p
}

func (p *openSSHTestProcess) exited() bool {
	if p == nil {
		return true
	}

	select {
	case <-p.done:
		return true
	default:
		return false
	}
}

func (p *openSSHTestProcess) wait(timeout time.Duration) (error, bool) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case <-p.done:
		return p.err, true
	case <-timer.C:
		return nil, false
	}
}

// Send a signal first, then kill the process if it does not exit in time.
// A nil signal means that the process should be killed immediately.
func stopOpenSSHTestProcess(t *testing.T, p *openSSHTestProcess, sig os.Signal) {
	t.Helper()

	if p == nil || p.exited() {
		return
	}

	if sig != nil {
		_ = p.cmd.Process.Signal(sig)
	} else {
		_ = p.cmd.Process.Kill()
	}

	if _, done := p.wait(2 * time.Second); done {
		return
	}

	_ = p.cmd.Process.Kill()
	if _, done := p.wait(2 * time.Second); !done {
		t.Errorf("failed to stop OpenSSH test process")
	}
}

func waitForOpenSSHHelperFile(t *testing.T, path, logPath string, process *openSSHTestProcess) {
	t.Helper()

	deadline := time.NewTimer(10 * time.Second)
	defer deadline.Stop()

	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()

	for {
		if isFileExist(path) {
			return
		}

		select {
		case <-process.done:
			log, _ := os.ReadFile(logPath)
			t.Fatalf(
				"helper exited before creating %s: %v\n%s",
				filepath.Base(path), process.err, log,
			)
		case <-ticker.C:
		case <-deadline.C:
			log, _ := os.ReadFile(logPath)
			t.Fatalf("timeout waiting for helper file %s\n%s", filepath.Base(path), log)
		}
	}
}

func waitForOpenSSHHelperLog(t *testing.T, logPath string, process *openSSHTestProcess, expected string) {
	t.Helper()

	deadline := time.NewTimer(10 * time.Second)
	defer deadline.Stop()

	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()

	for {
		log, _ := os.ReadFile(logPath)
		if strings.Contains(string(log), expected) {
			return
		}

		select {
		case <-process.done:
			t.Fatalf("helper exited before logging %q: %v\n%s", expected, process.err, log)
		case <-ticker.C:
		case <-deadline.C:
			log, _ := os.ReadFile(logPath)
			t.Fatalf("timeout waiting for helper log %q\n%s", expected, log)
		}
	}
}

func waitForOpenSSHHelperExit(t *testing.T, process *openSSHTestProcess) {
	t.Helper()

	err, done := process.wait(10 * time.Second)
	require.True(t, done, "timeout waiting for helper process to exit")
	require.NoError(t, err)
}

func TestOpenSSHControlMasterHelperProcess(t *testing.T) {
	if os.Getenv(openSSHControlMasterHelperEnv) != "1" {
		return
	}

	defer cleanupOnExit()
	defer setUserConfigForTest(&tsshConfig{})()

	socket := os.Getenv(openSSHControlMasterSocketEnv)
	port := os.Getenv(openSSHControlMasterPortEnv)
	debug := os.Getenv(openSSHControlMasterDebugEnv) == "true"
	persist := os.Getenv(openSSHControlMasterPersistEnv) == "true"
	password := os.Getenv(openSSHControlMasterPasswordEnv) == "true"

	_ = os.Unsetenv("TMUX")
	enableDebugLogging = debug
	if debug {
		debugLogPath = filepath.Join(t.TempDir(), "tssh_debug.log")
		initDebugLogFile()
	}

	require.NotEmpty(t, socket)
	require.NotEmpty(t, port)

	portNumber, err := strconv.Atoi(port)
	require.NoError(t, err)

	options := map[string][]string{
		"stricthostkeychecking": {"no"},
		"userknownhostsfile":    {"/dev/null"},
	}

	if password {
		options["batchmode"] = []string{"no"}
		options["preferredauthentications"] = []string{"password"}
		options["pubkeyauthentication"] = []string{"no"}
		options["kbdinteractiveauthentication"] = []string{"no"}
	} else {
		options["batchmode"] = []string{"yes"}
	}

	if persist {
		options["controlpersist"] = []string{"30"}
	} else {
		options["controlpersist"] = []string{"no"}
	}

	args := &sshArgs{
		Destination:   "127.0.0.1",
		LoginName:     "e2e",
		Port:          portNumber,
		ConfigFile:    "/dev/null",
		ControlMaster: true,
		ControlPath:   socket,
		Debug:         debug,
		InstallTrzsz:  true,
		TrzszVersion:  "test",
		Option:        sshOption{options: options},
		originalDest:  "127.0.0.1",
	}

	userConfig = &tsshConfig{}
	if password {
		configureOpenSSHControlMasterPassword(t, args)
	}

	param := &sshParam{
		args:       args,
		ctrlSocket: socket,
	}

	if err := startControlMaster(param); err != nil {
		t.Fatalf("start OpenSSH control master failed: %v", err)
	}

	client, err := connectViaControlPath(param)
	require.NoError(t, err)
	defer func() { _ = client.Close() }()

	// Match sshStart: open the primary session before running remote tools.
	// Keep it open while execInstallTrzsz creates its additional mux sessions.
	initial, err := client.NewSession()
	require.NoError(t, err)
	defer func() { _ = initial.Close() }()

	execInstallTrzsz(args, client)

	// Match startRemoteSession: start the primary command after remote tools.
	output, err := initial.CombinedOutput("TSSH_IT_PRIMARY")
	require.NoError(t, err, "run the primary command after installing trzsz")
	require.Equal(t, "TSSH_IT_PRIMARY\n", string(output))

	// The remote side closes the completed session after sending exit-status.
	// Let the deferred cleanup close the session and client without checking
	// errors from closing an already-closed channel.

	readyPath := os.Getenv(openSSHControlMasterReadyEnv)
	exitPath := os.Getenv(openSSHControlMasterExitEnv)
	require.NotEmpty(t, readyPath)
	require.NotEmpty(t, exitPath)

	require.NoError(t, os.WriteFile(readyPath, nil, 0600))

	deadline := time.Now().Add(10 * time.Second)
	for !isFileExist(exitPath) {
		if time.Now().After(deadline) {
			t.Fatal("timeout waiting for parent to release the helper process")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestOpenSSHControlMasterLifecycle(t *testing.T) {
	sshPath := opensshPath(t)

	tests := []struct {
		name      string
		persist   bool
		busy      bool
		interrupt bool
	}{
		{name: "persist", persist: true},
		{name: "non-persist-idle"},
		{name: "non-persist-busy", busy: true},
		{name: "non-persist-interrupt", busy: true, interrupt: true},
	}

	modes := []struct {
		name     string
		debug    bool
		password bool
	}{
		{name: "release-no-password"},
		{name: "debug-no-password", debug: true},
		{name: "release-password", password: true},
		{name: "debug-password", debug: true, password: true},
	}

	for _, mode := range modes {
		mode := mode

		for _, tt := range tests {
			tt := tt

			t.Run(mode.name+"/"+tt.name, func(t *testing.T) {
				password := ""
				if mode.password {
					password = openSSHControlMasterTestPassword
				}
				server := startTestSshServerWithPassword(t, password)

				holdStarted := make(chan struct{})
				releaseHold := make(chan struct{})
				var holdOnce, releaseOnce sync.Once

				release := func() {
					releaseOnce.Do(func() {
						close(releaseHold)
					})
				}

				server.setExecHandler(func(command string) (string, int, bool) {
					switch command {
					case "env":
						return "HOME=/home/e2e\nPATH=/usr/bin:/bin\n", 0, true

					case "/home/e2e/.local/bin/trz -v",
						"/home/e2e/.local/bin/tsz -v":
						return "command not found\n", 127, true

					case "uname -s":
						return "MSYS_NT-10.0-26300\n", 0, true

					case "TSSH_IT_PRIMARY":
						return "TSSH_IT_PRIMARY\n", 0, true

					case "TSSH_IT_AFTER_HELPER_EXIT":
						return "master survived\n", 0, true

					case "TSSH_IT_HOLD":
						holdOnce.Do(func() {
							close(holdStarted)
						})
						<-releaseHold
						return "hold released\n", 0, true

					default:
						return "unexpected command: " + command + "\n", 127, true
					}
				})

				_, port, err := net.SplitHostPort(server.listener.Addr().String())
				require.NoError(t, err)

				dir, err := os.MkdirTemp("", "tssh-openssh")
				require.NoError(t, err)

				socket := filepath.Join(dir, "ctl")
				readyPath := filepath.Join(dir, "ready")
				exitPath := filepath.Join(dir, "exit")
				logPath := filepath.Join(dir, "helper.log")

				var helper *openSSHTestProcess
				var client *openSSHTestProcess

				t.Cleanup(func() {
					// Unblock the fake remote command before cleaning up either process.
					release()

					// Let the helper finish its normal cleanup.
					if err := os.WriteFile(exitPath, nil, 0600); err != nil {
						t.Logf("release OpenSSH helper failed: %v", err)
					}

					// Give the second mux client time to finish after releasing its command.
					// Kill it only if it does not exit normally.
					if client != nil {
						if _, done := client.wait(2 * time.Second); !done {
							stopOpenSSHTestProcess(t, client, nil)
						}
					}

					// Give the helper time to run cleanupOnExit and finish normally.
					// If it is still running, send SIGINT so controlMaster.stop can handle it.
					if helper != nil {
						if _, done := helper.wait(2 * time.Second); !done {
							stopOpenSSHTestProcess(t, helper, os.Interrupt)
						}
					}

					// A persistent master is independent of the helper process.
					// Explicitly terminate it if an earlier assertion failed.
					if isFileExist(socket) {
						cmd := exec.Command(
							sshPath, "-F", "/dev/null",
							"-o", "BatchMode=yes",
							"-o", "ControlMaster=no",
							"-S", socket, "-O", "exit", "dummy",
						)
						if err := cmd.Run(); err != nil {
							t.Logf("cleanup OpenSSH control master failed: %v", err)
						}

						deadline := time.Now().Add(2 * time.Second)
						for isFileExist(socket) && time.Now().Before(deadline) {
							time.Sleep(10 * time.Millisecond)
						}
						if isFileExist(socket) {
							t.Errorf("OpenSSH control socket still exists after cleanup")
						}
					}

					if err := os.RemoveAll(dir); err != nil {
						t.Errorf("remove test directory failed: %v", err)
					}
				})

				helperCmd := exec.Command(
					os.Args[0],
					"-test.run=^TestOpenSSHControlMasterHelperProcess$",
				)
				helperCmd.Env = append(os.Environ(),
					openSSHControlMasterHelperEnv+"=1",
					openSSHControlMasterSocketEnv+"="+socket,
					openSSHControlMasterPortEnv+"="+port,
					openSSHControlMasterPersistEnv+"="+strconv.FormatBool(tt.persist),
					openSSHControlMasterDebugEnv+"="+strconv.FormatBool(mode.debug),
					openSSHControlMasterPasswordEnv+"="+strconv.FormatBool(mode.password),
					openSSHControlMasterReadyEnv+"="+readyPath,
					openSSHControlMasterExitEnv+"="+exitPath,
				)

				helperLog, err := os.Create(logPath)
				require.NoError(t, err)
				helperCmd.Stdout = helperLog
				helperCmd.Stderr = helperLog

				if err := helperCmd.Start(); err != nil {
					_ = helperLog.Close()
					require.NoError(t, err)
				}
				helper = watchOpenSSHTestProcess(helperCmd)
				require.NoError(t, helperLog.Close())

				waitForOpenSSHHelperFile(t, readyPath, logPath, helper)

				if mode.password {
					require.Equal(t, int32(1), server.passwordAuths.Load())
				} else {
					assert.Zero(t, server.passwordAuths.Load())
				}

				if tt.busy {
					// Start a second, independent OpenSSH client using the same master.
					clientCmd := exec.Command(
						sshPath,
						"-F", "/dev/null",
						"-o", "BatchMode=yes",
						"-o", "ControlMaster=no",
						"-S", socket,
						"dummy", "TSSH_IT_HOLD",
					)

					nullOut, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
					require.NoError(t, err)
					nullErr, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
					require.NoError(t, err)

					clientCmd.Stdout = nullOut
					clientCmd.Stderr = nullErr

					if err := clientCmd.Start(); err != nil {
						_ = nullOut.Close()
						_ = nullErr.Close()
						require.NoError(t, err)
					}
					client = watchOpenSSHTestProcess(clientCmd)
					require.NoError(t, nullOut.Close())
					require.NoError(t, nullErr.Close())

					select {
					case <-holdStarted:
					case <-client.done:
						t.Fatalf("second mux client exited before its command started: %v", client.err)
					case <-time.After(5 * time.Second):
						t.Fatal("second mux client did not reach the SSH server")
					}
				}

				// Let the helper return. cleanupOnExit now exercises controlMaster.stop.
				require.NoError(t, os.WriteFile(exitPath, nil, 0600))

				if tt.persist {
					waitForOpenSSHHelperExit(t, helper)

					_, stderr, code := runOpenSSH(t, sshPath, socket, "", "-O", "check", "dummy")
					require.Equal(t, 0, code, stderr)
					require.Contains(t, stderr, "Master running (pid=")

					stdout, stderr, code := runOpenSSH(
						t, sshPath, socket, "", "dummy", "TSSH_IT_AFTER_HELPER_EXIT",
					)
					require.Equal(t, 0, code, stderr)
					require.Equal(t, "master survived\n", stdout)

					_, stderr, code = runOpenSSH(t, sshPath, socket, "", "-O", "exit", "dummy")
					require.Equal(t, 0, code, stderr)

					waitFor(t, "persistent OpenSSH master exit", func() bool {
						return !isFileExist(socket)
					})
					return
				}

				if !tt.busy {
					// Without ControlPersist and other mux clients, the master must
					// exit when the original tssh process cleans up.
					waitForOpenSSHHelperExit(t, helper)

					waitFor(t, "non-persistent OpenSSH master exit", func() bool {
						return !isFileExist(socket)
					})

					_, stderr, code := runOpenSSH(t, sshPath, socket, "", "-O", "check", "dummy")
					assert.NotEqual(t, 0, code, stderr)
					return
				}

				// The other client is still using the master. The original tssh
				// process must remain in stop(), print the waiting warning,
				// and keep the master available.
				waitForOpenSSHHelperLog(
					t, logPath, helper,
					"OpenSSH control master is still running, possibly serving other multiplexed sessions",
				)

				select {
				case <-helper.done:
					t.Fatalf("original tssh exited while another client was still active: %v", helper.err)
				default:
				}

				_, stderr, code := runOpenSSH(t, sshPath, socket, "", "-O", "check", "dummy")
				require.Equal(t, 0, code, stderr)

				if tt.interrupt {
					// Ctrl+C must force the original tssh process to terminate
					// the OpenSSH master, even though another client is active.
					require.NoError(t, helper.cmd.Process.Signal(os.Interrupt))
					waitForOpenSSHHelperExit(t, helper)

					log, err := os.ReadFile(logPath)
					require.NoError(t, err)
					assert.Contains(t, string(log), "terminating OpenSSH control master")

					waitFor(t, "forced OpenSSH master exit", func() bool {
						return !isFileExist(socket)
					})

					release()

					select {
					case <-client.done:
					case <-time.After(5 * time.Second):
						t.Fatal("second mux client did not exit after the master was terminated")
					}

					_, stderr, code = runOpenSSH(t, sshPath, socket, "", "-O", "check", "dummy")
					assert.NotEqual(t, 0, code, stderr)
					return
				}

				// Normal path: let the second client finish. The original tssh
				// process should then finish waiting and the non-persistent
				// OpenSSH master should exit automatically.
				release()

				select {
				case <-client.done:
					require.NoError(t, client.err)
				case <-time.After(5 * time.Second):
					t.Fatal("second mux client did not finish")
				}

				waitForOpenSSHHelperExit(t, helper)

				waitFor(t, "non-persistent OpenSSH master exit", func() bool {
					return !isFileExist(socket)
				})

				_, stderr, code = runOpenSSH(t, sshPath, socket, "", "-O", "check", "dummy")
				assert.NotEqual(t, 0, code, stderr)
			})
		}
	}
}

func TestResolveControlSocketEnv(t *testing.T) {
	require := require.New(t)
	assert := assert.New(t)

	t.Setenv("TSSH_TEST_DIR", "/home/penny")

	param := &sshParam{
		args: &sshArgs{
			ControlPath: "${TSSH_TEST_DIR}/%r@%h",
		},
		serverHost: "127.0.0.1",
		loginUser:  "remote",
	}

	socket, err := resolveControlSocket(param)
	require.NoError(err)
	assert.Equal("/home/penny/remote@127.0.0.1", socket)
}

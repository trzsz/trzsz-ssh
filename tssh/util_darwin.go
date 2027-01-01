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
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"sync"
	"time"

	"github.com/trzsz/iterm2"
	"golang.org/x/sys/unix"
)

const kDefaultSshSkHelperPath = "/usr/libexec/ssh-sk-helper"

func isRemoteSshEnv(pid int) bool {
	for range 1000 {
		kinfo, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
		if err != nil {
			return false
		}

		name := kinfo.Proc.P_comm[:]
		idx := bytes.IndexByte(name, '\x00')
		if idx > 0 && (bytes.Equal(name[:idx], []byte("sshd")) || bytes.Equal(name[:idx], []byte("tsshd"))) {
			return true
		}

		pid = int(kinfo.Eproc.Ppid)
		if pid == 0 {
			return false
		}
	}
	return false
}

func isDockerEnv() bool {
	if _, err := os.Stat("/.dockerenv"); !os.IsNotExist(err) {
		return true
	}
	return false
}

func isNoGUI() bool {
	if os.Getenv("DISPLAY") != "" {
		return false
	}
	return isDockerEnv() || isRemoteSshEnv(os.Getppid()) || isSshTmuxEnv()
}

var initIterm2Once sync.Once
var iterm2Session *iterm2.Session

func getIterm2Session() *iterm2.Session {
	initIterm2Once.Do(func() {
		if os.Getenv("TMUX") != "" {
			if enableDebugLogging {
				go debug("running in tmux")
			}
			return
		}

		if os.Getenv("ITERM_SESSION_ID") == "" {
			return
		}
		if enableDebugLogging {
			go debug("running in iTerm2")
		}

		app, err := iterm2.NewApp("tssh")
		if err != nil {
			if enableDebugLogging {
				go debug("new iTerm2 app failed: %v", err)
			}
			return
		}
		addOnExitFunc(func() { _ = app.Close() })

		iterm2Session, err = app.GetCurrentHostSession()
		if err != nil {
			if enableDebugLogging {
				go debug("get iTerm2 host session failed: %v", err)
			}
			return
		}
	})
	return iterm2Session
}

var initSshEnvOnce sync.Once
var runningInSshEnv bool
var sysCapRegex = regexp.MustCompile(`"System Capabilities"\s*=\s*(\d+)`)

const kSystemCapabilityGraphics = (1 << 1)

func shouldPauseReconnect() (bool, string) {
	initSshEnvOnce.Do(func() {
		runningInSshEnv = isDockerEnv() || isRemoteSshEnv(os.Getppid())
	})
	if runningInSshEnv || isSshTmuxEnv() {
		return false, ""
	}

	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, "ioreg", "-r", "-k", "System Capabilities", "-d", "1")
	output, err := cmd.Output()
	if err != nil {
		debug("execute ioreg command failed: %v", err)
		return false, ""
	}

	matches := sysCapRegex.FindSubmatch(output)
	if len(matches) < 2 {
		debug("no 'System Capabilities' key in output: %s", string(output))
		return false, ""
	}

	capStr := string(matches[1])
	capabilities, err := strconv.ParseUint(capStr, 10, 64)
	if err != nil {
		debug("parse System Capabilities %q failed: %v", capStr, err)
		return false, ""
	}

	if capabilities&kSystemCapabilityGraphics == 0 {
		return true, "macOS Graphics capability is unavailable (possibly Dark Wake)"
	}

	return false, ""
}

func readPeerCredentials(fd int) (peerCredentials, bool, error) {
	cred, err := unix.GetsockoptXucred(fd, unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	if err != nil {
		return peerCredentials{}, true, fmt.Errorf("getsockopt(LOCAL_PEERCRED) failed: %w", err)
	}
	if cred.Version != 0 {
		return peerCredentials{}, true, fmt.Errorf("unsupported xucred version: %d", cred.Version)
	}
	if cred.Ngroups < 1 || int(cred.Ngroups) > len(cred.Groups) {
		return peerCredentials{}, true, fmt.Errorf("invalid xucred group count: %d", cred.Ngroups)
	}

	var pid int
	if v, err := unix.GetsockoptInt(fd, unix.SOL_LOCAL, unix.LOCAL_PEERPID); err != nil {
		debug("get peer PID failed: %v", err)
	} else {
		pid = v
	}

	return peerCredentials{
		pid: pid,
		uid: cred.Uid,
		gid: cred.Groups[0],
	}, true, nil
}

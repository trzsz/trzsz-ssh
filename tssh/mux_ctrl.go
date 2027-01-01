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
	"io"
	"net"
	"os"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// resolveControlSocket returns the expanded local path for ControlPath.
// An empty path or "none" disables control multiplexing.
func resolveControlSocket(param *sshParam) (string, error) {
	ctrlPath := param.args.ControlPath
	if ctrlPath == "" {
		ctrlPath = getOptionConfig(param.args, "ControlPath")
	}
	if ctrlPath == "" || strings.EqualFold(ctrlPath, "none") {
		return "", nil
	}

	socket, err := expandTokensAndEnv(ctrlPath, param, "%CdhijkLlnpru")
	if err != nil {
		return "", fmt.Errorf("expand ControlPath [%s] failed: %v", ctrlPath, err)
	}

	return resolveHomeDir(socket), nil
}

// getControlMasterMode reports whether this process should run as a control
// master (`yes`/`-M`) or start one only if no control master is running (`auto`).
func getControlMasterMode(args *sshArgs) (master, auto bool) {
	if args.ControlMaster {
		return true, false
	}

	switch strings.ToLower(getOptionConfig(args, "ControlMaster")) {
	case "yes", "ask", "true":
		return true, false
	case "auto", "autoask":
		return false, true
	}

	return false, false
}

// isMuxConnClosed reports whether err indicates a closed connection to the control master.
func isMuxConnClosed(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE)
}

// muxControlCommand sends `check`, `exit`, or `stop` to the control master
// listening on the socket, using the OpenSSH mux protocol supported by both
// tssh and OpenSSH control masters.
func muxControlCommand(socket, ctlCmd string) int {
	var request, expect uint32
	var okMessage string
	switch strings.ToLower(ctlCmd) {
	case "check":
		request, expect = kMuxCAliveCheck, kMuxSAlive
	case "exit":
		request, expect, okMessage = kMuxCTerminate, kMuxSOk, "Exit request sent."
	case "stop":
		request, expect, okMessage = kMuxCStopListening, kMuxSOk, "Stop listening request sent."
	default:
		fmt.Fprintf(os.Stderr, "Invalid multiplex command: %s\r\n", ctlCmd)
		return kExitCodeToolsError
	}

	client, err := dialMuxMaster(socket, time.Second)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Control socket connect(%s): %v\r\n", socket, err)
		return kExitCodeToolsError
	}
	defer client.Close()
	_ = client.conn.SetDeadline(time.Now().Add(kMuxHandshakeTimeout))

	replyType, body, err := client.request(request)
	if err != nil && request == kMuxCTerminate && isMuxConnClosed(err) {
		// As with OpenSSH, the control master may exit before its reply is read.
		replyType, err = kMuxSOk, nil
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "Control socket %s: %v\r\n", socket, err)
		return kExitCodeToolsError
	}
	if replyType != expect {
		fmt.Fprintf(os.Stderr, "Control request failed: %v\r\n", muxReplyError(replyType, body))
		return kExitCodeToolsError
	}
	if replyType == kMuxSAlive {
		pid, ok := muxReadUint32(&body)
		if !ok {
			fmt.Fprintf(os.Stderr, "Control socket %s: invalid alive response\r\n", socket)
			return kExitCodeToolsError
		}
		fmt.Fprintf(os.Stderr, "Master running (pid=%d)\r\n", pid)
	} else {
		fmt.Fprintf(os.Stderr, "%s\r\n", okMessage)
	}

	return 0
}

// muxSendFd passes one file descriptor over a unix socket, the way OpenSSH's
// mm_send_fd does: a single SCM_RIGHTS control message with a one byte payload.
func muxSendFd(conn *net.UnixConn, fd int) error {
	_, _, err := conn.WriteMsgUnix([]byte{0}, unix.UnixRights(fd), nil)
	if err != nil {
		return fmt.Errorf("send fd failed: %w", err)
	}
	return nil
}

// muxRecvFd receives one file descriptor sent by muxSendFd or OpenSSH's mm_send_fd.
// The descriptor is close-on-exec and owned by the returned file.
func muxRecvFd(conn *net.UnixConn, name string) (*os.File, error) {
	buf := make([]byte, 1)
	oob := make([]byte, unix.CmsgSpace(4))
	_, oobn, _, _, err := conn.ReadMsgUnix(buf, oob)
	if err != nil {
		return nil, fmt.Errorf("receive fd failed: %w", err)
	}

	msgs, err := unix.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		return nil, fmt.Errorf("parse fd control message failed: %w", err)
	}

	for i := range msgs {
		fds, err := unix.ParseUnixRights(&msgs[i])
		if err != nil || len(fds) == 0 {
			continue
		}
		for _, extra := range fds[1:] {
			_ = unix.Close(extra)
		}
		return os.NewFile(uintptr(fds[0]), name), nil
	}

	return nil, errors.New("no fd received")
}

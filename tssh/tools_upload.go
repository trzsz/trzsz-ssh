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
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"github.com/trzsz/trzsz-go/trzsz"
)

func execTrzUpload(sshConn *sshConnection) (int, error) {
	args := sshConn.param.args

	if args.InstallTrzsz {
		execInstallTrzsz(args, sshConn.client)
	}

	if err := openSession(sshConn); err != nil {
		return kExitCodeOpenSession, fmt.Errorf("open session for file upload failed: %v", err)
	}

	expectCount := getExpectCount(args, "")
	if expectCount > 0 {
		// start a shell for expect interactions
		if err := sshConn.session.Shell(); err != nil {
			return kExitCodeShellFailed, fmt.Errorf("start shell before trz upload failed: %v", err)
		}
		// execute expect interactions
		execExpectInteractions(sshConn)
	}

	go func() {
		_, _ = io.Copy(os.Stderr, sshConn.io.serverErr)
	}()

	trzsz.SetAffectedByWindows(false)
	width, _, err := getTerminalSize()
	if err != nil {
		width = 80
	}
	trzszFilter := trzsz.NewTrzszFilter(os.Stdin, os.Stdout, sshConn.io.serverIn, sshConn.io.serverOut, trzsz.TrzszOptions{
		TerminalColumns: int32(width),
		DetectTraceLog:  args.TraceLog,
		EnableZmodem:    true,
	})
	defer trzszFilter.Close()
	defer trzszFilter.ResetTerminal()
	onTerminalResize(func(width, height int) {
		trzszFilter.SetTerminalColumns(int32(width))
	})
	trzszFilter.SetProgressColorPair(userConfig.progressColorPair)
	trzszFilter.SetTunnelConnector(func(port int) net.Conn {
		conn, _ := sshConn.client.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), time.Second)
		return conn
	})

	files := args.UploadFile.values
	errCh, err := trzszFilter.OneTimeUpload(files)
	if err != nil {
		return kExitCodeTrzPreError, fmt.Errorf("upload %v failed: %v", files, err)
	}

	cmd := sshConn.param.remoteCommand
	if cmd == "" {
		cmd = "trz -d"
	}

	if expectCount > 0 {
		// the shell is already running, so execute the command through its stdin.
		if _, err := sshConn.io.serverIn.Write([]byte(cmd + "\r")); err != nil {
			return kExitCodeTrzRunError, fmt.Errorf("send command [%s] failed: %v", cmd, err)
		}
	} else {
		if err := sshConn.session.Start(cmd); err != nil {
			return kExitCodeTrzRunError, fmt.Errorf("start command [%s] failed: %v", cmd, err)
		}
	}

	if err := <-errCh; err != nil {
		return kExitCodeTrzRetError, fmt.Errorf("upload %v failed: %v", files, err)
	}

	if expectCount > 0 {
		// give the remote command time to report the upload result
		time.Sleep(time.Second)
	} else {
		_ = sshConn.session.Wait()
	}
	return 0, nil
}

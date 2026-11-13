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
	"strings"
)

const kOpenSSH = "ssh.exe"

func execControlCmd(_ *sshArgs, _ string) int {
	warning("controlling the multiplexing master process is not supported on Windows")
	return kExitCodeToolsError
}

type muxMaster struct{}

func startMuxMaster(_ *sshParam, _ SshClient, _ string) (*muxMaster, error) {
	return nil, errors.New("ControlMaster is not supported on Windows")
}

func waitMuxMasterClients(_ *sshConnection) {}

func setMuxMastersConnection(_ *sshConnection) {}

func notifyMuxPassengersConnLost(_ *sshUdpClient) {}

func runAsMuxPassenger(_ *sshParam) (int, bool) { return 0, false }

func isMuxPersistMaster() bool { return false }

func runMuxPersistMaster(_ *sshParam) (int, error) {
	return kExitCodeToolsError, errors.New("ControlPersist is not supported on Windows")
}

func startMuxPersistMaster(_ *sshParam) (int, bool) { return 0, false }

func connectViaControl(param *sshParam) SshClient {
	ctrlPath := param.args.ControlPath
	if ctrlPath == "" {
		ctrlPath = getOptionConfig(param.args, "ControlPath")
	}

	master := param.args.ControlMaster
	if !master {
		ctrlMaster := getOptionConfig(param.args, "ControlMaster")
		switch strings.ToLower(ctrlMaster) {
		case "auto", "yes", "ask", "autoask", "true":
			master = true
		}
	}
	if master {
		warning("ControlMaster is not supported on Windows")
	}

	if ctrlPath == "" || strings.EqualFold(ctrlPath, "none") {
		return nil
	}

	warning("ControlPath is not supported on Windows")
	return nil
}

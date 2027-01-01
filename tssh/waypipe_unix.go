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
	"fmt"
	"time"
)

func enableWaypipeViaMuxMaster(mc *muxClient, param *sshParam) (*muxForwardRequest, error) {
	setup, err := prepareWaypipe(param)
	if err != nil || setup == nil {
		return nil, err
	}

	req := &muxForwardRequest{
		ftype:       kMuxFwdRemote,
		listenHost:  setup.serverSocket,
		listenPort:  kMuxFwdUnixPort,
		connectHost: setup.clientSocket,
		connectPort: kMuxFwdUnixPort,
	}
	if _, err := mc.openForward(req); err != nil {
		return nil, fmt.Errorf("remote forward socket for waypipe failed: %v", err)
	}

	param.remoteCommand = setup.command
	return req, nil
}

func closeWaypipeForward(socket string, req *muxForwardRequest) {
	client, err := dialMuxMaster(socket, time.Second)
	if err != nil {
		debug("connect to the control master to close waypipe forwarding failed: %v", err)
		return
	}
	defer client.Close()

	if err := client.closeForward(req); err != nil {
		debug("close waypipe forwarding [%s] failed: %v", req.listenHost, err)
	}
}

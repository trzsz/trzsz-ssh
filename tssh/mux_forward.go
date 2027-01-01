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
	"strconv"
	"strings"
	"sync"
	"time"
)

// muxForwardRequestFromSpec converts a forwarding spec to the mux wire representation.
func muxForwardRequestFromSpec(spec *forwardSpec) *muxForwardRequest {
	if spec == nil {
		return nil
	}

	req := &muxForwardRequest{
		listenHost: spec.bindAddr,
	}

	switch spec.typ {
	case kForwardLocal:
		req.ftype = kMuxFwdLocal
	case kForwardRemote:
		req.ftype = kMuxFwdRemote
	case kForwardDynamic:
		req.ftype = kMuxFwdDynamic
		req.connectHost = "socks"
	}

	if spec.bindPort == -1 {
		req.listenPort = kMuxFwdUnixPort
	} else {
		req.listenPort = uint32(spec.bindPort)
	}

	if spec.typ != kForwardDynamic {
		if spec.udp {
			req.connectHost = kForwardPrefixUDP + spec.destAddr
		} else {
			req.connectHost = spec.destAddr
		}

		if spec.destPort == -1 {
			req.connectPort = kMuxFwdUnixPort
		} else {
			req.connectPort = uint32(spec.destPort)
		}
	}

	return req
}

// warnUdpForwardingUnavailable reports why the control master cannot handle UDP forwarding.
func warnUdpForwardingUnavailable(client *muxClient) {
	if client.tsshMaster {
		warning("UDP forwarding is unavailable because the tssh control master is not running in UDP mode")
		return
	}
	warning("UDP forwarding is not supported by an OpenSSH control master; use a tssh control master running in UDP mode")
}

// buildMuxForwardRequests converts forwarding specs to mux requests.
// UDP forwardings are omitted when the connected control master does not support UDP transport.
func buildMuxForwardRequests(client *muxClient, specs []*forwardSpec) ([]*muxForwardRequest, bool) {
	udpSupported := client.tsshMaster && client.udpTransport
	udpUnavailable := false

	var requests []*muxForwardRequest
	for _, spec := range specs {
		if spec.udp && !udpSupported {
			udpUnavailable = true
			continue
		}
		if req := muxForwardRequestFromSpec(spec); req != nil {
			requests = append(requests, req)
		}
	}

	return requests, udpUnavailable
}

// openMuxForwardings asks the control master to establish the configured forwardings.
func openMuxForwardings(client *muxClient, specs []*forwardSpec) {
	requests, udpUnavailable := buildMuxForwardRequests(client, specs)
	if udpUnavailable {
		warnUdpForwardingUnavailable(client)
	}

	for _, req := range requests {
		if _, err := client.openForward(req); err != nil {
			warning("forwarding [%s:%d -> %s:%d] failed: %v", req.listenHost, req.listenPort, req.connectHost, req.connectPort, err)
		}
	}
}

// muxForwardCommand applies the command-line forwarding configurations
// to the running control master for the -O forward or -O cancel action.
func muxForwardCommand(socket string, param *sshParam, cancel bool) int {
	specs := collectForwardSpecs(param, true)
	if len(specs) == 0 {
		fmt.Fprintf(os.Stderr, "No forwarding specified, use -L, -R or -D\r\n")
		return kExitCodeToolsError
	}

	client, err := dialMuxMaster(socket, time.Second)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Control socket connect(%s): %v\r\n", socket, err)
		return kExitCodeToolsError
	}
	defer client.Close()

	code := 0
	requests, udpUnavailable := buildMuxForwardRequests(client, specs)
	if udpUnavailable {
		warnUdpForwardingUnavailable(client)
		code = kExitCodeToolsError
	}
	if len(requests) == 0 {
		// All configured forwardings were skipped because the control master does not support UDP.
		return kExitCodeToolsError
	}

	for _, req := range requests {
		if cancel {
			err = client.closeForward(req)
		} else {
			var port uint32
			port, err = client.openForward(req)
			if err == nil && req.listenPort == 0 {
				_, _ = fmt.Fprintf(os.Stdout, "%d\r\n", port)
			}
		}

		if err != nil {
			fmt.Fprintf(os.Stderr, "Control request failed: %v\r\n", err)
			code = kExitCodeToolsError
		}
	}

	return code
}

// muxPassengerForwards asks the existing control master to establish the forwardings configured for the passenger.
func muxPassengerForwards(client *muxClient, param *sshParam) {
	args := param.args
	if strings.EqualFold(getOptionConfig(args, "ClearAllForwardings"), "yes") {
		return
	}

	specs := collectForwardSpecs(param, false)
	openMuxForwardings(client, specs)
}

// sshPortForwardViaMuxMaster connects to the control master and asks it to establish the supplied forwardings.
func sshPortForwardViaMuxMaster(socket string, specs []*forwardSpec) {
	client, err := dialMuxMaster(socket, time.Second)
	if err != nil {
		warning("connect to the control master [%s] for port forwarding: %v", socket, err)
		return
	}
	defer client.Close()

	openMuxForwardings(client, specs)
}

func stdioForwardViaMuxMaster(args *sshArgs, mc *muxClient) int {
	host, portStr, err := net.SplitHostPort(args.StdioForward)
	if err != nil {
		warning("invalid stdio forwarding address [%s]: %v", args.StdioForward, err)
		return kExitCodeIoFwFailed
	}

	port, err := strconv.Atoi(portStr)
	if err != nil {
		warning("invalid stdio forwarding port [%s]: %v", portStr, err)
		return kExitCodeIoFwFailed
	}
	if port < 1 || port > 65535 {
		warning("invalid stdio forwarding port [%s]", portStr)
		return kExitCodeIoFwFailed
	}

	if _, err := mc.stdioForward(host, uint32(port), os.Stdin, os.Stdout); err != nil {
		warning("stdio forwarding [%s] failed: %v", args.StdioForward, err)
		return kExitCodeIoFwFailed
	}

	return waitMuxMasterClosed(mc)
}

// muxStdioForward represents an `ssh -W host:port` client. It relays data
// between the remote connection and the stdin/stdout file descriptors
// received from the client.
type muxStdioForward struct {
	master    *muxMaster
	id        uint32
	conn      *net.UnixConn
	remote    net.Conn
	stdin     *os.File
	stdout    *os.File
	closeOnce sync.Once
}

// Close unregisters the client and closes its remote connection, received
// file descriptors, and control connection, unblocking pending I/O.
func (f *muxStdioForward) Close() {
	f.closeOnce.Do(func() {
		f.master.removeStdioForward(f)
		if f.remote != nil {
			_ = f.remote.Close()
		}
		_ = f.stdin.Close()
		_ = f.stdout.Close()
		_ = f.conn.Close()
	})
}

// handleStdioForward handles MUX_C_NEW_STDIO_FWD (`ssh -W host:port`).
func (m *muxMaster) handleStdioForward(conn *net.UnixConn, writer *muxPacketWriter, rid uint32, body []byte) {
	if _, ok := muxReadString(&body); !ok { // reserved
		_ = writer.writeMuxMessage(kMuxSFailure, rid, "invalid stdio forward request")
		return
	}

	host, ok := muxReadString(&body)
	if !ok {
		_ = writer.writeMuxMessage(kMuxSFailure, rid, "invalid stdio forward request")
		return
	}
	port, ok := muxReadUint32(&body)
	if !ok {
		_ = writer.writeMuxMessage(kMuxSFailure, rid, "invalid stdio forward request")
		return
	}

	files, err := recvMuxFds(conn, "mux-stdin", "mux-stdout")
	if err != nil {
		_ = writer.writeMuxMessage(kMuxSFailure, rid, err.Error())
		return
	}

	fwd := &muxStdioForward{
		master: m,
		id:     m.nextPassengerID(),
		conn:   conn,
		stdin:  files[0],
		stdout: files[1],
	}
	defer fwd.Close()

	addr := net.JoinHostPort(host, strconv.Itoa(int(port)))
	if fwd.remote, err = m.client.DialTimeout("tcp", addr, getConnectTimeout(m.param.args)); err != nil {
		_ = writer.writeMuxMessage(kMuxSFailure, rid, fmt.Sprintf("connect to %s failed: %v", addr, err))
		return
	}

	if !m.addStdioForward(fwd, conn) {
		_ = writer.writeMuxMessage(kMuxSFailure, rid, "control master closed")
		return
	}

	if err := writer.writeMuxMessage(kMuxSSessionOpened, rid, fwd.id); err != nil {
		return
	}

	// The client sends nothing more; its disconnect ends the forwarding.
	done := make(chan struct{})
	go func() {
		buf := make([]byte, 64)
		for {
			if _, err := conn.Read(buf); err != nil {
				break
			}
		}
		fwd.Close()
		close(done)
	}()

	var wg sync.WaitGroup
	wg.Go(func() {
		_, _ = io.Copy(fwd.remote, fwd.stdin)
		if cw, ok := fwd.remote.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	})
	wg.Go(func() {
		_, _ = io.Copy(fwd.stdout, fwd.remote)
		if cr, ok := fwd.remote.(interface{ CloseRead() error }); ok {
			_ = cr.CloseRead()
		}
	})

	wg.Wait()
	fwd.Close()
	<-done
}

// muxForwardRequest contains the forwarding parameters in a
// MUX_C_OPEN_FWD or MUX_C_CLOSE_FWD request.
type muxForwardRequest struct {
	ftype       uint32
	listenHost  string
	listenPort  uint32
	connectHost string
	connectPort uint32
}

func parseMuxForwardRequest(body []byte) (*muxForwardRequest, error) {
	req := &muxForwardRequest{}
	var ok bool
	if req.ftype, ok = muxReadUint32(&body); !ok {
		return nil, errors.New("missing forwarding type")
	}
	if req.listenHost, ok = muxReadString(&body); !ok {
		return nil, errors.New("missing listen host")
	}
	if req.listenPort, ok = muxReadUint32(&body); !ok {
		return nil, errors.New("missing listen port")
	}
	if req.connectHost, ok = muxReadString(&body); !ok {
		return nil, errors.New("missing connect host")
	}
	if req.connectPort, ok = muxReadUint32(&body); !ok {
		return nil, errors.New("missing connect port")
	}
	return req, nil
}

// toForwardSpec converts the mux request to tssh's forwarding spec.
func (r *muxForwardRequest) toForwardSpec() (*forwardSpec, error) {
	spec := &forwardSpec{
		bindAddr: r.listenHost,
		bindPort: int(r.listenPort),
		destAddr: r.connectHost,
		destPort: int(r.connectPort),
	}

	switch r.ftype {
	case kMuxFwdLocal:
		spec.typ = kForwardLocal
	case kMuxFwdRemote:
		spec.typ = kForwardRemote
	case kMuxFwdDynamic:
		spec.typ = kForwardDynamic
	default:
		return nil, fmt.Errorf("unknown forwarding type %d", r.ftype)
	}

	if r.listenPort == kMuxFwdUnixPort {
		spec.bindPort = -1
	}
	if r.connectPort == kMuxFwdUnixPort {
		spec.destPort = -1
	}

	if spec.typ == kForwardDynamic {
		spec.destAddr = ""
		spec.destPort = 0
	} else if strings.HasPrefix(spec.destAddr, kForwardPrefixUDP) {
		spec.udp = true
		spec.destAddr = spec.destAddr[len(kForwardPrefixUDP):]
	}

	return spec, nil
}

// handleOpenForward handles MUX_C_OPEN_FWD. The forwarding remains active
// until a matching MUX_C_CLOSE_FWD request or control master shutdown.
func (m *muxMaster) handleOpenForward(writer *muxPacketWriter, rid uint32, body []byte) error {
	req, err := parseMuxForwardRequest(body)
	if err != nil {
		return writer.writeMuxMessage(kMuxSFailure, rid, fmt.Sprintf("invalid forwarding request: %v", err))
	}

	spec, err := req.toForwardSpec()
	if err != nil {
		return writer.writeMuxMessage(kMuxSFailure, rid, fmt.Sprintf("invalid forwarding request: %v", err))
	}

	if spec.udp && !m.param.udpTransport {
		return writer.writeMuxMessage(kMuxSFailure, rid, "UDP forwarding requires a tssh control master running in UDP mode")
	}

	entry, err := m.fwdMgr.Open(*spec)
	if err != nil {
		return writer.writeMuxMessage(kMuxSFailure, rid, err.Error())
	}

	if req.listenPort == 0 {
		err = writer.writeMuxMessage(kMuxSRemotePort, rid, uint32(entry.getListenPort()))
	} else {
		err = writer.writeMuxMessage(kMuxSOk, rid)
	}
	if err != nil {
		return err
	}

	debug("control master: %s opened by control command", spec)
	return nil
}

// handleCloseForward handles MUX_C_CLOSE_FWD and stops the matching forwarding.
func (m *muxMaster) handleCloseForward(writer *muxPacketWriter, rid uint32, body []byte) error {
	req, err := parseMuxForwardRequest(body)
	if err != nil {
		return writer.writeMuxMessage(kMuxSFailure, rid, fmt.Sprintf("invalid forwarding request: %v", err))
	}

	spec, err := req.toForwardSpec()
	if err != nil {
		return writer.writeMuxMessage(kMuxSFailure, rid, fmt.Sprintf("invalid forwarding request: %v", err))
	}

	if err := m.fwdMgr.Close(*spec); err != nil {
		return writer.writeMuxMessage(kMuxSFailure, rid, err.Error())
	}

	debug("control master: %s closed by control command", spec)
	return writer.writeMuxMessage(kMuxSOk, rid)
}

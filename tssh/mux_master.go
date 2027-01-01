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
	"net"
	"os"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// muxMaster is the tssh control master. It listens on the ControlPath Unix
// socket and speaks the OpenSSH mux protocol to tssh and OpenSSH clients,
// allowing them to share a single upstream connection.
type muxMaster struct {
	socket     string
	serverInfo muxTsshInfo
	listener   net.Listener
	client     SshClient
	param      *sshParam
	fwdMgr     *forwardManager
	sshConn    atomic.Pointer[sshConnection]
	terminate  func() // the action of a MUX_C_TERMINATE request, set before serving

	connMu     sync.Mutex
	connCond   *sync.Cond
	ctrlConns  map[*net.UnixConn]struct{}
	proxyConns map[*muxProxyConn]struct{}

	passengerSeq atomic.Uint32
	passengers   map[uint32]*muxPassenger
	stdioFwds    map[uint32]*muxStdioForward

	// persistCh wakes persist when a client leaves, the socket stops listening, or the control master closes.
	persistCh chan struct{}

	listening atomic.Bool
	closed    atomic.Bool
	done      chan struct{}

	sockCleanup func() (bool, error)
}

// kMaxUnixSocketPath is the size of sockaddr_un.sun_path (104 on BSD/macOS, 108 on Linux).
const kMaxUnixSocketPath = len(syscall.RawSockaddrUnix{}.Path)

var muxMastersMu sync.Mutex
var muxMasters []*muxMaster

// startMuxMaster creates the control socket and starts serving mux clients.
func startMuxMaster(param *sshParam, client SshClient, fwdMgr *forwardManager) (*muxMaster, error) {
	return startMuxMasterWithTerminate(param, client, fwdMgr, nil)
}

// startMuxMasterWithTerminate is startMuxMaster with a custom MUX_C_TERMINATE action;
// nil exits the process. Tests pass a hook.
func startMuxMasterWithTerminate(param *sshParam, client SshClient, fwdMgr *forwardManager, terminate func()) (*muxMaster, error) {
	listener, err := net.Listen("unix", param.ctrlSocket)
	if err != nil {
		if len(param.ctrlSocket) >= kMaxUnixSocketPath {
			return nil, fmt.Errorf("listen on control socket [%s] failed: %v (ControlPath too long, max %d bytes)",
				param.ctrlSocket, err, kMaxUnixSocketPath-1)
		}
		return nil, fmt.Errorf("listen on control socket [%s] failed: %v", param.ctrlSocket, err)
	}
	if err := os.Chmod(param.ctrlSocket, 0600); err != nil {
		_ = listener.Close()
		_ = os.Remove(param.ctrlSocket)
		return nil, fmt.Errorf("chmod on control socket [%s] failed: %v", param.ctrlSocket, err)
	}

	transport := kMuxTsshTransportTCP
	if param.udpTransport {
		transport = kMuxTsshTransportUDP
	}

	m := &muxMaster{
		socket: param.ctrlSocket,
		serverInfo: muxTsshInfo{
			Version:   kMuxTsshProtocolVersion,
			Transport: transport,
		},
		listener:    listener,
		client:      client,
		param:       param,
		fwdMgr:      fwdMgr,
		proxyConns:  make(map[*muxProxyConn]struct{}),
		ctrlConns:   make(map[*net.UnixConn]struct{}),
		passengers:  make(map[uint32]*muxPassenger),
		stdioFwds:   make(map[uint32]*muxStdioForward),
		persistCh:   make(chan struct{}, 1),
		done:        make(chan struct{}),
		sockCleanup: newFileUnlinker(param.ctrlSocket, listener),
		terminate:   terminate,
	}
	m.connCond = sync.NewCond(&m.connMu)

	m.listening.Store(true)
	if m.terminate == nil {
		m.terminate = m.terminateProcess
	}

	muxMastersMu.Lock()
	muxMasters = append(muxMasters, m)
	muxMastersMu.Unlock()

	addOnExitFunc(func() {
		m.Close()
		_, _ = m.sockCleanup()
	})

	go m.serve()
	go m.watchWindowChanges()
	debug("control master: listening on [%s] for [%s]", param.ctrlSocket, param.args.Destination)
	return m, nil
}

// terminateProcess exits the control master process after a MUX_C_TERMINATE request.
func (m *muxMaster) terminateProcess() {
	// When any hop exits, the entire link becomes unusable, meaning all hops must exit together.
	// In UDP mode, we must explicitly force the last-hop UDP connection to exit;
	// otherwise, it may continuously attempt to reconnect.

	// Wait up to 10 seconds for sshConn to be initialized
	for range 1000 {
		if m.sshConn.Load() != nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	if sshConn := m.sshConn.Load(); sshConn != nil {
		sshConn.forceExit(kExitCodeMasterExit, "control master terminated by control command")
		return
	}
	warning("control master: unexpected state: no SSH connection is available")
	wantExit.Store(true)
	_ = m.client.Close()
}

// setMuxMastersConnection sets the SSH connection used by the control masters in this process.
func setMuxMastersConnection(sshConn *sshConnection) {
	muxMastersMu.Lock()
	defer muxMastersMu.Unlock()
	for _, m := range muxMasters {
		m.sshConn.Store(sshConn)
	}
}

type peerCredentials struct {
	pid int
	uid uint32
	gid uint32
}

func getPeerCredentials(conn *net.UnixConn) (peerCredentials, bool, error) {
	if conn == nil {
		return peerCredentials{}, true, fmt.Errorf("unix connection is nil")
	}

	raw, err := conn.SyscallConn()
	if err != nil {
		return peerCredentials{}, true, fmt.Errorf("get unix socket fd failed: %w", err)
	}

	var cred peerCredentials
	var credErr error

	// Assume peer credentials are supported unless the platform says otherwise.
	supported := true

	if err := raw.Control(func(fd uintptr) {
		cred, supported, credErr = readPeerCredentials(int(fd))
	}); err != nil {
		return peerCredentials{}, supported, fmt.Errorf("access unix socket fd failed: %w", err)
	}

	if credErr != nil {
		return peerCredentials{}, supported, fmt.Errorf("get peer credentials failed: %w", credErr)
	}

	return cred, supported, nil
}

func (m *muxMaster) serve() {
	for {
		conn, err := m.listener.Accept()
		if err != nil {
			if m.listening.Load() && !m.closed.Load() && !errors.Is(err, net.ErrClosed) {
				warning("control master: accept failed: %v", err)
			}
			return
		}
		go m.handleConn(conn)
	}
}

func (m *muxMaster) handleConn(conn net.Conn) {
	defer func() { _ = conn.Close() }()

	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		debug("control master: reject non-unix connection")
		return
	}

	cred, supported, err := getPeerCredentials(unixConn)
	if err != nil {
		if supported {
			debug("control master: rejecting mux client: %v", err)
			return
		}
		debug("control master: relying on unix socket permissions: %v", err)
	} else {
		uid := os.Getuid()
		if cred.uid != 0 && cred.uid != uint32(uid) {
			debug("control master: reject mux client: peer euid %d != uid %d", cred.uid, uid)
			return
		}
		debug("control master: accepted mux client: pid=%d, uid=%d, gid=%d", cred.pid, cred.uid, cred.gid)
	}

	clientInfo, err := muxServerHello(conn, &m.serverInfo)
	if err != nil {
		debug("control master: handshake failed: %v", err)
		return
	}

	if !m.addControlConn(unixConn) {
		return
	}
	defer m.removeControlConn(unixConn)

	writer := &muxPacketWriter{w: conn}
	for {
		msgType, body, err := muxReadMessage(conn)
		if err != nil {
			return
		}
		rid, ok := muxReadUint32(&body)
		if !ok {
			return
		}

		switch msgType {
		case kMuxCAliveCheck:
			err = writer.writeMuxMessage(kMuxSAlive, rid, uint32(os.Getpid()))
		case kMuxCTerminate:
			_ = writer.writeMuxMessage(kMuxSOk, rid)
			_ = conn.Close()
			debug("control master: received terminate request")
			m.terminate()
			return
		case kMuxCStopListening:
			m.stopListening()
			err = writer.writeMuxMessage(kMuxSOk, rid)
		case kMuxCProxy:
			if err := writer.writeMuxMessage(kMuxSProxy, rid); err != nil {
				return
			}
			m.serveProxy(unixConn)
			return
		case kMuxCNewSession:
			m.handleNewSession(unixConn, clientInfo, writer, cred.pid, rid, body)
			return
		case kMuxCNewStdioFwd:
			m.handleStdioForward(unixConn, writer, rid, body)
			return
		case kMuxCOpenFwd:
			err = m.handleOpenForward(writer, rid, body)
		case kMuxCCloseFwd:
			err = m.handleCloseForward(writer, rid, body)
		default:
			err = writer.writeMuxMessage(kMuxSFailure, rid, fmt.Sprintf("unsupported mux request type 0x%08x", msgType))
		}

		if err != nil {
			return
		}
	}
}

func (m *muxMaster) addControlConn(conn *net.UnixConn) bool {
	m.connMu.Lock()
	defer m.connMu.Unlock()

	if m.closed.Load() {
		return false
	}

	m.ctrlConns[conn] = struct{}{}
	return true
}

func (m *muxMaster) removeControlConn(conn *net.UnixConn) {
	m.connMu.Lock()
	if _, exists := m.ctrlConns[conn]; exists {
		delete(m.ctrlConns, conn)
		m.notifyClientsChanged()
	}
	m.connMu.Unlock()
}

func (m *muxMaster) serveProxy(conn *net.UnixConn) {
	var proxyConn *muxProxyConn
	proxyConn = newMuxProxyConn(conn, m.client, m, func() { m.removeProxyConn(proxyConn) })
	m.connMu.Lock()
	if m.closed.Load() {
		m.connMu.Unlock()
		return
	}

	m.proxyConns[proxyConn] = struct{}{}
	delete(m.ctrlConns, conn)
	m.connMu.Unlock()

	debug("control master: accepted a proxy client")
	proxyConn.serve()
	debug("control master: proxy client disconnected")
}

func (m *muxMaster) removeProxyConn(conn *muxProxyConn) {
	m.connMu.Lock()
	delete(m.proxyConns, conn)
	m.notifyClientsChanged()
	m.connMu.Unlock()
}

func (m *muxMaster) addPassenger(p *muxPassenger, conn *net.UnixConn) bool {
	m.connMu.Lock()
	defer m.connMu.Unlock()

	if m.closed.Load() {
		return false
	}

	m.passengers[p.id] = p
	delete(m.ctrlConns, conn)

	return true
}

func (m *muxMaster) removePassenger(p *muxPassenger) {
	m.connMu.Lock()
	delete(m.passengers, p.id)
	m.notifyClientsChanged()
	m.connMu.Unlock()
}

func (m *muxMaster) addStdioForward(fwd *muxStdioForward, conn *net.UnixConn) bool {
	m.connMu.Lock()
	defer m.connMu.Unlock()

	if m.closed.Load() {
		return false
	}

	m.stdioFwds[fwd.id] = fwd
	delete(m.ctrlConns, conn)

	return true
}

func (m *muxMaster) removeStdioForward(f *muxStdioForward) {
	m.connMu.Lock()
	delete(m.stdioFwds, f.id)
	m.notifyClientsChanged()
	m.connMu.Unlock()
}

// notifyClientsChanged wakes waitClients and persist after a client leaves or the control master closes.
func (m *muxMaster) notifyClientsChanged() {
	m.connCond.Broadcast()
	m.wakePersist()
}

// wakePersist makes persist re-check whether the control master can exit.
func (m *muxMaster) wakePersist() {
	select {
	case m.persistCh <- struct{}{}:
	default:
	}
}

// clientCountLocked returns the number of connected control, proxy, passenger
// and stdio forward clients; connMu must be held.
func (m *muxMaster) clientCountLocked() int {
	return len(m.ctrlConns) + len(m.proxyConns) + len(m.passengers) + len(m.stdioFwds)
}

// clientCount returns the number of connected proxy, passenger and stdio forward clients.
func (m *muxMaster) clientCount() int {
	m.connMu.Lock()
	defer m.connMu.Unlock()
	return m.clientCountLocked()
}

// watchWindowChanges propagates terminal size changes to the passengers. Passenger clients
// relay SIGWINCH to the control master, which re-reads terminal sizes on each signal.
func (m *muxMaster) watchWindowChanges() {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGWINCH)
	defer signal.Stop(ch)

	for {
		select {
		case <-ch:
		case <-m.done:
			return
		}

		m.connMu.Lock()
		passengers := make([]*muxPassenger, 0, len(m.passengers))
		for _, p := range m.passengers {
			passengers = append(passengers, p)
		}
		m.connMu.Unlock()

		for _, p := range passengers {
			p.checkWindowChange()
		}
	}
}

// stopListening closes the control socket; already connected clients keep running.
func (m *muxMaster) stopListening() {
	if !m.listening.CompareAndSwap(true, false) {
		return
	}

	_, _ = m.sockCleanup()
	m.wakePersist()
	debug("control master: stopped listening on [%s]", m.socket)
}

// Close stops listening and disconnects every client.
func (m *muxMaster) Close() {
	if !m.closed.CompareAndSwap(false, true) {
		return
	}
	m.stopListening()
	close(m.done)

	m.connMu.Lock()
	ctrlConns := make([]*net.UnixConn, 0, len(m.ctrlConns))
	for c := range m.ctrlConns {
		ctrlConns = append(ctrlConns, c)
	}
	proxyConns := make([]*muxProxyConn, 0, len(m.proxyConns))
	for c := range m.proxyConns {
		proxyConns = append(proxyConns, c)
	}
	passengers := make([]*muxPassenger, 0, len(m.passengers))
	for _, p := range m.passengers {
		passengers = append(passengers, p)
	}
	stdioFwds := make([]*muxStdioForward, 0, len(m.stdioFwds))
	for _, f := range m.stdioFwds {
		stdioFwds = append(stdioFwds, f)
	}
	m.notifyClientsChanged()
	m.connMu.Unlock()

	for _, c := range ctrlConns {
		_ = c.Close()
	}
	for _, c := range proxyConns {
		c.Close()
	}
	for _, p := range passengers {
		p.closePassenger()
	}
	for _, f := range stdioFwds {
		f.Close()
	}
	if m.fwdMgr != nil {
		m.fwdMgr.CloseAll()
	}
}

// waitClients blocks until no client is connected or the control master is closed.
func (m *muxMaster) waitClients() {
	m.connMu.Lock()
	defer m.connMu.Unlock()
	for m.clientCountLocked() > 0 && !m.closed.Load() {
		m.connCond.Wait()
	}
}

// muxMastersClientCount returns the number of clients connected to all control masters in this process.
func muxMastersClientCount() int {
	muxMastersMu.Lock()
	masters := append([]*muxMaster(nil), muxMasters...)
	muxMastersMu.Unlock()

	count := 0
	for _, m := range masters {
		count += m.clientCount()
	}
	return count
}

// waitMuxMastersIdle waits until the multiplexed clients of this process have all disconnected.
func waitMuxMastersIdle() {
	muxMastersMu.Lock()
	masters := append([]*muxMaster(nil), muxMasters...)
	muxMastersMu.Unlock()

	for _, m := range masters {
		m.waitClients()
	}
}

// waitMuxMasterClients keeps the control master process alive after its own session ends
// until every multiplexed client has disconnected (Ctrl+C still forces the exit).
func waitMuxMasterClients(sshConn *sshConnection) {
	if sshConn.exited.Load() {
		return
	}
	count := muxMastersClientCount()
	if count == 0 {
		return
	}

	warning("control master: %d multiplexed client(s) still connected, waiting for them to exit (press Ctrl+C to force exit)", count)
	waitMuxMastersIdle()
	debug("control master: all multiplexed clients exited")
}

// removeStaleMuxSocket removes a control socket nobody is listening on. It returns true if removed.
func removeStaleMuxSocket(socket string) bool {
	if !isFileExist(socket) {
		return false
	}

	unlinker := newFileUnlinker(socket, nil)
	conn, err := net.DialTimeout("unix", socket, 500*time.Millisecond)
	if err == nil {
		_ = conn.Close()
		return false
	}
	if !errors.Is(err, syscall.ECONNREFUSED) && !errors.Is(err, syscall.ENOENT) {
		return false
	}
	if removed, _ := unlinker(); !removed {
		return false
	}

	debug("removed stale control socket [%s]", socket)
	return true
}

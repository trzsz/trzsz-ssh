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
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/trzsz/tsshd/tsshd"
)

const kWarnIntervalSeconds = 60
const kDefaultForwardUdpTimeout = 5 * time.Minute

var udpForwradTimeoutHandlerOnce sync.Once

var udpLocalForwarderMutex sync.Mutex
var udpLocalForwarderList []*udpLocalForwarder

var udpRemoteForwarderMutex sync.Mutex
var udpRemoteForwarderList []*udpRemoteForwarder

type udpForwardSession struct {
	remoteConn PacketConn
	lastActive atomic.Int64
}

type udpLocalForwarder struct {
	mutex       sync.Mutex
	client      SshClient
	timeout     time.Duration
	remoteNet   string
	remoteAddr  string
	localConn   net.PacketConn
	fwdSpec     *forwardSpec
	fwdSessions map[string]*udpForwardSession
	warnMutex   sync.Mutex
	lastWarn    map[string]int64
}

func (f *udpLocalForwarder) warning(format string, args ...any) {
	if !enableWarningLogging {
		return
	}

	key := format
	now := time.Now().Unix()

	f.warnMutex.Lock()
	if last, ok := f.lastWarn[key]; ok && now-last < kWarnIntervalSeconds {
		f.warnMutex.Unlock()
		debug(format, args...)
		return
	}
	f.lastWarn[key] = now
	f.warnMutex.Unlock()

	warning(format, args...)
}

func (f *udpLocalForwarder) run() {
	defer func() {
		_ = f.localConn.Close()

		f.closeSessions()

		udpLocalForwarderMutex.Lock()
		defer udpLocalForwarderMutex.Unlock()
		for i, fwd := range udpLocalForwarderList {
			if fwd == f {
				udpLocalForwarderList[i] = udpLocalForwarderList[len(udpLocalForwarderList)-1]
				udpLocalForwarderList[len(udpLocalForwarderList)-1] = nil
				udpLocalForwarderList = udpLocalForwarderList[:len(udpLocalForwarderList)-1]
				break
			}
		}
	}()

	udpLocalForwarderMutex.Lock()
	udpLocalForwarderList = append(udpLocalForwarderList, f)
	udpLocalForwarderMutex.Unlock()

	buf := make([]byte, 0xffff)
	for {
		n, addr, err := f.localConn.ReadFrom(buf)
		if err != nil {
			if tsshd.IsClosedError(err) {
				debug("%s local closed: %v", f.fwdSpec, err)
				break
			}
			warning("%s read failed: %v", f.fwdSpec, err)
			break
		}

		f.handlePacket(addr, buf[:n])
	}
}

func (f *udpLocalForwarder) handlePacket(clientAddr net.Addr, data []byte) {
	f.mutex.Lock()
	defer f.mutex.Unlock()

	clientKey := "nil"
	if clientAddr != nil {
		clientKey = clientAddr.String()
	}
	session, exists := f.fwdSessions[clientKey]

	if !exists {
		conn, err := f.client.DialUDP(f.remoteNet, f.remoteAddr, f.timeout)
		if err != nil {
			if reason := forwardDeniedReason(err, f.remoteNet); reason != "" {
				f.warning("%s was denied. %s", f.fwdSpec, reason)
			} else {
				f.warning("%s dial [%s] [%s] failed: %v", f.fwdSpec, f.remoteNet, f.remoteAddr, err)
			}
			return
		}
		session = &udpForwardSession{remoteConn: conn}
		session.lastActive.Store(time.Now().Unix())
		f.fwdSessions[clientKey] = session

		clonedClientAddr := cloneNetAddr(clientAddr)
		go func() {
			defer func() {
				_ = session.remoteConn.Close()
				f.mutex.Lock()
				defer f.mutex.Unlock()
				delete(f.fwdSessions, clientKey)
			}()
			if err := conn.Consume(func(data []byte) error {
				session.lastActive.Store(time.Now().Unix())
				if _, err := f.localConn.WriteTo(data, clonedClientAddr); err != nil {
					f.warning("%s write to [%s] failed: %v", f.fwdSpec, clientKey, err)
				}
				return nil
			}); err != nil {
				if tsshd.IsClosedError(err) {
					debug("%s consume closed: %v", f.fwdSpec, err)
					return
				}
				f.warning("%s consume failed: %v", f.fwdSpec, err)
			}
		}()
	}

	session.lastActive.Store(time.Now().Unix())

	if err := session.remoteConn.Write(data); err != nil {
		f.warning("%s write failed: %v", f.fwdSpec, err)
		_ = session.remoteConn.Close()
		delete(f.fwdSessions, clientKey)
	}
}

func (f *udpLocalForwarder) cleanupTimeout(fwdExpireBefore, warnExpireBefore int64) {
	f.mutex.Lock()
	for key, session := range f.fwdSessions {
		if session.lastActive.Load() < fwdExpireBefore {
			_ = session.remoteConn.Close()
			delete(f.fwdSessions, key)
		}
	}
	f.mutex.Unlock()

	f.warnMutex.Lock()
	for key, unix := range f.lastWarn {
		if unix < warnExpireBefore {
			delete(f.lastWarn, key)
		}
	}
	f.warnMutex.Unlock()
}

func (f *udpLocalForwarder) closeSessions() {
	f.mutex.Lock()
	sessions := make([]*udpForwardSession, 0, len(f.fwdSessions))
	for key, session := range f.fwdSessions {
		delete(f.fwdSessions, key)
		sessions = append(sessions, session)
	}
	f.mutex.Unlock()

	for _, session := range sessions {
		_ = session.remoteConn.Close()
	}
}

type udpRemoteForwarder struct {
	localConn  io.ReadWriteCloser
	remoteConn PacketConn
	fwdSpec    *forwardSpec
	lastActive atomic.Int64
	closed     atomic.Bool
}

func (f *udpRemoteForwarder) Close() {
	if !f.closed.CompareAndSwap(false, true) {
		return
	}
	_ = f.localConn.Close()
	_ = f.remoteConn.Close()
}

func (f *udpRemoteForwarder) run() {
	defer f.Close()

	f.lastActive.Store(time.Now().Unix())

	udpRemoteForwarderMutex.Lock()
	udpRemoteForwarderList = append(udpRemoteForwarderList, f)
	udpRemoteForwarderMutex.Unlock()

	done1 := make(chan struct{})
	done2 := make(chan struct{})

	go func() {
		defer close(done1)
		var warnOnce sync.Once
		_ = f.remoteConn.Consume(func(buf []byte) error {
			f.lastActive.Store(time.Now().Unix())
			if _, err := f.localConn.Write(buf); err != nil {
				if tsshd.IsClosedError(err) {
					debug("%s write to local closed: %v", f.fwdSpec, err)
					return err
				}
				warnOnce.Do(func() {
					warning("%s write to local failed: %v", f.fwdSpec, err)
				})
			}
			return nil
		})
	}()

	go func() {
		defer close(done2)
		buffer := make([]byte, 0xffff)
		for {
			n, err := f.localConn.Read(buffer)
			if err != nil {
				if tsshd.IsClosedError(err) {
					debug("%s read from local closed: %v", f.fwdSpec, err)
					return
				}
				warning("%s read from local failed: %v", f.fwdSpec, err)
				return
			}
			f.lastActive.Store(time.Now().Unix())
			if err := f.remoteConn.Write(buffer[:n]); err != nil {
				if tsshd.IsClosedError(err) {
					debug("%s write to remote closed: %v", f.fwdSpec, err)
					return
				}
				warning("%s write to remote failed: %v", f.fwdSpec, err)
				return
			}
		}
	}()

	select {
	case <-done1:
	case <-done2:
	}

	udpRemoteForwarderMutex.Lock()
	for i, fwd := range udpRemoteForwarderList {
		if fwd == f {
			udpRemoteForwarderList[i] = udpRemoteForwarderList[len(udpRemoteForwarderList)-1]
			udpRemoteForwarderList[len(udpRemoteForwarderList)-1] = nil
			udpRemoteForwarderList = udpRemoteForwarderList[:len(udpRemoteForwarderList)-1]
			break
		}
	}
	udpRemoteForwarderMutex.Unlock()
}

func (f *udpRemoteForwarder) cleanupTimeout(fwdExpireBefore int64) {
	if f.lastActive.Load() < fwdExpireBefore {
		f.Close()
	}
}

func udpForwarderCleanup(args *sshArgs) {
	udpForwradTimeoutHandlerOnce.Do(func() {
		var timeout time.Duration
		if forwardUdpTimeout := getOptionConfig(args, "ForwardUdpTimeout"); forwardUdpTimeout != "" {
			seconds, err := convertSshTime(forwardUdpTimeout)
			if err != nil {
				warning("ForwardUdpTimeout [%s] invalid: %v", forwardUdpTimeout, err)
			} else {
				timeout = time.Duration(seconds) * time.Second
			}
		}
		if timeout <= 0 {
			timeout = kDefaultForwardUdpTimeout
		}

		go func() {
			sleepTime := max(timeout/5, time.Second)
			fwdTimeoutSeconds := int64(timeout / time.Second)
			for {
				time.Sleep(sleepTime)

				udpLocalForwarderMutex.Lock()
				localForwarders := append([]*udpLocalForwarder(nil), udpLocalForwarderList...)
				udpLocalForwarderMutex.Unlock()

				udpRemoteForwarderMutex.Lock()
				remoteForwarders := append([]*udpRemoteForwarder(nil), udpRemoteForwarderList...)
				udpRemoteForwarderMutex.Unlock()

				now := time.Now().Unix()
				fwdExpireBefore := now - fwdTimeoutSeconds
				warnExpireBefore := now - kWarnIntervalSeconds
				for _, fwd := range localForwarders {
					fwd.cleanupTimeout(fwdExpireBefore, warnExpireBefore)
				}
				for _, fwd := range remoteForwarders {
					fwd.cleanupTimeout(fwdExpireBefore)
				}
			}
		}()
	})
}

func cloneNetAddr(addr net.Addr) net.Addr {
	switch v := addr.(type) {
	case *net.UDPAddr:
		return &net.UDPAddr{
			IP:   append([]byte(nil), v.IP...),
			Port: v.Port,
			Zone: v.Zone,
		}
	case *net.IPAddr:
		return &net.IPAddr{
			IP:   append([]byte(nil), v.IP...),
			Zone: v.Zone,
		}
	case *net.UnixAddr:
		return &net.UnixAddr{
			Name: v.Name,
			Net:  v.Net,
		}
	default:
		return addr
	}
}

type cleanupPacketConn struct {
	net.PacketConn
	cleanup func() (bool, error)
}

func (c *cleanupPacketConn) Close() error {
	_, err := c.cleanup()
	return err
}

func listenOnLocalUDP(spec *forwardSpec, gateway bool, unlinkUnix bool, bindMask int) (conns []net.PacketConn) {
	port := spec.bindPort

	listen := func(network, address string) {
		if unlinkUnix && network == "unixgram" {
			if err := unlinkStaleUnixSocket(address); err != nil {
				warning("%s unlink [%s] failed: %v", spec, address, err)
				return
			}
		}

		conn, err := net.ListenPacket(network, address)
		if err != nil {
			warning("%s listen on local [%s] [%s] failed: %v", spec, network, address, err)
			return
		}

		if network == "unixgram" {
			mode := os.FileMode(0666) &^ os.FileMode(bindMask)
			if err := os.Chmod(address, mode); err != nil {
				warning("%s chmod unix socket [%s] to %#o failed: %v", spec, address, mode, err)
				_ = conn.Close()
				_ = os.Remove(address)
				return
			}
			conn = &cleanupPacketConn{conn, newFileUnlinker(address, conn)}
		}

		if port == 0 {
			port = getPortFromAddr(conn)
			if enableDebugLogging && port != 0 {
				if prefix, found := strings.CutSuffix(address, ":0"); found {
					address = fmt.Sprintf("%s:%d", prefix, port)
				}
			}
		}
		debug("%s listen on local [%s] [%s] success", spec, network, address)

		conns = append(conns, conn)
	}

	if port == -1 {
		listen("unixgram", spec.bindAddr)
		return
	}

	if spec.bindAddr == "" && gateway || spec.bindAddr == "*" {
		listen("udp4", joinHostPort("0.0.0.0", port))
		listen("udp6", joinHostPort("::", port))
		return
	}

	if spec.bindAddr == "" {
		listen("udp4", joinHostPort("127.0.0.1", port))
		listen("udp6", joinHostPort("::1", port))
		return
	}

	listen("udp", joinHostPort(spec.bindAddr, port))
	return
}

func localForwardUDP(client SshClient, args *sshArgs, spec *forwardSpec, gateway bool, timeout time.Duration, unlinkUnix bool, bindMask int) []net.PacketConn {
	var remoteNet, remoteAddr string
	if spec.destPort == -1 && strings.HasPrefix(spec.destAddr, "/") {
		remoteNet = "unixgram"
		remoteAddr = spec.destAddr
	} else {
		remoteNet = "udp"
		remoteAddr = joinHostPort(spec.destAddr, spec.destPort)
	}

	listeners := listenOnLocalUDP(spec, gateway, unlinkUnix, bindMask)
	for _, conn := range listeners {
		forwarder := &udpLocalForwarder{
			client:      client,
			timeout:     timeout,
			remoteNet:   remoteNet,
			remoteAddr:  remoteAddr,
			localConn:   conn,
			fwdSpec:     spec,
			fwdSessions: make(map[string]*udpForwardSession),
			lastWarn:    make(map[string]int64),
		}
		go forwarder.run()
		udpForwarderCleanup(args)
	}
	return listeners
}

func listenOnRemoteUDP(gateway bool, client SshClient, spec *forwardSpec) (listeners []PacketListener) {
	port := spec.bindPort

	listen := func(network, address string) {
		listener, err := client.ListenUDP(network, address)
		if err != nil {
			if network == "udp6" {
				debug("%s listen on remote [%s] [%s] failed: %v", spec, network, address, err)
			} else if reason := forwardDeniedReason(err, network); reason != "" {
				warning("%s was denied. %s", spec, reason)
			} else {
				warning("%s listen on remote [%s] [%s] failed: %v", spec, network, address, err)
			}
			return
		}

		if port == 0 {
			port = getPortFromAddr(listener)
			if enableDebugLogging && port != 0 {
				if prefix, found := strings.CutSuffix(address, ":0"); found {
					address = fmt.Sprintf("%s:%d", prefix, port)
				}
			}
		}
		debug("%s listen on remote [%s] [%s] success", spec, network, address)

		listeners = append(listeners, listener)
	}

	if port == -1 {
		listen("unixgram", spec.bindAddr)
		return
	}

	if spec.bindAddr == "" && gateway || spec.bindAddr == "*" {
		listen("udp4", joinHostPort("0.0.0.0", port))
		listen("udp6", joinHostPort("::", port))
		return
	}

	if spec.bindAddr == "" {
		listen("udp4", joinHostPort("127.0.0.1", port))
		listen("udp6", joinHostPort("::1", port))
		return
	}

	listen("udp", joinHostPort(spec.bindAddr, port))
	return
}

func remoteForwardUDP(client SshClient, args *sshArgs, spec *forwardSpec, gateway bool, timeout time.Duration) []PacketListener {
	var localNet, localAddr string
	if spec.destPort == -1 && strings.HasPrefix(spec.destAddr, "/") {
		localNet = "unixgram"
		localAddr = spec.destAddr
	} else {
		localNet = "udp"
		localAddr = joinHostPort(spec.destAddr, spec.destPort)
	}

	listeners := listenOnRemoteUDP(gateway, client, spec)
	for _, listener := range listeners {
		udpForwarderCleanup(args)

		go func(listener PacketListener) {
			defer func() { _ = listener.Close() }()
			for {
				remoteConn, err := listener.AcceptUDP()
				if err != nil {
					if tsshd.IsClosedError(err) {
						debug("%s closed: %v", spec, err)
						break
					}
					warning("%s accept failed: %v", spec, err)
					break
				}

				localConn, err := dialUDP(localNet, localAddr, timeout)
				if err != nil {
					warning("%s dial [%s] [%s] failed: %v", spec, localNet, localAddr, err)
					_ = remoteConn.Close()
					continue
				}

				forwarder := &udpRemoteForwarder{
					localConn:  localConn,
					remoteConn: remoteConn,
					fwdSpec:    spec,
				}
				go forwarder.run()
			}
		}(listener)
	}
	return listeners
}

type unixgramConn struct {
	io.ReadWriteCloser
	cleanup func() (bool, error)
}

func (c *unixgramConn) Close() error {
	_, err := c.cleanup()
	return err
}

func dialUDP(network, address string, timeout time.Duration) (io.ReadWriteCloser, error) {
	ctx := context.Background()
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}

	dialer := &net.Dialer{}

	if network == "unixgram" {
		tmpFile, err := os.CreateTemp("", "tssh_unixgram_*.sock")
		if err != nil {
			return nil, fmt.Errorf("create temp file failed: %v", err)
		}
		localAddr := tmpFile.Name()
		if err := tmpFile.Close(); err != nil {
			return nil, fmt.Errorf("close temp file failed: %v", err)
		}
		if err := os.Remove(localAddr); err != nil {
			return nil, fmt.Errorf("remove temp file failed: %v", err)
		}
		laddr := &net.UnixAddr{Net: "unixgram", Name: localAddr}
		raddr := &net.UnixAddr{Net: "unixgram", Name: address}

		conn, err := dialer.DialUnix(ctx, "unixgram", laddr, raddr)
		if err != nil {
			if _, err := os.Stat(localAddr); err == nil {
				_ = os.Remove(localAddr)
			}
			return nil, err
		}

		return &unixgramConn{conn, newFileUnlinker(localAddr, conn)}, nil
	}

	conn, err := dialer.DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	return conn, nil
}

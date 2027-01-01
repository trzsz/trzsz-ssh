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
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/trzsz/go-socks5"
	"github.com/trzsz/tsshd/tsshd"
)

// OpenSSH's default StreamLocalBindMask.
const defaultStreamLocalBindMask = 0177

// streamLocalBindMask returns the StreamLocalBindMask for the given ssh args,
// falling back to OpenSSH's default when unset or invalid.
func streamLocalBindMask(args *sshArgs) int {
	v := getOptionConfig(args, "StreamLocalBindMask")
	if v == "" {
		return defaultStreamLocalBindMask
	}
	mask, err := strconv.ParseInt(v, 8, 32)
	if err != nil || mask < 0 || mask > 0777 {
		warning("invalid StreamLocalBindMask [%s], using default 0177", v)
		return defaultStreamLocalBindMask
	}
	return int(mask)
}

// unlinkStaleUnixSocket honors StreamLocalBindUnlink for local unix sockets.
// Missing paths are a no-op. Non-socket files are refused. Socket files are
// removed and a debug log is emitted.
func unlinkStaleUnixSocket(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if info.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("refusing to unlink non-socket path: %s", path)
	}
	if err := os.Remove(path); err != nil {
		return err
	}
	debug("unlinked existing unix socket [%s] per StreamLocalBindUnlink", path)
	return nil
}

type cleanupListener struct {
	net.Listener
	cleanup func() (bool, error)
}

func (l *cleanupListener) Close() error {
	_, err := l.cleanup()
	return err
}

func listenOnLocalTCP(spec *forwardSpec, gateway bool, unlinkUnix bool, bindMask int) (listeners []net.Listener) {
	port := spec.bindPort

	listen := func(network, address string) {
		if unlinkUnix && network == "unix" {
			if err := unlinkStaleUnixSocket(address); err != nil {
				warning("%s unlink [%s] failed: %v", spec, address, err)
				return
			}
		}

		listener, err := net.Listen(network, address)
		if err != nil {
			warning("%s listen on local [%s] [%s] failed: %v", spec, network, address, err)
			return
		}

		if network == "unix" {
			mode := os.FileMode(0666) &^ os.FileMode(bindMask)
			if err := os.Chmod(address, mode); err != nil {
				warning("%s chmod unix socket [%s] to %#o failed: %v", spec, address, mode, err)
				_ = listener.Close()
				_ = os.Remove(address)
				return
			}
			listener = &cleanupListener{listener, newFileUnlinker(address, listener)}
		}

		if port == 0 {
			port = getPortFromAddr(listener)
			if enableDebugLogging && port != 0 {
				if prefix, found := strings.CutSuffix(address, ":0"); found {
					address = fmt.Sprintf("%s:%d", prefix, port)
				}
			}
		}
		debug("%s listen on local [%s] [%s] success", spec, network, address)

		listeners = append(listeners, listener)
	}

	if port == -1 {
		listen("unix", spec.bindAddr)
		return
	}

	if spec.bindAddr == "" && gateway || spec.bindAddr == "*" {
		listen("tcp4", joinHostPort("0.0.0.0", port))
		listen("tcp6", joinHostPort("::", port))
		return
	}

	if spec.bindAddr == "" {
		listen("tcp4", joinHostPort("127.0.0.1", port))
		listen("tcp6", joinHostPort("::1", port))
		return
	}

	listen("tcp", joinHostPort(spec.bindAddr, port))
	return
}

func listenOnRemoteTCP(gateway bool, client SshClient, spec *forwardSpec) (listeners []net.Listener) {
	port := spec.bindPort

	listen := func(network, address string) {
		listener, err := client.Listen(network, address)
		if err != nil {
			if network == "tcp6" {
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
		listen("unix", spec.bindAddr)
		return
	}

	if spec.bindAddr == "" && gateway || spec.bindAddr == "*" {
		listen("tcp4", joinHostPort("0.0.0.0", port))
		listen("tcp6", joinHostPort("::", port))
		return
	}

	if spec.bindAddr == "" {
		listen("tcp4", joinHostPort("127.0.0.1", port))
		listen("tcp6", joinHostPort("::1", port))
		return
	}

	listen("tcp", joinHostPort(spec.bindAddr, port))
	return
}

type sshResolver struct{}

func (d sshResolver) Resolve(ctx context.Context, name string) (context.Context, net.IP, error) {
	return ctx, []byte{}, nil
}

func dynamicForward(client SshClient, spec *forwardSpec, gateway bool, timeout time.Duration, unlinkUnix bool, bindMask int) []net.Listener {
	var dialError = errors.New("DIAL_ERROR_" + uuid.NewString())
	server, err := socks5.New(&socks5.Config{
		Resolver: &sshResolver{},
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, err := client.DialTimeout(network, addr, timeout)
			if err != nil {
				if reason := forwardDeniedReason(err, network); reason != "" {
					warning("%s was denied. %s", spec, reason)
				} else {
					warning("%s dial [%s] [%s] failed: %v", spec, network, addr, err)
				}
				err = dialError
			}
			return conn, err
		},
		Logger: log.New(io.Discard, "", log.LstdFlags),
	})
	if err != nil {
		warning("%s failed: %v", spec, err)
		return nil
	}

	listeners := listenOnLocalTCP(spec, gateway, unlinkUnix, bindMask)
	for _, listener := range listeners {
		go func(listener net.Listener) {
			defer func() { _ = listener.Close() }()
			for {
				conn, err := listener.Accept()
				if err != nil {
					if tsshd.IsClosedError(err) {
						debug("%s closed: %v", spec, err)
						break
					}
					warning("%s accept failed: %v", spec, err)
					break
				}
				go func() {
					if err := server.ServeConn(conn); err != nil {
						if !enableDebugLogging {
							return
						}
						if tsshd.IsClosedError(err) {
							return
						}
						errMsg := err.Error()
						if strings.HasPrefix(errMsg, "Failed to handle request: ") {
							if strings.Contains(errMsg, dialError.Error()) {
								return
							}
							if strings.HasSuffix(errMsg, " write: broken pipe") {
								return
							}
							if strings.Contains(errMsg, " Application error 0x0 ") {
								return
							}
						}
						debug("%s serve failed: %v", spec, err)
					}
				}()
			}
		}(listener)
	}
	return listeners
}

func localForwardTCP(client SshClient, spec *forwardSpec, gateway bool, timeout time.Duration, unlinkUnix bool, bindMask int) []net.Listener {
	var remoteNet, remoteAddr string
	if spec.destPort == -1 {
		remoteNet = "unix"
		remoteAddr = spec.destAddr
	} else {
		remoteNet = "tcp"
		remoteAddr = joinHostPort(spec.destAddr, spec.destPort)
	}

	listeners := listenOnLocalTCP(spec, gateway, unlinkUnix, bindMask)
	for _, listener := range listeners {
		go func(listener net.Listener) {
			defer func() { _ = listener.Close() }()
			for {
				local, err := listener.Accept()
				if err != nil {
					if tsshd.IsClosedError(err) {
						debug("%s closed: %v", spec, err)
						break
					}
					warning("%s accept failed: %v", spec, err)
					break
				}
				remote, err := client.DialTimeout(remoteNet, remoteAddr, timeout)
				if err != nil {
					if reason := forwardDeniedReason(err, remoteNet); reason != "" {
						warning("%s was denied. %s", spec, reason)
					} else {
						warning("%s dial [%s] [%s] failed: %v", spec, remoteNet, remoteAddr, err)
					}
					_ = local.Close()
					continue
				}
				go tcpForward(client, local, remote)
			}
		}(listener)
	}
	return listeners
}

func remoteForwardTCP(client SshClient, spec *forwardSpec, gateway bool, timeout time.Duration) []net.Listener {
	var localNet, localAddr string
	if spec.destPort == -1 {
		localNet = "unix"
		localAddr = spec.destAddr
	} else {
		localNet = "tcp"
		localAddr = joinHostPort(spec.destAddr, spec.destPort)
	}

	listeners := listenOnRemoteTCP(gateway, client, spec)
	for _, listener := range listeners {
		go func(listener net.Listener) {
			defer func() { _ = listener.Close() }()
			for {
				remote, err := listener.Accept()
				if err != nil {
					if tsshd.IsClosedError(err) {
						debug("%s closed: %v", spec, err)
						break
					}
					warning("%s accept failed: %v", spec, err)
					break
				}
				local, err := net.DialTimeout(localNet, localAddr, timeout)
				if err != nil {
					warning("%s dial [%s] [%s] failed: %v", spec, localNet, localAddr, err)
					_ = remote.Close()
					continue
				}
				go tcpForward(client, local, remote)
			}
		}(listener)
	}
	return listeners
}

func tcpForward(client SshClient, local, remote net.Conn) {
	var wg sync.WaitGroup

	wg.Go(func() {
		_, _ = io.Copy(local, remote) // local <- remote

		if cw, ok := local.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}

		if cr, ok := remote.(interface{ CloseRead() error }); ok {
			_ = cr.CloseRead()
		}
	})

	wg.Go(func() {
		_, _ = io.Copy(remote, local) // remote <- local

		if cw, ok := remote.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}

		if cr, ok := local.(interface{ CloseRead() error }); ok {
			_ = cr.CloseRead()
		}
	})

	wg.Wait()

	if udpClient, ok := client.(*sshUdpClient); ok {
		// Usually, the data transfer is complete, and a CloseWrite/EOF may have been sent.
		// If we call Close immediately, the underlying QUIC/KCP layer might discard
		// in-flight data that hasn't been received by the server yet.
		// We delay the final closure to provide a grace period for the transport layer
		// to complete data delivery, especially during connection roaming or high latency.
		for range 60 {
			if udpClient.IsConnectionLost() {
				// Wait for potential reconnection to ensure the last packets can be delivered.
				_ = udpClient.WaitUntilReconnected()
			}
			if udpClient.IsClosed() {
				// If the client is already closed, stop waiting and proceed to clean up.
				break
			}
			time.Sleep(time.Second)
		}
	}

	_ = local.Close()
	_ = remote.Close()
}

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
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/trzsz/tsshd/tsshd"
	"golang.org/x/crypto/ssh"
)

const kForwardPrefixUDP = "UDP://"

var portOnlyRegexp = regexp.MustCompile(`^\d+$`)
var ipv6AndPortRegexp = regexp.MustCompile(`^\[([:\da-fA-F]+)\]:(\d+)$`)
var doubleIPv6Regexp = regexp.MustCompile(`^\[([:\da-fA-F]+)\]:(\d+):\[([:\da-fA-F]+)\]:(\d+)$`)
var firstIPv6Regexp = regexp.MustCompile(`^\[([:\da-fA-F]+)\]:(\d+):([^:]+):(\d+)$`)
var secondIPv6Regexp = regexp.MustCompile(`^([^:]+)?:(\d+):\[([:\da-fA-F]+)\]:(\d+)$`)
var middleIPv6Regexp = regexp.MustCompile(`^(\d+):\[([:\da-fA-F]+)\]:(\d+)$`)
var unixSocketRegexp = regexp.MustCompile(`^\/.+$`)

type forwardType uint8

const (
	kForwardLocal forwardType = iota
	kForwardRemote
	kForwardDynamic
)

func (t forwardType) String() string {
	switch t {
	case kForwardLocal:
		return "local"
	case kForwardRemote:
		return "remote"
	case kForwardDynamic:
		return "dynamic"
	default:
		return fmt.Sprintf("unknown(%d)", t)
	}
}

type forwardSpec struct {
	typ      forwardType
	udp      bool
	bindAddr string
	bindPort int
	destAddr string
	destPort int
}

func (f *forwardSpec) String() string {
	if f == nil {
		return "<nil>"
	}

	protocol := "TCP"
	if f.udp {
		protocol = "UDP"
	}

	var bind string
	if f.bindPort == -1 {
		bind = f.bindAddr
		if bind == "" {
			bind = "<invalid unix socket>"
		}
	} else {
		host := f.bindAddr
		if host == "" {
			host = "<default>"
		}
		bind = joinHostPort(host, f.bindPort)
	}

	if f.typ == kForwardDynamic {
		return fmt.Sprintf("%s %s SOCKS listener at [%s]", f.typ, protocol, bind)
	}

	var dest string
	if f.destPort == -1 {
		dest = f.destAddr
	} else {
		dest = joinHostPort(f.destAddr, f.destPort)
	}
	return fmt.Sprintf("%s %s forwarding [%s -> %s]", f.typ, protocol, bind, dest)
}

func normalizeBindAddr(bindAddr *string) string {
	if bindAddr == nil {
		return ""
	}

	addr := *bindAddr
	if addr == "" {
		return "*"
	}

	return addr
}

func parseBindAddrPort(str string) (string, int, error) {
	str = strings.TrimSpace(str)

	newBindSpec := func(bindAddr *string, bindPort string) (string, int, error) {
		port, err := strconv.ParseUint(bindPort, 10, 16)
		if err != nil {
			return "", 0, fmt.Errorf("invalid bind specification [%s]: %v", str, err)
		}
		return normalizeBindAddr(bindAddr), int(port), nil
	}

	if portOnlyRegexp.MatchString(str) {
		return newBindSpec(nil, str)
	}

	tokens := strings.Split(str, "/")
	if len(tokens) == 2 && portOnlyRegexp.MatchString(tokens[1]) {
		return newBindSpec(&tokens[0], tokens[1])
	}

	match := ipv6AndPortRegexp.FindStringSubmatch(str)
	if len(match) == 3 {
		return newBindSpec(&match[1], match[2])
	}

	if unixSocketRegexp.MatchString(str) {
		return str, -1, nil
	}

	tokens = strings.Split(str, ":")
	if len(tokens) == 2 && portOnlyRegexp.MatchString(tokens[1]) {
		return newBindSpec(&tokens[0], tokens[1])
	}

	return "", 0, fmt.Errorf("invalid bind specification: %s", str)
}

func parseDynFwdSpec(str string) (*forwardSpec, error) {
	bindAddr, bindPort, err := parseBindAddrPort(str)
	if err != nil {
		return nil, err
	}
	return &forwardSpec{
		typ:      kForwardDynamic,
		bindAddr: bindAddr,
		bindPort: bindPort,
	}, nil
}

func parseForwardCfg(param *sshParam, typ forwardType, udp bool, str string) (*forwardSpec, error) {
	expandedStr, err := expandTokensAndEnv(str, param, "%CdhijkLlnpru")
	if err != nil {
		return nil, fmt.Errorf("expand forwarding config [%s] failed: %v", str, err)
	}

	tokens := strings.Fields(expandedStr)
	if len(tokens) != 2 {
		return nil, fmt.Errorf("invalid forwarding config: %s", str)
	}

	bindAddr, bindPort, err := parseBindAddrPort(tokens[0])
	if err != nil {
		return nil, fmt.Errorf("invalid forwarding config: %s", str)
	}

	newForwardSpec := func(destAddr string, destPort int) *forwardSpec {
		return &forwardSpec{
			typ:      typ,
			udp:      udp,
			bindAddr: bindAddr,
			bindPort: bindPort,
			destAddr: destAddr,
			destPort: destPort,
		}
	}

	newForwardSpecWithPort := func(destAddr string, destPort string) (*forwardSpec, error) {
		port, err := strconv.ParseUint(destPort, 10, 16)
		if err != nil {
			return nil, fmt.Errorf("invalid forwarding config [%s]: %v", str, err)
		}
		if destAddr == "" {
			return nil, fmt.Errorf("invalid forwarding config [%s]: destination address is empty", str)
		}
		return newForwardSpec(destAddr, int(port)), nil
	}

	dest := tokens[1]
	tokens = strings.Split(dest, "/")
	if len(tokens) == 2 && portOnlyRegexp.MatchString(tokens[1]) {
		return newForwardSpecWithPort(tokens[0], tokens[1])
	}

	match := ipv6AndPortRegexp.FindStringSubmatch(dest)
	if len(match) == 3 {
		return newForwardSpecWithPort(match[1], match[2])
	}

	if unixSocketRegexp.MatchString(dest) {
		return newForwardSpec(dest, -1), nil
	}

	tokens = strings.Split(dest, ":")
	if len(tokens) == 2 && portOnlyRegexp.MatchString(tokens[1]) {
		return newForwardSpecWithPort(tokens[0], tokens[1])
	}

	return nil, fmt.Errorf("invalid forwarding config: %s", str)
}

func isUdpPrefix(str string) bool {
	if len(str) < 4 {
		return false
	}
	if str[0] != 'u' && str[0] != 'U' {
		return false
	}
	if str[1] != 'd' && str[1] != 'D' {
		return false
	}
	if str[2] != 'p' && str[2] != 'P' {
		return false
	}
	return str[3] == '/' || str[3] == ':' || str[3] == '-' || str[3] == '_'
}

func parseForwardArg(typ forwardType, str string) (*forwardSpec, error) {
	str = strings.TrimSpace(str)

	udp := isUdpPrefix(str)
	val := str
	if udp {
		val = str[4:]
	}

	parseOptionalPort := func(portStr *string) (int, error) {
		if portStr == nil {
			return -1, nil
		}

		port, err := strconv.ParseUint(*portStr, 10, 16)
		if err != nil {
			return 0, fmt.Errorf("invalid forwarding specification [%s]: %v", str, err)
		}
		return int(port), nil
	}

	newForwardSpec := func(bindAddr *string, bindPortStr *string, destAddr string, destPortStr *string) (*forwardSpec, error) {
		bindPort, err := parseOptionalPort(bindPortStr)
		if err != nil {
			return nil, err
		}

		destPort, err := parseOptionalPort(destPortStr)
		if err != nil {
			return nil, err
		}

		if destAddr == "" {
			return nil, fmt.Errorf("invalid forwarding specification [%s]: destination address is empty", str)
		}

		return &forwardSpec{
			typ:      typ,
			udp:      udp,
			bindAddr: normalizeBindAddr(bindAddr),
			bindPort: bindPort,
			destAddr: destAddr,
			destPort: destPort,
		}, nil
	}

	tokens := strings.Split(val, "/")
	if len(tokens) == 3 && portOnlyRegexp.MatchString(tokens[0]) && portOnlyRegexp.MatchString(tokens[2]) {
		return newForwardSpec(nil, &tokens[0], tokens[1], &tokens[2])
	}
	if len(tokens) == 4 && portOnlyRegexp.MatchString(tokens[1]) && portOnlyRegexp.MatchString(tokens[3]) {
		return newForwardSpec(&tokens[0], &tokens[1], tokens[2], &tokens[3])
	}

	match := doubleIPv6Regexp.FindStringSubmatch(val)
	if len(match) == 5 {
		return newForwardSpec(&match[1], &match[2], match[3], &match[4])
	}
	match = firstIPv6Regexp.FindStringSubmatch(val)
	if len(match) == 5 {
		return newForwardSpec(&match[1], &match[2], match[3], &match[4])
	}
	match = secondIPv6Regexp.FindStringSubmatch(val)
	if len(match) == 5 {
		return newForwardSpec(&match[1], &match[2], match[3], &match[4])
	}
	match = middleIPv6Regexp.FindStringSubmatch(val)
	if len(match) == 4 {
		return newForwardSpec(nil, &match[1], match[2], &match[3])
	}

	tokens = strings.Split(val, ":")
	if len(tokens) == 3 && portOnlyRegexp.MatchString(tokens[0]) && portOnlyRegexp.MatchString(tokens[2]) {
		return newForwardSpec(nil, &tokens[0], tokens[1], &tokens[2])
	}
	if len(tokens) == 4 && portOnlyRegexp.MatchString(tokens[1]) && portOnlyRegexp.MatchString(tokens[3]) {
		return newForwardSpec(&tokens[0], &tokens[1], tokens[2], &tokens[3])
	}

	if len(tokens) == 2 && portOnlyRegexp.MatchString(tokens[0]) && unixSocketRegexp.MatchString(tokens[1]) {
		return newForwardSpec(nil, &tokens[0], tokens[1], nil)
	}
	if len(tokens) == 3 && portOnlyRegexp.MatchString(tokens[1]) && unixSocketRegexp.MatchString(tokens[2]) {
		return newForwardSpec(&tokens[0], &tokens[1], tokens[2], nil)
	}
	if len(tokens) == 3 && portOnlyRegexp.MatchString(tokens[2]) && unixSocketRegexp.MatchString(tokens[0]) {
		return newForwardSpec(&tokens[0], nil, tokens[1], &tokens[2])
	}
	if len(tokens) == 2 && unixSocketRegexp.MatchString(tokens[0]) && unixSocketRegexp.MatchString(tokens[1]) {
		return newForwardSpec(&tokens[0], nil, tokens[1], nil)
	}

	return nil, fmt.Errorf("invalid forwarding specification: %s", str)
}

var (
	errForwardManagerClosed = errors.New("forward manager closed")
	errForwardOpenCancelled = errors.New("forwarding open cancelled")
	errForwardNotFound      = errors.New("no such forwarding")
)

type forwardEntry struct {
	spec      forwardSpec
	listeners []io.Closer

	opening bool
	closing bool

	ready  chan struct{} // closed when opening finishes
	closed chan struct{} // closed when the entry is removed

	err error
}

func (e *forwardEntry) getListenPort() int {
	for _, listener := range e.listeners {
		if port := getPortFromAddr(listener); port != 0 {
			return port
		}
	}
	return 0
}

func getPortFromAddr(listener any) int {
	var laddr net.Addr
	if l, ok := listener.(interface{ Addr() net.Addr }); ok {
		laddr = l.Addr()
	} else if l, ok := listener.(interface{ LocalAddr() net.Addr }); ok {
		laddr = l.LocalAddr()
	}

	switch addr := laddr.(type) {
	case *net.UDPAddr:
		if addr != nil {
			return addr.Port
		}
	case *net.TCPAddr:
		if addr != nil {
			return addr.Port
		}
	}

	return 0
}

type forwardManager struct {
	param  *sshParam
	client SshClient

	mu       sync.Mutex
	forwards map[forwardSpec]*forwardEntry
	closed   bool
}

func newForwardManager(param *sshParam, client SshClient) *forwardManager {
	return &forwardManager{
		param:    param,
		client:   client,
		forwards: make(map[forwardSpec]*forwardEntry),
	}
}

// Open creates or reuses a forwarding.
func (m *forwardManager) Open(spec forwardSpec) (*forwardEntry, error) {
	for {
		m.mu.Lock()

		if m.closed {
			m.mu.Unlock()
			return nil, errForwardManagerClosed
		}

		if entry := m.forwards[spec]; entry != nil {
			if entry.closing {
				done := entry.closed
				m.mu.Unlock()
				<-done
				continue
			}

			if !entry.opening {
				// An identical forwarding is already active.
				m.mu.Unlock()
				return entry, nil
			}

			// Wait for the first opener to finish.
			ready := entry.ready
			m.mu.Unlock()
			<-ready

			if entry.err != nil {
				return nil, entry.err
			}

			m.mu.Lock()
			active := m.forwards[spec] == entry && !entry.opening && !entry.closing
			m.mu.Unlock()

			if active {
				return entry, nil
			}

			// The forwarding was closed while we were waiting.
			<-entry.closed
			continue
		}

		entry := &forwardEntry{
			spec:    spec,
			opening: true,
			ready:   make(chan struct{}),
			closed:  make(chan struct{}),
		}
		m.forwards[spec] = entry
		m.mu.Unlock()

		// Do not hold m.mu while creating listeners.
		listeners, err := m.openListeners(&entry.spec)
		if err == nil && len(listeners) == 0 {
			err = fmt.Errorf("forwarding failed: no listener was created")
		}

		m.mu.Lock()

		cancelled := m.closed || entry.closing || m.forwards[spec] != entry

		if err == nil && !cancelled {
			entry.listeners = listeners
			entry.opening = false
			close(entry.ready)
			m.mu.Unlock()

			debug("%s opened", &entry.spec)
			return entry, nil
		}

		if err == nil {
			if m.closed {
				err = errForwardManagerClosed
			} else {
				err = errForwardOpenCancelled
			}
		}

		entry.err = err
		entry.closing = true
		m.mu.Unlock()

		// Close any listeners created before cancellation.
		closeForwardListeners(&entry.spec, listeners)

		m.mu.Lock()
		entry.opening = false
		if m.forwards[spec] == entry {
			delete(m.forwards, spec)
		}
		close(entry.ready)
		close(entry.closed)
		m.mu.Unlock()

		return nil, err
	}
}

// Close closes a forwarding.
func (m *forwardManager) Close(spec forwardSpec) error {
	m.mu.Lock()
	entry := m.forwards[spec]
	if entry == nil {
		m.mu.Unlock()
		return errForwardNotFound
	}

	if entry.closing {
		done := entry.closed
		m.mu.Unlock()
		<-done
		return nil
	}

	entry.closing = true

	if entry.opening {
		// The opener will notice cancellation and close its listeners.
		done := entry.closed
		m.mu.Unlock()
		<-done
		return nil
	}

	listeners := entry.listeners
	m.mu.Unlock()

	closeForwardListeners(&entry.spec, listeners)
	m.finishClose(entry)
	return nil
}

// List returns a snapshot of active forwardings.
func (m *forwardManager) List() []forwardSpec {
	m.mu.Lock()
	defer m.mu.Unlock()

	var specs []forwardSpec
	for spec, entry := range m.forwards {
		if !entry.opening && !entry.closing {
			specs = append(specs, spec)
		}
	}
	return specs
}

// CloseAll closes all active forwardings and prevents new ones from being opened.
// Opening forwardings are closed by their opener when listener creation returns.
func (m *forwardManager) CloseAll() {
	m.mu.Lock()
	m.closed = true

	var toClose []*forwardEntry
	for _, entry := range m.forwards {
		if entry.closing {
			continue
		}

		entry.closing = true
		if !entry.opening {
			toClose = append(toClose, entry)
		}
	}
	m.mu.Unlock()

	// Close active listeners outside the lock.
	for _, entry := range toClose {
		closeForwardListeners(&entry.spec, entry.listeners)
		m.finishClose(entry)
	}
}

func (m *forwardManager) finishClose(entry *forwardEntry) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.forwards[entry.spec] == entry {
		delete(m.forwards, entry.spec)
	}
	close(entry.closed)

	debug("%s closed", &entry.spec)
}

func closeForwardListeners(spec *forwardSpec, listeners []io.Closer) {
	for _, listener := range listeners {
		if err := listener.Close(); err != nil {
			debug("close forwarding [%s] listener failed: %v", spec, err)
		}
	}
}

// openListeners creates the listeners for a forwarding.
func (m *forwardManager) openListeners(spec *forwardSpec) ([]io.Closer, error) {
	if spec.udp && !m.param.udpTransport {
		return nil, errors.New("UDP forwarding requires a tssh connection running in UDP mode")
	}

	if spec.typ == kForwardDynamic && spec.udp {
		return nil, errors.New("UDP dynamic forwarding is not supported")
	}

	args := m.param.args
	gateway := isGatewayPorts(args)
	timeout := getConnectTimeout(args)
	unlinkUnix := strings.EqualFold(getOptionConfig(args, "StreamLocalBindUnlink"), "yes")
	bindMask := streamLocalBindMask(args)

	switch spec.typ {
	case kForwardLocal:
		if !spec.udp {
			return toClosers(localForwardTCP(m.client, spec, gateway, timeout, unlinkUnix, bindMask)), nil
		}
		return toClosers(localForwardUDP(m.client, args, spec, gateway, timeout, unlinkUnix, bindMask)), nil

	case kForwardRemote:
		if !spec.udp {
			return toClosers(remoteForwardTCP(m.client, spec, gateway, timeout)), nil
		}
		return toClosers(remoteForwardUDP(m.client, args, spec, gateway, timeout)), nil

	case kForwardDynamic:
		listeners := dynamicForward(m.client, spec, gateway, timeout, unlinkUnix, bindMask)
		return toClosers(listeners), nil

	default:
		return nil, fmt.Errorf("unknown forwarding type %d", spec.typ)
	}
}

func toClosers[T io.Closer](items []T) []io.Closer {
	closers := make([]io.Closer, len(items))
	for i, item := range items {
		closers[i] = item
	}
	return closers
}

func isGatewayPorts(args *sshArgs) bool {
	return args.Gateway || strings.EqualFold(getOptionConfig(args, "GatewayPorts"), "yes")
}

func forwardDeniedReason(err error, network string) string {
	if e, ok := err.(*tsshd.Error); ok && e.Code == tsshd.ErrProhibited {
		return e.Msg
	}

	buildDeniedMsg := func() string {
		option := "AllowTcpForwarding"
		if network == "unix" || network == "unixgram" {
			option += ", AllowStreamLocalForwarding"
		}
		return fmt.Sprintf("[%s, DisableForwarding] in [/etc/ssh/sshd_config] on the server.", option)
	}

	if e, ok := err.(*ssh.OpenChannelError); ok && e.Reason == ssh.Prohibited {
		return "Check " + buildDeniedMsg()
	}

	const kDeniedError = "request denied by peer"
	if err != nil && strings.Contains(err.Error(), kDeniedError) {
		if network == "unix" || network == "unixgram" {
			return "Check if the socket path already exists, then check " + buildDeniedMsg()
		}
		return "Check if the bind address and port are already in use, then check " + buildDeniedMsg()
	}

	return ""
}

// collectForwardSpecs collects command-line forwarding options and,
// unless cmdLineOnly, the corresponding SSH config options.
// Invalid config entries are warned about and skipped.
func collectForwardSpecs(param *sshParam, cmdLineOnly bool) []*forwardSpec {
	args := param.args

	var specs []*forwardSpec
	specs = append(specs, args.DynamicForward.specs...)
	specs = append(specs, args.LocalForward.specs...)
	specs = append(specs, args.RemoteForward.specs...)

	if cmdLineOnly {
		return specs
	}

	for _, s := range getAllExOptionConfig(args, "DynamicForward", false) {
		spec, err := parseDynFwdSpec(s)
		if err != nil {
			warning("parse dynamic forwarding failed: %v", err)
			continue
		}
		specs = append(specs, spec)
	}

	appendForwardSpecs := func(option string, typ forwardType, udp bool) {
		for _, s := range getAllExOptionConfig(args, option, udp) {
			spec, err := parseForwardCfg(param, typ, udp, s)
			if err != nil {
				warning("parse %s forwarding failed: %v", option, err)
				continue
			}
			specs = append(specs, spec)
		}
	}

	appendForwardSpecs("LocalForward", kForwardLocal, false)
	appendForwardSpecs("UdpLocalForward", kForwardLocal, true)
	appendForwardSpecs("RemoteForward", kForwardRemote, false)
	appendForwardSpecs("UdpRemoteForward", kForwardRemote, true)

	return specs
}

func sshPortForward(sshConn *sshConnection) {
	args := sshConn.param.args

	// ClearAllForwardings only skips the initial forwarding configuration.
	if strings.EqualFold(getOptionConfig(args, "ClearAllForwardings"), "yes") {
		debug("clear all forwardings")
		return
	}

	specs := collectForwardSpecs(sshConn.param, false)
	if len(specs) == 0 {
		return
	}

	if sshConn.param.controlClient {
		sshPortForwardViaMuxMaster(sshConn.param.ctrlSocket, specs)
		return
	}

	var warnedUDP bool
	for _, spec := range specs {
		if spec.udp && !sshConn.param.udpTransport {
			if !warnedUDP {
				warnedUDP = true
				warning("UDP forwarding is unavailable because this tssh connection is not running in UDP mode")
			}
			continue
		}

		if _, err := sshConn.fwdMgr.Open(*spec); err != nil {
			warning("%v failed: %v", spec, err)
		}
	}
}

func forwardChannel(channel ssh.Channel, conn net.Conn) {
	var wg sync.WaitGroup

	wg.Go(func() {
		_, _ = io.Copy(conn, channel)

		if cw, ok := conn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}

		if cr, ok := channel.(interface{ CloseRead() error }); ok {
			_ = cr.CloseRead()
		}
	})

	wg.Go(func() {
		_, _ = io.Copy(channel, conn)

		_ = channel.CloseWrite()

		if cr, ok := conn.(interface{ CloseRead() error }); ok {
			_ = cr.CloseRead()
		}
	})

	wg.Wait()
	_ = conn.Close()
	_ = channel.Close()
}

func stdioForward(args *sshArgs, client SshClient, addr string) error {
	conn, err := client.DialTimeout("tcp", addr, getConnectTimeout(args))
	if err != nil {
		return fmt.Errorf("stdio forwarding [%s] failed: %v", addr, err)
	}

	var wg sync.WaitGroup

	wg.Go(func() {
		_, _ = io.Copy(conn, os.Stdin)

		if cw, ok := conn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	})

	wg.Go(func() {
		_, _ = io.Copy(os.Stdout, conn)

		if cr, ok := conn.(interface{ CloseRead() error }); ok {
			_ = cr.CloseRead()
		}
	})

	wg.Wait()
	_ = conn.Close()
	_ = os.Stdout.Close()
	return nil
}

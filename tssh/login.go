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
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/charmbracelet/x/ansi"
	"github.com/trzsz/shellescape"
	"github.com/trzsz/tsshd/tsshd"
	"golang.org/x/crypto/ssh"
)

var kDefaultConnectTimeout = 10 * time.Second

type proxyJump struct {
	client SshClient
	name   string
}

// sshParam contains the resolved SSH connection settings and remote request
// shared by connection setup, session setup, and mux passenger mode.
type sshParam struct {
	// args contains the parsed command-line and SSH configuration options.
	args *sshArgs

	// serverHost is the hostname used for the current SSH connection.
	serverHost string

	// serverPort is the port used for the current SSH connection.
	serverPort int

	// loginUser is the SSH account name used for authentication.
	loginUser string

	// serverAddr is the server address in host:port format.
	serverAddr string

	// proxyHosts contains the ProxyJump destinations in connection order.
	proxyHosts []string

	// proxyCommand contains the configured ProxyCommand.
	proxyCommand string

	// proxyClient is the established upstream proxy-jump connection.
	proxyClient *proxyJump

	// configUdpMode is the UDP mode selected by this hop's options
	// and configuration, before applying any required UDP mode.
	configUdpMode udpModeType

	// udpMode is the effective UDP transport mode used by this SSH hop.
	// It starts with configUdpMode and may be overridden by the UDP mode
	// required by the next hop when this hop's configured mode is kUdpModeNo.
	udpMode udpModeType

	// attachMode enables UDP session attachment or attachable-session startup.
	attachMode bool

	// asProxy indicates that this SSH hop provides the transport for the next hop.
	asProxy bool

	// nextHopUsesUDP indicates whether this proxy's next hop requires UDP.
	nextHopUsesUDP bool

	// asMuxMaster indicates that the SSH connection established by this
	// process should host the tssh control master on ctrlSocket.
	asMuxMaster bool

	// ctrlSocket is the resolved local socket path configured by ControlPath.
	ctrlSocket string

	// controlClient indicates whether this client connects through a local control master.
	controlClient bool

	// tsshMaster indicates whether the connected control master is a tssh instance.
	tsshMaster bool

	// udpTransport indicates whether the current SSH hop uses UDP,
	// either directly or through a tssh control master.
	udpTransport bool

	// muxHandled indicates that multiplexing has handled this login,
	// so normal session setup must be skipped.
	muxHandled bool

	// muxExitCode is the exit code to return when muxHandled is true.
	muxExitCode int

	// remoteCommand contains the remote command or subsystem request.
	remoteCommand string

	// requestTTY indicates whether the client should request a remote pty.
	requestTTY bool

	// forceTTY indicates whether to request a remote pty even when stdin is not a terminal.
	forceTTY bool
}

// needsUDP reports whether this hop needs to establish its own UDP client.
//
// It returns false when this hop's effective UDP mode is disabled. It also
// returns false when this hop reuses an existing tssh control master that
// already uses UDP and the next hop does not require UDP. In that case, the
// existing mux client is sufficient for this hop's SSH session, including
// when this hop is the final destination.
//
// In all other UDP-enabled cases, this hop must establish its own UDP client.
// In particular, a mux client does not expose the control master's underlying
// UDP client and cannot serve as the UDP proxy for a next hop that requires UDP.
func (param *sshParam) needsUDP() bool {
	return param.udpMode != kUdpModeNo &&
		(!param.controlClient || !param.udpTransport || param.nextHopUsesUDP)
}

func joinHostPort(host string, port int) string {
	if !strings.HasPrefix(host, "[") && strings.ContainsRune(host, ':') {
		return fmt.Sprintf("[%s]:%d", host, port)
	}
	return fmt.Sprintf("%s:%d", host, port)
}

func parseDestination(dest string) (user, host, port string) {
	// user
	idx := strings.LastIndexByte(dest, '@')
	if idx >= 0 {
		user = strings.TrimSpace(dest[:idx])
		dest = dest[idx+1:]
	}

	// port
	idx = strings.Index(dest, "]:")
	if idx > 0 && dest[0] == '[' { // ipv6 port
		port = strings.TrimSpace(dest[idx+2:])
		dest = dest[1:idx]
	} else {
		tokens := strings.Split(dest, ":")
		if len(tokens) == 2 { // ipv4 port
			port = strings.TrimSpace(tokens[1])
			dest = tokens[0]
		}
	}

	host = strings.TrimSpace(dest)
	return
}

func canonicalizeHost(args *sshArgs, host string) (string, error) {
	maxDots := 1
	if canonicalizeMaxDots := getOptionConfig(args, "CanonicalizeMaxDots"); canonicalizeMaxDots != "" {
		if val, err := strconv.ParseUint(canonicalizeMaxDots, 10, 16); err != nil {
			warning("CanonicalizeMaxDots [%s] invalid: %v", canonicalizeMaxDots, err)
		} else {
			maxDots = int(val)
		}
	}
	if dotCount := strings.Count(host, "."); dotCount > maxDots {
		return host, nil
	}

	domains := getOptionConfigSplits(args, "CanonicalDomains")
	if len(domains) == 0 {
		return host, nil
	}

	timeout := getConnectTimeout(args)
	for _, domain := range domains {
		candidate := fmt.Sprintf("%s.%s", host, domain)
		if _, err := lookupHostWithTimeout(candidate, timeout); err == nil {
			return candidate, nil
		}
	}

	if strings.EqualFold(getOptionConfig(args, "CanonicalizeFallbackLocal"), "no") {
		return "", fmt.Errorf("could not resolve canonical hostname for [%s]", host)
	}

	return host, nil
}

func getSshParam(args *sshArgs, proxy bool) (*sshParam, error) {
	param := &sshParam{args: args, asProxy: proxy}

	// login dest
	destUser, destHost, destPort := parseDestination(args.Destination)
	if destHost == "" {
		return nil, fmt.Errorf("invalid destination (empty host): %s", args.Destination)
	}

	if args.originalDest == "" {
		args.originalDest = args.Destination
	}
	args.Destination = destHost

	// canonicalize
	if v := getOptionConfig(args, "CanonicalizeHostname"); strings.EqualFold(v, "true") ||
		strings.EqualFold(v, "always") || (!proxy && strings.EqualFold(v, "yes")) {
		host, err := canonicalizeHost(args, destHost)
		if err != nil {
			return nil, err
		}
		if host != destHost {
			args.canonicalDest, destHost = host, host
		}
	}

	// login host
	param.serverHost = destHost
	if hostName := getOptionConfig(args, "HostName"); hostName != "" {
		expandedHostName, err := expandTokens(hostName, param, "%h")
		if err != nil {
			return nil, fmt.Errorf("expand HostName [%s] failed: %v", hostName, err)
		}
		param.serverHost = expandedHostName
	}

	// login user
	if args.LoginName != "" {
		param.loginUser = args.LoginName
	} else if destUser != "" {
		param.loginUser = destUser
	} else {
		userName := getOptionConfig(args, "User")
		if userName != "" {
			param.loginUser = userName
		} else {
			localUser, err := getLocalUser()
			if err != nil {
				return nil, err
			}
			param.loginUser = localUser
		}
	}

	// login port
	if args.Port > 0 {
		param.serverPort = args.Port
	} else {
		if destPort == "" {
			destPort = getOptionConfig(args, "Port")
		}
		if destPort == "" {
			param.serverPort = 22
		} else {
			port, err := strconv.ParseUint(destPort, 10, 16)
			if err != nil {
				return nil, fmt.Errorf("port [%s] invalid: %v", destPort, err)
			}
			param.serverPort = int(port)
		}
	}

	// dns srv
	if dnsSrvName := getExOptionConfig(args, "DnsSrvName"); dnsSrvName != "" {
		host, port, err := lookupDnsSrv(args, dnsSrvName)
		if err != nil {
			warning("lookup dns srv [%s] failed: %v", dnsSrvName, err)
		} else {
			debug("dns srv [%s] resolves to [%s:%d]", dnsSrvName, host, port)
			param.serverHost = host
			param.serverPort = port
		}
	}

	// login addr
	param.serverAddr = joinHostPort(param.serverHost, param.serverPort)

	// login proxy
	getProxyParam(param)

	// expand proxy
	for i := 0; i < len(param.proxyHosts); i++ {
		proxy := strings.TrimSpace(param.proxyHosts[i])
		expandedProxy, err := expandTokens(proxy, param, "%hnpr")
		if err != nil {
			return nil, fmt.Errorf("expand ProxyJump [%s] failed: %v", proxy, err)
		}
		param.proxyHosts[i] = expandedProxy
	}

	// udp mode
	param.udpMode = getUdpMode(args)
	if param.udpMode != kUdpModeNo {
		param.attachMode = args.Attach || strings.EqualFold(getExOptionConfig(args, "UdpSessionAttach"), "yes")
	}

	// parse cmd and tty
	if !param.asProxy {
		var err error
		param.remoteCommand, param.requestTTY, param.forceTTY, err = parseCmdAndTTY(param)
		if err != nil {
			return nil, err
		}
	}

	return param, nil
}

func getProxyParam(param *sshParam) {
	args := param.args
	proxyJump := args.ProxyJump // -J
	if proxyJump == "" {
		proxyJump = args.Option.get("ProxyJump")
	}
	if strings.EqualFold(proxyJump, "none") {
		return
	}
	if proxyJump != "" {
		param.proxyHosts = strings.Split(proxyJump, ",")
		return
	}

	proxyCommand := args.Option.get("ProxyCommand")
	if strings.EqualFold(proxyCommand, "none") {
		return
	}
	if proxyCommand != "" {
		param.proxyCommand = proxyCommand
		return
	}

	proxyJump = getConfig(args, "ProxyJump")
	if proxyJump != "" && !strings.EqualFold(proxyJump, "none") {
		param.proxyHosts = strings.Split(proxyJump, ",")
		return
	}

	proxyCommand = getConfig(args, "ProxyCommand")
	if proxyCommand != "" && !strings.EqualFold(proxyCommand, "none") {
		param.proxyCommand = proxyCommand
		return
	}
}

type cmdAddr struct {
	addr string
}

func (*cmdAddr) Network() string {
	return "cmd"
}

func (a *cmdAddr) String() string {
	return a.addr
}

type cmdPipe struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout io.ReadCloser
	addr   string
	closed atomic.Bool
}

func (p *cmdPipe) LocalAddr() net.Addr {
	return &cmdAddr{"127.0.0.1:22"}
}

func (p *cmdPipe) RemoteAddr() net.Addr {
	return &cmdAddr{p.addr}
}

func (p *cmdPipe) Read(b []byte) (int, error) {
	return p.stdout.Read(b)
}

func (p *cmdPipe) Write(b []byte) (int, error) {
	return p.stdin.Write(b)
}

func (p *cmdPipe) SetDeadline(t time.Time) error {
	return nil
}

func (p *cmdPipe) SetReadDeadline(t time.Time) error {
	return nil
}

func (p *cmdPipe) SetWriteDeadline(t time.Time) error {
	return nil
}

func (p *cmdPipe) Close() error {
	if !p.closed.CompareAndSwap(false, true) {
		return nil
	}

	_ = p.stdin.Close()
	_ = p.stdout.Close()

	if p.cmd.Process != nil {
		_ = p.cmd.Process.Kill()
	}

	return nil
}

func execProxyCommand(param *sshParam) (net.Conn, string, error) {
	expandedCommand, err := expandTokens(param.proxyCommand, param, "%hnpr")
	if err != nil {
		return nil, "", fmt.Errorf("expand proxy command [%s] failed: %v", param.proxyCommand, err)
	}
	command := resolveHomeDir(expandedCommand)
	debug("exec proxy command: %s", command)

	argv, err := splitCommandLine(command)
	if err != nil || len(argv) == 0 {
		return nil, command, fmt.Errorf("split proxy command failed: %v", err)
	}
	if enableDebugLogging {
		for i, arg := range argv {
			debug("proxy command argv[%d] = %s", i, arg)
		}
	}
	cmd := exec.Command(argv[0], argv[1:]...)

	cmdIn, err := cmd.StdinPipe()
	if err != nil {
		return nil, command, err
	}

	stdoutReader, stdoutWriter, err := os.Pipe()
	if err != nil {
		_ = cmdIn.Close()
		return nil, command, err
	}
	defer func() { _ = stdoutWriter.Close() }() // Close the parent's write end to allow EOF.
	cmd.Stdout = stdoutWriter

	var stderrReader, stderrWriter *os.File
	if enableDebugLogging {
		stderrReader, stderrWriter, err = os.Pipe()
		if err != nil {
			_ = cmdIn.Close()
			_ = stdoutReader.Close()
			return nil, command, err
		}
		defer func() { _ = stderrWriter.Close() }() // Close the parent's write end to allow EOF.
		cmd.Stderr = stderrWriter
	} else {
		cmd.Stderr = io.Discard
	}

	if err := cmd.Start(); err != nil {
		_ = cmdIn.Close()
		_ = stdoutReader.Close()
		if stderrReader != nil {
			_ = stderrReader.Close()
		}
		return nil, command, err
	}

	if stderrReader != nil {
		go func() {
			defer func() { _ = stderrReader.Close() }()
			scanner := bufio.NewScanner(stderrReader)
			for scanner.Scan() {
				line := strings.TrimSpace(ansi.Strip(scanner.Text()))
				if line != "" {
					debug("proxy command stderr: %s", line)
				}
			}
		}()
	}

	pipe := &cmdPipe{cmd: cmd, stdin: cmdIn, stdout: stdoutReader, addr: param.serverAddr}

	go func() {
		if err := cmd.Wait(); err != nil && !pipe.closed.Load() {
			debug("proxy command [%s] exited: %v", command, err)
		}
	}()

	return pipe, command, nil
}

func parseRemoteCommand(param *sshParam) (string, error) {
	args := param.args
	command := args.Option.get("RemoteCommand")
	if args.Command != "" && command != "" && !strings.EqualFold(command, "none") {
		return "", errors.New("cannot execute command-line and remote command")
	}

	if args.Command != "" {
		if len(args.Argument) == 0 {
			return args.Command, nil
		}
		return shellescape.QuoteCommand(append([]string{args.Command}, args.Argument...)), nil
	}

	if command == "" {
		command = getConfig(args, "RemoteCommand")
	}
	if command == "" || strings.EqualFold(command, "none") {
		return "", nil
	}

	expandedCmd, err := expandTokens(command, param, "%CdhijkLlnpru")
	if err != nil {
		return "", fmt.Errorf("expand RemoteCommand [%s] failed: %v", command, err)
	}
	return expandedCmd, nil
}

func parseCmdAndTTY(param *sshParam) (cmd string, tty, force bool, err error) {
	cmd, err = parseRemoteCommand(param)
	if err != nil {
		return
	}

	args := param.args
	if args.DisableTTY && args.RequestTTY {
		err = errors.New("cannot specify -t with -T")
		return
	}
	if args.DisableTTY {
		tty = false
		return
	}

	// TODO: Extend trzsz/go-arg to recognize custom types implementing IsBoolFlag(),
	// then replace RequestTTY with a type that tracks repeated -t flags.
	if args.RequestTTY {
		tty = true
		return
	}

	requestTTY := getOptionConfig(args, "RequestTTY")
	switch strings.ToLower(requestTTY) {
	case "", "auto":
		tty = isTerminal && (cmd == "")
	case "no", "false":
		tty = false
	case "force":
		tty, force = true, true
	case "yes", "true":
		tty = isTerminal
	default:
		err = fmt.Errorf("unknown RequestTTY option: %s", requestTTY)
	}
	return
}

var lastServerAliveTime atomic.Int64

type connWithTimeout struct {
	net.Conn
	timeout   time.Duration
	firstRead bool
}

func (c *connWithTimeout) Read(b []byte) (n int, err error) {
	if !c.firstRead {
		n, err = c.Conn.Read(b)
		if err == nil {
			lastServerAliveTime.Store(time.Now().UnixMilli())
		}
		return
	}
	if c.timeout > 0 {
		n, err = doWithTimeout(func() (int, error) {
			return c.Conn.Read(b)
		}, c.timeout)
	} else {
		n, err = c.Conn.Read(b)
	}
	c.firstRead = false
	return
}

func setupLogLevel(args *sshArgs) func() {
	previousDebug, previousWarning := enableDebugLogging, enableWarningLogging
	reset := func() {
		if enableDebugLogging != previousDebug {
			enableDebugLogging = previousDebug
		}
		if enableWarningLogging != previousWarning {
			enableWarningLogging = previousWarning
		}
	}
	if args.Debug {
		enableDebugLogging, enableWarningLogging = true, true
		return reset
	}
	switch strings.ToLower(getOptionConfig(args, "LogLevel")) {
	case "quiet", "fatal":
		enableDebugLogging, enableWarningLogging = false, false
	case "error", "info":
		enableDebugLogging, enableWarningLogging = false, true
	case "verbose", "debug", "debug1", "debug2", "debug3":
		enableDebugLogging, enableWarningLogging = true, true
		if !previousDebug {
			debug("tssh version: %s", getTsshVersion())
		}
	}
	return reset
}

func getNetworkAddressFamily(args *sshArgs) (string, bool, bool) {
	if args.IPv4Only {
		if args.IPv6Only {
			return "tcp", false, false
		}
		return "tcp4", true, false
	}
	if args.IPv6Only {
		return "tcp6", false, true
	}
	switch strings.ToLower(getOptionConfig(args, "AddressFamily")) {
	case "inet":
		return "tcp4", true, false
	case "inet6":
		return "tcp6", false, true
	default:
		return "tcp", false, false
	}
}

// getConnectTimeout returns the connection timeout specified by the ConnectTimeout option.
// A value of 0 means no timeout, so it returns a very long positive duration to avoid
// requiring callers to handle non-positive timeouts specially.
func getConnectTimeout(args *sshArgs) time.Duration {
	connectTimeout := getOptionConfig(args, "ConnectTimeout")
	if connectTimeout == "" {
		return kDefaultConnectTimeout
	}
	value, err := strconv.ParseUint(connectTimeout, 10, 32)
	if err != nil {
		if !strings.EqualFold(connectTimeout, "none") {
			warning("ConnectTimeout [%s] invalid: %v", connectTimeout, err)
		}
		return kDefaultConnectTimeout
	}
	if value <= 0 { // set a long time to avoid issue with 0
		return 1000 * time.Hour
	}
	return time.Duration(value) * time.Second
}

func getClientConfig(param *sshParam) (*ssh.ClientConfig, error) {
	authMethods := getAuthMethods(param)
	hostKeyCallback, hostKeyAlgorithms, err := getHostKeyCallback(param)
	if err != nil {
		return nil, err
	}
	return &ssh.ClientConfig{
		User:              param.loginUser,
		Auth:              authMethods,
		Timeout:           getConnectTimeout(param.args),
		HostKeyCallback:   hostKeyCallback,
		HostKeyAlgorithms: hostKeyAlgorithms,
		BannerCallback: func(banner string) error {
			_, err := os.Stderr.WriteString(strings.ReplaceAll(banner, "\n", "\r\n"))
			return err
		},
	}, nil
}

func connectViaProxyJump(param *sshParam, config *ssh.ClientConfig) (SshClient, error) {
	proxy := param.proxyClient
	debug("login to [%s] via proxy jump [%s] addr: %s", param.args.Destination, proxy.name, param.serverAddr)
	network, _, _ := getNetworkAddressFamily(param.args)
	conn, err := proxy.client.DialTimeout(network, param.serverAddr, config.Timeout)
	if err != nil {
		return nil, fmt.Errorf("proxy jump [%s] dial [%s] [%s] failed: %v", proxy.name, network, param.serverAddr, err)
	}
	ncc, chans, reqs, err := ssh.NewClientConn(&connWithTimeout{conn, config.Timeout, true}, param.serverAddr, config)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("proxy jump [%s] new conn [%s] failed: %v", proxy.name, param.serverAddr, err)
	}
	debug("login to [%s] via proxy jump [%s] success", param.args.Destination, proxy.name)
	addOnExitFunc(func() {
		if err := proxy.client.Close(); err != nil {
			debug("proxy jump [%s] close failed: %v", proxy.name, err)
			return
		}
		debug("proxy jump [%s] close completed", proxy.name)
	})
	return sshNewClient(ncc, chans, reqs), nil
}

func connectViaProxyCommand(param *sshParam, config *ssh.ClientConfig) (SshClient, error) {
	conn, cmd, err := execProxyCommand(param)
	debug("login to [%s] via proxy command [%s] addr: %s", param.args.Destination, cmd, param.serverAddr)
	if err != nil {
		return nil, fmt.Errorf("proxy command [%s] exec failed: %v", cmd, err)
	}
	ncc, chans, reqs, err := ssh.NewClientConn(&connWithTimeout{conn, config.Timeout, true}, param.serverAddr, config)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("proxy command [%s] new conn [%s] failed: %v", cmd, param.serverAddr, err)
	}
	debug("login to [%s] via proxy command [%s] success", param.args.Destination, cmd)
	return sshNewClient(ncc, chans, reqs), nil
}

func connectDirectly(param *sshParam, config *ssh.ClientConfig) (SshClient, error) {
	debug("login to [%s] addr: %s", param.args.Destination, param.serverAddr)
	var dialer net.Dialer
	if config.Timeout > 0 {
		dialer.Timeout = config.Timeout
	}
	network, _, _ := getNetworkAddressFamily(param.args)
	conn, err := dialer.Dial(network, param.serverAddr)
	if err != nil {
		return nil, fmt.Errorf("login to [%s] dial [%s] [%s] failed: %v", param.args.Destination, network, param.serverAddr, err)
	}
	ncc, chans, reqs, err := ssh.NewClientConn(&connWithTimeout{conn, config.Timeout, true}, param.serverAddr, config)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("login to [%s] new conn [%s] failed: %v", param.args.Destination, param.serverAddr, err)
	}
	debug("login to [%s] success", param.args.Destination)
	return sshNewClient(ncc, chans, reqs), nil
}

// loginProxyHosts establishes the proxy jump chain for the current SSH hop.
// It returns the proxy client for the last proxy hop.
func loginProxyHosts(param *sshParam, requiredUDP udpModeType) (lastProxy *proxyJump, retErr error) {
	args := param.args
	effectiveUDP := requiredUDP
	proxyArgs := make([]*sshArgs, len(param.proxyHosts))
	udpModes := make([]udpModeType, len(param.proxyHosts))

	var created []*proxyJump
	defer func() {
		if retErr == nil {
			return
		}
		for i := len(created) - 1; i >= 0; i-- {
			if err := created[i].client.Close(); err != nil {
				debug("close proxy jump [%s] after login failure: %v", created[i].name, err)
			}
		}
	}()

	for i := len(proxyArgs) - 1; i >= 0; i-- { // init proxy udp mode
		proxyArgs[i] = &sshArgs{
			Destination:  param.proxyHosts[i],
			ConfigFile:   args.ConfigFile,
			ExConfigFile: args.ExConfigFile,
			DNS:          args.DNS,
			Debug:        args.Debug,
			DebugFile:    args.DebugFile,
		}

		udpMode := getUdpMode(proxyArgs[i])
		if effectiveUDP != kUdpModeNo && udpMode == kUdpModeNo {
			udpMode = effectiveUDP
		}
		if effectiveUDP == kUdpModeNo && udpMode != kUdpModeNo {
			initGlobalUdpAliveTimeout(proxyArgs[i])
			effectiveUDP = udpMode
		}
		udpModes[i] = udpMode
	}

	for i, proxyName := range param.proxyHosts { // proxy login
		proxyParam, err := getSshParam(proxyArgs[i], true)
		if err != nil {
			return nil, err
		}

		nextMode := requiredUDP
		if i+1 < len(udpModes) {
			nextMode = udpModes[i+1]
		}
		proxyParam.nextHopUsesUDP = nextMode != kUdpModeNo

		proxyClient, _, err := sshLogin(proxyParam, lastProxy, udpModes[i])
		if err != nil {
			return nil, err
		}
		if proxyParam.muxHandled {
			return nil, fmt.Errorf("proxy jump [%s] did not establish a connection (exit code %d)", proxyName, proxyParam.muxExitCode)
		}
		if proxyClient == nil {
			return nil, fmt.Errorf("proxy jump [%s] returned a nil client", proxyName)
		}
		lastProxy = &proxyJump{client: proxyClient, name: proxyName}
		created = append(created, lastProxy)
	}

	return lastProxy, nil
}

func tcpLogin(param *sshParam, proxy *proxyJump, requiredUDP udpModeType) (SshClient, error) {
	// ssh multiplexing
	client, err := handleControlMultiplexing(param)
	if param.muxHandled {
		return nil, err
	}
	if err != nil {
		return nil, err
	}
	if client != nil {
		// The mux client provides an SSH session for starting tsshd, but does not
		// expose the control master's underlying UDP client as a ProxyClient.
		// Establish the upstream ProxyJump chain here when this hop needs its own
		// UDP client, so udpLogin can use it for UDP forwarding.
		if param.needsUDP() && proxy == nil && len(param.proxyHosts) > 0 {
			proxy, err = loginProxyHosts(param, requiredUDP)
			if err != nil {
				_ = client.Close()
				return nil, err
			}
			if proxy != nil {
				addOnExitFunc(func() {
					if err := proxy.client.Close(); err != nil {
						debug("proxy jump [%s] close failed: %v", proxy.name, err)
						return
					}
					debug("proxy jump [%s] close completed", proxy.name)
				})
			}
		}
		param.proxyClient = proxy
		return client, nil
	}

	// init config
	config, err := getClientConfig(param)
	if err != nil {
		return nil, err
	}
	if err := setupAlgorithmsConfig(param.args, config); err != nil {
		return nil, err
	}

	// connect via proxy jump
	if proxy != nil {
		param.proxyClient = proxy
		client, err := connectViaProxyJump(param, config)
		return client, err
	}

	// connect via proxy command
	if param.proxyCommand != "" {
		client, err := connectViaProxyCommand(param, config)
		return client, err
	}

	// no proxy
	if len(param.proxyHosts) == 0 {
		client, err := connectDirectly(param, config)
		return client, err
	}

	// has proxies
	proxy, err = loginProxyHosts(param, requiredUDP)
	if err != nil {
		return nil, err
	}
	param.proxyClient = proxy
	return connectViaProxyJump(param, config)
}

func sshLogin(param *sshParam, proxy *proxyJump, requiredUDP udpModeType) (SshClient, *forwardManager, error) {
	// init udp mode
	param.configUdpMode = param.udpMode
	if requiredUDP != kUdpModeNo && param.udpMode == kUdpModeNo {
		param.udpMode = requiredUDP
	}
	if requiredUDP == kUdpModeNo && param.udpMode != kUdpModeNo {
		initGlobalUdpAliveTimeout(param.args)
		requiredUDP = param.udpMode
	}

	// setup log level
	resetLogLevel := setupLogLevel(param.args)
	defer resetLogLevel()

	// tcp login
	tcpClient, err := tcpLogin(param, proxy, requiredUDP)
	if param.muxHandled {
		return nil, nil, err
	}
	if err != nil {
		return nil, nil, err
	}

	// Reuse the existing SSH client when no separate UDP client is needed.
	// Otherwise, establish this hop's UDP client through udpLogin, using the
	// upstream UDP proxy when available.
	if !param.needsUDP() {
		fwdMgr := startNativeControlMaster(param, tcpClient)
		return tcpClient, fwdMgr, nil
	}

	// The TCP client may be connected to an OpenSSH control master through ControlPath.
	// UDP login establishes a direct connection, so clear controlClient and
	// mark the transport as UDP.
	param.controlClient, param.udpTransport = false, true

	// udp login
	udpClient, err := udpLogin(param, tcpClient)
	if err != nil {
		return nil, nil, err
	}
	fwdMgr := startNativeControlMaster(param, udpClient)
	return udpClient, fwdMgr, nil
}

// startNativeControlMaster starts the control master when this process was selected to host it.
func startNativeControlMaster(param *sshParam, client SshClient) *forwardManager {
	if !param.asMuxMaster {
		return nil
	}

	fwdMgr := newForwardManager(param, client)
	if _, err := startMuxMaster(param, client, fwdMgr); err != nil {
		warning("start tssh control master failed: %v", err)
	}

	return fwdMgr
}

func keepAlive(sshConn *sshConnection) {
	args := sshConn.param.args
	serverAliveInterval := uint32(0)
	if c := getOptionConfig(args, "ServerAliveInterval"); c != "" {
		v, err := strconv.ParseUint(c, 10, 32)
		if err != nil {
			warning("ServerAliveInterval [%s] is invalid: %v", c, err)
		} else {
			serverAliveInterval = uint32(v)
		}
	}
	if serverAliveInterval == 0 {
		debug("no keep alive for [%s]", args.Destination)
		return
	}

	serverAliveCountMax := uint32(3)
	if c := getOptionConfig(args, "ServerAliveCountMax"); c != "" {
		v, err := strconv.ParseUint(c, 10, 32)
		if err != nil {
			warning("ServerAliveCountMax [%s] is invalid: %v", c, err)
		} else {
			serverAliveCountMax = uint32(v)
		}
	}

	alwaysKeepAlive := strings.EqualFold(getExOptionConfig(args, "ServerAliveAlways"), "yes")

	debug("keep alive for [%s]: interval [%d], count max [%d], always [%v]",
		args.Destination, serverAliveInterval, serverAliveCountMax, alwaysKeepAlive)

	showRTT := strings.EqualFold(userConfig.setTerminalTitle, "rtt")

	sendKeepAlive := func(idx int) {
		if enableDebugLogging {
			writeDebugLog(time.Now().UnixMilli(), args.Destination, fmt.Sprintf("keep alive [%d] sending", idx))
		}

		beginMilli := time.Now().UnixMilli()

		if _, _, err := sshConn.client.SendRequest("keepalive@openssh.com", true, nil); err != nil {
			if !tsshd.IsClosedError(err) {
				debug("keep alive [%d] failed: %v", idx, err)
			}
			return
		}

		if showRTT {
			setTerminalTitle(fmt.Sprintf("%s %dms", args.Destination, time.Now().UnixMilli()-beginMilli))
		}

		if enableDebugLogging {
			writeDebugLog(time.Now().UnixMilli(), args.Destination, fmt.Sprintf("keep alive [%d] success", idx))
		}
	}

	go func() {
		lastServerAliveTime.Store(time.Now().UnixMilli())
		concurrent := make(chan struct{}, 2) // do not close to prevent writing after closing
		aliveTimeout := int64(serverAliveInterval) * int64(serverAliveCountMax) * 1000

		sendAsync := func(idx int) {
			select {
			case concurrent <- struct{}{}:
				go func() {
					sendKeepAlive(idx)
					<-concurrent
				}()
			default:
				debug("keep alive [%d] dropped (concurrent limit)", idx)
			}
		}

		checkAliveTimeout := func() bool {
			if aliveTimeout <= 0 || time.Now().UnixMilli()-lastServerAliveTime.Load() <= aliveTimeout {
				return false
			}

			sshConn.forceExit(kExitCodeKeepAlive, fmt.Sprintf(
				"keep-alive timeout [%ds], ServerAliveInterval [%d], ServerAliveCountMax [%d]",
				aliveTimeout/1000, serverAliveInterval, serverAliveCountMax))
			return true
		}

		if alwaysKeepAlive {
			// Send a keep alive every interval even when server data keeps arriving,
			// so middleboxes that only track client-to-server traffic do not consider
			// the connection idle.
			ticker := time.NewTicker(time.Duration(serverAliveInterval) * time.Second)
			defer ticker.Stop()

			n := 0
			for range ticker.C {
				if checkAliveTimeout() {
					return
				}

				n++
				sendAsync(n)
			}
			return
		}

		// Same as OpenSSH: only send a keep alive when no data has been received
		// from the server for the configured interval.
		intervalTime := int64(serverAliveInterval)*1000 - 300 // send keep alive a little earlier
		for {
			sleepTime := lastServerAliveTime.Load() + intervalTime - time.Now().UnixMilli()
			if sleepTime > 0 {
				time.Sleep(time.Duration(sleepTime) * time.Millisecond)
				continue
			}

			n := 1
			go sendKeepAlive(n)

			ticker := time.NewTicker(time.Duration(intervalTime) * time.Millisecond)
			for range ticker.C {
				sleepTime = lastServerAliveTime.Load() + intervalTime - time.Now().UnixMilli()
				if sleepTime > 0 {
					ticker.Stop()
					time.Sleep(time.Duration(sleepTime) * time.Millisecond)
					break
				}

				if checkAliveTimeout() {
					ticker.Stop()
					return
				}

				n++
				sendAsync(n)
			}
		}
	}()
}

// sshConnect initializes the SSH parameters and establishes the complete SSH
// connection, including any proxy hops. If multiplexing completes the login,
// it returns a connection carrying the mux result so sshStart can return
// without starting a normal session.
func sshConnect(args *sshArgs) (*sshConnection, error) {
	// init ssh param
	param, err := getSshParam(args, false)
	if err != nil {
		return nil, err
	}

	// init log level
	_ = setupLogLevel(args)

	// allocate a tty for upload with expect when tty is not enabled
	if !param.requestTTY && len(param.args.UploadFile.values) > 0 && getExpectCount(param.args, "") > 0 {
		param.requestTTY = true
	}

	// ssh login
	client, fwdMgr, err := sshLogin(param, nil, kUdpModeNo)
	cleanupAfterLogin()
	if param.muxHandled {
		// return the mux result without creating a normal connection.
		return &sshConnection{param: param}, err
	}
	if err != nil {
		return nil, err
	}
	sshLoginSuccess.Store(true)

	if fwdMgr == nil {
		fwdMgr = newForwardManager(param, client)
	}
	sshConn := &sshConnection{
		exitChan: make(chan int, 1),
		client:   client,
		param:    param,
		fwdMgr:   fwdMgr,
	}

	// init global sshConn for udp mode
	if lastJumpUdpClient != nil {
		lastJumpUdpClient.sshConn.Store(sshConn)
	}
	setMuxMastersConnection(sshConn)

	// tcp keep alive
	if !param.controlClient && !param.udpTransport {
		keepAlive(sshConn)
	}

	// If this process is a persist helper, use the established SSH connection
	// to serve as the tssh control master. The helper serves multiplexed clients
	// until the control master exits according to ControlPersist.
	if err := runMuxPersistMaster(sshConn); err != nil {
		// Return sshConn even on error so the caller can inspect muxHandled
		// and muxExitCode, rather than treating this as an SSH login failure.
		return sshConn, err
	}

	return sshConn, nil
}

var afterLoginFuncs []func()
var afterLoginMutex sync.Mutex

func cleanupAfterLogin() {
	afterLoginMutex.Lock()
	defer afterLoginMutex.Unlock()
	for i := len(afterLoginFuncs) - 1; i >= 0; i-- {
		afterLoginFuncs[i]()
	}
	afterLoginFuncs = nil
}

func addAfterLoginFunc(f func()) {
	afterLoginMutex.Lock()
	defer afterLoginMutex.Unlock()
	afterLoginFuncs = append(afterLoginFuncs, f)
}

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
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestCollectForwardSpecs(t *testing.T) {
	assert := assert.New(t)
	defer disableWarningForTest()()
	defer setUserConfigForTest(&tsshConfig{})()

	cmdDynamic, err := parseDynFwdSpec("1080")
	assert.Nil(err)
	cmdLocal, err := parseForwardArg(kForwardLocal, "8000:localhost:9000")
	assert.Nil(err)
	cmdRemote, err := parseForwardArg(kForwardRemote, "udp://8001:localhost:9001")
	assert.Nil(err)

	args := &sshArgs{Destination: "myhost"}
	args.DynamicForward.specs = []*forwardSpec{cmdDynamic}
	args.LocalForward.specs = []*forwardSpec{cmdLocal}
	args.RemoteForward.specs = []*forwardSpec{cmdRemote}
	args.Option.options = map[string][]string{
		"dynamicforward": {"1081", "invalid:dynamic:forward"},
		"localforward":   {"8002 localhost:9002", "invalid local forward"},
		"remoteforward":  {"8003 localhost:9003", "invalid remote forward"},
	}
	param, err := getSshParam(args, false)
	assert.Nil(err)

	// command line only
	specs := collectForwardSpecs(param, true)
	assert.Equal([]*forwardSpec{cmdDynamic, cmdLocal, cmdRemote}, specs)

	// command line and config, invalid config entries are skipped
	specs = collectForwardSpecs(param, false)
	cfgDynamic, err := parseDynFwdSpec("1081")
	assert.Nil(err)
	cfgLocal, err := parseForwardCfg(param, kForwardLocal, false, "8002 localhost:9002")
	assert.Nil(err)
	cfgRemote, err := parseForwardCfg(param, kForwardRemote, false, "8003 localhost:9003")
	assert.Nil(err)
	assert.Equal([]*forwardSpec{cmdDynamic, cmdLocal, cmdRemote, cfgDynamic, cfgLocal, cfgRemote}, specs)
	assert.True(cmdRemote.udp)
	assert.False(cfgRemote.udp)

	// the command line slices are not modified
	assert.Equal([]*forwardSpec{cmdDynamic}, args.DynamicForward.specs)
	assert.Equal([]*forwardSpec{cmdLocal}, args.LocalForward.specs)
	assert.Equal([]*forwardSpec{cmdRemote}, args.RemoteForward.specs)

	// nothing configured
	assert.Nil(collectForwardSpecs(&sshParam{args: &sshArgs{}}, false))
}

func TestParseDynFwdSpec(t *testing.T) {
	assert := assert.New(t)
	assertDynFwdSpec := func(arg, bindAddr string, bindPort int) {
		t.Helper()
		spec, err := parseDynFwdSpec(arg)
		assert.Nil(err)
		assert.Equal(&forwardSpec{
			typ:      kForwardDynamic,
			bindAddr: bindAddr,
			bindPort: bindPort,
		}, spec)
	}

	assertDynFwdSpec("8000", "", 8000)
	assertDynFwdSpec("9000", "", 9000)
	assertDynFwdSpec(":8000", "*", 8000)
	assertDynFwdSpec("*:8001", "*", 8001)

	assertDynFwdSpec("0.0.0.0:8001", "0.0.0.0", 8001)
	assertDynFwdSpec("127.0.0.1:8002", "127.0.0.1", 8002)
	assertDynFwdSpec("localhost:8003", "localhost", 8003)

	assertDynFwdSpec("::1/8001", "::1", 8001)
	assertDynFwdSpec("fe80::6358:bbae:26f8:7859/8002", "fe80::6358:bbae:26f8:7859", 8002)
	assertDynFwdSpec("12a5:00c8:dae6:bd0a:8312:07f8:bc94:a1d9/8003", "12a5:00c8:dae6:bd0a:8312:07f8:bc94:a1d9", 8003)

	assertDynFwdSpec("[::1]:8001", "::1", 8001)
	assertDynFwdSpec("[fe80::6358:bbae:26f8:7859]:8002", "fe80::6358:bbae:26f8:7859", 8002)
	assertDynFwdSpec("[12a5:00c8:dae6:bd0a:8312:07f8:bc94:a1d9]:8003", "12a5:00c8:dae6:bd0a:8312:07f8:bc94:a1d9", 8003)

	// An empty address followed by a numeric port is not a Unix socket path.
	assertDynFwdSpec("/8008", "*", 8008)

	assertDynFwdSpec("/bind_socket", "/bind_socket", -1)
	assertDynFwdSpec("/bind/socket", "/bind/socket", -1)
	assertDynFwdSpec("/bind/socket:123", "/bind/socket:123", -1)

	assertDynFwdError := func(arg, errMsg string) {
		t.Helper()
		_, err := parseDynFwdSpec(arg)
		assert.NotNil(err)
		assert.Contains(err.Error(), errMsg)
	}

	assertDynFwdError("A8000", "invalid bind specification: A8000")
	assertDynFwdError("8000B", "invalid bind specification: 8000B")
	assertDynFwdError("::8000", "invalid bind specification: ::8000")
	assertDynFwdError("::1:8000", "invalid bind specification: ::1:8000")
	assertDynFwdError("[:\t:1]:8000", "invalid bind specification: [:\t:1]:8000")
	assertDynFwdError("A[::1]:8000", "invalid bind specification: A[::1]:8000")
	assertDynFwdError("[::1]:8000B", "invalid bind specification: [::1]:8000B")
	assertDynFwdError("[[::1]:8000", "invalid bind specification: [[::1]:8000")
	assertDynFwdError("[::1]]:8000", "invalid bind specification: [::1]]:8000")
	assertDynFwdError("localhost::8000", "invalid bind specification: localhost::8000")
	assertDynFwdError(":127.0.0.1:8000", "invalid bind specification: :127.0.0.1:8000")
}

func TestParseForwardCfg_NormalTCP(t *testing.T) {
	assert := assert.New(t)
	assertForwardSpec := func(arg, bindAddr string, bindPort int, destAddr string, destPort int) {
		t.Helper()
		spec, err := parseForwardCfg(nil, kForwardLocal, false, arg)
		assert.Nil(err)
		assert.Equal(&forwardSpec{
			typ:      kForwardLocal,
			udp:      false,
			bindAddr: bindAddr,
			bindPort: bindPort,
			destAddr: destAddr,
			destPort: destPort,
		}, spec)
		assert.False(spec.udp, "should be detected as TCP")
	}

	assertForwardSpec("8000 localhost:9000", "", 8000, "localhost", 9000)
	assertForwardSpec("8001 127.0.0.1:9001", "", 8001, "127.0.0.1", 9001)
	assertForwardSpec("8000 ::1/9000", "", 8000, "::1", 9000)
	assertForwardSpec("8000 [::1]:9000", "", 8000, "::1", 9000)
	assertForwardSpec("8000 fe80::6358:bbae:26f8:7859/9000", "", 8000, "fe80::6358:bbae:26f8:7859", 9000)
	assertForwardSpec("8000 [fe80::6358:bbae:26f8:7859]:9000", "", 8000, "fe80::6358:bbae:26f8:7859", 9000)

	assertForwardSpec(":8001 localhost:9001", "*", 8001, "localhost", 9001)
	assertForwardSpec(":8002 [::1]:9002", "*", 8002, "::1", 9002)
	assertForwardSpec("*:8003 127.0.0.1:9003", "*", 8003, "127.0.0.1", 9003)
	assertForwardSpec("*:8004 [fe80::6358:bbae:26f8:7859]:9004", "*", 8004, "fe80::6358:bbae:26f8:7859", 9004)
	// A slash-prefixed numeric bind is an empty address with a port.
	assertForwardSpec("/8008 localhost:9008", "*", 8008, "localhost", 9008)

	assertForwardSpec("127.0.0.1:8001\tlocalhost:9001", "127.0.0.1", 8001, "localhost", 9001)
	assertForwardSpec("localhost:8002\t127.0.0.1:9002", "localhost", 8002, "127.0.0.1", 9002)
	assertForwardSpec("127.0.0.1:8003\t[::1]:9003", "127.0.0.1", 8003, "::1", 9003)
	assertForwardSpec("localhost:8004\t[fe80::6358:bbae:26f8:7859]:9004", "localhost", 8004, "fe80::6358:bbae:26f8:7859", 9004)
	assertForwardSpec("[::1]:8005\tlocalhost:9005", "::1", 8005, "localhost", 9005)
	assertForwardSpec("[fe80::6358:bbae:26f8:7859]:8006\t127.0.0.1:9006", "fe80::6358:bbae:26f8:7859", 8006, "127.0.0.1", 9006)
	assertForwardSpec("[12a5:00c8:dae6:bd0a:8312:07f8:bc94:a1d9]:8007\t[::1]:9007", "12a5:00c8:dae6:bd0a:8312:07f8:bc94:a1d9", 8007, "::1", 9007)

	assertForwardSpec("127.0.0.1/8001 \t localhost/9001", "127.0.0.1", 8001, "localhost", 9001)
	assertForwardSpec("localhost/8002 \t 127.0.0.1/9002", "localhost", 8002, "127.0.0.1", 9002)
	assertForwardSpec("127.0.0.1/8003 \t ::1/9003", "127.0.0.1", 8003, "::1", 9003)
	assertForwardSpec("localhost/8004 \t fe80::6358:bbae:26f8:7859/9004", "localhost", 8004, "fe80::6358:bbae:26f8:7859", 9004)
	assertForwardSpec("::1/8005 \t localhost/9005", "::1", 8005, "localhost", 9005)
	assertForwardSpec("fe80::6358:bbae:26f8:7859/8006 \t 127.0.0.1/9006", "fe80::6358:bbae:26f8:7859", 8006, "127.0.0.1", 9006)
	assertForwardSpec("12a5:00c8:dae6:bd0a:8312:07f8:bc94:a1d9/8007 \t ::1/9007", "12a5:00c8:dae6:bd0a:8312:07f8:bc94:a1d9", 8007, "::1", 9007)
	assertForwardSpec("/8008 \t localhost/9008", "*", 8008, "localhost", 9008)
	assertForwardSpec("*/8009 \t fe80::6358:bbae:26f8:7859/9009", "*", 8009, "fe80::6358:bbae:26f8:7859", 9009)

	assertForwardSpec("8000 /forward_socket", "", 8000, "/forward_socket", -1)
	assertForwardSpec("8000 \t /forward/socket", "", 8000, "/forward/socket", -1)
	assertForwardSpec("localhost:8001 /forward_socket", "localhost", 8001, "/forward_socket", -1)
	assertForwardSpec("localhost:8001 \t /forward/socket", "localhost", 8001, "/forward/socket", -1)
	assertForwardSpec("/bind_socket localhost:9001", "/bind_socket", -1, "localhost", 9001)
	assertForwardSpec("/bind/socket \t localhost:9002", "/bind/socket", -1, "localhost", 9002)
	assertForwardSpec("/bind_socket /forward_socket", "/bind_socket", -1, "/forward_socket", -1)
	assertForwardSpec("/bind/socket \t /forward/socket", "/bind/socket", -1, "/forward/socket", -1)
	assertForwardSpec("/bind/socket:123 /forward/socket:456", "/bind/socket:123", -1, "/forward/socket:456", -1)

	t.Setenv("TSSH_TEST_BIND_SOCKET", "/tmp/bind.sock")
	t.Setenv("TSSH_TEST_DEST_SOCKET", "/tmp/forward.sock")
	assertForwardSpec("${TSSH_TEST_BIND_SOCKET} ${TSSH_TEST_DEST_SOCKET}", "/tmp/bind.sock", -1, "/tmp/forward.sock", -1)
}

func TestParseForwardCfg_InvalidTCP(t *testing.T) {
	assert := assert.New(t)
	assertForwardError := func(arg, errMsg string) {
		t.Helper()
		_, err := parseForwardCfg(nil, kForwardLocal, false, arg)
		assert.NotNil(err)
		assert.Contains(err.Error(), errMsg)
	}

	assertForwardError("::1:8000 localhost:9000", "invalid forwarding config: ::1:8000 localhost:9000")
	assertForwardError("A[::1]:8000 localhost:9000", "invalid forwarding config: A[::1]:8000 localhost:9000")
	assertForwardError("[::1]:8000 localhost:9000B", "invalid forwarding config: [::1]:8000 localhost:9000B")
	assertForwardError("[[::1]:8000 localhost:9000", "invalid forwarding config: [[::1]:8000 localhost:9000")
	assertForwardError("[::1]]:8000 localhost:9000", "invalid forwarding config: [::1]]:8000 localhost:9000")
	assertForwardError("[:\t:1]:8000 localhost:9000", "invalid forwarding config: [:\t:1]:8000 localhost:9000")

	assertForwardError("127.0.0.1:8000 ::1:9000", "invalid forwarding config: 127.0.0.1:8000 ::1:9000")
	assertForwardError("127.0.0.1:A8000 [::1]:9000", "invalid forwarding config: 127.0.0.1:A8000 [::1]:9000")
	assertForwardError("127.0.0.1:8000 [::1]:9000B", "invalid forwarding config: 127.0.0.1:8000 [::1]:9000B")
	assertForwardError("127.0.0.1:8000 [[::1]:9000", "invalid forwarding config: 127.0.0.1:8000 [[::1]:9000")
	assertForwardError("127.0.0.1:8000 [::1]]:9000", "invalid forwarding config: 127.0.0.1:8000 [::1]]:9000")
	assertForwardError("127.0.0.1:8000 [:\t:1]:9000", "invalid forwarding config: 127.0.0.1:8000 [:\t:1]:9000")

	assertForwardError("8000 :8000", "destination address is empty")
}

func TestParseForwardArg_NormalTCP(t *testing.T) {
	assert := assert.New(t)
	assertForwardSpec := func(arg, bindAddr string, bindPort int, destAddr string, destPort int) {
		t.Helper()
		spec, err := parseForwardArg(kForwardLocal, arg)
		assert.Nil(err)
		assert.Equal(&forwardSpec{
			typ:      kForwardLocal,
			udp:      false,
			bindAddr: bindAddr,
			bindPort: bindPort,
			destAddr: destAddr,
			destPort: destPort,
		}, spec)
		assert.False(spec.udp, "should be detected as TCP")
	}

	assertForwardSpec("8000:localhost:9000", "", 8000, "localhost", 9000)
	assertForwardSpec("8001:127.0.0.1:9001", "", 8001, "127.0.0.1", 9001)
	assertForwardSpec("8000/::1/9000", "", 8000, "::1", 9000)
	assertForwardSpec("8000:[::1]:9000", "", 8000, "::1", 9000)
	assertForwardSpec("8000/fe80::6358:bbae:26f8:7859/9000", "", 8000, "fe80::6358:bbae:26f8:7859", 9000)
	assertForwardSpec("8000:[fe80::6358:bbae:26f8:7859]:9000", "", 8000, "fe80::6358:bbae:26f8:7859", 9000)

	assertForwardSpec(":8001:localhost:9001", "*", 8001, "localhost", 9001)
	assertForwardSpec(":8002:[::1]:9002", "*", 8002, "::1", 9002)
	assertForwardSpec("*:8003:127.0.0.1:9003", "*", 8003, "127.0.0.1", 9003)
	assertForwardSpec("*:8004:[fe80::6358:bbae:26f8:7859]:9004", "*", 8004, "fe80::6358:bbae:26f8:7859", 9004)

	assertForwardSpec("127.0.0.1:8001:localhost:9001", "127.0.0.1", 8001, "localhost", 9001)
	assertForwardSpec("localhost:8002:127.0.0.1:9002", "localhost", 8002, "127.0.0.1", 9002)
	assertForwardSpec("127.0.0.1:8003:[::1]:9003", "127.0.0.1", 8003, "::1", 9003)
	assertForwardSpec("localhost:8004:[fe80::6358:bbae:26f8:7859]:9004", "localhost", 8004, "fe80::6358:bbae:26f8:7859", 9004)
	assertForwardSpec("[::1]:8005:localhost:9005", "::1", 8005, "localhost", 9005)
	assertForwardSpec("[fe80::6358:bbae:26f8:7859]:8006:127.0.0.1:9006", "fe80::6358:bbae:26f8:7859", 8006, "127.0.0.1", 9006)
	assertForwardSpec("[12a5:00c8:dae6:bd0a:8312:07f8:bc94:a1d9]:8007:[::1]:9007", "12a5:00c8:dae6:bd0a:8312:07f8:bc94:a1d9", 8007, "::1", 9007)

	assertForwardSpec("127.0.0.1/8001/localhost/9001", "127.0.0.1", 8001, "localhost", 9001)
	assertForwardSpec("localhost/8002/127.0.0.1/9002", "localhost", 8002, "127.0.0.1", 9002)
	assertForwardSpec("127.0.0.1/8003/::1/9003", "127.0.0.1", 8003, "::1", 9003)
	assertForwardSpec("localhost/8004/fe80::6358:bbae:26f8:7859/9004", "localhost", 8004, "fe80::6358:bbae:26f8:7859", 9004)
	assertForwardSpec("::1/8005/localhost/9005", "::1", 8005, "localhost", 9005)
	assertForwardSpec("fe80::6358:bbae:26f8:7859/8006/127.0.0.1/9006", "fe80::6358:bbae:26f8:7859", 8006, "127.0.0.1", 9006)
	assertForwardSpec("12a5:00c8:dae6:bd0a:8312:07f8:bc94:a1d9/8007/::1/9007", "12a5:00c8:dae6:bd0a:8312:07f8:bc94:a1d9", 8007, "::1", 9007)
	assertForwardSpec("/8008/localhost/9008", "*", 8008, "localhost", 9008)
	assertForwardSpec("*/8009/fe80::6358:bbae:26f8:7859/9009", "*", 8009, "fe80::6358:bbae:26f8:7859", 9009)

	assertForwardSpec("8000:/forward_socket", "", 8000, "/forward_socket", -1)
	assertForwardSpec("8000:/forward/socket", "", 8000, "/forward/socket", -1)
	assertForwardSpec("localhost:8001:/forward_socket", "localhost", 8001, "/forward_socket", -1)
	assertForwardSpec("localhost:8001:/forward/socket", "localhost", 8001, "/forward/socket", -1)
	assertForwardSpec("/bind_socket:localhost:9001", "/bind_socket", -1, "localhost", 9001)
	assertForwardSpec("/bind/socket:localhost:9002", "/bind/socket", -1, "localhost", 9002)
	assertForwardSpec("/bind_socket:/forward_socket", "/bind_socket", -1, "/forward_socket", -1)
	assertForwardSpec("/bind/socket:/forward/socket", "/bind/socket", -1, "/forward/socket", -1)
}

func TestParseForwardArg_InvalidTCP(t *testing.T) {
	assert := assert.New(t)
	assertFwdArgError := func(arg, errMsg string) {
		t.Helper()
		_, err := parseForwardArg(kForwardLocal, arg)
		assert.NotNil(err)
		assert.Contains(err.Error(), errMsg)
	}

	assertFwdArgError("::1:8000:localhost:9000", "invalid forwarding specification: ::1:8000:localhost:9000")
	assertFwdArgError("A[::1]:8000:localhost:9000", "invalid forwarding specification: A[::1]:8000:localhost:9000")
	assertFwdArgError("[::1]:8000:localhost:9000B", "invalid forwarding specification: [::1]:8000:localhost:9000B")
	assertFwdArgError("[[::1]:8000:localhost:9000", "invalid forwarding specification: [[::1]:8000:localhost:9000")
	assertFwdArgError("[::1]]:8000:localhost:9000", "invalid forwarding specification: [::1]]:8000:localhost:9000")
	assertFwdArgError("[:\t:1]:8000:localhost:9000", "invalid forwarding specification: [:\t:1]:8000:localhost:9000")

	assertFwdArgError("127.0.0.1:8000:::1:9000", "invalid forwarding specification: 127.0.0.1:8000:::1:9000")
	assertFwdArgError("127.0.0.1:A8000:[::1]:9000", "invalid forwarding specification: 127.0.0.1:A8000:[::1]:9000")
	assertFwdArgError("127.0.0.1:8000:[::1]:9000B", "invalid forwarding specification: 127.0.0.1:8000:[::1]:9000B")
	assertFwdArgError("127.0.0.1:8000:[[::1]:9000", "invalid forwarding specification: 127.0.0.1:8000:[[::1]:9000")
	assertFwdArgError("127.0.0.1:8000:[::1]]:9000", "invalid forwarding specification: 127.0.0.1:8000:[::1]]:9000")
	assertFwdArgError("127.0.0.1:8000:[:\t:1]:9000", "invalid forwarding specification: 127.0.0.1:8000:[:\t:1]:9000")

	assertFwdArgError("8000::8000", "destination address is empty")
}

func TestParseForwardCfg_NormalUDP(t *testing.T) {
	assert := assert.New(t)
	assertForwardSpec := func(arg, bindAddr string, bindPort int, destAddr string, destPort int) {
		t.Helper()
		spec, err := parseForwardCfg(nil, kForwardLocal, true, arg)
		assert.Nil(err)
		assert.Equal(&forwardSpec{
			typ:      kForwardLocal,
			udp:      true,
			bindAddr: bindAddr,
			bindPort: bindPort,
			destAddr: destAddr,
			destPort: destPort,
		}, spec)
		assert.True(spec.udp, "should be detected as UDP")
	}

	assertForwardSpec("8000 localhost:9000", "", 8000, "localhost", 9000)
	assertForwardSpec("8001 127.0.0.1:9001", "", 8001, "127.0.0.1", 9001)
	assertForwardSpec("8000 ::1/9000", "", 8000, "::1", 9000)
	assertForwardSpec("8000 [::1]:9000", "", 8000, "::1", 9000)
	assertForwardSpec("8000 fe80::6358:bbae:26f8:7859/9000", "", 8000, "fe80::6358:bbae:26f8:7859", 9000)
	assertForwardSpec("8000 [fe80::6358:bbae:26f8:7859]:9000", "", 8000, "fe80::6358:bbae:26f8:7859", 9000)

	assertForwardSpec(":8001 localhost:9001", "*", 8001, "localhost", 9001)
	assertForwardSpec(":8002 [::1]:9002", "*", 8002, "::1", 9002)
	assertForwardSpec("*:8003 127.0.0.1:9003", "*", 8003, "127.0.0.1", 9003)
	assertForwardSpec("*:8004 [fe80::6358:bbae:26f8:7859]:9004", "*", 8004, "fe80::6358:bbae:26f8:7859", 9004)
	assertForwardSpec("/8008 localhost:9008", "*", 8008, "localhost", 9008)
}

func TestParseForwardArg_NormalUDP(t *testing.T) {
	assert := assert.New(t)
	assertForwardSpec := func(arg, bindAddr string, bindPort int, destAddr string, destPort int) {
		t.Helper()
		spec, err := parseForwardArg(kForwardLocal, arg)
		assert.Nil(err)
		assert.Equal(&forwardSpec{
			typ:      kForwardLocal,
			udp:      true,
			bindAddr: bindAddr,
			bindPort: bindPort,
			destAddr: destAddr,
			destPort: destPort,
		}, spec)
		assert.True(spec.udp, "should be detected as UDP")
	}

	assertForwardSpec("udp/8000:localhost:9000", "", 8000, "localhost", 9000)
	assertForwardSpec("Udp/8001:127.0.0.1:9001", "", 8001, "127.0.0.1", 9001)
	assertForwardSpec("UDP/8000/::1/9000", "", 8000, "::1", 9000)
	assertForwardSpec("udp/8000:[::1]:9000", "", 8000, "::1", 9000)
	assertForwardSpec("Udp/8000/fe80::6358:bbae:26f8:7859/9000", "", 8000, "fe80::6358:bbae:26f8:7859", 9000)
	assertForwardSpec("UDP/8000:[fe80::6358:bbae:26f8:7859]:9000", "", 8000, "fe80::6358:bbae:26f8:7859", 9000)

	assertForwardSpec("udp/:8001:localhost:9001", "*", 8001, "localhost", 9001)
	assertForwardSpec("udp/:8002:[::1]:9002", "*", 8002, "::1", 9002)
	assertForwardSpec("udp/*:8003:127.0.0.1:9003", "*", 8003, "127.0.0.1", 9003)
	assertForwardSpec("udp/*:8004:[fe80::6358:bbae:26f8:7859]:9004", "*", 8004, "fe80::6358:bbae:26f8:7859", 9004)

	assertForwardSpec("UDP/127.0.0.1:8001:localhost:9001", "127.0.0.1", 8001, "localhost", 9001)
	assertForwardSpec("UDP/localhost:8002:127.0.0.1:9002", "localhost", 8002, "127.0.0.1", 9002)
	assertForwardSpec("UDP/127.0.0.1:8003:[::1]:9003", "127.0.0.1", 8003, "::1", 9003)
	assertForwardSpec("UDP/localhost:8004:[fe80::6358:bbae:26f8:7859]:9004", "localhost", 8004, "fe80::6358:bbae:26f8:7859", 9004)
	assertForwardSpec("UDP/[::1]:8005:localhost:9005", "::1", 8005, "localhost", 9005)
	assertForwardSpec("UDP/[fe80::6358:bbae:26f8:7859]:8006:127.0.0.1:9006", "fe80::6358:bbae:26f8:7859", 8006, "127.0.0.1", 9006)
	assertForwardSpec("UDP/[12a5:00c8:dae6:bd0a:8312:07f8:bc94:a1d9]:8007:[::1]:9007", "12a5:00c8:dae6:bd0a:8312:07f8:bc94:a1d9", 8007, "::1", 9007)

	assertForwardSpec("udp_127.0.0.1/8001/localhost/9001", "127.0.0.1", 8001, "localhost", 9001)
	assertForwardSpec("udp_localhost/8002/127.0.0.1/9002", "localhost", 8002, "127.0.0.1", 9002)
	assertForwardSpec("Udp_127.0.0.1/8003/::1/9003", "127.0.0.1", 8003, "::1", 9003)
	assertForwardSpec("Udp_localhost/8004/fe80::6358:bbae:26f8:7859/9004", "localhost", 8004, "fe80::6358:bbae:26f8:7859", 9004)
	assertForwardSpec("UDP_::1/8005/localhost/9005", "::1", 8005, "localhost", 9005)
	assertForwardSpec("UDP_fe80::6358:bbae:26f8:7859/8006/127.0.0.1/9006", "fe80::6358:bbae:26f8:7859", 8006, "127.0.0.1", 9006)
	assertForwardSpec("udp-12a5:00c8:dae6:bd0a:8312:07f8:bc94:a1d9/8007/::1/9007", "12a5:00c8:dae6:bd0a:8312:07f8:bc94:a1d9", 8007, "::1", 9007)
	assertForwardSpec("Udp-/8008/localhost/9008", "*", 8008, "localhost", 9008)
	assertForwardSpec("UDP-*/8009/fe80::6358:bbae:26f8:7859/9009", "*", 8009, "fe80::6358:bbae:26f8:7859", 9009)

	assertForwardSpec("udp/8000:/forward_socket", "", 8000, "/forward_socket", -1)
	assertForwardSpec("Udp/8000:/forward/socket", "", 8000, "/forward/socket", -1)
	assertForwardSpec("udp:localhost:8001:/forward_socket", "localhost", 8001, "/forward_socket", -1)
	assertForwardSpec("Udp:localhost:8001:/forward/socket", "localhost", 8001, "/forward/socket", -1)
	assertForwardSpec("Udp:/bind_socket:localhost:9001", "/bind_socket", -1, "localhost", 9001)
	assertForwardSpec("UDP:/bind/socket:localhost:9002", "/bind/socket", -1, "localhost", 9002)
	assertForwardSpec("UDP:/bind_socket:/forward_socket", "/bind_socket", -1, "/forward_socket", -1)
	assertForwardSpec("UDP:/bind/socket:/forward/socket", "/bind/socket", -1, "/forward/socket", -1)
}

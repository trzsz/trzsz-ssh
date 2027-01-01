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
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/skeema/knownhosts"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
	xkh "golang.org/x/crypto/ssh/knownhosts"
)

func newKnownHostsTestKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	public, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	key, err := ssh.NewPublicKey(public)
	require.NoError(t, err)
	return key
}

func writeKnownHostsTestFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(path, []byte(content), 0600))
	return path
}

func checkKnownHostsTestKey(db *knownhosts.HostKeyDB, host string, port int, key ssh.PublicKey) error {
	return db.HostKeyCallback()(net.JoinHostPort(host, strconv.Itoa(port)),
		net.TCPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), uint16(port))), key)
}

func TestKnownHostsDBIgnoresMalformedEntries(t *testing.T) {
	tempDir := t.TempDir()
	key := newKnownHostsTestKey(t)
	validLine := knownhosts.Line([]string{"valid.example"}, key)
	malformedLine := "broken.example ssh-rsa not-base64 ssh-rsa " + strings.Repeat("A", 372)
	content := "# retained comment\n" + malformedLine + "\n" + validLine + "\n"
	path := writeKnownHostsTestFile(t, tempDir, "known_hosts", content)

	db, err := knownhosts.NewDB(path)
	require.NoError(t, err)
	assert.NoError(t, checkKnownHostsTestKey(db, "valid.example", 22, key))

	// Malformed entries must not modify the original file.
	after, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, content, string(after))
}

func TestKnownHostsDBIgnoresMultipleMalformedEntries(t *testing.T) {
	tempDir := t.TempDir()
	key := newKnownHostsTestKey(t)

	first := writeKnownHostsTestFile(t, tempDir, "known_hosts", "first ssh-ed25519 !!!\n"+
		knownhosts.Line([]string{"first.example"}, key)+"\n")
	second := writeKnownHostsTestFile(t, tempDir, "known_hosts2",
		"second ssh-rsa !!!\n"+knownhosts.Line([]string{"second.example"}, key)+"\n")

	db, err := knownhosts.NewDB(first, second)
	require.NoError(t, err)
	assert.NoError(t, checkKnownHostsTestKey(db, "first.example", 22, key))
	assert.NoError(t, checkKnownHostsTestKey(db, "second.example", 22, key))
}

func TestKnownHostsDBPreservesEnhancedMatching(t *testing.T) {
	tempDir := t.TempDir()
	key := newKnownHostsTestKey(t)
	revokedKey := newKnownHostsTestKey(t)
	hashedHost := "hashed.example"
	content := strings.Join([]string{
		"broken ssh-ed25519 !!!",
		knownhosts.Line([]string{"*.example.com"}, key),
		knownhosts.Line([]string{xkh.HashHostname(hashedHost)}, key),
		"@cert-authority " + knownhosts.Line([]string{"cert.example"}, key),
		"@revoked " + knownhosts.Line([]string{"revoked.example"}, revokedKey),
	}, "\n") + "\n"
	path := writeKnownHostsTestFile(t, tempDir, "known_hosts", content)

	db, err := knownhosts.NewDB(path)
	require.NoError(t, err)
	assert.NoError(t, db.HostKeyCallback()("wild.example.com:2222",
		net.TCPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.1:2222")), key))
	assert.NoError(t, checkKnownHostsTestKey(db, hashedHost, 22, key))
	assert.Contains(t, db.HostKeyAlgorithms("cert.example:22"), ssh.CertAlgoED25519v01)

	err = checkKnownHostsTestKey(db, "revoked.example", 22, revokedKey)
	var revokedErr *xkh.RevokedError
	assert.True(t, errors.As(err, &revokedErr))
}

func TestKnownHostsDBWithOnlyMalformedEntries(t *testing.T) {
	path := writeKnownHostsTestFile(t, t.TempDir(), "known_hosts", "broken ssh-ed25519 !!!\n")

	_, err := knownhosts.NewDB(path)
	require.Error(t, err)
}

func TestHostKeyCallbackCreatesMissingUserKnownHostsFile(t *testing.T) {
	defer disableWarningForTest()()
	defer setUserHomeDirForTest(t.TempDir())()
	defer setUserConfigForTest(&tsshConfig{})()

	knownHostsPath := filepath.Join(userHomeDir, ".ssh", "known_hosts")
	args := &sshArgs{
		Destination: "example.test",
		Option: sshOption{options: map[string][]string{
			"userknownhostsfile":    {knownHostsPath},
			"globalknownhostsfile":  {"none"},
			"stricthostkeychecking": {"no"},
		}},
	}
	param := &sshParam{args: args, serverAddr: "example.test:22"}
	callback, _, err := getHostKeyCallback(param)
	require.NoError(t, err)

	key := newKnownHostsTestKey(t)
	require.NoError(t, callback("example.test:22", net.TCPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.1:22")), key))

	content, err := os.ReadFile(knownHostsPath)
	require.NoError(t, err)
	assert.Contains(t, string(content), key.Type())

	db, err := knownhosts.NewDB(knownHostsPath)
	require.NoError(t, err)
	assert.NoError(t, checkKnownHostsTestKey(db, "example.test", 22, key))
}

func TestRemoveHostKeyKeepsMarkerLines(t *testing.T) {
	defer suppressStderr(t)()

	key := newKnownHostsTestKey(t)
	revokedKey := newKnownHostsTestKey(t)
	kept := []string{
		"@cert-authority " + knownhosts.Line([]string{"example.test"}, key),
		"@revoked " + knownhosts.Line([]string{"example.test"}, revokedKey),
		knownhosts.Line([]string{"other.example"}, key),
	}
	content := knownhosts.Line([]string{"example.test"}, key) + "\n" + strings.Join(kept, "\n") + "\n"
	path := writeKnownHostsTestFile(t, t.TempDir(), "known_hosts", content)

	require.NoError(t, removeHostKey(path, &sshParam{serverAddr: "example.test:22"}))

	after, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, strings.Join(kept, "\n")+"\n", string(after))
}

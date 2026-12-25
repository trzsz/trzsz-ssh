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
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGetSendEnvs(t *testing.T) {
	names := []string{"TSSH_TEST_A", "TSSH_TEST_AB", "TSSH_TEST_C"}
	for _, name := range names {
		t.Setenv(name, "value of "+name)
	}

	for _, tt := range []struct {
		name     string
		config   string
		options  []string
		expected []string
	}{
		{"NoRule", "", nil, nil},
		{"Names", "SendEnv TSSH_TEST_A TSSH_TEST_C", nil, []string{"TSSH_TEST_A", "TSSH_TEST_C"}},
		{"Wildcard", "SendEnv TSSH_TEST_A*", nil, []string{"TSSH_TEST_A", "TSSH_TEST_AB"}},
		{"NegateFirst", "SendEnv -TSSH_TEST_AB TSSH_TEST_*", nil, []string{"TSSH_TEST_A", "TSSH_TEST_C"}},
		{"NegateFirstInOption", "SendEnv TSSH_TEST_*", []string{"-TSSH_TEST_A*"}, []string{"TSSH_TEST_C"}},
		{"ClearName", "SendEnv TSSH_TEST_A TSSH_TEST_C -TSSH_TEST_C", nil, []string{"TSSH_TEST_A"}},
		{"ClearNamesByWildcard", "SendEnv TSSH_TEST_A TSSH_TEST_AB TSSH_TEST_C -TSSH_TEST_A*", nil, []string{"TSSH_TEST_C"}},
		{"ClearWildcard", "SendEnv TSSH_TEST_C TSSH_TEST_A*\n  SendEnv -TSSH_TEST_A*", nil, []string{"TSSH_TEST_C"}},
		{"ClearAll", "SendEnv TSSH_TEST_C TSSH_TEST_A*\n  SendEnv -*", nil, nil},
		{"ClearFromOtherHostBlock", "SendEnv TSSH_TEST_C TSSH_TEST_A*\nHost dest\n  SendEnv -TSSH_TEST_A*", nil, []string{"TSSH_TEST_C"}},
		{"NameDoesNotClearWildcard", "SendEnv TSSH_TEST_* -TSSH_TEST_A", nil, names},
	} {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config")
			require.NoError(t, os.WriteFile(path, []byte("Host *\n  "+tt.config+"\n"), 0600))
			t.Cleanup(setUserConfigForTest(&tsshConfig{configPath: path}))

			args := &sshArgs{Destination: "dest"}
			if len(tt.options) > 0 {
				args.Option.options = map[string][]string{"sendenv": tt.options}
			}

			envs, err := getSendEnvs(args)
			require.NoError(t, err)

			var actual []string
			for _, env := range envs {
				assert.Equal(t, "value of "+env.name, env.value)
				actual = append(actual, env.name)
			}
			slices.Sort(actual)
			assert.Equal(t, tt.expected, actual)
		})
	}
}

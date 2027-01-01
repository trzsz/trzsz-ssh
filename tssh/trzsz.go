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
	"io"
	"net"
	"strings"
	"time"

	"github.com/trzsz/trzsz-go/trzsz"
)

type trzszOptions struct {
	DisableTrzsz   bool `json:"disable_trzsz"`
	EnableZmodem   bool `json:"enable_zmodem"`
	EnableDragFile bool `json:"enable_drag_file"`
	EnableOSC52    bool `json:"enable_osc52"`
	RelayMode      bool `json:"relay_mode"`
}

// getTrzszOptions resolves the trzsz feature settings.
// Relay mode detection is skipped for OpenSSH passengers because
// their jump-host status cannot be determined reliably for now.
func getTrzszOptions(args *sshArgs, hasTTY bool, disableRelay bool) *trzszOptions {
	if !hasTTY {
		return &trzszOptions{DisableTrzsz: true}
	}

	opts := &trzszOptions{
		DisableTrzsz:   strings.EqualFold(getExOptionConfig(args, "EnableTrzsz"), "no"),
		EnableZmodem:   args.Zmodem || strings.EqualFold(getExOptionConfig(args, "EnableZmodem"), "yes"),
		EnableDragFile: args.DragFile || strings.EqualFold(getExOptionConfig(args, "EnableDragFile"), "yes"),
		EnableOSC52:    strings.EqualFold(getExOptionConfig(args, "EnableOSC52"), "yes"),
	}

	if !disableRelay && opts.enabled() {
		opts.RelayMode = args.Relay || !args.Client && isNoGUI()
	}

	return opts
}

// enabled reports whether any trzsz feature is turned on.
func (t *trzszOptions) enabled() bool {
	return !t.DisableTrzsz || t.EnableZmodem || t.EnableDragFile || t.EnableOSC52
}

// setupTrzszFilter installs the Trzsz filter in the session I/O pipeline.
func setupTrzszFilter(param *sshParam, sessIO *sessionIO, opts *trzszOptions,
	dialFn func(network, addr string, timeout time.Duration) (net.Conn, error)) error {

	if !opts.enabled() {
		return nil
	}

	clientIn, writerIn := io.Pipe()
	readerOut, clientOut := io.Pipe()
	serverIn, serverOut, _, err := sessIO.replaceServerStreams(writerIn, readerOut, nil)
	if err != nil {
		_ = clientIn.Close()
		_ = writerIn.Close()
		_ = readerOut.Close()
		_ = clientOut.Close()
		return fmt.Errorf("replace trzsz streams failed: %v", err)
	}

	trzsz.SetAffectedByWindows(false)

	args := param.args
	if opts.RelayMode {
		// run as a relay
		trzszRelay := trzsz.NewTrzszRelay(clientIn, clientOut, serverIn, serverOut, trzsz.TrzszOptions{
			DetectTraceLog: args.TraceLog,
		})
		// Close the relay when the session I/O pipeline is closed.
		sessIO.addCleanup(func() { trzszRelay.Close() })
		// setup tunnel connect
		trzszRelay.SetTunnelConnector(func(port int) net.Conn {
			conn, _ := dialFn("tcp", fmt.Sprintf("127.0.0.1:%d", port), time.Second)
			return conn
		})
		// setup transfer state callback
		if lastJumpUdpClient != nil {
			trzszRelay.SetTransferStateCallback(func(transferring bool) {
				_ = lastJumpUdpClient.SetKeepPendingInput(transferring)
				_ = lastJumpUdpClient.SetKeepPendingOutput(transferring)
			})
		}
		return nil
	}

	width, _, hasSize := sessIO.terminalSize()
	if !hasSize || width <= 0 {
		width = 80 // Use a temporary default until the first resize notification provides the actual width.
	}

	// custom configuration
	allowedAutoUploadDirs := getExOptionConfig(args, "AllowedAutoUploadDirs")
	if strings.EqualFold(allowedAutoUploadDirs, "none") {
		allowedAutoUploadDirs = ""
	} else if allowedAutoUploadDirs == "" {
		allowedAutoUploadDirs = userConfig.allowedAutoUploadDirs
	}
	defaultUploadPath := getExOptionConfig(args, "DefaultUploadPath")
	if defaultUploadPath == "" {
		defaultUploadPath = userConfig.defaultUploadPath
	}
	defaultDownloadPath := args.DownloadPath
	if defaultDownloadPath == "" {
		defaultDownloadPath = getExOptionConfig(args, "DefaultDownloadPath")
		if defaultDownloadPath == "" {
			defaultDownloadPath = userConfig.defaultDownloadPath
		}
	}
	dragFileUploadCommand := getExOptionConfig(args, "DragFileUploadCommand")
	if dragFileUploadCommand == "" {
		dragFileUploadCommand = userConfig.dragFileUploadCommand
	}

	// create a TrzszFilter to support trzsz ( trz / tsz )
	//
	//   os.Stdin  ┌────────┐   os.Stdin   ┌─────────────┐   ServerIn   ┌────────┐
	// ───────────►│        ├─────────────►│             ├─────────────►│        │
	//             │        │              │ TrzszFilter │              │        │
	// ◄───────────│ Client │◄─────────────┤             │◄─────────────┤ Server │
	//   os.Stdout │        │   os.Stdout  └─────────────┘   ServerOut  │        │
	// ◄───────────│        │◄──────────────────────────────────────────┤        │
	//   os.Stderr └────────┘                  stderr                   └────────┘
	trzszFilter := trzsz.NewTrzszFilter(clientIn, clientOut, serverIn, serverOut, trzsz.TrzszOptions{
		TerminalColumns: int32(width),
		DetectDragFile:  opts.EnableDragFile,
		DetectTraceLog:  args.TraceLog,
		EnableZmodem:    opts.EnableZmodem,
		EnableOSC52:     opts.EnableOSC52,
	})

	// Reset the terminal and close the filter when the session ends.
	sessIO.addCleanup(func() { trzszFilter.ResetTerminal(); trzszFilter.Close() })

	// Update the filter's terminal width when the terminal is resized.
	sessIO.onTerminalResize(func(width, height int) {
		trzszFilter.SetTerminalColumns(int32(width))
	}, true) // Initialize the filter with the current cached terminal width.

	// setup trzsz config
	if err := trzszFilter.SetAllowedAutoUploadDirs(allowedAutoUploadDirs); err != nil {
		warning("AllowedAutoUploadDirs %q is invalid: %v", allowedAutoUploadDirs, err)
	}
	if err := trzszFilter.SetDefaultUploadPath(defaultUploadPath); err != nil {
		warning("DefaultUploadPath %q is invalid: %v", defaultUploadPath, err)
	}
	if err := trzszFilter.SetDefaultDownloadPath(defaultDownloadPath); err != nil {
		warning("DefaultDownloadPath %q is invalid: %v", defaultDownloadPath, err)
	}
	trzszFilter.SetDragFileUploadCommand(dragFileUploadCommand)
	trzszFilter.SetProgressColorPair(userConfig.progressColorPair)

	if opts.EnableZmodem {
		autoRename := getExOptionConfig(args, "ZmodemAutoRename")
		if autoRename == "" {
			autoRename = userConfig.zmodemAutoRename
		}
		if autoRename != "" {
			trzszFilter.SetZmodemAutoRename(*parseBoolValue("ZmodemAutoRename", autoRename, false))
		}
	}

	// setup tunnel connect
	trzszFilter.SetTunnelConnector(func(port int) net.Conn {
		conn, _ := dialFn("tcp", fmt.Sprintf("127.0.0.1:%d", port), time.Second)
		return conn
	})

	// setup redraw screen
	trzszFilter.SetRedrawScreenFunc(sessIO.redrawScreen)

	// setup transfer state callback
	if lastJumpUdpClient != nil {
		trzszFilter.SetTransferStateCallback(func(transferring bool) {
			_ = lastJumpUdpClient.SetKeepPendingInput(transferring)
			_ = lastJumpUdpClient.SetKeepPendingOutput(transferring)
		})
	}

	return nil
}

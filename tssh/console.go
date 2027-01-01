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
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"
)

// In UDP attach mode, the default exit behavior is to detach.
// Set this to true when the tsshd server needs to exit as well (not just detach).
var wantExit atomic.Bool

type menuItem struct {
	key    string
	label  string
	action func() (tea.Model, tea.Cmd)
}

type menuModel struct {
	items           []*menuItem
	cursor          int
	menuWidth       int
	screenWidth     int
	quitting        bool
	backgroundStyle lipgloss.Style
	titleStyle      lipgloss.Style
	footerStyle     lipgloss.Style
	blankLineStyle  lipgloss.Style
	separatorStyle  lipgloss.Style
	activeItemStyle lipgloss.Style
	normalItemStyle lipgloss.Style
	activeBarStyle  lipgloss.Style
}

func initMenuModel(screenWidth int) *menuModel {
	bgColor := lipgloss.Color("#1b1b32")
	titleColor := lipgloss.Color("#A6E3A1")
	footerColor := lipgloss.Color("#6C7086")
	itemNormalFG := lipgloss.Color("#CDD6F4")
	itemSelectedFG := lipgloss.Color("#FFFCE1")
	itemSelectedBG := lipgloss.Color("#433C7C")
	separatorColor := lipgloss.Color("#31354A")
	highlightBarColor := lipgloss.Color("#FFD700")

	menuWidth := menuWidthForScreen(screenWidth)

	return &menuModel{
		cursor:          0,
		menuWidth:       menuWidth,
		screenWidth:     screenWidth,
		backgroundStyle: lipgloss.NewStyle().Background(bgColor).Width(screenWidth).Align(lipgloss.Center),
		titleStyle:      lipgloss.NewStyle().Foreground(titleColor).Background(bgColor).Bold(true).Width(menuWidth).Align(lipgloss.Center),
		footerStyle:     lipgloss.NewStyle().Foreground(footerColor).Background(bgColor).Width(menuWidth).Align(lipgloss.Center),
		blankLineStyle:  lipgloss.NewStyle().Background(bgColor).Width(menuWidth),
		separatorStyle:  lipgloss.NewStyle().Foreground(separatorColor).Background(bgColor).Width(menuWidth),
		activeItemStyle: lipgloss.NewStyle().Foreground(itemSelectedFG).Background(itemSelectedBG),
		normalItemStyle: lipgloss.NewStyle().Foreground(itemNormalFG).Background(bgColor),
		activeBarStyle:  lipgloss.NewStyle().Foreground(highlightBarColor).Background(itemSelectedBG),
	}
}

func menuWidthForScreen(width int) int {
	return min(max(width, 2), 60)
}

func (m *menuModel) setSize(width int) {
	if width <= 0 || width == m.screenWidth {
		return
	}

	m.screenWidth = width
	m.menuWidth = menuWidthForScreen(width)

	m.backgroundStyle = m.backgroundStyle.Width(width)
	m.titleStyle = m.titleStyle.Width(m.menuWidth)
	m.footerStyle = m.footerStyle.Width(m.menuWidth)
	m.blankLineStyle = m.blankLineStyle.Width(m.menuWidth)
	m.separatorStyle = m.separatorStyle.Width(m.menuWidth)
}

func (m *menuModel) Init() tea.Cmd {
	return nil
}

func (m *menuModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.setSize(msg.Width)
	case tea.KeyPressMsg:
		switch s := msg.String(); s {
		case "ctrl+c", "esc", "q":
			m.quitting = true
			return m, tea.Quit
		case "up", "k":
			if m.cursor > 0 {
				m.cursor--
			}
		case "down", "j":
			if m.cursor < len(m.items)-1 {
				m.cursor++
			}
		case "enter":
			if m.cursor >= 0 && m.cursor < len(m.items) {
				return m.items[m.cursor].action()
			}
			return m, nil
		default:
			for i, item := range m.items {
				if s == item.key {
					m.cursor = i
					return item.action()
				}
			}
		}
	}
	return m, nil
}

func (m *menuModel) View() tea.View {
	if m.quitting {
		return tea.NewView("")
	}

	var builder strings.Builder
	m.writeLine(&builder, m.renderBlankLine())
	m.writeLine(&builder, m.titleStyle.Render(getText("console/title")))
	m.writeLine(&builder, m.renderBlankLine())
	m.writeLine(&builder, m.renderSeparator())
	m.renderMenuItems(&builder)
	m.writeLine(&builder, m.footerStyle.Render(getText("console/notes")))
	builder.WriteString(m.backgroundStyle.Render(m.renderBlankLine()))

	view := tea.NewView(builder.String())
	view.AltScreen = true
	return view
}

func (m *menuModel) renderMenuItems(builder *strings.Builder) {
	var linePrefix string
	var textStyle lipgloss.Style
	for i, item := range m.items {
		if i == m.cursor {
			linePrefix, textStyle = m.activeBarStyle.Render("│ "), m.activeItemStyle
		} else {
			linePrefix, textStyle = m.normalItemStyle.Render("  "), m.normalItemStyle
		}
		blankLine := linePrefix + textStyle.Render(strings.Repeat(" ", m.menuWidth-2))
		m.writeLine(builder, blankLine)
		m.writeLine(builder, linePrefix+textStyle.Width(m.menuWidth-2).Render(item.label))
		m.writeLine(builder, blankLine)
		m.writeLine(builder, m.renderSeparator())
	}
}

func (m *menuModel) writeLine(builder *strings.Builder, line string) {
	if ansi.StringWidth(line) > m.menuWidth {
		line = ansi.Truncate(line, m.menuWidth, "")
	}
	builder.WriteString(m.backgroundStyle.Render(line))
	builder.WriteByte('\n')
}

func (m *menuModel) renderBlankLine() string {
	return m.blankLineStyle.Render(strings.Repeat(" ", m.menuWidth))
}

func (m *menuModel) renderSeparator() string {
	return m.separatorStyle.Render(strings.Repeat("─", m.menuWidth))
}

func (f *stdioForwarder) runConsole() {
	width, _, hasSize := f.sessIO.terminalSize()
	if !hasSize || width <= 0 {
		width = 80
	}
	model := initMenuModel(width)

	var key, char string
	if f.escapeChar <= 26 {
		key = "ctrl+" + string([]byte{'a' - 1 + f.escapeChar})
		char = "^" + string([]byte{'A' - 1 + f.escapeChar})
	} else {
		key = string(f.escapeChar)
		char = string(f.escapeChar)
	}
	model.items = []*menuItem{
		{key, strings.ReplaceAll(getText("console/send_char"), "{0}", char), func() (tea.Model, tea.Cmd) {
			_, _ = f.sessIO.serverIn.Write([]byte{f.escapeChar})
			model.quitting = true
			return model, tea.Quit
		}},
	}

	if !f.disableSuspend && runtime.GOOS != "windows" && f.sessIO.pid > 0 {
		var suspend bool
		defer func() {
			if suspend {
				go suspendProcess(f.sessIO.pid)
			}
		}()
		model.items = append(model.items, &menuItem{"ctrl+z", getText("console/suspend"), func() (tea.Model, tea.Cmd) {
			suspend = true
			model.quitting = true
			return model, tea.Quit
		}})
	}

	quitted := make(chan struct{})
	defer close(quitted)
	var exiting atomic.Bool

	exit := func(detach bool, cause string) {
		exiting.Store(true)
		go func() {
			<-quitted
			if f.forceExitFn != nil {
				f.forceExitFn(detach, cause)
			}
		}()
		model.quitting = true
	}

	model.items = append(model.items, &menuItem{".", getText("console/terminate"), func() (tea.Model, tea.Cmd) {
		exit(false, fmt.Sprintf("user action in the console or entering the escape sequences ( %s. )", char))
		return model, tea.Quit
	}})

	if f.allowDetach {
		model.items = append(model.items, &menuItem{"d", getText("console/detach"), func() (tea.Model, tea.Cmd) {
			exit(true, fmt.Sprintf("user action in the console or entering the escape sequence ( %sd )", char))
			return model, tea.Quit
		}})
	}

	teaOpts, cancelReader := newTeaOptions(f.localStdin, func(buf []byte) {
		if enableDebugLogging {
			if ch := stdinInputChan.Load(); ch != nil {
				*ch <- append([]byte(nil), buf...)
				return
			}
		}
		_, _ = f.sessIO.serverIn.Write(buf)
	})
	defer cancelReader()

	p := tea.NewProgram(model, append(teaOpts, tea.WithOutput(f.localStderr))...)
	if _, err := p.Run(); err != nil {
		warning("run escape console failed: %v", err)
	}

	if !exiting.Load() {
		f.sessIO.redrawScreen()
	}
}

func getConsoleEscapeTime(args *sshArgs) time.Duration {
	if t := getExOptionConfig(args, "ConsoleEscapeTime"); t != "" {
		if v, err := strconv.ParseUint(t, 10, 32); err == nil {
			return time.Duration(v) * time.Second
		} else {
			warning("ConsoleEscapeTime [%s] is invalid: %v", t, err)
		}
	}

	return time.Second
}

func getConsoleEscapeChar(args *sshArgs) *byte {
	escapeChar := byte('~')

	escCh := args.EscapeChar
	if escCh == "" {
		escCh = getOptionConfig(args, "EscapeChar")
	}
	if escCh != "" {
		if strings.EqualFold(escCh, "none") {
			return nil
		}
		if len(escCh) == 2 && escCh[0] == '^' {
			b := escCh[1]
			switch b {
			case 'z', 'Z', 'c', 'C':
				warning("EscapeChar [%s] conflicts with other shortcuts", escCh)
			default:
				if b >= 'a' && b <= 'z' {
					escapeChar = b - 'a' + 1
				} else if b >= 'A' && b <= 'Z' {
					escapeChar = b - 'A' + 1
				} else {
					warning("EscapeChar [%s] is not a valid letter following ^", escCh)
				}
			}
		} else if len(escCh) == 1 {
			b := escCh[0]
			switch b {
			case 'j', 'k', 'q', '.', 'B', 'C', 'R', 'V', 'v', '#', '&', '?', 'd':
				warning("EscapeChar [%s] conflicts with other shortcuts", escCh)
			default:
				if b <= ' ' || b > '~' {
					warning("EscapeChar [%s] is not a valid visible character", escCh)
				} else {
					escapeChar = b
				}
			}
		} else {
			warning("EscapeChar [%s] is not a single character or ‘^’ followed by a letter", escCh)
		}
	}

	return &escapeChar
}

func getEscapeConfig(param *sshParam) (byte, time.Duration) {
	if isTerminal && param.requestTTY {
		if escCh := getConsoleEscapeChar(param.args); escCh != nil {
			return *escCh, getConsoleEscapeTime(param.args)
		}
	}

	return byte(0), time.Duration(0)
}

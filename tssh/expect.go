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
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const (
	kDefaultExpectTimeout = 30
	kDefaultExpectSleepMS = 100
)

type sshExpect struct {
	param        *sshParam
	pre          string
	ctx          context.Context
	out          chan []byte
	err          chan []byte
	captures     map[string]string
	captureCount int
}

type expectSender struct {
	expect *sshExpect
	passwd bool
	input  string
}

type expectSendText struct {
	showText string
	sendText string
}

type caseSend struct {
	pattern string
	sender  *expectSender
	re      *regexp.Regexp
	buffer  strings.Builder
}

type caseSendList struct {
	expect *sshExpect
	writer io.Writer
	list   []*caseSend
}

func newPassSender(expect *sshExpect, input string) *expectSender {
	if input == "" {
		return nil
	}
	return &expectSender{expect, true, input}
}

func newTextSender(expect *sshExpect, input string) *expectSender {
	if input == "" {
		return nil
	}
	return &expectSender{expect, false, input}
}

func (s *expectSender) newSendText(showText, sendText string) *expectSendText {
	est := &expectSendText{}

	if enableDebugLogging {
		if expanded, err := expandTokensWithCaptures(showText, s.expect.param, "%hprnLlj", s.expect.captures); err != nil {
			warning("expand send text [%s] failed: %v", showText, err)
			est.showText = showText
		} else {
			est.showText = expanded
		}
	}

	if expanded, err := expandTokensWithCaptures(sendText, s.expect.param, "%hprnLlj", s.expect.captures); err != nil {
		if enableWarningLogging {
			warning("expand send text %s failed: %v", strconv.QuoteToASCII(sendText), strconv.QuoteToASCII(err.Error()))
		}
		est.sendText = sendText
	} else {
		est.sendText = expanded
	}

	return est
}

func (s *expectSender) decodeText(text string) []*expectSendText {
	var texts []*expectSendText
	var buf strings.Builder
	state := byte(0)
	idx := 0
	for i, c := range text {
		if state == 0 {
			switch c {
			case '\\':
				state = '\\'
			default:
				buf.WriteRune(c)
			}
			continue
		}
		state = 0
		switch c {
		case '\\':
			buf.WriteRune('\\')
		case 'r':
			buf.WriteRune('\r')
		case 'n':
			buf.WriteRune('\n')
		case 't':
			buf.WriteRune('\t')
		case '|':
			texts = append(texts, s.newSendText(text[idx:i-1], buf.String()))
			idx = i + 1
			buf.Reset()
		default:
			warning("token [\\%c] in [%s] is not supported yet", c, text)
			buf.WriteRune('\\')
			buf.WriteRune(c)
		}
	}
	if state != 0 {
		warning("[%s] ends with \\ is invalid", text)
		buf.WriteRune('\\')
	}
	texts = append(texts, s.newSendText(text[idx:], buf.String()))
	return texts
}

func (s *expectSender) getExpectPsssSleep() (bool, bool) {
	passSleep := getExOptionConfig(s.expect.param.args, fmt.Sprintf("%sExpectPassSleep", s.expect.pre))
	switch strings.ToLower(passSleep) {
	case "each":
		return true, false
	case "enter":
		return false, true
	default:
		return false, false
	}
}

func (s *expectSender) getExpectSleepTime() time.Duration {
	expectSleepMS := getExOptionConfig(s.expect.param.args, fmt.Sprintf("%sExpectSleepMS", s.expect.pre))
	if expectSleepMS == "" {
		return kDefaultExpectSleepMS * time.Millisecond
	}
	sleepMS, err := strconv.ParseUint(expectSleepMS, 10, 32)
	if err != nil {
		warning("Invalid %sExpectSleepMS [%s]: %v", s.expect.pre, expectSleepMS, err)
		return kDefaultExpectSleepMS * time.Millisecond
	}
	return time.Duration(sleepMS) * time.Millisecond
}

func (s *expectSender) sendInput(writer io.Writer, id string) bool {
	if s == nil {
		warning("expect %s send nothing", id)
		return true
	}
	var sleepTime time.Duration
	if s.passwd {
		eachSleep, enterSleep := s.getExpectPsssSleep()
		if eachSleep || enterSleep {
			sleepTime = s.getExpectSleepTime()
		}
		for _, input := range []byte(s.input) {
			debug("expect %s send: %s", id, "*")
			if err := writeAll(writer, []byte{input}); err != nil {
				warning("expect %s send input failed: %v", id, err)
				return false
			}
			if eachSleep {
				debug("expect %s sleep: %v", id, sleepTime)
				time.Sleep(sleepTime)
			}
		}
		if enterSleep {
			debug("expect %s sleep: %v", id, sleepTime)
			time.Sleep(sleepTime)
		}
		debug("expect %s send: \\r", id)
		if err := writeAll(writer, []byte("\r")); err != nil {
			warning("expect %s send input failed: %v", id, err)
			return false
		}
		return true
	}
	for i, text := range s.decodeText(s.input) {
		if i > 0 {
			if i == 1 {
				sleepTime = s.getExpectSleepTime()
			}
			debug("expect %s sleep: %v", id, sleepTime)
			time.Sleep(sleepTime)
		}
		if text.sendText == "" {
			continue
		}
		debug("expect %s send: %s", id, text.showText)
		if err := writeAll(writer, []byte(text.sendText)); err != nil {
			warning("expect %s send input failed: %v", id, err)
			return false
		}
	}
	return true
}

func (c *caseSendList) splitConfig(config string) (string, string, error) {
	index := strings.IndexFunc(config, unicode.IsSpace)
	if index <= 0 {
		return "", "", fmt.Errorf("invalid expect case send: %s", config)
	}
	pattern := strings.TrimSpace(config[:index])
	send := strings.TrimSpace(config[index+1:])
	if pattern == "" || send == "" {
		return "", "", fmt.Errorf("invalid expect case send: %s", config)
	}
	return pattern, send, nil
}

func (c *caseSendList) addCase(re *regexp.Regexp, pattern string, sender *expectSender) {
	c.list = append(c.list, &caseSend{
		pattern: pattern,
		sender:  sender,
		re:      re,
	})
}

func (c *caseSendList) addCaseSendPass(config string) error {
	pattern, secret, err := c.splitConfig(config)
	if err != nil {
		return err
	}
	expr := wildcardToRegexp(pattern)
	re, err := regexp.Compile(expr)
	if err != nil {
		return fmt.Errorf("compile expect expr [%s] failed: %v", expr, err)
	}
	pass, err := decodeSecret(secret)
	if err != nil {
		return fmt.Errorf("decode secret [%s] failed: %v", secret, err)
	}
	c.addCase(re, pattern, newPassSender(c.expect, pass))
	return nil
}

func (c *caseSendList) addCaseSendText(config string) error {
	pattern, text, err := c.splitConfig(config)
	if err != nil {
		return err
	}
	expr := wildcardToRegexp(pattern)
	re, err := regexp.Compile(expr)
	if err != nil {
		return fmt.Errorf("compile expect expr [%s] failed: %v", expr, err)
	}
	c.addCase(re, pattern, newTextSender(c.expect, text))
	return nil
}

func (c *caseSendList) handleOutput(output string) {
	for _, cs := range c.list {
		cs.buffer.WriteString(output)
		if cs.re.MatchString(cs.buffer.String()) {
			debug("expect case match: %s", cs.pattern)
			cs.sender.sendInput(c.writer, "case")
			cs.buffer.Reset()
		} else {
			debug("expect case not match: %s", cs.pattern)
		}
	}
}

func (e *sshExpect) captureOutput(reader io.Reader, ch chan<- []byte) ([]byte, error) {
	defer close(ch)
	for e.ctx.Err() == nil {
		buffer := make([]byte, 32*1024)
		n, err := reader.Read(buffer)
		if n > 0 {
			buf := buffer[:n]
			select {
			case <-e.ctx.Done():
				return buf, nil
			case ch <- buf:
				if enableDebugLogging {
					debug("expect capture output: %s", strconv.QuoteToASCII(string(buf)))
				}
			}
		}
		if err == io.EOF {
			return nil, err
		}
		if err != nil {
			if e.ctx.Err() == nil {
				warning("expect read output failed: %v", err)
			}
			return nil, err
		}
	}
	return nil, nil
}

func (e *sshExpect) wrapOutput(reader io.Reader, writer io.WriteCloser, ch chan []byte) {
	if writer != nil {
		defer func() { _ = writer.Close() }()
	}
	if reader == nil {
		return
	}
	buf, err := e.captureOutput(reader, ch)
	if err != nil {
		return
	}
	if writer == nil {
		return
	}
	for data := range ch {
		if err := writeAll(writer, data); err != nil {
			warning("expect write output failed: %v", err)
			return
		}
	}
	if buf != nil {
		if err := writeAll(writer, buf); err != nil {
			warning("expect write output failed: %v", err)
			return
		}
	}
	if _, err := io.Copy(writer, reader); err != nil && err != io.EOF {
		warning("expect copy output failed: %v", err)
	}
}

func drainOrClosed[T any](ch <-chan T) {
	for {
		select {
		case _, ok := <-ch:
			if !ok {
				return
			}
		default:
			return
		}
	}
}

func isNumericKey(key string) bool {
	for _, c := range key {
		if c < '0' || c > '9' {
			return false
		}
	}
	return key != ""
}

// assignCapture stores a capture value. Numeric indices are assigned once and
// never overwritten, while named captures overwrite an existing name.
func (e *sshExpect) assignCapture(key, value string) {
	if _, ok := e.captures[key]; ok {
		if isNumericKey(key) {
			warning("expect capture index [%s] already exists, keeping the existing value", key)
			return
		}
		warning("expect capture name [%s] already exists, overwriting", key)
	}
	e.captures[key] = value
}

func (e *sshExpect) saveCaptures(re *regexp.Regexp, output string) {
	matches := re.FindStringSubmatch(output)
	if len(matches) <= 1 {
		return
	}
	if e.captures == nil {
		e.captures = make(map[string]string)
	}
	names := re.SubexpNames()
	begin := e.captureCount + 1
	for i := 1; i < len(matches); i++ {
		e.captureCount++
		e.assignCapture(strconv.Itoa(e.captureCount), matches[i])
		if i < len(names) && names[i] != "" {
			e.assignCapture(names[i], matches[i])
		}
	}
	debug("expect captures [%d-%d] assigned: %v", begin, e.captureCount, e.captures)
}

func (e *sshExpect) waitForPattern(pattern, regex string, caseSends *caseSendList) (string, error) {
	expr := regex
	if expr == "" {
		expr = wildcardToRegexp(pattern)
	}
	re, err := regexp.Compile(expr)
	if err != nil {
		warning("compile expect expr [%s] failed: %v", expr, err)
		return "", err
	}
	var builder strings.Builder
	var rawBuilder strings.Builder
	for {
		var buf []byte
		select {
		case <-e.ctx.Done():
			return "", e.ctx.Err()
		case buf = <-e.out:
		case buf = <-e.err:
		}
		if len(buf) == 0 {
			continue
		}
		output := strconv.QuoteToASCII(string(buf))
		escaped := output[1 : len(output)-1]
		caseSends.handleOutput(escaped)
		builder.WriteString(escaped)
		rawBuilder.Write(buf)
		matched := false
		if regex != "" {
			matched = re.MatchString(rawBuilder.String())
			if matched {
				e.saveCaptures(re, rawBuilder.String())
			}
		} else {
			matched = pattern != "" && re.MatchString(builder.String())
		}
		if matched {
			if regex != "" {
				debug("expect match regex: %s", regex)
			} else {
				debug("expect match: %s", pattern)
			}
			// cleanup for next expect
			drainOrClosed(e.out)
			drainOrClosed(e.err)
			return builder.String(), nil
		}
		if regex != "" {
			debug("expect not match regex: %s", regex)
		} else {
			debug("expect not match: %s", pattern)
		}
	}
}

func (e *sshExpect) getExpectSender(idx int, question string) *expectSender {
	if pass := getExOptionConfig(e.param.args, fmt.Sprintf("%sExpectSendPass%d", e.pre, idx)); pass != "" {
		secret, err := decodeSecret(pass)
		if err != nil {
			warning("decode %sExpectSendPass%d [%s] failed: %v", e.pre, idx, pass, err)
			return nil
		}
		return newPassSender(e, secret)
	}

	if text := getExOptionConfig(e.param.args, fmt.Sprintf("%sExpectSendText%d", e.pre, idx)); text != "" {
		return newTextSender(e, text)
	}

	if encTotp := getExOptionConfig(e.param.args, fmt.Sprintf("%sExpectSendEncTotp%d", e.pre, idx)); encTotp != "" {
		secret, err := decodeSecret(encTotp)
		if err != nil {
			warning("decode %sExpectSendEncTotp%d [%s] failed: %v", e.pre, idx, encTotp, err)
			return nil
		}
		return newPassSender(e, getTotpCode(secret))
	}

	if encOtp := getExOptionConfig(e.param.args, fmt.Sprintf("%sExpectSendEncOtp%d", e.pre, idx)); encOtp != "" {
		command, err := decodeSecret(encOtp)
		if err != nil {
			warning("decode %sExpectSendEncOtp%d [%s] failed: %v", e.pre, idx, encOtp, err)
			return nil
		}
		return newPassSender(e, getOtpCommandOutput(command, question))
	}

	if secret := getExOptionConfig(e.param.args, fmt.Sprintf("%sExpectSendTotp%d", e.pre, idx)); secret != "" {
		return newPassSender(e, getTotpCode(secret))
	}

	if command := getExOptionConfig(e.param.args, fmt.Sprintf("%sExpectSendOtp%d", e.pre, idx)); command != "" {
		return newPassSender(e, getOtpCommandOutput(command, question))
	}

	return nil
}

func (e *sshExpect) execInteractions(writer io.Writer, expectCount int) {
	for idx := 1; idx <= expectCount; idx++ {
		pattern := getExOptionConfig(e.param.args, fmt.Sprintf("%sExpectPattern%d", e.pre, idx))
		regex := getExOptionConfig(e.param.args, fmt.Sprintf("%sExpectRegex%d", e.pre, idx))
		if regex != "" {
			if expanded, err := expandTokensForRegex(regex, e.param, "%hprnLlj"); err != nil {
				warning("expand expect regex [%s] failed: %v", regex, err)
			} else {
				regex = expanded
			}
		}
		if regex != "" {
			debug("expect %d regex: %s", idx, regex)
		} else if pattern != "" {
			debug("expect %d pattern: %s", idx, pattern)
		} else {
			warning("expect %d pattern is empty, no output will be matched", idx)
		}
		caseSends := &caseSendList{e, writer, nil}
		for _, cfg := range getAllExOptionConfig(e.param.args, fmt.Sprintf("%sExpectCaseSendPass%d", e.pre, idx), true) {
			if err := caseSends.addCaseSendPass(cfg); err != nil {
				warning("Invalid ExpectCaseSendPass%d: %v", idx, err)
			}
		}
		for _, cfg := range getAllExOptionConfig(e.param.args, fmt.Sprintf("%sExpectCaseSendText%d", e.pre, idx), true) {
			if err := caseSends.addCaseSendText(cfg); err != nil {
				warning("Invalid ExpectCaseSendText%d: %v", idx, err)
			}
		}
		question, err := e.waitForPattern(pattern, regex, caseSends)
		if err != nil {
			return
		}
		if e.ctx.Err() != nil {
			return
		}
		sender := e.getExpectSender(idx, question)
		if !sender.sendInput(writer, strconv.Itoa(idx)) {
			return
		}
	}
}

func getExpectCount(args *sshArgs, prefix string) int {
	expectCount := getExOptionConfig(args, prefix+"ExpectCount")
	if expectCount == "" {
		return 0
	}
	count, err := strconv.ParseUint(expectCount, 10, 32)
	if err != nil {
		warning("Invalid ExpectCount [%s]: %v", expectCount, err)
		return 0
	}
	return int(count)
}

func getExpectTimeout(args *sshArgs, prefix string) int {
	expectCount := getExOptionConfig(args, prefix+"ExpectTimeout")
	if expectCount == "" {
		return kDefaultExpectTimeout
	}
	count, err := strconv.ParseUint(expectCount, 10, 32)
	if err != nil {
		warning("Invalid ExpectTimeout [%s]: %v", expectCount, err)
		return kDefaultExpectTimeout
	}
	return int(count)
}

func prepareExpectInteractions(param *sshParam, sessIO *sessionIO) error {
	expectCount := getExpectCount(param.args, "")
	if expectCount <= 0 {
		return nil
	}

	ctx, cancel := context.WithCancelCause(context.Background())
	outReader, outWriter := io.Pipe()
	errReader, errWriter := io.Pipe()
	sessIO.addCleanup(func() {
		cancel(context.Canceled)
		_ = outReader.Close()
		_ = outWriter.Close()
		_ = errReader.Close()
		_ = errWriter.Close()
	})

	serverIn, serverOut, serverErr, err := sessIO.replaceServerStreams(nil, outReader, errReader)
	if err != nil {
		return fmt.Errorf("replace expect streams failed: %v", err)
	}

	expect := &sshExpect{
		param: param,
		ctx:   ctx,
		out:   make(chan []byte, 10),
		err:   make(chan []byte, 10),
	}
	go expect.wrapOutput(serverOut, outWriter, expect.out)
	go expect.wrapOutput(serverErr, errWriter, expect.err)

	sessIO.addAfterOpen(func() {
		var timer *time.Timer
		expectTimeout := getExpectTimeout(param.args, "")
		if expectTimeout > 0 {
			timer = time.AfterFunc(time.Duration(expectTimeout)*time.Second, func() {
				cancel(context.DeadlineExceeded)
			})
		}

		defer func() {
			if timer != nil {
				timer.Stop()
			}
			cancel(context.Canceled)
		}()

		expect.execInteractions(serverIn, expectCount)

		if context.Cause(ctx) == context.DeadlineExceeded {
			warning("expect timeout after %d seconds", expectTimeout)
			// The prompt may be obscured after timeout, trigger a screen refresh.
			sessIO.redrawScreen()
		}
	})

	return nil
}

func execExpectInteractions(sshConn *sshConnection) {
	if err := prepareExpectInteractions(sshConn.param, sshConn.io); err != nil {
		warning("prepare expect interactions failed: %v", err)
		return
	}

	sshConn.io.runAfterOpen()
}

//go:build !windows

/*
MIT License

Copyright (c) 2023-2024 The Trzsz SSH Authors.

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
	"io"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSessionIONotifyTerminalResize(t *testing.T) {
	sessIO := &sessionIO{}
	defer sessIO.Close()

	var (
		firstCalls     int
		delayedCalls   int
		immediateCalls int

		firstSizes     [][2]int
		delayedSizes   [][2]int
		immediateSizes [][2]int
	)

	// Registering before the initial size is known must not invoke the callback.
	sessIO.onTerminalResize(func(width, height int) {
		firstCalls++
		firstSizes = append(firstSizes, [2]int{width, height})
	}, true)
	assert.Zero(t, firstCalls)

	// The first notification initializes the size and invokes the registered callback.
	sessIO.notifyTerminalResize(80, 24)
	assert.Equal(t, 1, firstCalls)
	assert.Equal(t, [][2]int{{80, 24}}, firstSizes)

	width, height, ok := sessIO.terminalSize()
	require.True(t, ok)
	assert.Equal(t, 80, width)
	assert.Equal(t, 24, height)

	// Registering without immediate invocation must not call the callback.
	sessIO.onTerminalResize(func(width, height int) {
		delayedCalls++
		delayedSizes = append(delayedSizes, [2]int{width, height})
	}, false)
	assert.Zero(t, delayedCalls)

	// Registering with immediate invocation must use the cached size.
	sessIO.onTerminalResize(func(width, height int) {
		immediateCalls++
		immediateSizes = append(immediateSizes, [2]int{width, height})
	}, true)
	assert.Equal(t, 1, immediateCalls)
	assert.Equal(t, [][2]int{{80, 24}}, immediateSizes)

	// Repeated notifications with the same size must not invoke callbacks again.
	sessIO.notifyTerminalResize(80, 24)
	assert.Equal(t, 1, firstCalls)
	assert.Zero(t, delayedCalls)
	assert.Equal(t, 1, immediateCalls)

	// A changed size must invoke all registered callbacks.
	sessIO.notifyTerminalResize(100, 40)
	assert.Equal(t, 2, firstCalls)
	assert.Equal(t, 1, delayedCalls)
	assert.Equal(t, 2, immediateCalls)

	assert.Equal(t, [][2]int{{80, 24}, {100, 40}}, firstSizes)
	assert.Equal(t, [][2]int{{100, 40}}, delayedSizes)
	assert.Equal(t, [][2]int{{80, 24}, {100, 40}}, immediateSizes)

	// Repeating the updated size must not invoke callbacks again.
	sessIO.notifyTerminalResize(100, 40)
	assert.Equal(t, 2, firstCalls)
	assert.Equal(t, 1, delayedCalls)
	assert.Equal(t, 2, immediateCalls)

	width, height, ok = sessIO.terminalSize()
	require.True(t, ok)
	assert.Equal(t, 100, width)
	assert.Equal(t, 40, height)

	sessIO.Close()

	// Notifications and callback registrations after Close must have no effect.
	sessIO.notifyTerminalResize(120, 50)

	var afterCloseCalls int
	sessIO.onTerminalResize(func(int, int) {
		afterCloseCalls++
	}, true)

	assert.Zero(t, afterCloseCalls)
	assert.Equal(t, 2, firstCalls)
	assert.Equal(t, 1, delayedCalls)
	assert.Equal(t, 2, immediateCalls)
}

func TestSessionIOCloseWaitsForResize(t *testing.T) {
	sessIO := &sessionIO{}

	callbackStarted := make(chan struct{})
	callbackExited := make(chan struct{})
	releaseCallback := make(chan struct{})
	cleanupDone := make(chan struct{})

	var (
		releaseOnce                  sync.Once
		cleanupRanBeforeCallbackExit bool
	)

	release := func() {
		releaseOnce.Do(func() {
			close(releaseCallback)
		})
	}

	t.Cleanup(func() {
		// Ensure the blocked callback can exit even if the test fails.
		release()
		sessIO.Close()
	})

	sessIO.addCleanup(func() {
		select {
		case <-callbackExited:
		default:
			cleanupRanBeforeCallbackExit = true
		}
		close(cleanupDone)
	})

	sessIO.onTerminalResize(func(int, int) {
		close(callbackStarted)
		defer close(callbackExited)
		<-releaseCallback
	}, false)

	resizeDone := make(chan struct{})
	go func() {
		sessIO.notifyTerminalResize(80, 24)
		close(resizeDone)
	}()

	select {
	case <-callbackStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("resize callback did not start")
	}

	closeDone := make(chan struct{})
	go func() {
		sessIO.Close()
		close(closeDone)
	}()

	// Close must wait until the resize callback releases its lock.
	select {
	case <-closeDone:
		t.Fatal("Close returned while the resize callback was running")
	case <-cleanupDone:
		t.Fatal("cleanup ran while the resize callback was running")
	case <-time.After(50 * time.Millisecond):
	}

	release()

	select {
	case <-callbackExited:
	case <-time.After(5 * time.Second):
		t.Fatal("resize callback did not exit")
	}

	select {
	case <-resizeDone:
	case <-time.After(5 * time.Second):
		t.Fatal("resize notification did not return")
	}

	select {
	case <-cleanupDone:
	case <-time.After(5 * time.Second):
		t.Fatal("cleanup did not run")
	}

	select {
	case <-closeDone:
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not return")
	}

	assert.False(t, cleanupRanBeforeCallbackExit, "cleanup must run after the resize callback exits")
}

func TestSessionIOCleanup(t *testing.T) {
	sessIO := &sessionIO{}

	var order []int

	sessIO.addCleanup(func() {
		order = append(order, 1)
	})
	sessIO.addCleanup(func() {
		order = append(order, 2)
	})
	sessIO.addCleanup(nil)
	sessIO.addCleanup(func() {
		order = append(order, 3)
	})

	sessIO.Close()

	assert.Equal(t, []int{3, 2, 1}, order)

	// Cleanup registered after Close must run immediately.
	sessIO.addCleanup(func() {
		order = append(order, 4)
	})
	assert.Equal(t, []int{3, 2, 1, 4}, order)

	// Close must not run cleanup callbacks again.
	sessIO.Close()
	assert.Equal(t, []int{3, 2, 1, 4}, order)
}

func TestSessionIOAfterOpen(t *testing.T) {
	sessIO := &sessionIO{}
	defer sessIO.Close()

	var order []int

	sessIO.addAfterOpen(func() {
		order = append(order, 1)
	})
	sessIO.addAfterOpen(nil)
	sessIO.addAfterOpen(func() {
		order = append(order, 2)
	})

	assert.Empty(t, order)

	sessIO.runAfterOpen()
	assert.Equal(t, []int{1, 2}, order)

	// Running it again must not execute the same callbacks again.
	sessIO.runAfterOpen()
	assert.Equal(t, []int{1, 2}, order)

	// Callbacks must be discarded when the session is closed before opening.
	closedIO := &sessionIO{}
	var closedCalls int

	closedIO.addAfterOpen(func() {
		closedCalls++
	})
	closedIO.Close()

	closedIO.runAfterOpen()
	closedIO.addAfterOpen(func() {
		closedCalls++
	})

	assert.Zero(t, closedCalls)
}

func TestSessionIOReplaceServerStreams(t *testing.T) {
	oldInReader, oldIn := io.Pipe()
	newInReader, newIn := io.Pipe()
	defer func() {
		_ = oldInReader.Close()
		_ = newInReader.Close()
	}()

	oldOut := strings.NewReader("old stdout")
	oldErr := strings.NewReader("old stderr")
	newOut := strings.NewReader("new stdout")
	newErr := strings.NewReader("new stderr")

	sessIO := &sessionIO{
		serverIn:  oldIn,
		serverOut: oldOut,
		serverErr: oldErr,
	}
	defer sessIO.Close()

	// Replace all streams and return the previous ones.
	gotIn, gotOut, gotErr, err := sessIO.replaceServerStreams(newIn, newOut, newErr)
	require.NoError(t, err)

	assert.Same(t, oldIn, gotIn)
	assert.Same(t, oldOut, gotOut)
	assert.Same(t, oldErr, gotErr)

	assert.Same(t, newIn, sessIO.serverIn)
	assert.Same(t, newOut, sessIO.serverOut)
	assert.Same(t, newErr, sessIO.serverErr)

	// Nil arguments must leave the corresponding streams unchanged.
	nextErr := strings.NewReader("next stderr")
	gotIn, gotOut, gotErr, err = sessIO.replaceServerStreams(nil, nil, nextErr)
	require.NoError(t, err)

	assert.Same(t, newIn, gotIn)
	assert.Same(t, newOut, gotOut)
	assert.Same(t, newErr, gotErr)

	assert.Same(t, newIn, sessIO.serverIn)
	assert.Same(t, newOut, sessIO.serverOut)
	assert.Same(t, nextErr, sessIO.serverErr)

	// Replacing streams after Close must fail without changing them.
	sessIO.Close()

	gotIn, gotOut, gotErr, err = sessIO.replaceServerStreams(oldIn, oldOut, oldErr)
	require.ErrorIs(t, err, errSessionIOClosed)

	assert.Nil(t, gotIn)
	assert.Nil(t, gotOut)
	assert.Nil(t, gotErr)

	assert.Same(t, newIn, sessIO.serverIn)
	assert.Same(t, newOut, sessIO.serverOut)
	assert.Same(t, nextErr, sessIO.serverErr)
}

func TestPassengerPTYInputClose(t *testing.T) {
	sessIO := &sessionIO{}
	require.NoError(t, sessIO.initPassengerPTY())
	t.Cleanup(sessIO.Close)

	master := sessIO.passengerMaster
	slave := sessIO.passengerSlave
	require.NotNil(t, master)
	require.NotNil(t, slave)

	// Closing the input side must not close the shared PTY master.
	require.NoError(t, sessIO.serverIn.Close())

	payload := []byte("pty output")
	n, err := slave.Write(payload)
	require.NoError(t, err)
	require.Equal(t, len(payload), n)

	output := make([]byte, len(payload))
	n, err = io.ReadFull(sessIO.serverOut, output)
	require.NoError(t, err)
	require.Equal(t, len(payload), n)
	assert.Equal(t, payload, output)

	// The PTY master remains owned by sessionIO and is closed with the session.
	sessIO.Close()
	_, err = master.Write([]byte("x"))
	require.ErrorIs(t, err, os.ErrClosed)
}

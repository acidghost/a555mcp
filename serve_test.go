package main

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestBridgeWriteCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		entered := make(chan struct{}, 2)
		aborted := make(chan struct{}, 2)
		conn := &bridgeCommandConn{
			Connection: blockedWriter{entered: entered, release: release},
			writeSlot:  make(chan struct{}, 1),
			abortWrite: func() { aborted <- struct{}{} },
		}
		activeCtx, cancelActive := context.WithCancel(context.Background())
		defer cancelActive()
		active := make(chan error, 1)
		go func() { active <- conn.Write(activeCtx, &jsonrpc.Request{}) }()
		<-entered

		queuedCtx, cancelQueued := context.WithCancel(context.Background())
		defer cancelQueued()
		queued := make(chan error, 1)
		go func() { queued <- conn.Write(queuedCtx, &jsonrpc.Request{}) }()
		synctest.Wait()
		cancelQueued()
		cancelActive()
		synctest.Wait()

		select {
		case err := <-queued:
			if !errors.Is(err, context.Canceled) {
				t.Errorf("queued write returned %v, want context canceled", err)
			}
		default:
			t.Error("canceled queued write did not return")
		}
		if len(aborted) > 0 {
			t.Error("request cancellation aborted the shared transport")
		}
		if len(entered) > 0 {
			t.Error("queued write reached the active writer")
		}
		close(release)
		if err := <-active; err != nil {
			t.Errorf("active write did not finish: %v", err)
		}
	})
}

func TestBridgeWriteWatchdog(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		aborted := make(chan struct{})
		conn := &bridgeCommandConn{
			Connection: blockedWriter{entered: make(chan struct{}, 1), release: aborted},
			writeSlot:  make(chan struct{}, 1),
			abortWrite: func() { close(aborted) },
		}
		if err := conn.Write(context.Background(), &jsonrpc.Request{}); err != nil {
			t.Fatal(err)
		}
		select {
		case <-aborted:
		default:
			t.Fatal("stalled pipe did not trigger the watchdog")
		}
	})
}

type blockedWriter struct {
	mcp.Connection
	entered chan<- struct{}
	release <-chan struct{}
}

func (w blockedWriter) Write(context.Context, jsonrpc.Message) error {
	w.entered <- struct{}{}
	<-w.release
	return nil
}

package main

import (
	"context"
	"net"
	"net/http"
	"testing"
	"time"
)

type shutdownListener struct {
	closed chan struct{}
	addr   net.TCPAddr
}

func (l *shutdownListener) Accept() (net.Conn, error) {
	<-l.closed
	return nil, net.ErrClosed
}

func (l *shutdownListener) Addr() net.Addr { return &l.addr }

func (l *shutdownListener) Close() error {
	close(l.closed)
	return nil
}

func TestServeShutsDownWhenCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	started := make(chan struct{})
	listener := &shutdownListener{closed: make(chan struct{})}
	server := &http.Server{BaseContext: func(net.Listener) context.Context {
		close(started)
		return context.Background()
	}}
	done := make(chan error, 1)
	go func() { done <- serve(ctx, server, listener) }()
	select {
	case <-started:
		cancel()
	case <-time.After(5 * time.Second):
		t.Fatal("server did not start")
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("canceled server did not shut down")
	}
}

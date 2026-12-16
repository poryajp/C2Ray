package relay

import (
	"bytes"
	"context"
	"io"
	"net"
	"testing"
	"time"
)

func TestRelay_BidirectionalAndHalfClose(t *testing.T) {
	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upLn.Close()

	midLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer midLn.Close()

	upDone := make(chan []byte, 1)
	go func() {
		uc, err := upLn.Accept()
		if err != nil {
			upDone <- nil
			return
		}
		defer uc.Close()
		data, _ := io.ReadAll(uc)
		_, _ = uc.Write([]byte("ACK:"))
		_, _ = uc.Write(data)
		upDone <- data
	}()

	relayErrCh := make(chan error, 1)
	go func() {
		mc, err := midLn.Accept()
		if err != nil {
			relayErrCh <- err
			return
		}
		defer mc.Close()
		uc, err := net.Dial("tcp", upLn.Addr().String())
		if err != nil {
			relayErrCh <- err
			return
		}
		defer uc.Close()

		_, rerr := Relay(context.Background(), mc, uc)
		relayErrCh <- rerr
	}()

	cc, err := net.Dial("tcp", midLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close()

	msg := []byte("hello-sni-spoof")
	if _, err := cc.Write(msg); err != nil {
		t.Fatal(err)
	}
	if err := cc.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}

	_ = cc.SetReadDeadline(time.Now().Add(3 * time.Second))
	resp, err := io.ReadAll(cc)
	if err != nil {
		t.Fatalf("ReadAll failed: %v", err)
	}
	if !bytes.Equal(resp, []byte("ACK:hello-sni-spoof")) {
		t.Fatalf("got %q", resp)
	}
	if upGot := <-upDone; !bytes.Equal(upGot, msg) {
		t.Fatalf("upstream got %q", upGot)
	}
	if rerr := <-relayErrCh; rerr != nil {
		t.Fatalf("Relay error: %v", rerr)
	}
}

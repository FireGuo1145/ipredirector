package proto

import (
	"bytes"
	"net"
	"testing"
)

func TestHandshakeAndFraming(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	token := "change-me-token"
	pubIP := net.ParseIP("203.0.113.10").To4()

	errCh := make(chan error, 1)
	var srvSess *Session
	go func() {
		var err error
		srvSess, err = ServerHandshake(c2, token, pubIP, 1380)
		errCh <- err
	}()

	cliSess, res, err := ClientHandshake(c1, token)
	if err != nil {
		t.Fatalf("client handshake failed: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("server handshake failed: %v", err)
	}
	if !res.PublicIP.Equal(pubIP) || res.MTU != 1380 {
		t.Fatalf("unexpected handshake result: %+v", res)
	}

	// Client -> Server
	msg := []byte("hello encrypted ipv4 packet")
	go func() {
		_ = cliSess.WriteFrame(FrameData, msg)
	}()
	buf := make([]byte, 256)
	ft, n, err := srvSess.ReadFrame(buf)
	if err != nil || ft != FrameData || !bytes.Equal(buf[:n], msg) {
		t.Fatalf("c2s frame mismatch: ft=%d n=%d err=%v", ft, n, err)
	}

	// Server -> Client
	reply := []byte("return packet from internet")
	go func() {
		_ = srvSess.WriteFrame(FrameData, reply)
	}()
	ft, n, err = cliSess.ReadFrame(buf)
	if err != nil || ft != FrameData || !bytes.Equal(buf[:n], reply) {
		t.Fatalf("s2c frame mismatch: ft=%d n=%d err=%v", ft, n, err)
	}
}

func TestHandshakeBadToken(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	errCh := make(chan error, 1)
	go func() {
		_, err := ServerHandshake(c2, "correct", net.ParseIP("203.0.113.10"), 1380)
		_ = c2.Close()
		errCh <- err
	}()

	_, _, cliErr := ClientHandshake(c1, "wrong")
	srvErr := <-errCh
	if cliErr == nil || srvErr == nil {
		t.Fatalf("expected auth failure, got cliErr=%v srvErr=%v", cliErr, srvErr)
	}
}

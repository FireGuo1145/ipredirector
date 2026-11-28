package proto

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

const (
	FrameData byte = 0x01
	FramePing byte = 0x02
	FramePong byte = 0x03

	MaxPayloadSize = 65535
)

// HandshakeResult contains parameters negotiated from server to client.
type HandshakeResult struct {
	PublicIP net.IP
	MTU      int
}

// Session is an encrypted, framed bidirectional tunnel over a net.Conn.
type Session struct {
	conn net.Conn
	r    *bufio.Reader
	w    *bufio.Writer

	rxAEAD cipher.AEAD
	txAEAD cipher.AEAD

	rxSeq uint64
	txSeq uint64

	wMu sync.Mutex
	rMu sync.Mutex

	rxBuf []byte
}

func deriveKey(label, token string, clientSalt, serverSalt []byte) []byte {
	h := sha256.New()
	h.Write([]byte(label))
	h.Write([]byte(token))
	h.Write(clientSalt)
	h.Write(serverSalt)
	return h.Sum(nil)
}

func authDigest(token string, salt []byte) []byte {
	h := sha256.New()
	h.Write([]byte("ipr-auth-v1"))
	h.Write([]byte(token))
	h.Write(salt)
	return h.Sum(nil)
}

func newAEAD(key []byte) (cipher.AEAD, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(blk)
}

// ClientHandshake performs the client side of the authenticated tunnel handshake.
func ClientHandshake(conn net.Conn, token string) (*Session, HandshakeResult, error) {
	var res HandshakeResult
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	defer func() { _ = conn.SetDeadline(time.Time{}) }()

	cSalt := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, cSalt); err != nil {
		return nil, res, err
	}
	cMac := authDigest(token, cSalt)

	hello := make([]byte, 64)
	copy(hello[:32], cSalt)
	copy(hello[32:], cMac)
	if _, err := conn.Write(hello); err != nil {
		return nil, res, fmt.Errorf("write client hello: %w", err)
	}

	// Server reply: 32B serverSalt + 32B serverMac + 4B IPv4 + 2B MTU = 70 bytes
	reply := make([]byte, 70)
	if _, err := io.ReadFull(conn, reply); err != nil {
		return nil, res, fmt.Errorf("read server hello: %w", err)
	}
	sSalt := reply[:32]
	sMac := reply[32:64]
	expectedSMac := authDigest(token, append(append([]byte{}, cSalt...), sSalt...))
	if subtle.ConstantTimeCompare(sMac, expectedSMac) != 1 {
		return nil, res, errors.New("server authentication failed")
	}

	ip := make(net.IP, 4)
	copy(ip, reply[64:68])
	mtu := int(binary.BigEndian.Uint16(reply[68:70]))
	res = HandshakeResult{PublicIP: ip, MTU: mtu}

	txAEAD, err := newAEAD(deriveKey("c2s", token, cSalt, sSalt))
	if err != nil {
		return nil, res, err
	}
	rxAEAD, err := newAEAD(deriveKey("s2c", token, cSalt, sSalt))
	if err != nil {
		return nil, res, err
	}

	return &Session{
		conn:   conn,
		r:      bufio.NewReaderSize(conn, 64*1024),
		w:      bufio.NewWriterSize(conn, 64*1024),
		rxAEAD: rxAEAD,
		txAEAD: txAEAD,
		rxBuf:  make([]byte, MaxPayloadSize+64),
	}, res, nil
}

// ServerHandshake performs the server side of the authenticated tunnel handshake.
func ServerHandshake(conn net.Conn, token string, publicIP net.IP, mtu int) (*Session, error) {
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	defer func() { _ = conn.SetDeadline(time.Time{}) }()

	ip4 := publicIP.To4()
	if ip4 == nil {
		return nil, errors.New("publicIP must be IPv4")
	}

	hello := make([]byte, 64)
	if _, err := io.ReadFull(conn, hello); err != nil {
		return nil, fmt.Errorf("read client hello: %w", err)
	}
	cSalt := hello[:32]
	cMac := hello[32:]
	expectedCMac := authDigest(token, cSalt)
	if subtle.ConstantTimeCompare(cMac, expectedCMac) != 1 {
		return nil, errors.New("client authentication failed")
	}

	sSalt := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, sSalt); err != nil {
		return nil, err
	}
	sMac := authDigest(token, append(append([]byte{}, cSalt...), sSalt...))

	reply := make([]byte, 70)
	copy(reply[:32], sSalt)
	copy(reply[32:64], sMac)
	copy(reply[64:68], ip4)
	binary.BigEndian.PutUint16(reply[68:70], uint16(mtu))
	if _, err := conn.Write(reply); err != nil {
		return nil, fmt.Errorf("write server hello: %w", err)
	}

	rxAEAD, err := newAEAD(deriveKey("c2s", token, cSalt, sSalt))
	if err != nil {
		return nil, err
	}
	txAEAD, err := newAEAD(deriveKey("s2c", token, cSalt, sSalt))
	if err != nil {
		return nil, err
	}

	return &Session{
		conn:   conn,
		r:      bufio.NewReaderSize(conn, 64*1024),
		w:      bufio.NewWriterSize(conn, 64*1024),
		rxAEAD: rxAEAD,
		txAEAD: txAEAD,
		rxBuf:  make([]byte, MaxPayloadSize+64),
	}, nil
}

// WriteFrame encrypts and writes a single typed frame.
func (s *Session) WriteFrame(frameType byte, payload []byte) error {
	if len(payload) > MaxPayloadSize-1 {
		return errors.New("payload too large")
	}
	s.wMu.Lock()
	defer s.wMu.Unlock()

	s.txSeq++
	var nonce [12]byte
	binary.BigEndian.PutUint64(nonce[4:], s.txSeq)

	plain := make([]byte, 1+len(payload))
	plain[0] = frameType
	copy(plain[1:], payload)

	sealed := s.txAEAD.Seal(nil, nonce[:], plain, nil)
	var hdr [2]byte
	binary.BigEndian.PutUint16(hdr[:], uint16(len(sealed)))

	_ = s.conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
	if _, err := s.w.Write(hdr[:]); err != nil {
		return err
	}
	if _, err := s.w.Write(sealed); err != nil {
		return err
	}
	return s.w.Flush()
}

// ReadFrame reads and decrypts a single typed frame into dst.
func (s *Session) ReadFrame(dst []byte) (byte, int, error) {
	s.rMu.Lock()
	defer s.rMu.Unlock()

	_ = s.conn.SetReadDeadline(time.Now().Add(45 * time.Second))
	var hdr [2]byte
	if _, err := io.ReadFull(s.r, hdr[:]); err != nil {
		return 0, 0, err
	}
	ctLen := int(binary.BigEndian.Uint16(hdr[:]))
	if ctLen < s.rxAEAD.Overhead()+1 || ctLen > len(s.rxBuf) {
		return 0, 0, fmt.Errorf("invalid frame length: %d", ctLen)
	}
	ct := s.rxBuf[:ctLen]
	if _, err := io.ReadFull(s.r, ct); err != nil {
		return 0, 0, err
	}

	s.rxSeq++
	var nonce [12]byte
	binary.BigEndian.PutUint64(nonce[4:], s.rxSeq)

	plain, err := s.rxAEAD.Open(ct[:0], nonce[:], ct, nil)
	if err != nil {
		return 0, 0, fmt.Errorf("decrypt frame: %w", err)
	}
	frameType := plain[0]
	n := copy(dst, plain[1:])
	return frameType, n, nil
}

func (s *Session) Close() error {
	return s.conn.Close()
}

func (s *Session) RemoteAddr() net.Addr {
	return s.conn.RemoteAddr()
}

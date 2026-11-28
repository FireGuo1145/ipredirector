package proto

import (
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
)

const (
	UDPFrameData      byte = 0x01
	UDPFramePing      byte = 0x02
	UDPFramePong      byte = 0x03
	UDPFrameHello     byte = 0x10
	UDPFrameHelloResp byte = 0x11

	// Header: 1B type + 4B sessionID + 8B seq = 13 bytes (+ 16B GCM tag = 29B total overhead)
	UDPHeaderSize = 13
)

// UDPCipher holds directional AES-256-GCM state for zero-allocation UDP datagram encryption.
type UDPCipher struct {
	SessionID uint32
	rxAEAD    cipher.AEAD
	txAEAD    cipher.AEAD
	txSeq     atomic.Uint64
	txMu      sync.Mutex
	txScratch []byte
}

// BuildUDPHello creates a 65-byte client handshake datagram and returns it along with clientSalt.
func BuildUDPHello(token string) (pkt []byte, cSalt []byte, err error) {
	cSalt = make([]byte, 32)
	if _, err = io.ReadFull(rand.Reader, cSalt); err != nil {
		return nil, nil, err
	}
	cMac := authDigest(token, cSalt)
	pkt = make([]byte, 65)
	pkt[0] = UDPFrameHello
	copy(pkt[1:33], cSalt)
	copy(pkt[33:65], cMac)
	return pkt, cSalt, nil
}

// HandleUDPHello verifies a client hello datagram, derives keys, and returns the 75-byte reply + UDPCipher.
func HandleUDPHello(pkt []byte, token string, publicIP net.IP, mtu int) ([]byte, *UDPCipher, error) {
	if len(pkt) != 65 || pkt[0] != UDPFrameHello {
		return nil, nil, errors.New("invalid hello packet")
	}
	ip4 := publicIP.To4()
	if ip4 == nil {
		return nil, nil, errors.New("publicIP must be IPv4")
	}

	cSalt := pkt[1:33]
	cMac := pkt[33:65]
	expectedCMac := authDigest(token, cSalt)
	if subtle.ConstantTimeCompare(cMac, expectedCMac) != 1 {
		return nil, nil, errors.New("client authentication failed")
	}

	sSalt := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, sSalt); err != nil {
		return nil, nil, err
	}
	var sidBytes [4]byte
	if _, err := io.ReadFull(rand.Reader, sidBytes[:]); err != nil {
		return nil, nil, err
	}
	sid := binary.BigEndian.Uint32(sidBytes[:])
	if sid == 0 {
		sid = 1
	}

	sMac := authDigest(token, append(append([]byte{}, cSalt...), sSalt...))

	reply := make([]byte, 75)
	reply[0] = UDPFrameHelloResp
	copy(reply[1:33], sSalt)
	copy(reply[33:65], sMac)
	binary.BigEndian.PutUint32(reply[65:69], sid)
	copy(reply[69:73], ip4)
	binary.BigEndian.PutUint16(reply[73:75], uint16(mtu))

	rxAEAD, err := newAEAD(deriveKey("c2s-udp", token, cSalt, sSalt))
	if err != nil {
		return nil, nil, err
	}
	txAEAD, err := newAEAD(deriveKey("s2c-udp", token, cSalt, sSalt))
	if err != nil {
		return nil, nil, err
	}

	return reply, &UDPCipher{
		SessionID: sid,
		rxAEAD:    rxAEAD,
		txAEAD:    txAEAD,
		txScratch: make([]byte, 0, 2048),
	}, nil
}

// ParseUDPHelloResp verifies a server hello response and returns the UDPCipher + negotiated params.
func ParseUDPHelloResp(pkt []byte, token string, cSalt []byte) (*UDPCipher, HandshakeResult, error) {
	var res HandshakeResult
	if len(pkt) != 75 || pkt[0] != UDPFrameHelloResp {
		return nil, res, errors.New("invalid hello response")
	}
	sSalt := pkt[1:33]
	sMac := pkt[33:65]
	expectedSMac := authDigest(token, append(append([]byte{}, cSalt...), sSalt...))
	if subtle.ConstantTimeCompare(sMac, expectedSMac) != 1 {
		return nil, res, errors.New("server authentication failed")
	}

	sid := binary.BigEndian.Uint32(pkt[65:69])
	ip := make(net.IP, 4)
	copy(ip, pkt[69:73])
	mtu := int(binary.BigEndian.Uint16(pkt[73:75]))
	res = HandshakeResult{PublicIP: ip, MTU: mtu}

	txAEAD, err := newAEAD(deriveKey("c2s-udp", token, cSalt, sSalt))
	if err != nil {
		return nil, res, err
	}
	rxAEAD, err := newAEAD(deriveKey("s2c-udp", token, cSalt, sSalt))
	if err != nil {
		return nil, res, err
	}

	return &UDPCipher{
		SessionID: sid,
		rxAEAD:    rxAEAD,
		txAEAD:    txAEAD,
		txScratch: make([]byte, 0, 2048),
	}, res, nil
}

// SealDatagram encrypts payload into dst (returning the resulting slice, zero allocations when cap(dst) is sufficient).
func (u *UDPCipher) SealDatagram(dst []byte, frameType byte, payload []byte) []byte {
	seq := u.txSeq.Add(1)
	if cap(dst) < UDPHeaderSize+len(payload)+u.txAEAD.Overhead() {
		dst = make([]byte, UDPHeaderSize, UDPHeaderSize+len(payload)+u.txAEAD.Overhead())
	} else {
		dst = dst[:UDPHeaderSize]
	}
	dst[0] = frameType
	binary.BigEndian.PutUint32(dst[1:5], u.SessionID)
	binary.BigEndian.PutUint64(dst[5:13], seq)

	var nonce [12]byte
	binary.BigEndian.PutUint32(nonce[0:4], u.SessionID)
	binary.BigEndian.PutUint64(nonce[4:12], seq)

	return u.txAEAD.Seal(dst, nonce[:], payload, dst[:UDPHeaderSize])
}

// OpenDatagram decrypts a received UDP datagram into dst and returns (frameType, payloadSlice, error).
func (u *UDPCipher) OpenDatagram(dst, pkt []byte) (byte, []byte, error) {
	if len(pkt) < UDPHeaderSize+u.rxAEAD.Overhead() {
		return 0, nil, errors.New("datagram too short")
	}
	sid := binary.BigEndian.Uint32(pkt[1:5])
	if sid != u.SessionID {
		return 0, nil, fmt.Errorf("session id mismatch")
	}
	seq := binary.BigEndian.Uint64(pkt[5:13])
	var nonce [12]byte
	binary.BigEndian.PutUint32(nonce[0:4], sid)
	binary.BigEndian.PutUint64(nonce[4:12], seq)

	plain, err := u.rxAEAD.Open(dst[:0], nonce[:], pkt[UDPHeaderSize:], pkt[:UDPHeaderSize])
	if err != nil {
		return 0, nil, err
	}
	return pkt[0], plain, nil
}

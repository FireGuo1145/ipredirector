//go:build linux

package tun

import (
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

const (
	iffTun  = 0x0001
	iffNoPI = 0x1000
	tunSetIFF = 0x400454ca
)

type ifReq struct {
	Name  [16]byte
	Flags uint16
	_     [22]byte
}

// Device represents a Linux TUN interface.
type Device struct {
	name string
	file *os.File
}

// Open creates or attaches to a Linux TUN device with the given name.
func Open(name string) (*Device, error) {
	if len(name) >= 16 {
		return nil, fmt.Errorf("tun name %q too long (max 15 chars)", name)
	}
	f, err := os.OpenFile("/dev/net/tun", os.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("open /dev/net/tun: %w", err)
	}

	var req ifReq
	copy(req.Name[:], name)
	req.Flags = iffTun | iffNoPI

	_, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL,
		f.Fd(),
		uintptr(tunSetIFF),
		uintptr(unsafe.Pointer(&req)),
	)
	if errno != 0 {
		_ = f.Close()
		return nil, fmt.Errorf("ioctl TUNSETIFF(%s): %w", name, errno)
	}

	actualName := string(req.Name[:])
	for i, b := range req.Name {
		if b == 0 {
			actualName = string(req.Name[:i])
			break
		}
	}

	return &Device{name: actualName, file: f}, nil
}

func (d *Device) Name() string {
	return d.name
}

func (d *Device) Read(p []byte) (int, error) {
	return d.file.Read(p)
}

func (d *Device) Write(p []byte) (int, error) {
	return d.file.Write(p)
}

func (d *Device) Close() error {
	return d.file.Close()
}

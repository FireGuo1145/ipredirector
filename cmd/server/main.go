//go:build linux

package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"ipredirector/pkg/proto"
	"ipredirector/pkg/tun"
)

type serverConfig struct {
	protoMode    string
	listenAddr   string
	listenPort   string
	token        string
	publicIP     string
	privateIP    string
	iface        string
	tunName      string
	mtu          int
	excludePorts string
}

func runCmd(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %w (%s)", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func runCmdIgnoreErr(name string, args ...string) {
	_ = exec.Command(name, args...).Run()
}

func detectInterfaceIPv4(ifaceName string) (string, error) {
	ifi, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return "", err
	}
	addrs, err := ifi.Addrs()
	if err != nil {
		return "", err
	}
	for _, a := range addrs {
		if ipnet, ok := a.(*net.IPNet); ok {
			if ip4 := ipnet.IP.To4(); ip4 != nil {
				return ip4.String(), nil
			}
		}
	}
	return "", fmt.Errorf("no IPv4 address found on %s", ifaceName)
}

func setupBaseNetwork(cfg serverConfig) error {
	if err := runCmd("ip", "addr", "replace", "10.200.0.1/30", "dev", cfg.tunName); err != nil {
		return err
	}
	if err := runCmd("ip", "link", "set", "dev", cfg.tunName, "mtu", fmt.Sprintf("%d", cfg.mtu), "txqueuelen", "2000", "up"); err != nil {
		return err
	}
	if err := runCmd("ip", "route", "replace", cfg.publicIP+"/32", "dev", cfg.tunName); err != nil {
		return err
	}

	for _, kv := range []string{
		"net.ipv4.ip_forward=1",
		"net.ipv4.conf.all.rp_filter=0",
		"net.ipv4.conf." + cfg.iface + ".rp_filter=0",
		"net.ipv4.conf." + cfg.tunName + ".rp_filter=0",
	} {
		if err := runCmd("sysctl", "-w", kv); err != nil {
			return err
		}
	}

	cleanupIptables(cfg)

	if err := runCmd("iptables", "-N", "IPR_FWD"); err != nil {
		return err
	}
	if err := runCmd("iptables", "-A", "IPR_FWD", "-i", cfg.iface, "-o", cfg.tunName, "-j", "ACCEPT"); err != nil {
		return err
	}
	if err := runCmd("iptables", "-A", "IPR_FWD", "-i", cfg.tunName, "-o", cfg.iface, "-j", "ACCEPT"); err != nil {
		return err
	}
	if err := runCmd("iptables", "-I", "FORWARD", "1", "-j", "IPR_FWD"); err != nil {
		return err
	}

	if err := runCmd("iptables", "-t", "nat", "-N", "IPR_POST"); err != nil {
		return err
	}
	if err := runCmd("iptables", "-t", "nat", "-A", "IPR_POST", "-s", cfg.publicIP+"/32", "-o", cfg.iface, "-j", "SNAT", "--to-source", cfg.privateIP); err != nil {
		return err
	}
	if err := runCmd("iptables", "-t", "nat", "-I", "POSTROUTING", "1", "-j", "IPR_POST"); err != nil {
		return err
	}

	if err := runCmd("iptables", "-t", "nat", "-N", "IPR_PRE"); err != nil {
		return err
	}
	if err := runCmd("iptables", "-t", "nat", "-I", "PREROUTING", "1", "-j", "IPR_PRE"); err != nil {
		return err
	}

	if err := runCmd("iptables", "-t", "mangle", "-N", "IPR_MSS"); err != nil {
		return err
	}
	if err := runCmd("iptables", "-t", "mangle", "-A", "IPR_MSS", "-o", cfg.tunName, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu"); err != nil {
		return err
	}
	if err := runCmd("iptables", "-t", "mangle", "-A", "IPR_MSS", "-i", cfg.tunName, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu"); err != nil {
		return err
	}
	if err := runCmd("iptables", "-t", "mangle", "-I", "FORWARD", "1", "-j", "IPR_MSS"); err != nil {
		return err
	}

	return nil
}

func activateRedirect(cfg serverConfig) error {
	runCmdIgnoreErr("iptables", "-t", "nat", "-F", "IPR_PRE")
	if cfg.excludePorts != "" {
		if err := runCmd("iptables", "-t", "nat", "-A", "IPR_PRE", "-i", cfg.iface, "-p", "tcp", "-m", "multiport", "--dports", cfg.excludePorts, "-j", "RETURN"); err != nil {
			return err
		}
	}
	if cfg.protoMode == "udp" {
		if err := runCmd("iptables", "-t", "nat", "-A", "IPR_PRE", "-i", cfg.iface, "-p", "udp", "--dport", cfg.listenPort, "-j", "RETURN"); err != nil {
			return err
		}
	}
	if err := runCmd("iptables", "-t", "nat", "-A", "IPR_PRE", "-i", cfg.iface, "-p", "tcp", "-j", "DNAT", "--to-destination", cfg.publicIP); err != nil {
		return err
	}
	if err := runCmd("iptables", "-t", "nat", "-A", "IPR_PRE", "-i", cfg.iface, "-p", "udp", "-j", "DNAT", "--to-destination", cfg.publicIP); err != nil {
		return err
	}
	if err := runCmd("iptables", "-t", "nat", "-A", "IPR_PRE", "-i", cfg.iface, "-p", "icmp", "-j", "DNAT", "--to-destination", cfg.publicIP); err != nil {
		return err
	}
	return nil
}

func deactivateRedirect() {
	runCmdIgnoreErr("iptables", "-t", "nat", "-F", "IPR_PRE")
}

func cleanupIptables(cfg serverConfig) {
	runCmdIgnoreErr("iptables", "-D", "FORWARD", "-j", "IPR_FWD")
	runCmdIgnoreErr("iptables", "-F", "IPR_FWD")
	runCmdIgnoreErr("iptables", "-X", "IPR_FWD")

	runCmdIgnoreErr("iptables", "-t", "nat", "-D", "PREROUTING", "-j", "IPR_PRE")
	runCmdIgnoreErr("iptables", "-t", "nat", "-F", "IPR_PRE")
	runCmdIgnoreErr("iptables", "-t", "nat", "-X", "IPR_PRE")

	runCmdIgnoreErr("iptables", "-t", "nat", "-D", "POSTROUTING", "-j", "IPR_POST")
	runCmdIgnoreErr("iptables", "-t", "nat", "-F", "IPR_POST")
	runCmdIgnoreErr("iptables", "-t", "nat", "-X", "IPR_POST")

	runCmdIgnoreErr("iptables", "-t", "mangle", "-D", "FORWARD", "-j", "IPR_MSS")
	runCmdIgnoreErr("iptables", "-t", "mangle", "-F", "IPR_MSS")
	runCmdIgnoreErr("iptables", "-t", "mangle", "-X", "IPR_MSS")
}

func runUDPServer(ctx context.Context, cfg serverConfig, pubIP net.IP, tunDev *tun.Device) {
	udpAddr, err := net.ResolveUDPAddr("udp4", cfg.listenAddr)
	if err != nil {
		log.Fatalf("resolve udp %s: %v", cfg.listenAddr, err)
	}
	conn, err := net.ListenUDP("udp4", udpAddr)
	if err != nil {
		log.Fatalf("listen udp %s: %v", cfg.listenAddr, err)
	}
	defer conn.Close()
	_ = conn.SetReadBuffer(8 << 20)
	_ = conn.SetWriteBuffer(8 << 20)

	log.Printf("ipredirector UDP server listening on %s (public=%s, private=%s, iface=%s, tun=%s, mtu=%d, excludeTCP=%s)",
		cfg.listenAddr, cfg.publicIP, cfg.privateIP, cfg.iface, cfg.tunName, cfg.mtu, cfg.excludePorts)

	type udpClient struct {
		cipher   *proto.UDPCipher
		addr     *net.UDPAddr
		lastSeen atomic.Int64
	}

	var (
		mu     sync.RWMutex
		active *udpClient
	)

	go func() {
		<-ctx.Done()
		_ = conn.Close()
	}()

	// Timeout watchdog: deactivate redirect if client goes silent for 45s
	go func() {
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				mu.Lock()
				if active != nil && time.Since(time.Unix(0, active.lastSeen.Load())) > 45*time.Second {
					log.Printf("UDP client %s timed out -> deactivating redirect", active.addr)
					active = nil
					deactivateRedirect()
				}
				mu.Unlock()
			case <-ctx.Done():
				return
			}
		}
	}()

	// TUN -> UDP client (zero per-packet allocation)
	go func() {
		tunBuf := make([]byte, 65535)
		outBuf := make([]byte, 0, 2048)
		for {
			n, err := tunDev.Read(tunBuf)
			if err != nil {
				return
			}
			if n < 20 || (tunBuf[0]>>4) != 4 {
				continue
			}
			mu.RLock()
			c := active
			var peer *net.UDPAddr
			var ciph *proto.UDPCipher
			if c != nil {
				peer = c.addr
				ciph = c.cipher
			}
			mu.RUnlock()
			if ciph == nil || peer == nil {
				continue
			}
			outBuf = ciph.SealDatagram(outBuf[:0], proto.UDPFrameData, tunBuf[:n])
			_, _ = conn.WriteToUDP(outBuf, peer)
		}
	}()

	// UDP client -> TUN
	rxBuf := make([]byte, 65535)
	plainBuf := make([]byte, 0, 2048)
	pongBuf := make([]byte, 0, 128)
	for {
		n, raddr, err := conn.ReadFromUDP(rxBuf)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		if n < 1 {
			continue
		}
		pkt := rxBuf[:n]
		if pkt[0] == proto.UDPFrameHello {
			reply, ciph, err := proto.HandleUDPHello(pkt, cfg.token, pubIP, cfg.mtu)
			if err != nil {
				log.Printf("UDP handshake failed from %s: %v", raddr, err)
				continue
			}
			_, _ = conn.WriteToUDP(reply, raddr)
			c := &udpClient{cipher: ciph, addr: raddr}
			c.lastSeen.Store(time.Now().UnixNano())

			mu.Lock()
			active = c
			if err := activateRedirect(cfg); err != nil {
				log.Printf("activate redirect failed: %v", err)
			}
			mu.Unlock()
			log.Printf("UDP client connected from %s (sid=%d) -> activating full IP redirect for %s", raddr, ciph.SessionID, cfg.publicIP)
			continue
		}

		mu.RLock()
		c := active
		mu.RUnlock()
		if c == nil {
			continue
		}
		ft, plain, err := c.cipher.OpenDatagram(plainBuf[:0], pkt)
		if err != nil {
			continue
		}
		c.lastSeen.Store(time.Now().UnixNano())
		// Seamless roaming if client NAT port/IP changed
		if !c.addr.IP.Equal(raddr.IP) || c.addr.Port != raddr.Port {
			mu.Lock()
			if active == c {
				c.addr = raddr
			}
			mu.Unlock()
		}

		switch ft {
		case proto.UDPFrameData:
			if len(plain) >= 20 && (plain[0]>>4) == 4 {
				_, _ = tunDev.Write(plain)
			}
		case proto.UDPFramePing:
			pongBuf = c.cipher.SealDatagram(pongBuf[:0], proto.UDPFramePong, nil)
			_, _ = conn.WriteToUDP(pongBuf, raddr)
		case proto.UDPFramePong:
		}
	}
}

func runTCPServer(ctx context.Context, cfg serverConfig, pubIP net.IP, tunDev *tun.Device) {
	ln, err := net.Listen("tcp", cfg.listenAddr)
	if err != nil {
		log.Fatalf("listen %s: %v", cfg.listenAddr, err)
	}
	defer ln.Close()

	log.Printf("ipredirector TCP server listening on %s (public=%s, private=%s, iface=%s, tun=%s, mtu=%d, excludeTCP=%s)",
		cfg.listenAddr, cfg.publicIP, cfg.privateIP, cfg.iface, cfg.tunName, cfg.mtu, cfg.excludePorts)

	var (
		sessMu     sync.RWMutex
		activeSess *proto.Session
	)

	go func() {
		buf := make([]byte, 65535)
		for {
			n, err := tunDev.Read(buf)
			if err != nil {
				return
			}
			if n < 20 || (buf[0]>>4) != 4 {
				continue
			}
			sessMu.RLock()
			s := activeSess
			sessMu.RUnlock()
			if s == nil {
				continue
			}
			if err := s.WriteFrame(proto.FrameData, buf[:n]); err != nil {
				_ = s.Close()
			}
		}
	}()

	go func() {
		<-ctx.Done()
		_ = ln.Close()
		sessMu.Lock()
		if activeSess != nil {
			_ = activeSess.Close()
		}
		sessMu.Unlock()
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
			_ = tc.SetReadBuffer(4 << 20)
			_ = tc.SetWriteBuffer(4 << 20)
			_ = tc.SetKeepAlive(true)
			_ = tc.SetKeepAlivePeriod(15 * time.Second)
		}

		go func(c net.Conn) {
			sess, err := proto.ServerHandshake(c, cfg.token, pubIP, cfg.mtu)
			if err != nil {
				log.Printf("TCP handshake failed from %s: %v", c.RemoteAddr(), err)
				_ = c.Close()
				return
			}
			log.Printf("TCP client connected from %s -> activating full IP redirect for %s", c.RemoteAddr(), cfg.publicIP)

			sessMu.Lock()
			if activeSess != nil {
				_ = activeSess.Close()
			}
			activeSess = sess
			if err := activateRedirect(cfg); err != nil {
				log.Printf("activate redirect failed: %v", err)
			}
			sessMu.Unlock()

			done := make(chan struct{})
			go func() {
				ticker := time.NewTicker(15 * time.Second)
				defer ticker.Stop()
				for {
					select {
					case <-ticker.C:
						if err := sess.WriteFrame(proto.FramePing, nil); err != nil {
							_ = sess.Close()
							return
						}
					case <-done:
						return
					}
				}
			}()

			pkt := make([]byte, 65535)
			for {
				ft, n, err := sess.ReadFrame(pkt)
				if err != nil {
					log.Printf("TCP client %s disconnected: %v", c.RemoteAddr(), err)
					break
				}
				switch ft {
				case proto.FrameData:
					if n >= 20 && (pkt[0]>>4) == 4 {
						_, _ = tunDev.Write(pkt[:n])
					}
				case proto.FramePing:
					_ = sess.WriteFrame(proto.FramePong, nil)
				case proto.FramePong:
				}
			}

			close(done)
			_ = sess.Close()

			sessMu.Lock()
			if activeSess == sess {
				activeSess = nil
				deactivateRedirect()
				log.Printf("deactivated IP redirect (no active client)")
			}
			sessMu.Unlock()
		}(conn)
	}
}

func main() {
	var cfg serverConfig
	flag.StringVar(&cfg.protoMode, "proto", "udp", "tunnel transport protocol: udp (fastest) or tcp")
	flag.StringVar(&cfg.listenAddr, "listen", ":38492", "tunnel listen address")
	flag.StringVar(&cfg.token, "token", "change-me-token", "pre-shared auth token")
	flag.StringVar(&cfg.publicIP, "public-ip", "203.0.113.10", "public IPv4 to redirect to client")
	flag.StringVar(&cfg.privateIP, "private-ip", "", "local NIC IPv4 (auto-detected from -iface if empty)")
	flag.StringVar(&cfg.iface, "iface", "ens3", "external network interface")
	flag.StringVar(&cfg.tunName, "tun", "ipr0", "TUN interface name")
	flag.IntVar(&cfg.mtu, "mtu", 1420, "TUN MTU")
	flag.StringVar(&cfg.excludePorts, "exclude-ports", "22", "comma-separated TCP ports kept on server (tunnel port is always excluded)")
	flag.Parse()

	if env := os.Getenv("IPR_TOKEN"); env != "" {
		cfg.token = env
	}
	cfg.protoMode = strings.ToLower(strings.TrimSpace(cfg.protoMode))
	if cfg.protoMode != "udp" && cfg.protoMode != "tcp" {
		log.Fatalf("invalid -proto %q (must be udp or tcp)", cfg.protoMode)
	}

	_, listenPort, err := net.SplitHostPort(cfg.listenAddr)
	if err != nil {
		log.Fatalf("invalid -listen %q: %v", cfg.listenAddr, err)
	}
	cfg.listenPort = listenPort

	portSet := map[string]bool{"22": true}
	if cfg.protoMode == "tcp" {
		portSet[listenPort] = true
	}
	for _, p := range strings.Split(cfg.excludePorts, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			portSet[p] = true
		}
	}
	var ports []string
	for p := range portSet {
		ports = append(ports, p)
	}
	cfg.excludePorts = strings.Join(ports, ",")

	if cfg.privateIP == "" {
		ip, err := detectInterfaceIPv4(cfg.iface)
		if err != nil {
			log.Fatalf("detect private IP on %s: %v", cfg.iface, err)
		}
		cfg.privateIP = ip
	}

	pubIP := net.ParseIP(cfg.publicIP).To4()
	if pubIP == nil {
		log.Fatalf("invalid -public-ip: %s", cfg.publicIP)
	}

	tunDev, err := tun.Open(cfg.tunName)
	if err != nil {
		log.Fatalf("open tun: %v", err)
	}
	defer tunDev.Close()

	if err := setupBaseNetwork(cfg); err != nil {
		log.Fatalf("setup network: %v", err)
	}
	defer func() {
		deactivateRedirect()
		cleanupIptables(cfg)
		runCmdIgnoreErr("ip", "route", "del", cfg.publicIP+"/32", "dev", cfg.tunName)
	}()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if cfg.protoMode == "udp" {
		runUDPServer(ctx, cfg, pubIP, tunDev)
	} else {
		runTCPServer(ctx, cfg, pubIP, tunDev)
	}
}

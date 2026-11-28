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
	"syscall"
	"time"

	"ipredirector/pkg/proto"
	"ipredirector/pkg/tun"
)

type serverConfig struct {
	listenAddr   string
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
	if err := runCmd("ip", "link", "set", "dev", cfg.tunName, "mtu", fmt.Sprintf("%d", cfg.mtu), "up"); err != nil {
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

	// Filter FORWARD chain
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

	// NAT POSTROUTING (SNAT client's public IP outbound to OCI private IP)
	if err := runCmd("iptables", "-t", "nat", "-N", "IPR_POST"); err != nil {
		return err
	}
	if err := runCmd("iptables", "-t", "nat", "-A", "IPR_POST", "-s", cfg.publicIP+"/32", "-o", cfg.iface, "-j", "SNAT", "--to-source", cfg.privateIP); err != nil {
		return err
	}
	if err := runCmd("iptables", "-t", "nat", "-I", "POSTROUTING", "1", "-j", "IPR_POST"); err != nil {
		return err
	}

	// NAT PREROUTING chain (populated only when client is connected)
	if err := runCmd("iptables", "-t", "nat", "-N", "IPR_PRE"); err != nil {
		return err
	}
	if err := runCmd("iptables", "-t", "nat", "-I", "PREROUTING", "1", "-j", "IPR_PRE"); err != nil {
		return err
	}

	// Mangle MSS clamping for TUN MTU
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

func main() {
	var cfg serverConfig
	flag.StringVar(&cfg.listenAddr, "listen", ":38492", "tunnel listen address")
	flag.StringVar(&cfg.token, "token", "change-me-token", "pre-shared auth token")
	flag.StringVar(&cfg.publicIP, "public-ip", "203.0.113.10", "public IPv4 to redirect to client")
	flag.StringVar(&cfg.privateIP, "private-ip", "", "local NIC IPv4 (auto-detected from -iface if empty)")
	flag.StringVar(&cfg.iface, "iface", "ens3", "external network interface")
	flag.StringVar(&cfg.tunName, "tun", "ipr0", "TUN interface name")
	flag.IntVar(&cfg.mtu, "mtu", 1380, "TUN MTU")
	flag.StringVar(&cfg.excludePorts, "exclude-ports", "22", "comma-separated TCP ports kept on server (tunnel port is always excluded)")
	flag.Parse()

	if env := os.Getenv("IPR_TOKEN"); env != "" {
		cfg.token = env
	}

	_, listenPort, err := net.SplitHostPort(cfg.listenAddr)
	if err != nil {
		log.Fatalf("invalid -listen %q: %v", cfg.listenAddr, err)
	}
	portSet := map[string]bool{"22": true, listenPort: true}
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

	ln, err := net.Listen("tcp", cfg.listenAddr)
	if err != nil {
		log.Fatalf("listen %s: %v", cfg.listenAddr, err)
	}
	defer ln.Close()

	log.Printf("ipredirector server listening on %s (public=%s, private=%s, iface=%s, tun=%s, excludeTCP=%s)",
		cfg.listenAddr, cfg.publicIP, cfg.privateIP, cfg.iface, cfg.tunName, cfg.excludePorts)

	var (
		sessMu     sync.RWMutex
		activeSess *proto.Session
	)

	// Read IPv4 packets from server TUN and forward to active client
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

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go func() {
		<-ctx.Done()
		log.Printf("shutting down...")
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
			log.Printf("accept error: %v", err)
			continue
		}
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
			_ = tc.SetKeepAlive(true)
			_ = tc.SetKeepAlivePeriod(15 * time.Second)
		}

		go func(c net.Conn) {
			sess, err := proto.ServerHandshake(c, cfg.token, pubIP, cfg.mtu)
			if err != nil {
				log.Printf("handshake failed from %s: %v", c.RemoteAddr(), err)
				_ = c.Close()
				return
			}
			log.Printf("client connected from %s -> activating full IP redirect for %s", c.RemoteAddr(), cfg.publicIP)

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
					log.Printf("client %s disconnected: %v", c.RemoteAddr(), err)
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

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
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"ipredirector/pkg/proto"
	"ipredirector/pkg/tun"
)

type clientConfig struct {
	serverAddr    string
	token         string
	tunName       string
	fwmark        int
	tableOut      int
	tableUnderlay int
	cleanupOnly   bool
}

type underlayRoute struct {
	serverIP string
	gw       string
	dev      string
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

func detectUnderlayRoute(serverIP string) (underlayRoute, error) {
	out, err := exec.Command("ip", "-4", "route", "get", serverIP).CombinedOutput()
	if err != nil {
		return underlayRoute{}, fmt.Errorf("ip route get %s: %w (%s)", serverIP, err, strings.TrimSpace(string(out)))
	}
	fields := strings.Fields(string(out))
	r := underlayRoute{serverIP: serverIP}
	for i := 0; i < len(fields)-1; i++ {
		switch fields[i] {
		case "via":
			r.gw = fields[i+1]
		case "dev":
			r.dev = fields[i+1]
		}
	}
	if r.dev == "" {
		return underlayRoute{}, fmt.Errorf("failed to parse route for %s: %s", serverIP, strings.TrimSpace(string(out)))
	}
	return r, nil
}

func setupUnderlayRules(cfg clientConfig, u underlayRoute) error {
	args := []string{"route", "replace", u.serverIP + "/32"}
	if u.gw != "" {
		args = append(args, "via", u.gw)
	}
	args = append(args, "dev", u.dev, "table", strconv.Itoa(cfg.tableUnderlay))
	if err := runCmd("ip", args...); err != nil {
		return err
	}

	// Allow receiving tunnel packets whose source IP matches the public IP bound on ipr0
	for _, kv := range []string{
		"net.ipv4.conf.all.accept_local=1",
		"net.ipv4.conf." + u.dev + ".accept_local=1",
		"net.ipv4.conf.all.rp_filter=0",
		"net.ipv4.conf." + u.dev + ".rp_filter=0",
	} {
		if err := runCmd("sysctl", "-w", kv); err != nil {
			return err
		}
	}

	// Safely shift `lookup local` from pref 0 -> pref 1000 so pref 10 can bypass local delivery
	// for the marked tunnel socket even while the server's public IP is bound locally on ipr0.
	runCmdIgnoreErr("ip", "rule", "add", "pref", "1000", "from", "all", "lookup", "local")
	runCmdIgnoreErr("ip", "rule", "del", "pref", "0", "from", "all", "lookup", "local")

	markStr := fmt.Sprintf("0x%x", cfg.fwmark)
	runCmdIgnoreErr("ip", "rule", "del", "pref", "10")
	if err := runCmd("ip", "rule", "add", "pref", "10", "fwmark", markStr, "to", u.serverIP+"/32", "lookup", strconv.Itoa(cfg.tableUnderlay)); err != nil {
		return err
	}
	return nil
}

func setupClientPublicIP(cfg clientConfig, publicIP string, mtu int) error {
	if err := runCmd("ip", "link", "set", "dev", cfg.tunName, "mtu", strconv.Itoa(mtu), "up"); err != nil {
		return err
	}
	if err := runCmd("ip", "addr", "replace", publicIP+"/32", "dev", cfg.tunName); err != nil {
		return err
	}
	for _, kv := range []string{
		"net.ipv4.conf.all.rp_filter=0",
		"net.ipv4.conf." + cfg.tunName + ".rp_filter=0",
	} {
		if err := runCmd("sysctl", "-w", kv); err != nil {
			return err
		}
	}
	if err := runCmd("ip", "route", "replace", "default", "dev", cfg.tunName, "table", strconv.Itoa(cfg.tableOut)); err != nil {
		return err
	}
	runCmdIgnoreErr("ip", "rule", "del", "pref", "1100")
	if err := runCmd("ip", "rule", "add", "pref", "1100", "from", publicIP+"/32", "lookup", strconv.Itoa(cfg.tableOut)); err != nil {
		return err
	}
	return nil
}

func cleanupClientRouting(cfg clientConfig) {
	runCmdIgnoreErr("ip", "rule", "add", "pref", "0", "from", "all", "lookup", "local")
	runCmdIgnoreErr("ip", "rule", "del", "pref", "10")
	runCmdIgnoreErr("ip", "rule", "del", "pref", "1100")
	runCmdIgnoreErr("ip", "rule", "del", "pref", "1000", "from", "all", "lookup", "local")
	runCmdIgnoreErr("ip", "route", "flush", "table", strconv.Itoa(cfg.tableOut))
	runCmdIgnoreErr("ip", "route", "flush", "table", strconv.Itoa(cfg.tableUnderlay))
	runCmdIgnoreErr("ip", "link", "del", cfg.tunName)
}

func dialMarked(ctx context.Context, addr string, fwmark int) (net.Conn, error) {
	d := &net.Dialer{
		Timeout: 10 * time.Second,
		Control: func(network, address string, c syscall.RawConn) error {
			var sockErr error
			if err := c.Control(func(fd uintptr) {
				sockErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, fwmark)
			}); err != nil {
				return err
			}
			return sockErr
		},
	}
	conn, err := d.DialContext(ctx, "tcp4", addr)
	if err != nil {
		return nil, err
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(15 * time.Second)
	}
	return conn, nil
}

func main() {
	var cfg clientConfig
	flag.StringVar(&cfg.serverAddr, "server", "203.0.113.10:38492", "ipredirector server address")
	flag.StringVar(&cfg.token, "token", "change-me-token", "pre-shared auth token")
	flag.StringVar(&cfg.tunName, "tun", "ipr0", "local TUN interface name")
	flag.IntVar(&cfg.fwmark, "mark", 0x246, "SO_MARK used for underlay tunnel packets")
	flag.IntVar(&cfg.tableOut, "table-out", 246, "policy routing table for traffic sourced from public IP")
	flag.IntVar(&cfg.tableUnderlay, "table-underlay", 247, "routing table for tunnel underlay")
	flag.BoolVar(&cfg.cleanupOnly, "cleanup", false, "clean up routing rules and TUN interface, then exit")
	flag.Parse()

	if env := os.Getenv("IPR_TOKEN"); env != "" {
		cfg.token = env
	}

	if cfg.cleanupOnly {
		cleanupClientRouting(cfg)
		log.Printf("cleaned up routing rules and %s", cfg.tunName)
		return
	}

	host, _, err := net.SplitHostPort(cfg.serverAddr)
	if err != nil {
		log.Fatalf("invalid -server %q: %v", cfg.serverAddr, err)
	}
	ips, err := net.LookupIP(host)
	if err != nil {
		log.Fatalf("resolve %s: %v", host, err)
	}
	var serverIP string
	for _, ip := range ips {
		if ip4 := ip.To4(); ip4 != nil {
			serverIP = ip4.String()
			break
		}
	}
	if serverIP == "" {
		log.Fatalf("no IPv4 address for %s", host)
	}

	// Clean any stale rules from a previous unclean exit before detecting underlay route
	cleanupClientRouting(cfg)

	underlay, err := detectUnderlayRoute(serverIP)
	if err != nil {
		log.Fatalf("detect underlay route: %v", err)
	}
	log.Printf("underlay route to %s: dev=%s gw=%s", underlay.serverIP, underlay.dev, underlay.gw)

	if err := setupUnderlayRules(cfg, underlay); err != nil {
		cleanupClientRouting(cfg)
		log.Fatalf("setup underlay rules: %v", err)
	}
	defer cleanupClientRouting(cfg)

	tunDev, err := tun.Open(cfg.tunName)
	if err != nil {
		log.Fatalf("open tun %s: %v", cfg.tunName, err)
	}
	defer tunDev.Close()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	var (
		sessMu     sync.RWMutex
		activeSess *proto.Session
	)

	// Single long-lived TUN -> Server pump (safe across reconnects)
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

	ipConfigured := false
	backoff := time.Second

	for {
		if ctx.Err() != nil {
			return
		}

		log.Printf("connecting to %s ...", cfg.serverAddr)
		conn, err := dialMarked(ctx, cfg.serverAddr, cfg.fwmark)
		if err != nil {
			log.Printf("dial failed: %v (retry in %s)", err, backoff)
			select {
			case <-time.After(backoff):
				if backoff < 15*time.Second {
					backoff *= 2
				}
				continue
			case <-ctx.Done():
				return
			}
		}

		sess, res, err := proto.ClientHandshake(conn, cfg.token)
		if err != nil {
			log.Printf("handshake failed: %v (retry in %s)", err, backoff)
			_ = conn.Close()
			select {
			case <-time.After(backoff):
				if backoff < 15*time.Second {
					backoff *= 2
				}
				continue
			case <-ctx.Done():
				return
			}
		}

		backoff = time.Second
		pubIPStr := res.PublicIP.String()
		if !ipConfigured {
			if err := setupClientPublicIP(cfg, pubIPStr, res.MTU); err != nil {
				log.Fatalf("configure local public IP %s on %s: %v", pubIPStr, cfg.tunName, err)
			}
			ipConfigured = true
		}
		log.Printf("connected! Local interface %s now owns public IP %s/32 (MTU %d)", cfg.tunName, pubIPStr, res.MTU)

		sessMu.Lock()
		activeSess = sess
		sessMu.Unlock()

		sessDone := make(chan struct{})

		// Close session on signal
		go func() {
			select {
			case <-ctx.Done():
				_ = sess.Close()
			case <-sessDone:
			}
		}()

		// Heartbeat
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
				case <-sessDone:
					return
				}
			}
		}()

		// Server -> TUN
		pkt := make([]byte, 65535)
		for {
			ft, n, err := sess.ReadFrame(pkt)
			if err != nil {
				if ctx.Err() == nil {
					log.Printf("session lost: %v (reconnecting...)", err)
				}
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

		sessMu.Lock()
		if activeSess == sess {
			activeSess = nil
		}
		sessMu.Unlock()

		close(sessDone)
		_ = sess.Close()
	}
}

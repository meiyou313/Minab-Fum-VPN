// Command soar-client is Minab Fum VPN's Soar sidecar: a loopback
// SOCKS5 front (or a single TCP forward, for Soar + SSH) over the
// getlantern/soar client library (Apache-2.0, pinned in go.mod).
//
// Upstream ships a client library and soar-server, no client
// binary; this wrapper is the client binary the service spawns
// (crates/service/src/dns_tunnel_transport.rs, EngineFamily::Soar).
// It needs an operator-run Soar server: a delegated zone plus the
// server's Ed25519 public key, exactly as printed by
// `soar-server pubkey` (base64) or as hex. Nothing is bundled.
//
// Soar carries TCP streams only. SOCKS5 CONNECT maps 1:1 to a Soar
// stream (DialContext). SOCKS5 UDP ASSOCIATE is answered for DNS
// (destination port 53) by tunnelling the query as DNS-over-TCP to
// the same destination; other UDP is dropped, never sent direct —
// applications fall back to TCP. The listener is loopback-only.
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"time"

	soar "github.com/getlantern/soar"
)

// defaultResolvers seed the client when the user configured none;
// resolver discovery then finds more paths that actually carry the
// tunnel (upstream README client example uses the same seeds).
var defaultResolvers = []string{"8.8.8.8:53", "1.1.1.1:53"}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "soar-client:", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		domain    = flag.String("domain", "", "delegated Soar zone, e.g. t.example.com (required)")
		zone      = flag.String("zone", "", "alias for -domain")
		pubkey    = flag.String("pubkey", "", "server Ed25519 public key, base64 or hex (required)")
		socksAddr = flag.String("socks", "", "loopback SOCKS5 listen address, e.g. 127.0.0.1:1824")
		forward   = flag.String("forward", "", "loopback TCP-forward listen address (Soar + SSH)")
		forwardTo = flag.String("forward-target", "", "host:port each -forward connection dials through the tunnel")
		resolvers = flag.String("resolvers", "", "comma-separated recursive resolvers host[:port]; empty = public seeds + discovery")
		discovery = flag.String("discovery", "", "resolver discovery: on|off (default on when -resolvers is empty)")
		country   = flag.String("country", "", "ISO country code for discovery, e.g. IR")
		tcpMode   = flag.String("tcp", "auto", "TCP/53 resolver paths: auto|on|only|off")
		dialWait  = flag.Duration("dial-timeout", 90*time.Second, "per-CONNECT tunnel dial timeout")
		verbose   = flag.Bool("verbose", false, "debug logging to stderr")
	)
	flag.Parse()

	if *zone != "" {
		if *domain != "" && *domain != *zone {
			return errors.New("-domain and -zone disagree")
		}
		*domain = *zone
	}
	*domain = strings.TrimSuffix(strings.TrimSpace(*domain), ".")
	if *domain == "" {
		return errors.New("-domain is required (delegated Soar zone)")
	}
	key, err := decodePublicKey(*pubkey)
	if err != nil {
		return err
	}
	if (*socksAddr == "") == (*forward == "") {
		return errors.New("exactly one of -socks or -forward is required")
	}
	if *forward != "" && strings.TrimSpace(*forwardTo) == "" {
		return errors.New("-forward requires -forward-target host:port")
	}
	switch *tcpMode {
	case "auto", "on", "only", "off":
	default:
		return fmt.Errorf("-tcp must be auto|on|only|off, got %q", *tcpMode)
	}
	resolverList, err := parseResolvers(*resolvers)
	if err != nil {
		return err
	}
	discoveryOn := len(resolverList) == 0
	switch strings.ToLower(strings.TrimSpace(*discovery)) {
	case "":
	case "on", "true", "1":
		discoveryOn = true
	case "off", "false", "0":
		discoveryOn = false
	default:
		return fmt.Errorf("-discovery must be on|off, got %q", *discovery)
	}
	if len(resolverList) == 0 {
		resolverList = defaultResolvers
	}

	level := slog.LevelInfo
	if *verbose {
		level = slog.LevelDebug
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))

	// NewClient handshakes lazily on the first Dial; a dead zone or
	// wrong key surfaces as CONNECT failures, and the service's
	// data-plane probe is what gates "Connected".
	client, err := soar.NewClient(soar.Config{
		Zone:      *domain,
		ServerKey: key,
		Resolvers: resolverList,
		Discovery: soar.Discovery{
			Enabled: discoveryOn,
			Country: strings.ToUpper(strings.TrimSpace(*country)),
		},
		TCP:    *tcpMode,
		Logger: logger,
	})
	if err != nil {
		return fmt.Errorf("soar client: %w", err)
	}
	defer client.Close()

	listenAddr := *socksAddr
	if listenAddr == "" {
		listenAddr = *forward
	}
	ln, err := listenLoopback(listenAddr)
	if err != nil {
		return err
	}
	defer ln.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	go func() {
		<-ctx.Done()
		ln.Close()
	}()

	front := &front{client: client, dialWait: *dialWait, logger: logger}
	if *forward != "" {
		logger.Info("soar-client forwarding", "listen", ln.Addr().String(),
			"target", *forwardTo, "zone", *domain)
		return front.serveForward(ln, strings.TrimSpace(*forwardTo))
	}
	logger.Info("soar-client SOCKS5 listening", "listen", ln.Addr().String(),
		"zone", *domain, "resolvers", strings.Join(resolverList, ","),
		"discovery", discoveryOn)
	return front.serveSOCKS(ln)
}

// decodePublicKey accepts the key as `soar-server pubkey` prints it
// (base64, padded or not, standard or URL alphabet) or as hex.
func decodePublicKey(s string) (ed25519.PublicKey, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("-pubkey is required (server Ed25519 public key, base64 or hex)")
	}
	if raw, err := hex.DecodeString(s); err == nil && len(raw) == ed25519.PublicKeySize {
		return ed25519.PublicKey(raw), nil
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding,
		base64.URLEncoding, base64.RawURLEncoding,
	} {
		if raw, err := enc.DecodeString(s); err == nil && len(raw) == ed25519.PublicKeySize {
			return ed25519.PublicKey(raw), nil
		}
	}
	return nil, fmt.Errorf("-pubkey is not a %d-byte Ed25519 public key in base64 or hex",
		ed25519.PublicKeySize)
}

// parseResolvers normalises "host, host:port, [ipv6], [ipv6]:port"
// entries to host:port (default port 53), as soar.Config expects.
func parseResolvers(s string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		host, port, err := net.SplitHostPort(part)
		if err != nil {
			// Bare host or bare IPv6: append the DNS port.
			host, port = strings.Trim(part, "[]"), "53"
			if strings.ContainsAny(host, " \t/") {
				return nil, fmt.Errorf("bad resolver %q", part)
			}
		}
		if host == "" {
			return nil, fmt.Errorf("bad resolver %q", part)
		}
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return nil, fmt.Errorf("bad resolver port in %q", part)
		}
		addr := net.JoinHostPort(host, port)
		if !seen[addr] {
			seen[addr] = true
			out = append(out, addr)
		}
	}
	return out, nil
}

// listenLoopback refuses non-loopback binds: this sidecar is a
// local front for the service/TUN bridge, never a public proxy.
func listenLoopback(addr string) (net.Listener, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("bad listen address %q: %w", addr, err)
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return nil, fmt.Errorf("listen address %q is not loopback; refusing", addr)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("listen %s: %w", addr, err)
	}
	return ln, nil
}

type front struct {
	client   *soar.Client
	dialWait time.Duration
	logger   *slog.Logger
}

func (f *front) dial(ctx context.Context, target string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, f.dialWait)
	defer cancel()
	return f.client.DialContext(ctx, "tcp", target)
}

// serveForward is the Soar + SSH shape: every accepted connection
// becomes one tunnel stream to the fixed SSH endpoint, so the
// service can run `ssh -D <socks> -p <forward port> user@127.0.0.1`.
// The Soar server must allow the SSH port (and private addresses
// when the SSH host is private) — see docs/dns-tunnels.md.
func (f *front) serveForward(ln net.Listener, target string) error {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		go func() {
			defer conn.Close()
			up, err := f.dial(context.Background(), target)
			if err != nil {
				f.logger.Warn("forward dial failed", "target", target, "err", err)
				return
			}
			defer up.Close()
			relay(conn, up)
		}()
	}
}

func (f *front) serveSOCKS(ln net.Listener) error {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		go f.handleSOCKS(conn)
	}
}

// handleSOCKS speaks RFC 1928 no-auth CONNECT + UDP ASSOCIATE
// (DNS only, see package comment). BIND is refused.
func (f *front) handleSOCKS(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))

	head := make([]byte, 2)
	if _, err := io.ReadFull(conn, head); err != nil || head[0] != 0x05 {
		return
	}
	methods := make([]byte, int(head[1]))
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}
	noAuth := false
	for _, m := range methods {
		if m == 0x00 {
			noAuth = true
		}
	}
	if !noAuth {
		conn.Write([]byte{0x05, 0xFF})
		return
	}
	if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	req := make([]byte, 4)
	if _, err := io.ReadFull(conn, req); err != nil || req[0] != 0x05 {
		return
	}
	cmd := req[1]
	dst, err := readSOCKSAddr(conn, req[3])
	if err != nil {
		writeSOCKSReply(conn, 0x08) // address type not supported
		return
	}

	switch cmd {
	case 0x01: // CONNECT
		up, err := f.dial(context.Background(), dst)
		if err != nil {
			f.logger.Warn("CONNECT dial failed", "dst", dst, "err", err)
			writeSOCKSReply(conn, 0x05) // connection refused
			return
		}
		defer up.Close()
		if err := writeSOCKSReply(conn, 0x00); err != nil {
			return
		}
		_ = conn.SetDeadline(time.Time{})
		relay(conn, up)
	case 0x03: // UDP ASSOCIATE
		f.handleUDPAssociate(conn)
	default:
		writeSOCKSReply(conn, 0x07) // command not supported
	}
}

// readSOCKSAddr reads the address+port after the 4-byte request
// head and returns it as host:port for DialContext. Domain names
// pass through unresolved: the Soar server resolves them.
func readSOCKSAddr(r io.Reader, atyp byte) (string, error) {
	var host string
	switch atyp {
	case 0x01:
		buf := make([]byte, 4)
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", err
		}
		host = net.IP(buf).String()
	case 0x03:
		var lenBuf [1]byte
		if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
			return "", err
		}
		buf := make([]byte, int(lenBuf[0]))
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", err
		}
		host = string(buf)
		if host == "" {
			return "", errors.New("empty domain in SOCKS request")
		}
	case 0x04:
		buf := make([]byte, 16)
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", err
		}
		host = net.IP(buf).String()
	default:
		return "", fmt.Errorf("unsupported SOCKS address type %d", atyp)
	}
	var portBuf [2]byte
	if _, err := io.ReadFull(r, portBuf[:]); err != nil {
		return "", err
	}
	return net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(portBuf[:])))), nil
}

func writeSOCKSReply(conn net.Conn, code byte) error {
	// Bound address is always 127.0.0.1:0; clients (the service
	// probe, the TUN bridge) only need the reply code + shape.
	_, err := conn.Write([]byte{0x05, code, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
	return err
}

// handleUDPAssociate binds a loopback UDP relay for the lifetime of
// the TCP control connection. Only DNS datagrams (dst port 53) are
// served, tunnelled as DNS-over-TCP; anything else is dropped.
func (f *front) handleUDPAssociate(control net.Conn) {
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		writeSOCKSReply(control, 0x01)
		return
	}
	defer udp.Close()
	local := udp.LocalAddr().(*net.UDPAddr)
	reply := []byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1,
		byte(local.Port >> 8), byte(local.Port)}
	if _, err := control.Write(reply); err != nil {
		return
	}
	_ = control.SetDeadline(time.Time{})
	go func() {
		// Control connection closing ends the association (RFC 1928).
		io.Copy(io.Discard, control)
		udp.Close()
	}()

	buf := make([]byte, 65535)
	for {
		n, src, err := udp.ReadFrom(buf)
		if err != nil {
			return
		}
		packet := append([]byte(nil), buf[:n]...)
		go f.answerDNSDatagram(udp, src, packet)
	}
}

// answerDNSDatagram parses one SOCKS5 UDP datagram; non-DNS or
// fragmented datagrams are dropped (never forwarded direct).
func (f *front) answerDNSDatagram(udp net.PacketConn, src net.Addr, packet []byte) {
	if len(packet) < 4 || packet[0] != 0 || packet[1] != 0 || packet[2] != 0 {
		return // reserved bytes / fragmentation unsupported
	}
	dst, headerLen, err := parseUDPHeader(packet[3:])
	if err != nil {
		return
	}
	host, port, err := net.SplitHostPort(dst)
	if err != nil || port != "53" {
		return // Soar is TCP-only; only DNS gets the TCP treatment
	}
	query := packet[3+headerLen:]
	if len(query) == 0 || len(query) > 65535 {
		return
	}
	answer, err := f.dnsOverTCP(net.JoinHostPort(host, port), query)
	if err != nil {
		f.logger.Debug("DNS-over-tunnel failed", "dst", dst, "err", err)
		return
	}
	out := append([]byte{0, 0, 0}, packet[3:3+headerLen]...)
	out = append(out, answer...)
	_, _ = udp.WriteTo(out, src)
}

// parseUDPHeader decodes atyp+addr+port at the start of b,
// returning host:port and the header length in bytes.
func parseUDPHeader(b []byte) (string, int, error) {
	if len(b) < 1 {
		return "", 0, errors.New("short UDP header")
	}
	r := &sliceReader{b: b[1:]}
	dst, err := readSOCKSAddr(r, b[0])
	if err != nil {
		return "", 0, err
	}
	return dst, 1 + (len(b[1:]) - len(r.b)), nil
}

type sliceReader struct{ b []byte }

func (r *sliceReader) Read(p []byte) (int, error) {
	if len(r.b) == 0 {
		return 0, io.EOF
	}
	n := copy(p, r.b)
	r.b = r.b[n:]
	return n, nil
}

// dnsOverTCP sends one DNS query through the tunnel with the
// RFC 1035 two-byte length prefix and reads the single answer.
func (f *front) dnsOverTCP(dst string, query []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	conn, err := f.client.DialContext(ctx, "tcp", dst)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(query)))
	if _, err := conn.Write(append(lenBuf[:], query...)); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, err
	}
	answer := make([]byte, int(binary.BigEndian.Uint16(lenBuf[:])))
	if _, err := io.ReadFull(conn, answer); err != nil {
		return nil, err
	}
	return answer, nil
}

// relay copies both ways and half-closes so peers see EOF promptly.
func relay(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	copyOne := func(dst, src net.Conn) {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}
	go copyOne(a, b)
	go copyOne(b, a)
	wg.Wait()
}

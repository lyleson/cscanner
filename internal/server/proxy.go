package server

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// Trusted reverse proxy support for the operator per-source lockout and the
// audit remote address (SECURITY.md §3.4, THREAT_MODEL.md TB7).
//
// Without a configured proxy the source is always the connection's own address:
// X-Forwarded-For is ignored, because a client-supplied header would let a
// client pick its lockout bucket. When the direct peer is in the configured
// trusted proxy list, the X-Forwarded-For chain is walked from the right and the
// first address that is not itself a trusted proxy is the client. A malformed
// entry stops the walk and falls back to the peer, so a broken or spoofed chain
// never names an arbitrary address.

// parseTrustedProxies parses IP addresses and CIDR ranges into prefixes.
func parseTrustedProxies(entries []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, raw := range entries {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if strings.Contains(s, "/") {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, fmt.Errorf("trusted proxy %q: %w", raw, err)
			}
			out = append(out, p.Masked())
			continue
		}
		addr, err := netip.ParseAddr(s)
		if err != nil {
			return nil, fmt.Errorf("trusted proxy %q: %w", raw, err)
		}
		addr = addr.Unmap()
		out = append(out, netip.PrefixFrom(addr, addr.BitLen()))
	}
	return out, nil
}

// trustedProxy reports whether addr is one of the configured proxies.
func trustedProxy(proxies []netip.Prefix, addr netip.Addr) bool {
	addr = addr.Unmap()
	for _, p := range proxies {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// operatorSource is what the failure counter and the audit record key on. See
// the block comment above for the trusted proxy rules.
func (s *Server) operatorSource(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	peer = peer.Unmap()
	if !trustedProxy(s.trustedProxies, peer) {
		return peer.String()
	}
	header := strings.TrimSpace(r.Header.Get("X-Forwarded-For"))
	if header == "" {
		return peer.String()
	}
	parts := strings.Split(header, ",")
	for i := len(parts) - 1; i >= 0; i-- {
		raw := strings.TrimSpace(parts[i])
		if raw == "" {
			return peer.String()
		}
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			ap, portErr := netip.ParseAddrPort(raw)
			if portErr != nil {
				return peer.String()
			}
			addr = ap.Addr()
		}
		addr = addr.Unmap()
		if !trustedProxy(s.trustedProxies, addr) {
			return addr.String()
		}
	}
	return peer.String()
}

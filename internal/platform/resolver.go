package platform

import (
	"bufio"
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// SystemResolvConf é o resolv.conf padrão de um Linux comum.
const SystemResolvConf = "/etc/resolv.conf"

// DefaultDNSFallback são os servidores usados só quando não há resolv.conf
// nenhum (nem o do sistema nem o do Termux) e a configuração não define outros.
var DefaultDNSFallback = []string{"1.1.1.1:53", "9.9.9.9:53"}

// Resolver devolve o resolvedor a usar. Se existir /etc/resolv.conf, é o do
// sistema (net.DefaultResolver). Senão, um net.Resolver próprio que consulta
// os servidores de $PREFIX/etc/resolv.conf e, em último caso, fallback
// (ou DefaultDNSFallback, se fallback for vazio).
func Resolver(fallback []string) *net.Resolver {
	servers := DNSServers(fallback)
	if servers == nil {
		return net.DefaultResolver
	}
	return newResolver(servers)
}

// DNSServers devolve os servidores (host:porta) que o resolvedor próprio
// usaria, ou nil se o resolvedor do sistema deve ser usado.
func DNSServers(fallback []string) []string {
	return dnsServers(SystemResolvConf, termuxResolvConf(), fallback)
}

func termuxResolvConf() string {
	p := Prefix()
	if p == "" {
		p = TermuxPrefix
	}
	return filepath.Join(p, "etc", "resolv.conf")
}

func dnsServers(systemPath, prefixPath string, fallback []string) []string {
	if exists(systemPath) {
		return nil
	}
	// #nosec G304 -- resolv.conf do sistema ou do prefixo do Termux
	if f, err := os.Open(prefixPath); err == nil {
		servers := ParseResolvConf(f)
		_ = f.Close()
		if len(servers) > 0 {
			return servers
		}
	}
	if s := normalizeServers(fallback); len(s) > 0 {
		return s
	}
	return normalizeServers(DefaultDNSFallback)
}

// ParseResolvConf extrai as linhas "nameserver" de um resolv.conf e devolve
// os servidores no formato host:porta (porta 53).
func ParseResolvConf(r io.Reader) []string {
	var out []string
	sc := bufio.NewScanner(io.LimitReader(r, 64<<10))
	for sc.Scan() {
		line := sc.Text()
		if i := strings.IndexAny(line, "#;"); i >= 0 {
			line = line[:i]
		}
		f := strings.Fields(line)
		if len(f) < 2 || f[0] != "nameserver" {
			continue
		}
		if s, ok := normalizeServer(f[1]); ok {
			out = append(out, s)
		}
	}
	return out
}

func normalizeServers(in []string) []string {
	var out []string
	for _, s := range in {
		if n, ok := normalizeServer(strings.TrimSpace(s)); ok {
			out = append(out, n)
		}
	}
	return out
}

// normalizeServer aceita "ip", "ip:porta", "[ipv6]:porta" ou "ipv6%zona".
func normalizeServer(s string) (string, bool) {
	if s == "" {
		return "", false
	}
	if host, port, err := net.SplitHostPort(s); err == nil {
		if n, err := strconv.Atoi(port); validIP(host) && err == nil && n > 0 && n < 65536 {
			return net.JoinHostPort(host, port), true
		}
		return "", false
	}
	if validIP(s) {
		return net.JoinHostPort(s, "53"), true
	}
	return "", false
}

func validIP(s string) bool {
	host, zone, hasZone := strings.Cut(s, "%")
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	if !hasZone {
		return true
	}
	// Zona só em IPv6 e só com caracteres de nome de interface (o fuzzing
	// achou "::%]0", que gerava o servidor inválido "[::%]0]:53").
	if ip.To4() != nil || zone == "" || len(zone) > 32 {
		return false
	}
	for i := 0; i < len(zone); i++ {
		c := zone[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// newResolver cria um resolvedor Go que ignora o servidor escolhido pela
// biblioteca padrão (que, sem resolv.conf, tenta [::1]:53) e alterna entre
// os servidores dados a cada tentativa.
func newResolver(servers []string) *net.Resolver {
	var next atomic.Uint32
	d := net.Dialer{Timeout: 5 * time.Second}
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var lastErr error
			start := int(next.Add(1) - 1)
			for i := range servers {
				srv := servers[(start+i)%len(servers)]
				c, err := d.DialContext(ctx, network, srv)
				if err == nil {
					return c, nil
				}
				lastErr = err
			}
			return nil, lastErr
		},
	}
}

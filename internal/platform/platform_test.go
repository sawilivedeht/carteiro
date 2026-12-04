package platform

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestPathsXDG(t *testing.T) {
	env := map[string]string{"HOME": "/home/u"}
	d, err := pathsFrom(func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	if d.Data != "/home/u/.local/share/carteiro" || d.Config != "/home/u/.config/carteiro" {
		t.Fatalf("padrões XDG: %+v", d)
	}
	if d.Runtime != "/home/u/.local/share/carteiro/run" {
		t.Fatalf("runtime: %q", d.Runtime)
	}
	if d.ConfigFile() != "/home/u/.config/carteiro/config.toml" {
		t.Fatalf("config file: %q", d.ConfigFile())
	}

	env["XDG_DATA_HOME"] = "/dados"
	env["XDG_CONFIG_HOME"] = "relativo/ignorado"
	env["XDG_RUNTIME_DIR"] = "/run/user/1000"
	d, _ = pathsFrom(func(k string) string { return env[k] })
	if d.Data != "/dados/carteiro" || d.Config != "/home/u/.config/carteiro" || d.Runtime != "/run/user/1000/carteiro" {
		t.Fatalf("XDG explícito: %+v", d)
	}
}

func TestPathsTermux(t *testing.T) {
	home := "/data/data/com.termux/files/home"
	env := map[string]string{"HOME": home, "PREFIX": TermuxPrefix}
	d, err := pathsFrom(func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	if d.Data != home+"/.local/share/carteiro" || d.Config != home+"/.config/carteiro" {
		t.Fatalf("termux: %+v", d)
	}
}

func TestDetect(t *testing.T) {
	none := func(string) string { return "" }
	no := func(string) bool { return false }
	if isTermux(none, no) {
		t.Error("sem sinais não é Termux")
	}
	if !isTermux(func(k string) string {
		if k == "PREFIX" {
			return TermuxPrefix
		}
		return ""
	}, no) {
		t.Error("PREFIX do Termux não detectado")
	}
	if !isTermux(none, func(p string) bool { return p == TermuxPrefix+"/bin/sh" }) {
		t.Error("sh do Termux não detectado")
	}
	if isAndroid("linux", none, no) {
		t.Error("linux comum detectado como Android")
	}
	if !isAndroid("android", none, no) || !isAndroid("linux", func(k string) string {
		if k == "ANDROID_ROOT" {
			return "/system"
		}
		return ""
	}, no) {
		t.Error("Android não detectado")
	}
}

func TestParseResolvConf(t *testing.T) {
	in := `# gerado pelo Termux
nameserver 8.8.8.8
nameserver   2001:4860:4860::8888   # google v6
; comentário
search lan
nameserver fe80::1%wlan0
nameserver lixo
nameserver
options ndots:1
`
	got := ParseResolvConf(strings.NewReader(in))
	want := []string{"8.8.8.8:53", "[2001:4860:4860::8888]:53", "[fe80::1%wlan0]:53"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ParseResolvConf = %v, quer %v", got, want)
	}
}

func TestDNSServersOrder(t *testing.T) {
	dir := t.TempDir()
	sys := filepath.Join(dir, "sys-resolv.conf")
	pre := filepath.Join(dir, "prefix-resolv.conf")

	// Sem nenhum arquivo: reserva configurada, depois a padrão.
	if got := dnsServers(sys, pre, []string{"10.0.0.1", "lixo", "10.0.0.2:5353"}); !reflect.DeepEqual(got, []string{"10.0.0.1:53", "10.0.0.2:5353"}) {
		t.Fatalf("reserva: %v", got)
	}
	if got := dnsServers(sys, pre, nil); !reflect.DeepEqual(got, DefaultDNSFallback) {
		t.Fatalf("reserva padrão: %v", got)
	}
	// Com o resolv.conf do Termux.
	if err := os.WriteFile(pre, []byte("nameserver 10.0.0.53\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := dnsServers(sys, pre, []string{"10.0.0.1"}); !reflect.DeepEqual(got, []string{"10.0.0.53:53"}) {
		t.Fatalf("termux: %v", got)
	}
	// Com /etc/resolv.conf: resolvedor do sistema (nil).
	if err := os.WriteFile(sys, []byte("nameserver 1.1.1.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := dnsServers(sys, pre, nil); got != nil {
		t.Fatalf("sistema: %v", got)
	}
	if r := newResolver([]string{"127.0.0.1:53"}); r == nil || !r.PreferGo || r.Dial == nil {
		t.Fatal("resolvedor próprio mal configurado")
	}
}

func writeCert(t *testing.T, path, cn string, junk bool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	b := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if junk {
		// Como nos arquivos de /system/etc/security/cacerts.
		b = append(b, []byte("Certificate:\n    Data:\n        Version: 3 (0x2)\n")...)
	}
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestLoadCertPoolFile(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "cert.pem")
	writeCert(t, f, "CA Arquivo", false)
	pool, used, err := LoadCertPool(filepath.Join(dir, "nao-existe.pem"), f)
	if err != nil || pool == nil || used != f {
		t.Fatalf("LoadCertPool: %v %v %q", pool, err, used)
	}
}

func TestLoadCertPoolDir(t *testing.T) {
	dir := t.TempDir()
	writeCert(t, filepath.Join(dir, "a1b2c3d4.0"), "CA Um", true)
	writeCert(t, filepath.Join(dir, "e5f6a7b8.0"), "CA Dois", true)
	if err := os.WriteFile(filepath.Join(dir, "lixo.txt"), []byte("nada aqui"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	pool, used, err := LoadCertPool(dir)
	if err != nil || used != dir {
		t.Fatalf("LoadCertPool(dir): %v %q", err, used)
	}
	if poolEmpty(pool) {
		t.Fatal("pool vazio")
	}

	empty := t.TempDir()
	if _, _, err := LoadCertPool(empty); err == nil {
		t.Fatal("diretório vazio deveria falhar")
	}
}

func TestLoadRootCAsFallback(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "cert.pem")
	writeCert(t, f, "CA Termux", false)
	noSystem := func() (*x509.CertPool, error) { return nil, errors.New("sem sistema") }
	pool, err := loadRootCAs(noSystem, []string{filepath.Join(dir, "x"), f})
	if err != nil || pool == nil {
		t.Fatalf("fallback: %v", err)
	}
	emptySystem := func() (*x509.CertPool, error) { return x509.NewCertPool(), nil }
	pool, err = loadRootCAs(emptySystem, []string{f})
	if err != nil || pool == nil || poolEmpty(pool) {
		t.Fatalf("sistema vazio: %v", err)
	}
	if _, err := loadRootCAs(noSystem, []string{filepath.Join(dir, "x")}); err == nil {
		t.Fatal("sem sistema e sem candidatos deveria falhar")
	}
}

func TestTLSConfig(t *testing.T) {
	c := TLSConfig("imap.gmail.com")
	if c.ServerName != "imap.gmail.com" || c.MinVersion < 0x0303 {
		t.Fatalf("TLSConfig: %+v", c)
	}
	h := HTTPClient(5 * time.Second)
	if h.Timeout != 5*time.Second || h.Transport == nil {
		t.Fatal("HTTPClient sem timeout ou transporte")
	}
}

func TestPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("permissões unix")
	}
	base := t.TempDir()
	priv := filepath.Join(base, "a", "b", "privado")
	if err := EnsurePrivateDir(priv); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(priv)
	if err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("EnsurePrivateDir: %v %v", fi.Mode(), err)
	}
	if err := CheckPrivate(priv); err != nil {
		t.Fatalf("CheckPrivate(0700): %v", err)
	}
	if err := EnsurePrivateDir(priv); err != nil {
		t.Fatalf("idempotente: %v", err)
	}

	open := filepath.Join(base, "aberto")
	if err := os.Mkdir(open, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := EnsurePrivateDir(open); err != nil {
		t.Fatal(err)
	}
	if err := CheckPrivate(open); !errors.Is(err, ErrInsecurePerm) {
		t.Fatalf("CheckPrivate(0755) = %v", err)
	}

	f := filepath.Join(priv, "segredo")
	if err := WritePrivateFile(f, []byte("x")); err != nil {
		t.Fatal(err)
	}
	if err := CheckPrivate(f); err != nil {
		t.Fatalf("CheckPrivate(0600): %v", err)
	}
	if err := os.Chmod(f, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := CheckPrivate(f); !errors.Is(err, ErrInsecurePerm) {
		t.Fatalf("CheckPrivate(0640) = %v", err)
	}

	notDir := filepath.Join(priv, "arquivo")
	if err := os.WriteFile(notDir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := EnsurePrivateDir(notDir); err == nil {
		t.Fatal("EnsurePrivateDir sobre arquivo deveria falhar")
	}
}

func FuzzParseResolvConf(f *testing.F) {
	f.Add("nameserver 1.1.1.1\nnameserver ::1\n")
	f.Add("nameserver [::1]:53 # x\n")
	f.Fuzz(func(t *testing.T, s string) {
		for _, srv := range ParseResolvConf(strings.NewReader(s)) {
			if _, ok := normalizeServer(srv); !ok {
				t.Fatalf("servidor inválido devolvido: %q", srv)
			}
		}
	})
}

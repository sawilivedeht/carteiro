package platform

import (
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
)

// AndroidCACerts é o diretório de CAs do sistema Android (um PEM por arquivo).
const AndroidCACerts = "/system/etc/security/cacerts"

// maxCAFile limita o tamanho de cada arquivo de CA lido.
const maxCAFile = 4 << 20

// CACandidates devolve, em ordem, os arquivos e diretórios de CAs tentados
// quando o pool do sistema não existe ou está vazio.
func CACandidates() []string {
	p := Prefix()
	if p == "" {
		p = TermuxPrefix
	}
	return []string{
		filepath.Join(p, "etc", "tls", "cert.pem"),
		AndroidCACerts,
		"/apex/com.android.conscrypt/cacerts",
	}
}

var rootCAs = sync.OnceValues(func() (*x509.CertPool, error) {
	return loadRootCAs(x509.SystemCertPool, CACandidates())
})

// RootCAs devolve o pool de CAs raiz: o do sistema e, se não houver ou estiver
// vazio (Go estático no Android), o primeiro candidato de CACandidates que
// tiver certificados. O resultado fica em cache.
func RootCAs() (*x509.CertPool, error) { return rootCAs() }

func loadRootCAs(system func() (*x509.CertPool, error), candidates []string) (*x509.CertPool, error) {
	sys, sysErr := system()
	if sysErr == nil && sys != nil && !poolEmpty(sys) {
		return sys, nil
	}
	pool, _, err := LoadCertPool(candidates...)
	if err != nil && sysErr == nil && sys != nil {
		// Sem candidatos: fica com o pool do sistema, mesmo que pareça vazio.
		return sys, nil
	}
	return pool, err
}

func poolEmpty(p *x509.CertPool) bool {
	//lint:ignore SA1019 só usado para saber se o pool do sistema veio vazio.
	return len(p.Subjects()) == 0 //nolint:staticcheck
}

// LoadCertPool tenta cada caminho (arquivo PEM ou diretório de PEMs) e devolve
// o pool do primeiro que tiver ao menos um certificado, junto com o caminho usado.
func LoadCertPool(paths ...string) (*x509.CertPool, string, error) {
	var errs []error
	for _, p := range paths {
		pool := x509.NewCertPool()
		n, err := appendPath(pool, p)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if n > 0 {
			return pool, p, nil
		}
	}
	errs = append(errs, errors.New("platform: nenhuma CA raiz encontrada; defina SSL_CERT_FILE ou instale ca-certificates"))
	return nil, "", errors.Join(errs...)
}

// appendPath adiciona ao pool os certificados de um arquivo ou de todos os
// arquivos regulares de um diretório. Devolve quantos arquivos contribuíram.
func appendPath(pool *x509.CertPool, path string) (int, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return 0, err
	}
	if !fi.IsDir() {
		ok, err := appendFile(pool, path)
		if ok {
			return 1, err
		}
		return 0, err
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if ok, _ := appendFile(pool, filepath.Join(path, e.Name())); ok {
			n++
		}
	}
	return n, nil
}

func appendFile(pool *x509.CertPool, path string) (bool, error) {
	// #nosec G304 -- lista fixa de arquivos de CAs do sistema
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return false, err
	}
	if !fi.Mode().IsRegular() {
		return false, nil
	}
	b, err := io.ReadAll(io.LimitReader(f, maxCAFile+1))
	if err != nil {
		return false, err
	}
	if len(b) > maxCAFile {
		return false, fmt.Errorf("platform: arquivo de CA grande demais: %s", path)
	}
	// O AppendCertsFromPEM ignora texto fora dos blocos PEM (os arquivos do
	// Android trazem um dump textual junto do certificado).
	return pool.AppendCertsFromPEM(b), nil
}

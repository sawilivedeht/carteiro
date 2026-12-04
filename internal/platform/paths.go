// Package platform isola as diferenças entre Linux comum e Termux/Android:
// caminhos, detecção de ambiente, DNS, CAs raiz, cliente HTTP e permissões.
//
// Pegadinhas do Android com Termux resolvidas aqui:
//   - não existe /etc/resolv.conf: Resolver lê $PREFIX/etc/resolv.conf e,
//     em último caso, servidores de reserva configuráveis;
//   - o Go estático não acha as CAs raiz: RootCAs carrega
//     $PREFIX/etc/tls/cert.pem ou /system/etc/security/cacerts;
//   - sem tzdata do sistema: o banco de fusos vai embutido (time/tzdata).
package platform

import (
	"errors"
	"os"
	"path/filepath"
)

// AppName é o nome usado nos diretórios.
const AppName = "carteiro"

// Dirs são os diretórios do Carteiro.
type Dirs struct {
	Data    string // dados: banco, blobs, cofre (~/.local/share/carteiro)
	Config  string // configuração (~/.config/carteiro)
	Runtime string // socket de desbloqueio ($XDG_RUNTIME_DIR/carteiro ou Data/run)
}

// ConfigFile é o caminho padrão do arquivo de configuração.
func (d Dirs) ConfigFile() string { return filepath.Join(d.Config, "config.toml") }

// Paths devolve os diretórios seguindo o XDG. No Termux a mesma lógica vale
// dentro de $HOME (/data/data/com.termux/files/home).
func Paths() (Dirs, error) { return pathsFrom(os.Getenv) }

func pathsFrom(getenv func(string) string) (Dirs, error) {
	home := getenv("HOME")
	if home == "" {
		h, err := os.UserHomeDir()
		if err != nil {
			return Dirs{}, err
		}
		home = h
	}
	if !filepath.IsAbs(home) {
		return Dirs{}, errors.New("platform: $HOME não é um caminho absoluto")
	}
	xdg := func(env, def string) string {
		// A especificação XDG manda ignorar valores relativos.
		if v := getenv(env); v != "" && filepath.IsAbs(v) {
			return v
		}
		return filepath.Join(home, def)
	}
	d := Dirs{
		Data:   filepath.Join(xdg("XDG_DATA_HOME", ".local/share"), AppName),
		Config: filepath.Join(xdg("XDG_CONFIG_HOME", ".config"), AppName),
	}
	if rt := getenv("XDG_RUNTIME_DIR"); rt != "" && filepath.IsAbs(rt) {
		d.Runtime = filepath.Join(rt, AppName)
	} else {
		d.Runtime = filepath.Join(d.Data, "run")
	}
	return d, nil
}

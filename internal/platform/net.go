package platform

import (
	"crypto/tls"
	"net"
	"net/http"
	"sync"
	"time"
)

var (
	dnsMu       sync.RWMutex
	dnsFallback []string
)

// SetDNSFallback define os servidores de reserva usados por Dialer e
// HTTPClient quando não houver resolv.conf (vem de [network] dns_fallback).
func SetDNSFallback(servers []string) {
	dnsMu.Lock()
	dnsFallback = append([]string(nil), servers...)
	dnsMu.Unlock()
}

func currentFallback() []string {
	dnsMu.RLock()
	defer dnsMu.RUnlock()
	return dnsFallback
}

// Dialer devolve um net.Dialer com timeouts e o Resolver da plataforma.
func Dialer() *net.Dialer {
	return &net.Dialer{
		Timeout:   15 * time.Second,
		KeepAlive: 30 * time.Second,
		Resolver:  Resolver(currentFallback()),
	}
}

// TLSConfig devolve uma configuração TLS de cliente (TLS 1.2 ou superior) com
// as CAs de RootCAs. Se as CAs não puderem ser carregadas, RootCAs fica nil
// (as do sistema) e a verificação falha de forma segura onde não houver CAs.
func TLSConfig(serverName string) *tls.Config {
	pool, _ := RootCAs()
	return &tls.Config{
		ServerName: serverName,
		MinVersion: tls.VersionTLS12,
		RootCAs:    pool,
	}
}

// HTTPClient devolve um cliente HTTP com Dialer, Resolver e CAs da plataforma.
// timeout 0 significa sem limite total (útil para uploads longos); os timeouts
// de conexão e de handshake TLS valem sempre. Não há limite separado para o
// cabeçalho da resposta porque o Ollama só responde ao fim da geração.
func HTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{Transport: Transport(), Timeout: timeout}
}

// Transport devolve o http.Transport usado por HTTPClient.
func Transport() *http.Transport {
	return &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           Dialer().DialContext,
		TLSClientConfig:       TLSConfig(""),
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          16,
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: time.Second,
	}
}

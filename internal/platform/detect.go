package platform

import (
	"os"
	"runtime"
	"strings"
)

// TermuxPrefix é o $PREFIX padrão do Termux.
const TermuxPrefix = "/data/data/com.termux/files/usr"

// IsTermux informa se o processo roda dentro do Termux.
func IsTermux() bool { return isTermux(os.Getenv, exists) }

func isTermux(getenv func(string) string, exists func(string) bool) bool {
	if getenv("TERMUX_VERSION") != "" {
		return true
	}
	if strings.Contains(getenv("PREFIX"), "com.termux") {
		return true
	}
	return exists(TermuxPrefix + "/bin/sh")
}

// IsAndroid informa se o processo roda num Android (mesmo com GOOS=linux).
func IsAndroid() bool { return isAndroid(runtime.GOOS, os.Getenv, exists) }

func isAndroid(goos string, getenv func(string) string, exists func(string) bool) bool {
	if goos == "android" {
		return true
	}
	if getenv("ANDROID_ROOT") != "" || getenv("ANDROID_DATA") != "" {
		return true
	}
	return exists("/system/build.prop")
}

// Prefix devolve o $PREFIX do Termux ("" fora do Termux).
func Prefix() string {
	if p := os.Getenv("PREFIX"); p != "" {
		return p
	}
	if IsTermux() {
		return TermuxPrefix
	}
	return ""
}

// IsRoot informa se o processo roda como root (o daemon recusa iniciar).
func IsRoot() bool { return os.Geteuid() == 0 }

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

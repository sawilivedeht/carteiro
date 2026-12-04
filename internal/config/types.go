package config

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Duration é um time.Duration lido de texto ("168h", "90m" ou "7d").
type Duration struct{ time.Duration }

// MarshalText implementa encoding.TextMarshaler.
func (d Duration) MarshalText() ([]byte, error) { return []byte(d.String()), nil }

// UnmarshalText implementa encoding.TextUnmarshaler.
func (d *Duration) UnmarshalText(b []byte) error {
	v, err := ParseDuration(string(b))
	if err != nil {
		return err
	}
	d.Duration = v
	return nil
}

// ParseDuration aceita o formato de time.ParseDuration e também "Nd" (dias).
func ParseDuration(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if n, ok := strings.CutSuffix(s, "d"); ok {
		days, err := strconv.Atoi(n)
		if err != nil || days < 0 || days > 3650 {
			return 0, fmt.Errorf("duração inválida %q", s)
		}
		return time.Duration(days) * 24 * time.Hour, nil
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("duração inválida %q (use, por exemplo, \"168h\", \"30m\" ou \"7d\")", s)
	}
	return v, nil
}

// TimeOfDay é um horário do dia "HH:MM" (sem fuso; vale o de [triage] timezone).
type TimeOfDay struct {
	Hour   int
	Minute int
}

// ParseTimeOfDay lê "HH:MM" (00:00 a 23:59).
func ParseTimeOfDay(s string) (TimeOfDay, error) {
	h, m, ok := strings.Cut(strings.TrimSpace(s), ":")
	if ok && len(h) == 2 && len(m) == 2 {
		hh, err1 := strconv.Atoi(h)
		mm, err2 := strconv.Atoi(m)
		if err1 == nil && err2 == nil && hh >= 0 && hh <= 23 && mm >= 0 && mm <= 59 {
			return TimeOfDay{Hour: hh, Minute: mm}, nil
		}
	}
	return TimeOfDay{}, fmt.Errorf("horário inválido %q (use \"HH:MM\", entre aspas)", s)
}

// String formata como "HH:MM".
func (t TimeOfDay) String() string { return fmt.Sprintf("%02d:%02d", t.Hour, t.Minute) }

// Minutes devolve os minutos desde a meia-noite.
func (t TimeOfDay) Minutes() int { return t.Hour*60 + t.Minute }

// On devolve o instante desse horário no dia de ref, no fuso loc.
func (t TimeOfDay) On(ref time.Time, loc *time.Location) time.Time {
	r := ref.In(loc)
	return time.Date(r.Year(), r.Month(), r.Day(), t.Hour, t.Minute, 0, 0, loc)
}

// MarshalText implementa encoding.TextMarshaler.
func (t TimeOfDay) MarshalText() ([]byte, error) { return []byte(t.String()), nil }

// UnmarshalText implementa encoding.TextUnmarshaler.
func (t *TimeOfDay) UnmarshalText(b []byte) error {
	v, err := ParseTimeOfDay(string(b))
	if err != nil {
		return err
	}
	*t = v
	return nil
}

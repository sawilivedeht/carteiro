package web

import (
	"embed"
	"fmt"
	"html/template"
	"io"
	"strings"
	"time"

	"github.com/carteiro-app/carteiro/internal/accounts"
	"github.com/carteiro-app/carteiro/internal/core"
	"github.com/carteiro-app/carteiro/internal/triage"
)

//go:embed templates/*.html static/*
var embeddedFS embed.FS

var pageFiles = []string{
	"auth.html",
	"inbox.html",
	"message.html",
	"deadlines.html",
	"folders.html",
	"backups.html",
	"accounts.html",
	"settings.html",
}

type templateSet struct {
	pages map[string]*template.Template
}

func mustLoadTemplates(loc *time.Location) *templateSet {
	catNames := make(map[string]string)
	for _, c := range triage.DefaultTaxonomy() {
		catNames[c.Slug] = c.Name
	}

	funcs := template.FuncMap{
		"fmtDate": func(v any) string {
			t, ok := extractTime(v)
			if !ok || t.IsZero() {
				return ""
			}
			return t.In(loc).Format("02/01/2006")
		},
		"fmtDateTime": func(v any) string {
			t, ok := extractTime(v)
			if !ok || t.IsZero() {
				return ""
			}
			return t.In(loc).Format("02/01/2006 15:04")
		},
		"fmtDeadline": func(t time.Time, allDay bool) string {
			if t.IsZero() {
				return ""
			}
			lt := t.In(loc)
			if allDay {
				return lt.Format("02/01/2006") + " (dia inteiro)"
			}
			return lt.Format("02/01/2006 15:04")
		},
		"fmtCents": func(v *int64) string {
			if v == nil {
				return ""
			}
			c := *v
			neg := c < 0
			if neg {
				c = -c
			}
			reais := c / 100
			centavos := c % 100
			prefix := "R$ "
			if neg {
				prefix = "-R$ "
			}
			return fmt.Sprintf("%s%d,%02d", prefix, reais, centavos)
		},
		"fmtBytes": func(n int64) string {
			switch {
			case n < 1024:
				return fmt.Sprintf("%d B", n)
			case n < 1024*1024:
				return fmt.Sprintf("%.1f KiB", float64(n)/1024)
			default:
				return fmt.Sprintf("%.1f MiB", float64(n)/(1024*1024))
			}
		},
		"priorityClass": func(v any) string {
			p, ok := extractPriority(v)
			if !ok {
				return "normal"
			}
			return p.String()
		},
		"priorityLabel": func(v any) string {
			p, ok := extractPriority(v)
			if !ok {
				return "Normal"
			}
			switch p {
			case core.PriorityUrgente:
				return "Urgente"
			case core.PriorityAlta:
				return "Alta"
			case core.PriorityBaixa:
				return "Baixa"
			default:
				return "Normal"
			}
		},
		"categoryName": func(slug string) string {
			if slug == "" {
				return "Sem pasta"
			}
			if name, ok := catNames[slug]; ok {
				return name
			}
			return slug
		},
		"sourceLabel": func(src core.Source) string {
			switch src {
			case core.SourceUser:
				return "Usuário"
			case core.SourceRule:
				return "Regra"
			case core.SourceLLM:
				return "IA"
			case core.SourceHeuristic:
				return "Heurística"
			default:
				return string(src)
			}
		},
		"deadlineKindLabel": func(k core.DeadlineKind) string {
			switch k {
			case core.DeadlinePagamento:
				return "Pagamento"
			case core.DeadlineEntrega:
				return "Entrega"
			case core.DeadlineReuniao:
				return "Reunião"
			case core.DeadlineResposta:
				return "Resposta"
			case core.DeadlineRenovacao:
				return "Renovação"
			default:
				return "Outro"
			}
		},
		"deadlineStatusLabel": func(st core.DeadlineStatus) string {
			switch st {
			case core.DeadlineOpen:
				return "Aberto"
			case core.DeadlineDone:
				return "Concluído"
			case core.DeadlineSnoozed:
				return "Adiado"
			case core.DeadlineDismissed:
				return "Descartado"
			default:
				return string(st)
			}
		},
		"extractKindLabel": func(kind string) string {
			switch strings.ToLower(kind) {
			case core.ExtractBoleto:
				return "Boleto"
			case core.ExtractPix:
				return "PIX"
			case core.ExtractRastreio:
				return "Rastreio"
			default:
				return kind
			}
		},
		"aiStatusLabel": func(st string) string {
			switch st {
			case core.AIPending:
				return "na fila"
			case core.AIDone:
				return "feita"
			case core.AISkipped:
				return "não precisa"
			case core.AIFailed:
				return "falhou"
			default:
				return st
			}
		},
		"accountStatusLabel": func(st string) string {
			switch st {
			case core.AccountActive, accounts.StatusOK:
				return "Ativa"
			case accounts.StatusAuthFailed:
				return "Falha de autenticação"
			case core.AccountReauth:
				return "Reautorização necessária"
			case core.AccountError:
				return "Erro"
			case core.AccountDisabled:
				return "Desativada"
			default:
				return st
			}
		},
		"providerLabel": func(p core.Provider) string {
			switch p {
			case core.ProviderGmail:
				return "Gmail"
			case core.ProviderOutlook:
				return "Outlook"
			case core.ProviderYahoo:
				return "Yahoo"
			case core.ProviderICloud:
				return "iCloud"
			case core.ProviderIMAP:
				return "IMAP"
			default:
				return string(p)
			}
		},
		"authKindLabel": func(k core.AuthKind) string {
			switch k {
			case core.AuthAppPassword:
				return "Senha de app"
			case core.AuthOAuthGoogle:
				return "OAuth Google"
			case core.AuthOAuthMicrosoft:
				return "OAuth Microsoft"
			default:
				return string(k)
			}
		},
		"ruleFieldLabel": func(f core.RuleField) string {
			switch f {
			case core.RuleFrom:
				return "Remetente"
			case core.RuleFromDomain:
				return "Domínio do remetente"
			case core.RuleTo:
				return "Destinatário"
			case core.RuleSubject:
				return "Assunto"
			case core.RuleListID:
				return "Lista (List-Id)"
			case core.RuleBody:
				return "Corpo"
			default:
				return string(f)
			}
		},
		"ruleOpLabel": func(op core.RuleOp) string {
			switch op {
			case core.RuleEquals:
				return "igual a"
			case core.RuleContains:
				return "contém"
			case core.RulePrefix:
				return "começa com"
			case core.RuleSuffix:
				return "termina com"
			default:
				return string(op)
			}
		},
		"backupStatusLabel": func(st string) string {
			switch st {
			case core.BackupOK:
				return "Concluído"
			case core.BackupRunning:
				return "Em andamento"
			case core.BackupFailed:
				return "Falhou"
			case core.BackupInterrupted:
				return "Interrompido"
			default:
				return st
			}
		},
	}

	base := template.Must(template.New("layout.html").Funcs(funcs).ParseFS(embeddedFS, "templates/layout.html"))
	pages := make(map[string]*template.Template, len(pageFiles))
	for _, name := range pageFiles {
		clone := template.Must(base.Clone())
		pages[name] = template.Must(clone.ParseFS(embeddedFS, "templates/"+name))
	}
	return &templateSet{pages: pages}
}

func (ts *templateSet) render(w io.Writer, page string, data any) error {
	t, ok := ts.pages[page]
	if !ok {
		return fmt.Errorf("web: template %q não encontrado", page)
	}
	return t.ExecuteTemplate(w, "layout.html", data)
}

func extractTime(v any) (time.Time, bool) {
	switch t := v.(type) {
	case time.Time:
		return t, true
	case *time.Time:
		if t == nil {
			return time.Time{}, false
		}
		return *t, true
	default:
		return time.Time{}, false
	}
}

func extractPriority(v any) (core.Priority, bool) {
	switch p := v.(type) {
	case core.Priority:
		return p, true
	case *core.Priority:
		if p == nil {
			return core.PriorityNormal, false
		}
		return *p, true
	case int:
		return core.Priority(p), true
	default:
		return core.PriorityNormal, false
	}
}

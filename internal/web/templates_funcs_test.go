package web

import (
	"bytes"
	"testing"
	"time"

	"github.com/carteiro-app/carteiro/internal/accounts"
	"github.com/carteiro-app/carteiro/internal/core"
)

func TestTemplateFuncMapLabels(t *testing.T) {
	ts := mustLoadTemplates(time.UTC)
	renderExpr := func(expr string, data any) string {
		t.Helper()
		cl, err := ts.pages["auth.html"].Clone()
		if err != nil {
			t.Fatalf("clone template: %v", err)
		}
		tmpl, err := cl.New("probe").Parse(expr)
		if err != nil {
			t.Fatalf("parse %q: %v", expr, err)
		}
		var buf bytes.Buffer
		if err := tmpl.Execute(&buf, data); err != nil {
			t.Fatalf("execute %q: %v", expr, err)
		}
		return buf.String()
	}

	aiCases := []struct {
		in   string
		want string
	}{
		{core.AIPending, "na fila"},
		{core.AIDone, "feita"},
		{core.AISkipped, "não precisa"},
		{core.AIFailed, "falhou"},
	}
	for _, tc := range aiCases {
		if got := renderExpr(`{{aiStatusLabel .}}`, tc.in); got != tc.want {
			t.Errorf("aiStatusLabel(%q) = %q, quer %q", tc.in, got, tc.want)
		}
	}

	acctStatusCases := []struct {
		in   string
		want string
	}{
		{core.AccountActive, "Ativa"},
		{accounts.StatusOK, "Ativa"},
		{accounts.StatusAuthFailed, "Falha de autenticação"},
		{core.AccountReauth, "Reautorização necessária"},
		{core.AccountError, "Erro"},
		{core.AccountDisabled, "Desativada"},
	}
	for _, tc := range acctStatusCases {
		if got := renderExpr(`{{accountStatusLabel .}}`, tc.in); got != tc.want {
			t.Errorf("accountStatusLabel(%q) = %q, quer %q", tc.in, got, tc.want)
		}
	}

	authCases := []struct {
		in   core.AuthKind
		want string
	}{
		{core.AuthAppPassword, "Senha de app"},
		{core.AuthOAuthGoogle, "OAuth Google"},
		{core.AuthOAuthMicrosoft, "OAuth Microsoft"},
	}
	for _, tc := range authCases {
		if got := renderExpr(`{{authKindLabel .}}`, tc.in); got != tc.want {
			t.Errorf("authKindLabel(%q) = %q, quer %q", tc.in, got, tc.want)
		}
	}

	fieldCases := []struct {
		in   core.RuleField
		want string
	}{
		{core.RuleFrom, "Remetente"},
		{core.RuleFromDomain, "Domínio do remetente"},
		{core.RuleTo, "Destinatário"},
		{core.RuleSubject, "Assunto"},
		{core.RuleListID, "Lista (List-Id)"},
		{core.RuleBody, "Corpo"},
	}
	for _, tc := range fieldCases {
		if got := renderExpr(`{{ruleFieldLabel .}}`, tc.in); got != tc.want {
			t.Errorf("ruleFieldLabel(%q) = %q, quer %q", tc.in, got, tc.want)
		}
	}

	opCases := []struct {
		in   core.RuleOp
		want string
	}{
		{core.RuleEquals, "igual a"},
		{core.RuleContains, "contém"},
		{core.RulePrefix, "começa com"},
		{core.RuleSuffix, "termina com"},
	}
	for _, tc := range opCases {
		if got := renderExpr(`{{ruleOpLabel .}}`, tc.in); got != tc.want {
			t.Errorf("ruleOpLabel(%q) = %q, quer %q", tc.in, got, tc.want)
		}
	}

	backupCases := []struct {
		in   string
		want string
	}{
		{core.BackupOK, "Concluído"},
		{core.BackupRunning, "Em andamento"},
		{core.BackupFailed, "Falhou"},
		{core.BackupInterrupted, "Interrompido"},
	}
	for _, tc := range backupCases {
		if got := renderExpr(`{{backupStatusLabel .}}`, tc.in); got != tc.want {
			t.Errorf("backupStatusLabel(%q) = %q, quer %q", tc.in, got, tc.want)
		}
	}
}

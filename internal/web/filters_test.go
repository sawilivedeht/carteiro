package web_test

import (
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/carteiro-app/carteiro/internal/core"
	"github.com/carteiro-app/carteiro/internal/store"
	"github.com/carteiro-app/carteiro/internal/testkit"
)

// TestFiltersSurviveActions: pedido do dono em 2026-11-30 — marcar como lida,
// reclassificar ou concluir um prazo não pode desfazer o filtro escolhido.
func TestFiltersSurviveActions(t *testing.T) {
	ctx := testkit.Context(t)
	e := newEnv(t, true, false)
	sid, csrf := e.login()
	acct, folder := e.seedAccount("dono@example.com")
	msg := &core.Message{
		AccountID: acct, FolderID: folder, UID: 1,
		From: core.Address{Email: "a@example.com"}, Subject: "Conta & luz", Date: e.clock.Now(),
	}
	mid, _, err := e.db.Messages().Upsert(ctx, msg)
	testkit.Must(t, err)
	testkit.Must(t, e.db.Texts().Put(ctx, store.MessageText{MessageID: mid, Subject: "Conta & luz", Body: "conta de luz"}))
	_, err = e.db.Classifications().Put(ctx, core.Classification{MessageID: mid, Category: "financas",
		Priority: core.PriorityAlta, Source: core.SourceHeuristic, UpdatedAt: e.clock.Now()})
	testkit.Must(t, err)
	dlID, err := e.db.Deadlines().Create(ctx, core.Deadline{AccountID: acct, MessageID: mid, Kind: core.DeadlinePagamento,
		Title: "Luz", DueAt: e.clock.Now().Add(48 * time.Hour), Status: core.DeadlineOpen, Source: core.SourceHeuristic})
	testkit.Must(t, err)

	get := func(path string) string {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "http://localhost"+path, nil)
		req.AddCookie(sid)
		rec := e.do(req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d", path, rec.Code)
		}
		return rec.Body.String()
	}
	post := func(path string, f url.Values) string {
		t.Helper()
		f.Set("csrf_token", csrf)
		req := httptest.NewRequest(http.MethodPost, "http://localhost"+path, strings.NewReader(f.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", "http://localhost")
		req.AddCookie(sid)
		rec := e.do(req)
		if rec.Code != http.StatusSeeOther {
			t.Fatalf("POST %s = %d: %s", path, rec.Code, rec.Body.String())
		}
		return rec.Header().Get("Location")
	}
	// O valor de um campo oculto, como o navegador o enviaria.
	hidden := func(body, name string) string {
		m := regexp.MustCompile(`name="` + name + `" value="([^"]*)"`).FindStringSubmatch(body)
		if m == nil {
			t.Fatalf("campo oculto %q não encontrado", name)
		}
		return html.UnescapeString(m[1])
	}
	href := func(body, pattern string) string {
		m := regexp.MustCompile(`href="(` + pattern + `)"`).FindStringSubmatch(body)
		if m == nil {
			t.Fatalf("link %q não encontrado", pattern)
		}
		return html.UnescapeString(m[1])
	}

	// Caixa filtrada (com caractere especial na busca) -> e-mail -> ações -> volta.
	const list = "/?nao_lidos=1&pasta=financas&q=Conta+%26+luz"
	link := href(get(list), `/mensagem/[^"]*`)
	u := testkit.Ok(url.Parse(link))(t)
	if got := u.Query().Get("de"); got != list {
		t.Fatalf("o link do e-mail deveria levar a lista filtrada: de=%q", got)
	}
	page := get(link)
	back := fmt.Sprintf("%s#m%d", list, mid)
	if got := href(page, `/\?[^"]*#m\d+`); got != back {
		t.Fatalf("botão de voltar = %q, quer %q", got, back)
	}
	loc := post(fmt.Sprintf("/mensagem/%d/lido", mid), url.Values{"seen": {"1"}, "de": {hidden(page, "de")}})
	if got := testkit.Ok(url.Parse(loc))(t).Query().Get("de"); got != list {
		t.Fatalf("marcar como lida perdeu o filtro: %q", loc)
	}
	if got := href(get(loc), `/\?[^"]*#m\d+`); got != back {
		t.Fatalf("depois de marcar como lida, voltar = %q", got)
	}
	loc = post(fmt.Sprintf("/mensagem/%d/classificar", mid), url.Values{"category": {"financas"}, "priority": {"alta"}, "de": {hidden(page, "de")}})
	if q := testkit.Ok(url.Parse(loc))(t).Query(); q.Get("de") != list || q.Get("aviso") != "classificado" {
		t.Fatalf("classificar perdeu o filtro ou o aviso: %q", loc)
	}
	loc = post(fmt.Sprintf("/prazos/%d/estado", dlID), url.Values{"action": {"snooze_3h"}, "next": {hidden(page, "next")}})
	if got := testkit.Ok(url.Parse(loc))(t); got.Path != fmt.Sprintf("/mensagem/%d", mid) || got.Query().Get("de") != list {
		t.Fatalf("ação de prazo dentro do e-mail perdeu o filtro: %q", loc)
	}

	// Prazos filtrados por tipo.
	dls := get("/prazos?tipo=pagamento")
	if got := hidden(dls, "tipo"); got != "pagamento" {
		t.Fatalf("formulário de prazo sem o tipo: %q", got)
	}
	if loc := post(fmt.Sprintf("/prazos/%d/estado", dlID), url.Values{"action": {"done"}, "tipo": {"pagamento"}}); loc != "/prazos?aviso=atualizado&tipo=pagamento" {
		t.Fatalf("concluir prazo perdeu o filtro: %q", loc)
	}
	testkit.Must(t, e.db.Deadlines().SetStatus(ctx, dlID, core.DeadlineOpen, nil))
	see := href(get("/prazos?tipo=pagamento"), `/mensagem/[^"]*`)
	if got := href(get(see), `/prazos[^"]*tipo=[^"]*`); got != "/prazos?tipo=pagamento" {
		t.Fatalf("Ver e-mail deveria voltar aos prazos filtrados: %q", got)
	}

	// Sem filtro, endereço limpo.
	if got := href(get("/"), `/mensagem/[^"]*`); got != fmt.Sprintf("/mensagem/%d", mid) {
		t.Fatalf("sem filtro o link deveria ficar limpo: %q", got)
	}
}

package ai

import (
	"errors"
	"testing"
	"time"

	"github.com/carteiro-app/carteiro/internal/core"
	"github.com/carteiro-app/carteiro/internal/testkit"
)

// TestAnalyzerMaxAgeSkipsOldMail: e-mail mais antigo que MaxAge não chama o
// modelo e fica "skipped" (esvazia a fila de um histórico já enfileirado); o
// recente segue para o modelo; sem limite, o antigo também.
func TestAnalyzerMaxAgeSkipsOldMail(t *testing.T) {
	ctx := testkit.Context(t)
	db := testkit.TempDB(t, Migrations())
	now := time.Date(2026, 11, 30, 10, 0, 0, 0, defaultLocation())
	clk := testkit.NewFakeClock(now)
	calls := 0
	prov := &fakeProvider{name: "ollama", local: true, genFn: func(int, Request) (Response, error) {
		calls++
		return Response{}, ErrRefusal
	}}
	acct := core.Account{Address: "eu@example.com", Username: "eu", Provider: core.ProviderGmail,
		AuthKind: core.AuthAppPassword, Enabled: true}
	acctID, oldMsg := seedTestMessage(t, db, acct, 1, core.Message{
		From: core.Address{Email: "a@example.com"}, Subject: "Antigo", Date: now.AddDate(0, 0, -31)}, "Texto antigo.")
	acct.ID = acctID
	_, newMsg := seedTestMessage(t, db, acct, 2, core.Message{
		From: core.Address{Email: "a@example.com"}, Subject: "Recente", Date: now.AddDate(0, 0, -29)}, "Texto recente.")

	run := func(maxAge time.Duration, id core.MessageID) error {
		az := NewAnalyzer(db, nil, NewRouter([]Provider{prov}, nil, false), Options{Clock: clk, MaxAge: maxAge})
		return az.Handle(ctx, makeAnalyzeJob(id))
	}
	testkit.Must(t, run(30*24*time.Hour, oldMsg))
	if m := testkit.Ok(db.Messages().Get(ctx, oldMsg))(t); calls != 0 || m.AIStatus != core.AISkipped {
		t.Fatalf("antigo: chamadas=%d status=%q", calls, m.AIStatus)
	}
	if err := run(30*24*time.Hour, newMsg); err != nil && !errors.Is(err, ErrNoProvider) {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("recente deveria chamar o modelo 1 vez, chamou %d", calls)
	}
	if err := run(0, oldMsg); err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Fatalf("sem limite o antigo deveria ir ao modelo, chamadas=%d", calls)
	}
}

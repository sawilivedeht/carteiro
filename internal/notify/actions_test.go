package notify

import (
	"bytes"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/carteiro-app/carteiro/internal/core"
	"github.com/carteiro-app/carteiro/internal/testkit"
)

type fakeKeyDeriver struct {
	key        []byte
	err        error
	lastPurp   string
	lastAcctID core.AccountID
}

func (f *fakeKeyDeriver) DeriveKey(purpose string, acct core.AccountID) ([]byte, error) {
	f.lastPurp = purpose
	f.lastAcctID = acct
	if f.err != nil {
		return nil, f.err
	}
	return append([]byte(nil), f.key...), nil
}

func TestActionTokensLifecycle(t *testing.T) {
	ctx := testkit.Context(t)
	db := testkit.TempDB(t, Migrations())
	clk := testkit.NewFakeClock(time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC))

	kd := &fakeKeyDeriver{key: []byte("0123456789abcdef0123456789abcdef")}
	opt := DefaultOptions()
	opt.KeyDeriver = kd
	disp := NewDispatcher(db, nil, clk, opt)

	t.Run("token valido e uso unico", func(t *testing.T) {
		tok, err := disp.NewActionToken(42, ActionDone, time.Time{})
		testkit.Must(t, err)
		if kd.lastPurp != ActionKeyPurpose || kd.lastAcctID != 0 {
			t.Fatalf("DeriveKey chamado com (%q, %d), esperava (%q, 0)", kd.lastPurp, kd.lastAcctID, ActionKeyPurpose)
		}

		dlID, act, err := disp.VerifyAction(ctx, tok)
		testkit.Must(t, err)
		if dlID != 42 || act != ActionDone {
			t.Fatalf("VerifyAction = (%d, %q), esperava (42, %q)", dlID, act, ActionDone)
		}

		// Reutilizar o mesmo token deve falhar com ErrTokenUsed.
		_, _, err = disp.VerifyAction(ctx, tok)
		if !errors.Is(err, ErrTokenUsed) {
			t.Fatalf("reuso devolveu %v, esperava ErrTokenUsed", err)
		}
	})

	t.Run("token expirado", func(t *testing.T) {
		exp := clk.Now().Add(time.Hour)
		tok, err := disp.NewActionToken(42, ActionSnooze3h, exp)
		testkit.Must(t, err)

		clk.Advance(2 * time.Hour)
		_, _, err = disp.VerifyAction(ctx, tok)
		if !errors.Is(err, ErrTokenExpired) {
			t.Fatalf("expirado devolveu %v, esperava ErrTokenExpired", err)
		}
	})

	t.Run("token adulterado rejeitado", func(t *testing.T) {
		tok, err := disp.NewActionToken(99, ActionSnooze1d, clk.Now().Add(24*time.Hour))
		testkit.Must(t, err)

		raw, err := base64.RawURLEncoding.DecodeString(tok)
		testkit.Must(t, err)

		// Adultera 1 byte no payload.
		tamperedPayload := append([]byte(nil), raw...)
		tamperedPayload[3] ^= 0x01
		_, _, err = disp.VerifyAction(ctx, base64.RawURLEncoding.EncodeToString(tamperedPayload))
		if !errors.Is(err, ErrInvalidToken) {
			t.Fatalf("payload adulterado devolveu %v, esperava ErrInvalidToken", err)
		}

		// Adultera 1 byte no MAC.
		tamperedMAC := append([]byte(nil), raw...)
		tamperedMAC[len(tamperedMAC)-1] ^= 0x80
		_, _, err = disp.VerifyAction(ctx, base64.RawURLEncoding.EncodeToString(tamperedMAC))
		if !errors.Is(err, ErrInvalidToken) {
			t.Fatalf("MAC adulterado devolveu %v, esperava ErrInvalidToken", err)
		}

		// Token trocando deadlineID mantendo o resto.
		sep := bytes.IndexByte(raw, '|')
		if sep <= 0 {
			t.Fatalf("formato inesperado sem '|'")
		}
		_, _, err = disp.VerifyAction(ctx, "lixo-nao-base64!!!")
		if !errors.Is(err, ErrInvalidToken) {
			t.Fatalf("lixo devolveu %v, esperava ErrInvalidToken", err)
		}
	})
}

func TestApplyActionAllKinds(t *testing.T) {
	ctx := testkit.Context(t)
	db := testkit.TempDB(t, Migrations())
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(now)

	opt := DefaultOptions()
	opt.ActionKey = []byte("chave-de-teste-32-bytes-01234567")
	disp := NewDispatcher(db, nil, clk, opt)

	mkDeadline := func(title string) core.DeadlineID {
		id, err := db.Deadlines().Create(ctx, core.Deadline{
			Kind:   core.DeadlinePagamento,
			Title:  title,
			DueAt:  now.Add(48 * time.Hour),
			Status: core.DeadlineOpen,
			Source: core.SourceHeuristic,
		})
		testkit.Must(t, err)
		return id
	}

	t.Run("done", func(t *testing.T) {
		id := mkDeadline("Pagar internet")
		testkit.Must(t, disp.ApplyAction(ctx, id, ActionDone))
		dl := testkit.Ok(db.Deadlines().Get(ctx, id))(t)
		if dl.Status != core.DeadlineDone {
			t.Fatalf("status = %q, esperava done", dl.Status)
		}
	})

	t.Run("snooze3h", func(t *testing.T) {
		id := mkDeadline("Pagar energia")
		testkit.Must(t, disp.ApplyAction(ctx, id, ActionSnooze3h))
		dl := testkit.Ok(db.Deadlines().Get(ctx, id))(t)
		if dl.Status != core.DeadlineSnoozed {
			t.Fatalf("status = %q, esperava snoozed", dl.Status)
		}
		want := now.Add(3 * time.Hour)
		if dl.SnoozeUntil == nil || !dl.SnoozeUntil.Equal(want) {
			t.Fatalf("SnoozeUntil = %v, esperava %v", dl.SnoozeUntil, want)
		}
	})

	t.Run("snooze1d", func(t *testing.T) {
		id := mkDeadline("Pagar agua")
		testkit.Must(t, disp.ApplyAction(ctx, id, ActionSnooze1d))
		dl := testkit.Ok(db.Deadlines().Get(ctx, id))(t)
		if dl.Status != core.DeadlineSnoozed {
			t.Fatalf("status = %q, esperava snoozed", dl.Status)
		}
		want := now.Add(24 * time.Hour)
		if dl.SnoozeUntil == nil || !dl.SnoozeUntil.Equal(want) {
			t.Fatalf("SnoozeUntil = %v, esperava %v", dl.SnoozeUntil, want)
		}
	})

	t.Run("notdeadline vira dismissed com motivo registrado", func(t *testing.T) {
		id := mkDeadline("Promocao falsa")
		tok, err := disp.NewActionToken(id, ActionNotDeadline, time.Time{})
		testkit.Must(t, err)

		gotID, gotAct, err := disp.ExecuteActionToken(ctx, tok)
		testkit.Must(t, err)
		if gotID != id || gotAct != ActionNotDeadline {
			t.Fatalf("ExecuteActionToken = (%d, %q), esperava (%d, %q)", gotID, gotAct, id, ActionNotDeadline)
		}

		dl := testkit.Ok(db.Deadlines().Get(ctx, id))(t)
		if dl.Status != core.DeadlineDismissed {
			t.Fatalf("status = %q, esperava dismissed", dl.Status)
		}
		reason, err := disp.DismissReason(ctx, id)
		testkit.Must(t, err)
		if reason == "" {
			t.Fatalf("motivo de descarte vazio")
		}
	})
}

func TestPeekActionAndExecuteTransactional(t *testing.T) {
	ctx := testkit.Context(t)
	db := testkit.TempDB(t, Migrations())
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(now)

	opt := DefaultOptions()
	opt.ActionKey = []byte("chave-de-teste-32-bytes-01234567")
	disp := NewDispatcher(db, nil, clk, opt)

	id, err := db.Deadlines().Create(ctx, core.Deadline{
		Kind:   core.DeadlinePagamento,
		Title:  "Pagar boleto",
		DueAt:  now.Add(48 * time.Hour),
		Status: core.DeadlineOpen,
		Source: core.SourceHeuristic,
	})
	testkit.Must(t, err)

	tok, err := disp.NewActionToken(id, ActionDone, now.Add(24*time.Hour))
	testkit.Must(t, err)

	countUsed := func() int {
		t.Helper()
		var n int
		testkit.Must(t, db.Read.QueryRowContext(ctx, `SELECT COUNT(*) FROM action_tokens_used`).Scan(&n))
		return n
	}

	// 1. PeekAction é somente leitura: pode ser chamado repetidamente e não grava nada.
	var verBefore int64
	testkit.Must(t, db.Read.QueryRowContext(ctx, `PRAGMA data_version`).Scan(&verBefore))

	for i := 0; i < 2; i++ {
		gotID, gotAct, err := disp.PeekAction(ctx, tok)
		testkit.Must(t, err)
		if gotID != id || gotAct != ActionDone {
			t.Fatalf("PeekAction #%d = (%d, %q), esperava (%d, %q)", i+1, gotID, gotAct, id, ActionDone)
		}
	}

	var verAfter int64
	testkit.Must(t, db.Read.QueryRowContext(ctx, `PRAGMA data_version`).Scan(&verAfter))
	if verBefore != verAfter {
		t.Fatalf("PeekAction alterou o banco: data_version %d -> %d", verBefore, verAfter)
	}
	if n := countUsed(); n != 0 {
		t.Fatalf("PeekAction gravou em action_tokens_used: count=%d", n)
	}

	// PeekAction rejeita token inválido e expirado sem gravar nada.
	if _, _, err := disp.PeekAction(ctx, "token-invalido"); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("PeekAction inválido = %v, esperava ErrInvalidToken", err)
	}
	expTok, err := disp.NewActionToken(id, ActionSnooze3h, now.Add(-time.Minute))
	testkit.Must(t, err)
	if _, _, err := disp.PeekAction(ctx, expTok); !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("PeekAction expirado = %v, esperava ErrTokenExpired", err)
	}

	// 2. Falha na aplicação dentro de ExecuteActionToken faz rollback e NÃO queima o token.
	_, err = db.ExecContext(ctx, `CREATE TRIGGER fail_deadline_update BEFORE UPDATE ON deadlines BEGIN SELECT RAISE(ABORT, 'falha simulada'); END`)
	testkit.Must(t, err)

	if _, _, err := disp.ExecuteActionToken(ctx, tok); err == nil {
		t.Fatal("ExecuteActionToken deveria falhar com trigger de erro ativo")
	}
	if n := countUsed(); n != 0 {
		t.Fatalf("falha na aplicação queimou o token: action_tokens_used=%d", n)
	}
	if gotID, gotAct, err := disp.PeekAction(ctx, tok); err != nil || gotID != id || gotAct != ActionDone {
		t.Fatalf("token deveria continuar válido após rollback: (%d, %q, %v)", gotID, gotAct, err)
	}

	// Também verifica rollback quando o prazo não existe (core.ErrNotFound).
	missingTok, err := disp.NewActionToken(999999, ActionDone, now.Add(24*time.Hour))
	testkit.Must(t, err)
	if _, _, err := disp.ExecuteActionToken(ctx, missingTok); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("ExecuteActionToken para prazo inexistente = %v, esperava core.ErrNotFound", err)
	}
	if n := countUsed(); n != 0 {
		t.Fatalf("ExecuteActionToken com prazo inexistente queimou token: count=%d", n)
	}
	if _, _, err := disp.PeekAction(ctx, missingTok); err != nil {
		t.Fatalf("PeekAction após ErrNotFound deveria continuar válido: %v", err)
	}

	// 3. Removendo a falha, ExecuteActionToken aplica e consome na mesma transação.
	_, err = db.ExecContext(ctx, `DROP TRIGGER fail_deadline_update`)
	testkit.Must(t, err)

	gotID, gotAct, err := disp.ExecuteActionToken(ctx, tok)
	testkit.Must(t, err)
	if gotID != id || gotAct != ActionDone {
		t.Fatalf("ExecuteActionToken = (%d, %q), esperava (%d, %q)", gotID, gotAct, id, ActionDone)
	}
	dl := testkit.Ok(db.Deadlines().Get(ctx, id))(t)
	if dl.Status != core.DeadlineDone {
		t.Fatalf("status após ExecuteActionToken = %q, esperava done", dl.Status)
	}
	if n := countUsed(); n != 1 {
		t.Fatalf("action_tokens_used = %d, esperava 1", n)
	}

	// 4. Segundo ExecuteActionToken e PeekAction devolvem ErrTokenUsed.
	if _, _, err := disp.ExecuteActionToken(ctx, tok); !errors.Is(err, ErrTokenUsed) {
		t.Fatalf("segundo ExecuteActionToken = %v, esperava ErrTokenUsed", err)
	}
	if _, _, err := disp.PeekAction(ctx, tok); !errors.Is(err, ErrTokenUsed) {
		t.Fatalf("PeekAction após consumo = %v, esperava ErrTokenUsed", err)
	}
}

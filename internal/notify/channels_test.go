package notify

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/carteiro-app/carteiro/internal/core"
	"github.com/carteiro-app/carteiro/internal/scheduler"
	"github.com/carteiro-app/carteiro/internal/testkit"
)

func TestNtfyChannel(t *testing.T) {
	ctx := testkit.Context(t)

	var mu sync.Mutex
	var gotPath, gotMethod, gotBody string
	var gotHeaders http.Header

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		gotPath = r.URL.Path
		gotMethod = r.Method
		gotBody = string(body)
		gotHeaders = r.Header.Clone()
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	ch := NewNtfy(NtfyConfig{
		URL:    srv.URL,
		Topic:  "carteiro-topico-teste",
		Token:  "FAKE-NTFY-TOKEN-999",
		Client: srv.Client(),
	})

	notif := core.Notification{
		Key:      "dl:1:1d",
		Title:    "Pagamento vence amanhã · conta pessoal",
		Body:     "Prazo previsto para 10/12/2026.",
		Priority: core.PriorityUrgente,
		Actions: []core.Action{
			{Label: "Concluir", URL: "http://celular.example:8765/a/tok1"},
			{Label: "Adiar 3h", URL: "http://celular.example:8765/a/tok2"},
		},
	}

	testkit.Must(t, ch.Send(ctx, notif))

	mu.Lock()
	defer mu.Unlock()

	if gotMethod != http.MethodPost {
		t.Errorf("method = %q, esperava POST", gotMethod)
	}
	if gotPath != "/carteiro-topico-teste" {
		t.Errorf("path = %q, esperava /carteiro-topico-teste", gotPath)
	}
	if gotBody != notif.Body {
		t.Errorf("body = %q, esperava %q", gotBody, notif.Body)
	}
	if auth := gotHeaders.Get("Authorization"); auth != "Bearer FAKE-NTFY-TOKEN-999" {
		t.Errorf("Authorization = %q, esperava Bearer FAKE-NTFY-TOKEN-999", auth)
	}
	if prio := gotHeaders.Get("Priority"); prio != "5" {
		t.Errorf("Priority = %q, esperava 5", prio)
	}
	if tags := gotHeaders.Get("Tags"); !strings.Contains(tags, "carteiro") {
		t.Errorf("Tags = %q, esperava conter carteiro", tags)
	}

	// Title com caracteres não-ASCII deve estar em RFC 2047 e decodificar de volta para UTF-8.
	rawTitle := gotHeaders.Get("Title")
	if !strings.Contains(rawTitle, "=?utf-8?") && !strings.Contains(rawTitle, "=?UTF-8?") {
		t.Errorf("Title não-ASCII deveria usar RFC 2047, veio %q", rawTitle)
	}
	dec := new(mime.WordDecoder)
	decodedTitle, err := dec.DecodeHeader(rawTitle)
	testkit.Must(t, err)
	if decodedTitle != notif.Title {
		t.Errorf("Title decodificado = %q, esperava %q", decodedTitle, notif.Title)
	}

	wantActions := "http, Concluir, http://celular.example:8765/a/tok1, method=POST, clear=true; http, Adiar 3h, http://celular.example:8765/a/tok2, method=POST"
	if got := gotHeaders.Get("Actions"); got != wantActions {
		t.Errorf("Actions = %q, esperava %q", got, wantActions)
	}
}

func TestNtfyRedactsTopicInErrorLogAndDB(t *testing.T) {
	ctx := testkit.Context(t)
	loc := mustSaoPaulo(t)
	const (
		secretTopic = "CANARY-NTFY-TOPICO-SECRETO-9x8y"
		secretToken = "CANARY-NTFY-TOKEN-SECRETO-7w6v"
	)

	t.Run("timeout simulado nao vaza topico no erro, no log nem no banco", func(t *testing.T) {
		release := make(chan struct{})
		slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
			case <-release:
			}
		}))
		defer func() {
			close(release)
			slowSrv.Close()
		}()

		client := slowSrv.Client()
		client.Timeout = 50 * time.Millisecond

		ch := NewNtfy(NtfyConfig{
			URL:    slowSrv.URL,
			Topic:  secretTopic,
			Token:  secretToken,
			Client: client,
		})

		db := testkit.TempDB(t, Migrations())
		acctID := seedAccount(t, db, "pessoal", "conta pessoal")
		now := time.Date(2026, 12, 1, 10, 0, 0, 0, loc)
		clk := testkit.NewFakeClock(now)

		var logBuf bytes.Buffer
		logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

		opt := DefaultOptions()
		opt.Location = loc
		opt.Logger = logger
		disp := NewDispatcher(db, []Channel{ch}, clk, opt)

		_, err := db.Deadlines().Create(ctx, core.Deadline{
			AccountID: acctID,
			Kind:      core.DeadlineOutro,
			Title:     "Prazo teste timeout ntfy",
			DueAt:     now.Add(10 * time.Hour),
			Status:    core.DeadlineOpen,
			Source:    core.SourceLLM,
		})
		testkit.Must(t, err)

		sendErr := ch.Send(ctx, core.Notification{Title: "Teste timeout direto"})
		if sendErr == nil {
			t.Fatal("esperava erro de timeout no ch.Send")
		}
		for _, leak := range []string{secretTopic, secretToken} {
			if strings.Contains(sendErr.Error(), leak) {
				t.Errorf("vazou %q na mensagem de erro: %s", leak, sendErr.Error())
			}
		}

		// Tick não devolve erro ao scheduler por falha de canal, mas grava log e entrega com falha.
		testkit.Must(t, disp.Tick(ctx, scheduler.Job{Kind: JobTick}))
		for _, leak := range []string{secretTopic, secretToken} {
			if strings.Contains(logBuf.String(), leak) {
				t.Errorf("vazou %q no log:\n%s", leak, logBuf.String())
			}
		}

		var status, dbErr string
		err = db.Read.QueryRowContext(ctx,
			`SELECT status, error FROM notification_deliveries WHERE channel = 'ntfy' ORDER BY id DESC LIMIT 1`,
		).Scan(&status, &dbErr)
		testkit.Must(t, err)
		if status != "failed" {
			t.Errorf("status no banco = %q, esperava failed", status)
		}
		for _, leak := range []string{secretTopic, secretToken} {
			if strings.Contains(dbErr, leak) {
				t.Errorf("vazou %q em notification_deliveries.error: %q", leak, dbErr)
			}
		}
		if dbErr != "network:timeout" {
			t.Errorf("notification_deliveries.error = %q, esperava %q", dbErr, "network:timeout")
		}
	})

	t.Run("erro de transporte e URL invalida nunca vazam topico", func(t *testing.T) {
		closedSrv := httptest.NewServer(http.NotFoundHandler())
		closedURL := closedSrv.URL
		closedSrv.Close()

		ch := NewNtfy(NtfyConfig{
			URL:    closedURL,
			Topic:  secretTopic,
			Token:  secretToken,
			Client: closedSrv.Client(),
		})
		err := ch.Send(ctx, core.Notification{Title: "Teste"})
		if err == nil {
			t.Fatal("esperava erro com servidor fechado")
		}
		for _, leak := range []string{secretTopic, secretToken} {
			if strings.Contains(err.Error(), leak) {
				t.Errorf("vazou %q no erro de conexão recusada: %s", leak, err.Error())
			}
		}

		badCh := NewNtfy(NtfyConfig{
			URL:   "http://user:CANARY-USERINFO-PASS@[::1]:badport?auth=CANARY-URL-QUERY",
			Topic: "topico secreto/" + secretTopic,
			Token: secretToken,
		})
		err = badCh.Send(ctx, core.Notification{Title: "Teste"})
		if err == nil {
			t.Fatal("esperava erro com URL inválida")
		}
		for _, leak := range []string{secretTopic, secretToken, "CANARY-USERINFO-PASS", "CANARY-URL-QUERY", "topico%20secreto"} {
			if strings.Contains(err.Error(), leak) {
				t.Errorf("vazou %q no erro de URL inválida: %s", leak, err.Error())
			}
		}
	})

	t.Run("resposta HTTP 503 grava apenas categoria e codigo no banco", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("detalhe interno " + secretTopic))
		}))
		defer srv.Close()

		ch := NewNtfy(NtfyConfig{
			URL:    srv.URL,
			Topic:  secretTopic,
			Client: srv.Client(),
		})
		db := testkit.TempDB(t, Migrations())
		acctID := seedAccount(t, db, "pessoal", "conta pessoal")
		now := time.Date(2026, 12, 1, 10, 0, 0, 0, loc)
		clk := testkit.NewFakeClock(now)

		opt := DefaultOptions()
		opt.Location = loc
		disp := NewDispatcher(db, []Channel{ch}, clk, opt)

		_, err := db.Deadlines().Create(ctx, core.Deadline{
			AccountID: acctID,
			Kind:      core.DeadlineOutro,
			Title:     "Prazo teste HTTP 503",
			DueAt:     now.Add(10 * time.Hour),
			Status:    core.DeadlineOpen,
			Source:    core.SourceLLM,
		})
		testkit.Must(t, err)

		testkit.Must(t, disp.Tick(ctx, scheduler.Job{Kind: JobTick}))

		var dbErr string
		testkit.Must(t, db.Read.QueryRowContext(ctx,
			`SELECT error FROM notification_deliveries WHERE channel = 'ntfy' ORDER BY id DESC LIMIT 1`,
		).Scan(&dbErr))
		if dbErr != "http:503" {
			t.Errorf("notification_deliveries.error = %q, esperava %q", dbErr, "http:503")
		}
	})
}

func TestTelegramChannelAndTokenRedaction(t *testing.T) {
	ctx := testkit.Context(t)
	secretToken := "123456:FAKE-CANARY-TELEGRAM-SECRET"

	t.Run("envio com botoes inline de URL", func(t *testing.T) {
		var mu sync.Mutex
		var gotPath string
		var gotPayload telegramPayload

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			gotPath = r.URL.Path
			_ = json.NewDecoder(r.Body).Decode(&gotPayload)
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		}))
		defer srv.Close()

		ch := NewTelegram(TelegramConfig{
			Token:   secretToken,
			ChatID:  "987654321",
			BaseURL: srv.URL,
			Client:  srv.Client(),
		})

		notif := core.Notification{
			Title: "Pagamento vence amanhã · conta pessoal",
			Body:  "Prazo previsto para 10/12/2026.",
			Actions: []core.Action{
				{Label: "Concluir", URL: "http://celular.example:8765/a/tok1"},
				{Label: "Adiar 3h", URL: "http://celular.example:8765/a/tok2"},
				{Label: "Não é prazo", URL: "http://celular.example:8765/a/tok3"},
			},
		}

		testkit.Must(t, ch.Send(ctx, notif))

		mu.Lock()
		defer mu.Unlock()
		if gotPath != "/bot"+secretToken+"/sendMessage" {
			t.Errorf("path = %q", gotPath)
		}
		if gotPayload.ChatID != "987654321" {
			t.Errorf("chat_id = %q, esperava 987654321", gotPayload.ChatID)
		}
		if !strings.Contains(gotPayload.Text, notif.Title) || !strings.Contains(gotPayload.Text, notif.Body) {
			t.Errorf("text = %q, esperava título e corpo", gotPayload.Text)
		}
		if gotPayload.ReplyMarkup == nil || len(gotPayload.ReplyMarkup.InlineKeyboard) != 2 {
			t.Fatalf("inline_keyboard inesperado: %+v", gotPayload.ReplyMarkup)
		}
		if gotPayload.ReplyMarkup.InlineKeyboard[0][0].URL != "http://celular.example:8765/a/tok1" {
			t.Errorf("primeiro botão URL = %q", gotPayload.ReplyMarkup.InlineKeyboard[0][0].URL)
		}
	})

	t.Run("token nunca vaza em erro HTTP, erro de rede ou log", func(t *testing.T) {
		// 1. Erro de transporte (servidor fechado força *url.Error contendo a URL).
		closedSrv := httptest.NewServer(http.NotFoundHandler())
		closedURL := closedSrv.URL
		closedSrv.Close()

		var logBuf bytes.Buffer
		logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

		ch := NewTelegram(TelegramConfig{
			Token:   secretToken,
			ChatID:  "987654321",
			BaseURL: closedURL,
			Client:  closedSrv.Client(),
		})

		err := ch.Send(ctx, core.Notification{Title: "Teste"})
		if err == nil {
			t.Fatalf("esperava erro com servidor fechado")
		}
		logger.Warn("falha no teste", "err", err)
		if strings.Contains(err.Error(), secretToken) {
			t.Fatalf("token vazou na mensagem de erro de rede: %s", err.Error())
		}
		if strings.Contains(logBuf.String(), secretToken) {
			t.Fatalf("token vazou no log: %s", logBuf.String())
		}

		// 2. Erro da API Telegram ecoando o token na descrição.
		apiErrSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"ok":false,"description":"Unauthorized for /bot` + secretToken + `/sendMessage"}`))
		}))
		defer apiErrSrv.Close()

		ch2 := NewTelegram(TelegramConfig{
			Token:   secretToken,
			ChatID:  "987654321",
			BaseURL: apiErrSrv.URL,
			Client:  apiErrSrv.Client(),
		})
		err = ch2.Send(ctx, core.Notification{Title: "Teste"})
		if err == nil {
			t.Fatalf("esperava erro HTTP 401")
		}
		if strings.Contains(err.Error(), secretToken) {
			t.Fatalf("token vazou na mensagem de erro HTTP: %s", err.Error())
		}
	})
}

func TestExecChannelsWithFakeScript(t *testing.T) {
	ctx := testkit.Context(t)

	scriptSrc, err := os.ReadFile(filepath.Join("testdata", "fake_notify.sh"))
	testkit.Must(t, err)

	tmpDir := t.TempDir()
	fakeBin := filepath.Join(tmpDir, "fake-notify")
	testkit.Must(t, os.WriteFile(fakeBin, scriptSrc, 0o755))

	outFile := filepath.Join(tmpDir, "args.txt")
	t.Setenv("CARTEIRO_TEST_OUT", outFile)

	t.Run("desktop notify-send grava argumentos sem shell", func(t *testing.T) {
		ch := NewDesktop(fakeBin)
		if !ch.Available() {
			t.Fatalf("Available() = false para binário existente")
		}
		notif := core.Notification{
			Title:    "Pagamento $(touch /tmp/nao-executa)",
			Body:     "Corpo com ; e | literais",
			Priority: core.PriorityUrgente,
		}
		testkit.Must(t, ch.Send(ctx, notif))

		raw, err := os.ReadFile(outFile)
		testkit.Must(t, err)
		lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
		want := []string{"-a", "Carteiro", "-u", "critical", "--", notif.Title, notif.Body}
		if len(lines) != len(want) {
			t.Fatalf("args = %q, esperava %q", lines, want)
		}
		for i := range want {
			if lines[i] != want[i] {
				t.Errorf("arg[%d] = %q, esperava %q", i, lines[i], want[i])
			}
		}
	})

	t.Run("termux-notification grava argumentos em array no formato real", func(t *testing.T) {
		ch := NewTermux(fakeBin)
		if !ch.Available() {
			t.Fatalf("Available() = false para binário existente")
		}
		notif := core.Notification{
			Key:      "dl:5:1d",
			Title:    "Reunião amanhã",
			Body:     "Prazo previsto para 10/12/2026 14:00.",
			Priority: core.PriorityAlta,
		}
		testkit.Must(t, ch.Send(ctx, notif))

		raw, err := os.ReadFile(outFile)
		testkit.Must(t, err)
		lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
		want := []string{
			"--title", notif.Title,
			"--content", notif.Body,
			"--priority", "high",
			"--id", notif.Key,
		}
		if len(lines) != len(want) {
			t.Fatalf("args = %q, esperava %q", lines, want)
		}
		for i := range want {
			if lines[i] != want[i] {
				t.Errorf("arg[%d] = %q, esperava %q", i, lines[i], want[i])
			}
		}
	})

	t.Run("termux-notification valida parser estrito real e sanitiza hifen inicial", func(t *testing.T) {
		// Simula o parser case/shift do termux-notification real: rejeita
		// "--flag=valor" (exit 2) e rejeita valores que comecem com '-' (exit 3).
		strictTermux := filepath.Join(tmpDir, "strict-termux-notification")
		strictOut := filepath.Join(tmpDir, "termux-parsed.txt")
		strictScript := "#!/bin/sh\n" +
			"set -eu\n" +
			"title=''\n" +
			"content=''\n" +
			"priority=''\n" +
			"id=''\n" +
			"while [ \"$#\" -gt 0 ]; do\n" +
			"  case \"$1\" in\n" +
			"    --title)\n" +
			"      [ \"$#\" -ge 2 ] || exit 2\n" +
			"      case \"$2\" in -*) exit 3 ;; esac\n" +
			"      title=\"$2\"\n" +
			"      shift 2\n" +
			"      ;;\n" +
			"    --content)\n" +
			"      [ \"$#\" -ge 2 ] || exit 2\n" +
			"      case \"$2\" in -*) exit 3 ;; esac\n" +
			"      content=\"$2\"\n" +
			"      shift 2\n" +
			"      ;;\n" +
			"    --priority)\n" +
			"      [ \"$#\" -ge 2 ] || exit 2\n" +
			"      priority=\"$2\"\n" +
			"      shift 2\n" +
			"      ;;\n" +
			"    --id)\n" +
			"      [ \"$#\" -ge 2 ] || exit 2\n" +
			"      case \"$2\" in -*) exit 3 ;; esac\n" +
			"      id=\"$2\"\n" +
			"      shift 2\n" +
			"      ;;\n" +
			"    *)\n" +
			"      exit 2\n" +
			"      ;;\n" +
			"  esac\n" +
			"done\n" +
			"printf 'title=%s\\ncontent=%s\\npriority=%s\\nid=%s\\n' \"$title\" \"$content\" \"$priority\" \"$id\" > \"$CARTEIRO_TERMUX_OUT\"\n"
		testkit.Must(t, os.WriteFile(strictTermux, []byte(strictScript), 0o755))
		t.Setenv("CARTEIRO_TERMUX_OUT", strictOut)

		ch := NewTermux(strictTermux)
		notif := core.Notification{
			Key:      "-id-malicioso",
			Title:    "--action=malicioso",
			Body:     "-x corpo com hifen",
			Priority: core.PriorityNormal,
		}
		testkit.Must(t, ch.Send(ctx, notif))

		raw, err := os.ReadFile(strictOut)
		testkit.Must(t, err)
		parsed := string(raw)
		if !strings.Contains(parsed, "title=\u200b--action=malicioso\n") {
			t.Errorf("título sanitizado inesperado:\n%s", parsed)
		}
		if !strings.Contains(parsed, "content=\u200b-x corpo com hifen\n") {
			t.Errorf("conteúdo sanitizado inesperado:\n%s", parsed)
		}
		if !strings.Contains(parsed, "priority=default\n") {
			t.Errorf("prioridade inesperada:\n%s", parsed)
		}
		if !strings.Contains(parsed, "id=id:-id-malicioso\n") {
			t.Errorf("id sanitizado inesperado:\n%s", parsed)
		}
	})

	t.Run("exec descarta saida sem travar e nao vaza stderr no erro", func(t *testing.T) {
		const canaryStderr = "CANARY-STDERR-ASSUNTO-SECRETO"
		failBin := filepath.Join(tmpDir, "fail-notify")
		failScript := "#!/bin/sh\n" +
			"printf '%s\\n' '" + canaryStderr + "' >&2\n" +
			"i=0\n" +
			"while [ \"$i\" -lt 500 ]; do\n" +
			"  printf '0123456789abcdef0123456789abcdef\\n'\n" +
			"  printf '0123456789abcdef0123456789abcdef\\n' >&2\n" +
			"  i=$((i + 1))\n" +
			"done\n" +
			"exit 7\n"
		testkit.Must(t, os.WriteFile(failBin, []byte(failScript), 0o755))

		ch := NewDesktop(failBin)
		err := ch.Send(ctx, core.Notification{Title: "Teste"})
		if err == nil {
			t.Fatal("esperava erro do binário que sai com código 7")
		}
		if strings.Contains(err.Error(), canaryStderr) {
			t.Errorf("stderr vazou na mensagem de erro: %s", err.Error())
		}
		if !strings.Contains(err.Error(), "7") {
			t.Errorf("erro deveria informar código de saída 7, veio %q", err.Error())
		}
		if got := deliveryErrorCode(err); got != "exec:7" {
			t.Errorf("deliveryErrorCode = %q, esperava exec:7", got)
		}
	})

	t.Run("exec propaga erros POSIX de inicializacao sem vazar argumentos", func(t *testing.T) {
		const canaryArg = "CANARY-EXEC-ARG-SECRETO"

		// 1. EACCES / os.ErrPermission em arquivo sem permissão de execução.
		noExecBin := filepath.Join(tmpDir, "no-exec-notify")
		testkit.Must(t, os.WriteFile(noExecBin, []byte("#!/bin/sh\nexit 0\n"), 0o644))
		permErr := runExecCommand(ctx, "desktop", noExecBin, []string{"--", canaryArg})
		if permErr == nil {
			t.Fatal("esperava erro de permissão em binário 0644")
		}
		if !errors.Is(permErr, errExecStart) || !errors.Is(permErr, os.ErrPermission) {
			t.Errorf("erro de permissão = %v, esperava errExecStart + os.ErrPermission", permErr)
		}
		if strings.Contains(permErr.Error(), canaryArg) {
			t.Errorf("argumento vazou no erro de permissão: %s", permErr.Error())
		}
		if got := deliveryErrorCode(permErr); got != "exec:permission" {
			t.Errorf("deliveryErrorCode = %q, esperava exec:permission", got)
		}

		// 2. ENOEXEC em arquivo executável com formato inválido.
		badFormatBin := filepath.Join(tmpDir, "bad-format-notify")
		testkit.Must(t, os.WriteFile(badFormatBin, []byte{0x00, 0x01, 0x02, 0x03}, 0o755))
		enoexecErr := NewDesktop(badFormatBin).Send(ctx, core.Notification{Title: canaryArg})
		if enoexecErr == nil {
			t.Fatal("esperava erro ENOEXEC em binário inválido")
		}
		if !errors.Is(enoexecErr, errExecStart) || !errors.Is(enoexecErr, syscall.ENOEXEC) {
			t.Errorf("erro ENOEXEC = %v, esperava errExecStart + syscall.ENOEXEC", enoexecErr)
		}
		if strings.Contains(enoexecErr.Error(), canaryArg) {
			t.Errorf("argumento vazou no erro ENOEXEC: %s", enoexecErr.Error())
		}
		if got := deliveryErrorCode(enoexecErr); got != "exec:enoexec" {
			t.Errorf("deliveryErrorCode = %q, esperava exec:enoexec", got)
		}

		// 3. ENOENT / os.ErrNotExist quando o interpretador (#!) não existe.
		badInterpBin := filepath.Join(tmpDir, "bad-interp-notify")
		testkit.Must(t, os.WriteFile(badInterpBin, []byte("#!/nao-existe-interpretador-carteiro\n"), 0o755))
		interpErr := NewDesktop(badInterpBin).Send(ctx, core.Notification{Title: canaryArg})
		if interpErr == nil {
			t.Fatal("esperava erro ENOENT com interpretador inexistente")
		}
		if !errors.Is(interpErr, errExecStart) || !errors.Is(interpErr, os.ErrNotExist) {
			t.Errorf("erro de interpretador = %v, esperava errExecStart + os.ErrNotExist", interpErr)
		}
		if strings.Contains(interpErr.Error(), canaryArg) {
			t.Errorf("argumento vazou no erro de interpretador: %s", interpErr.Error())
		}
		if got := deliveryErrorCode(interpErr); got != "exec:not_found" {
			t.Errorf("deliveryErrorCode = %q, esperava exec:not_found", got)
		}
	})

	t.Run("binario ausente devolve erro exec:not_found", func(t *testing.T) {
		missing := filepath.Join(tmpDir, "nao-existe-binario")
		d := NewDesktop(missing)
		if d.Available() {
			t.Errorf("Desktop.Available() = true para binário inexistente")
		}
		if err := d.Send(ctx, core.Notification{Title: "Teste"}); err == nil {
			t.Errorf("Desktop.Send deveria falhar quando binário não existe")
		} else if got := deliveryErrorCode(err); got != "exec:not_found" {
			t.Errorf("Desktop deliveryErrorCode = %q, esperava exec:not_found", got)
		}

		tm := NewTermux(missing)
		if tm.Available() {
			t.Errorf("Termux.Available() = true para binário inexistente")
		}
		if err := tm.Send(ctx, core.Notification{Title: "Teste"}); err == nil {
			t.Errorf("Termux.Send deveria falhar quando binário não existe")
		} else if got := deliveryErrorCode(err); got != "exec:not_found" {
			t.Errorf("Termux deliveryErrorCode = %q, esperava exec:not_found", got)
		}
	})
}

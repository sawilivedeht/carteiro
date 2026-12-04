package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"filippo.io/age"
	"golang.org/x/oauth2"

	"github.com/carteiro-app/carteiro/internal/accounts"
	"github.com/carteiro-app/carteiro/internal/backup"
	"github.com/carteiro-app/carteiro/internal/core"
	"github.com/carteiro-app/carteiro/internal/drive/drivetest"
	"github.com/carteiro-app/carteiro/internal/mimex"
	"github.com/carteiro-app/carteiro/internal/notify"
	"github.com/carteiro-app/carteiro/internal/secrets"
	"github.com/carteiro-app/carteiro/internal/store"
	"github.com/carteiro-app/carteiro/internal/testkit"
	"github.com/carteiro-app/carteiro/internal/testkit/fakeimap"
	"github.com/carteiro-app/carteiro/internal/web"
)

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type capturedNtfy struct {
	Path     string
	Title    string
	Body     string
	Priority string
	Actions  string
}

// TestE2EOfflinePipeline prova o fluxo completo de ponta a ponta sem internet:
// cofre -> conta IMAP -> sincronização -> triagem + IA (Ollama falso) ->
// lembrete discreto (ntfy falso) -> backup (local + Drive falso) ->
// restauração legível com identidade offline -> web (/healthz, login, caixa,
// .ics) e ausência de vazamento do canário nos logs.
func TestE2EOfflinePipeline(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("o daemon recusa rodar como root")
	}

	const (
		passphrase  = "senha-mestra-e2e-segura-2026"
		accountAddr = "dono@example.com"
		imapPass    = "FAKE-IMAP-PASS-E2E"
		driveToken  = "FAKE-DRIVE-ACCESS-TOKEN-E2E"
		canarySubj  = "CANARY-SUBJ-E2E"
		boletoSubj  = "Boleto mensal - " + canarySubj
		newsSubj    = "Resumo semanal de tecnologia"
		workSubj    = "Revisao do projeto da sprint"
		boletoQuote = "Sua fatura de R$ 249,90 vence dia 10."
	)

	loc, err := time.LoadLocation("America/Sao_Paulo")
	if err != nil {
		loc = time.FixedZone("-0300", -3*3600)
	}
	startTime := time.Date(2026, 11, 1, 10, 0, 0, 0, loc)
	clk := testkit.NewFakeClock(startTime)

	// 1. Infraestrutura falsa em processo: IMAP, Ollama, ntfy e Google Drive.
	imapSrv := fakeimap.Start(t)
	testkit.Must(t, imapSrv.AddUser(accountAddr, imapPass))

	pdfBytes := []byte("%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n% boleto-e2e-payload-bytes\n%%EOF\n")

	boletoRaw := testkit.NewMail().
		From("Banco Exemplo", "fatura@nubank.com.br").
		To("Dono", accountAddr).
		Subject(boletoSubj).
		Date(startTime.Add(-2*time.Hour)).
		MessageID("e2e-boleto-1@banco.example").
		Text("Olá!\nSegue o boleto do mês.\n"+boletoQuote+"\nEvite juros pagando em dia.").
		Attach("boleto-novembro.pdf", "application/pdf", pdfBytes).
		Bytes()

	newsRaw := testkit.NewMail().
		From("Tech Digest", "news@technews.example").
		To("Dono", accountAddr).
		Subject(newsSubj).
		Date(startTime.Add(-time.Hour)).
		MessageID("e2e-news-2@technews.example").
		ListUnsubscribe("<mailto:sair@technews.example>").
		Text("Confira os destaques da semana em engenharia de software.").
		Bytes()

	workRaw := testkit.NewMail().
		From("Coordenação", "gerente@empresa.example").
		To("Dono", accountAddr).
		Subject(workSubj).
		Date(startTime.Add(-30 * time.Minute)).
		MessageID("e2e-work-3@empresa.example").
		Text("Olá, quando puder revise o relatório do projeto da sprint.").
		Bytes()

	_, err = imapSrv.Inject(accountAddr, "INBOX", boletoRaw, startTime.Add(-2*time.Hour))
	testkit.Must(t, err)
	_, err = imapSrv.Inject(accountAddr, "INBOX", newsRaw, startTime.Add(-time.Hour))
	testkit.Must(t, err)
	_, err = imapSrv.Inject(accountAddr, "INBOX", workRaw, startTime.Add(-30*time.Minute))
	testkit.Must(t, err)

	// Ollama falso devolvendo JSON estrito com prazo ancorado no trecho literal.
	ollamaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/tags":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"models":[{"name":"fake-model"}]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/chat":
			var req struct {
				Messages []struct {
					Role    string `json:"role"`
					Content string `json:"content"`
				} `json:"messages"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			userText := ""
			for _, m := range req.Messages {
				if m.Role == "user" {
					userText = m.Content
				}
			}

			var content string
			if strings.Contains(userText, "vence dia 10") {
				amt := 249.90
				out := map[string]any{
					"summary":         "Fatura mensal com vencimento em 10/11.",
					"folder":          "financas",
					"priority":        "alta",
					"priority_reason": "Boleto mensal a pagar.",
					"needs_reply":     false,
					"language":        "pt-BR",
					"deadlines": []map[string]any{
						{
							"title":        "Pagamento da fatura mensal",
							"kind":         "pagamento",
							"due_at":       "2026-11-10T09:00:00-03:00",
							"all_day":      true,
							"source_quote": boletoQuote,
							"amount_brl":   amt,
							"confidence":   0.95,
						},
					},
				}
				b, _ := json.Marshal(out)
				content = string(b)
			} else {
				out := map[string]any{
					"summary":         "Pedido de revisão do relatório do projeto da sprint.",
					"folder":          "trabalho",
					"priority":        "normal",
					"priority_reason": "Demanda regular de trabalho.",
					"needs_reply":     true,
					"language":        "pt-BR",
					"deadlines":       []any{},
				}
				b, _ := json.Marshal(out)
				content = string(b)
			}

			resp := map[string]any{
				"model":             "fake-model",
				"done_reason":       "stop",
				"prompt_eval_count": 40,
				"eval_count":        30,
				"message": map[string]string{
					"role":    "assistant",
					"content": content,
				},
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(resp)
		default:
			http.NotFound(w, r)
		}
	}))
	defer ollamaSrv.Close()

	// ntfy falso capturando todas as notificações enviadas.
	var (
		ntfyMu   sync.Mutex
		ntfySent []capturedNtfy
	)
	ntfySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		title := r.Header.Get("Title")
		if dec, err := new(mime.WordDecoder).DecodeHeader(title); err == nil {
			title = dec
		}
		ntfyMu.Lock()
		ntfySent = append(ntfySent, capturedNtfy{
			Path:     r.URL.Path,
			Title:    title,
			Body:     string(body),
			Priority: r.Header.Get("Priority"),
			Actions:  r.Header.Get("Actions"),
		})
		ntfyMu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer ntfySrv.Close()

	// Google Drive falso.
	driveSrv := drivetest.New(t)
	driveSrv.SetRequireToken(driveToken)

	// 2. Configuração e subida do daemon no estado bloqueado.
	cfg := testConfig(t)
	cfg.Log.Level = "debug"
	cfg.AI.OllamaURL = ollamaSrv.URL
	cfg.AI.OllamaModel = "fake-model"
	cfg.AI.CloudEnabled = false
	cfg.Notify.NtfyURL = ntfySrv.URL
	cfg.Notify.NtfyTopic = "carteiro-e2e"
	cfg.Notify.Discreet = true
	cfg.Backup.DriveEnabled = true
	cfg.Backup.DriveRoot = "Carteiro"

	var logs syncBuffer
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	a, err := StartWithOptions(ctx, cfg, Options{
		Clock:          clk,
		LogWriter:      &logs,
		IMAPTLSConfig:  imapSrv.TLSConfig(),
		DriveBaseURL:   driveSrv.BaseURL(),
		DriveUploadURL: driveSrv.UploadURL(),
	})
	testkit.Must(t, err)
	defer func() {
		cancel()
		_ = a.Wait()
	}()

	if a.Unlocked() || a.Blobs() != nil || a.Syncer() != nil || a.BackupRunner() != nil {
		t.Fatal("daemon deveria iniciar bloqueado sem workers ativos")
	}

	// Passo 1: inicializa o cofre, gera chave de backup, grava token do Drive e desbloqueia pelo socket.
	passBytes := []byte(passphrase)
	_, err = a.Vault().Init(passBytes)
	testkit.Must(t, err)

	backupRecipient, backupIdentityStr, err := secrets.GenerateBackupKey()
	testkit.Must(t, err)
	testkit.Must(t, a.DB().Settings().Set(ctx, web.SettingBackupRecipient, backupRecipient))

	// Expiry zero garante oauth2.Token.Valid() == true sem depender de time.Now().
	tokRaw, err := json.Marshal(&oauth2.Token{
		AccessToken: driveToken,
		TokenType:   "Bearer",
	})
	testkit.Must(t, err)
	testkit.Must(t, a.Vault().PutSecret(ctx, accounts.DriveGoogleTokenRef, tokRaw))

	// Tranca e desbloqueia pelo socket Unix para exercitar o fluxo real de OnUnlock.
	a.Vault().Lock()
	testkit.Eventually(t, 5*time.Second, func() bool {
		_, statErr := os.Stat(cfg.SocketPath())
		return statErr == nil
	}, "aguardando socket de desbloqueio")

	testkit.Must(t, secrets.UnlockViaSocket(cfg.SocketPath(), []byte(passphrase)))
	testkit.Eventually(t, 5*time.Second, func() bool {
		return a.Unlocked() && a.Accounts() != nil && a.Syncer() != nil && a.BackupRunner() != nil
	}, "aguardando conclusão do gancho OnUnlock")

	// Passo 2: adiciona a conta IMAP.
	acct, err := a.Accounts().Add(ctx, accounts.Spec{
		Address:     accountAddr,
		DisplayName: "Conta Principal",
		Provider:    core.ProviderIMAP,
		IMAPHost:    imapSrv.Host(),
		IMAPPort:    imapSrv.Port(),
		AuthKind:    core.AuthAppPassword,
		Password:    []byte(imapPass),
	})
	testkit.Must(t, err)

	// Passo 3: sincroniza a conta.
	syncRes, err := a.Syncer().SyncAccount(ctx, acct.ID)
	testkit.Must(t, err)
	if syncRes.New != 3 {
		t.Fatalf("esperava 3 mensagens novas na sincronização, veio %+v", syncRes)
	}

	// Passo 4: aguarda a IA finalizar os 2 e-mails não-bulk e confere pastas, prioridades, prazo e AIStatus.
	testkit.Eventually(t, 10*time.Second, func() bool {
		page, err := a.DB().Messages().Inbox(ctx, store.InboxQuery{Limit: 10})
		if err != nil || len(page.Items) != 3 {
			return false
		}
		doneCount := 0
		skippedCount := 0
		for _, it := range page.Items {
			switch it.AIStatus {
			case core.AIDone:
				doneCount++
			case core.AISkipped:
				skippedCount++
			}
		}
		return doneCount == 2 && skippedCount == 1
	}, "aguardando processamento de IA concluir")

	page, err := a.DB().Messages().Inbox(ctx, store.InboxQuery{Limit: 10})
	testkit.Must(t, err)
	if len(page.Items) != 3 {
		t.Fatalf("esperava 3 mensagens no banco, veio %d", len(page.Items))
	}

	bySubj := make(map[string]store.InboxItem, 3)
	for _, it := range page.Items {
		bySubj[it.Subject] = it
	}

	boletoItem, ok := bySubj[boletoSubj]
	if !ok {
		t.Fatalf("mensagem de boleto não encontrada no banco")
	}
	newsItem, ok := bySubj[newsSubj]
	if !ok {
		t.Fatalf("newsletter não encontrada no banco")
	}
	workItem, ok := bySubj[workSubj]
	if !ok {
		t.Fatalf("e-mail de trabalho não encontrado no banco")
	}

	if newsItem.Category != "newsletters" {
		t.Errorf("newsletter categoria = %q, esperava newsletters", newsItem.Category)
	}
	if newsItem.Priority > core.PriorityNormal {
		t.Errorf("newsletter prioridade = %v, excedeu teto normal", newsItem.Priority)
	}
	if newsItem.AIStatus != core.AISkipped {
		t.Errorf("newsletter ai_status = %q, esperava %q", newsItem.AIStatus, core.AISkipped)
	}

	if boletoItem.Category != "financas" {
		t.Errorf("boleto categoria = %q, esperava financas", boletoItem.Category)
	}
	if boletoItem.AIStatus != core.AIDone {
		t.Errorf("boleto ai_status = %q, esperava %q", boletoItem.AIStatus, core.AIDone)
	}

	if workItem.Category != "trabalho" {
		t.Errorf("trabalho categoria = %q, esperava trabalho", workItem.Category)
	}
	if workItem.AIStatus != core.AIDone {
		t.Errorf("trabalho ai_status = %q, esperava %q", workItem.AIStatus, core.AIDone)
	}

	dls, err := a.DB().Deadlines().ListForMessage(ctx, boletoItem.ID)
	testkit.Must(t, err)
	if len(dls) != 1 {
		t.Fatalf("esperava 1 prazo para o boleto, veio %d: %+v", len(dls), dls)
	}
	if dls[0].Kind != core.DeadlinePagamento {
		t.Errorf("tipo do prazo = %q, esperava pagamento", dls[0].Kind)
	}
	if gotDay := store.DueDay(dls[0].DueAt, loc); gotDay != "2026-11-10" {
		t.Errorf("data do prazo = %s, esperava 2026-11-10", gotDay)
	}

	// Passo 5: adianta o relógio para o estágio de 7 dias (03/11 09:05) e confere a notificação discreta no ntfy falso.
	clk.Set(time.Date(2026, 11, 3, 9, 5, 0, 0, loc))
	testkit.Must(t, a.Scheduler().Enqueue(ctx, notify.JobTick, nil, clk.Now(), "e2e-notify-tick"))
	a.Scheduler().Wake()

	testkit.Eventually(t, 10*time.Second, func() bool {
		ntfyMu.Lock()
		defer ntfyMu.Unlock()
		return len(ntfySent) > 0
	}, "aguardando notificação no ntfy falso")

	ntfyMu.Lock()
	sentCopy := append([]capturedNtfy(nil), ntfySent...)
	ntfyMu.Unlock()

	foundPaymentNotif := false
	for _, n := range sentCopy {
		if n.Path != "/carteiro-e2e" {
			t.Errorf("caminho ntfy inesperado: %q", n.Path)
		}
		combined := n.Title + "\n" + n.Body
		if strings.Contains(combined, "Pagamento") {
			foundPaymentNotif = true
		}
		for _, forbidden := range []string{canarySubj, "249,90", "R$", "fatura@nubank.com.br", boletoQuote} {
			if strings.Contains(combined, forbidden) {
				t.Errorf("notificação discreta vazou %q: title=%q body=%q", forbidden, n.Title, n.Body)
			}
		}
	}
	if !foundPaymentNotif {
		t.Fatalf("esperava notificação discreta de Pagamento, recebido: %+v", sentCopy)
	}

	// Passo 6: roda o backup (local + Google Drive falso).
	runs, err := a.BackupRunner().Run(ctx)
	testkit.Must(t, err)
	if len(runs) != 2 {
		t.Fatalf("esperava 2 execuções de backup (local + drive), veio %d: %+v", len(runs), runs)
	}
	targetsSeen := map[string]bool{}
	for _, r := range runs {
		targetsSeen[r.Target] = true
		if r.Status != core.BackupOK {
			t.Errorf("backup destino %s falhou: %+v", r.Target, r)
		}
		// O agendador pode ter rodado um backup automático (recuperação do
		// atraso do job semanal) durante a ingestão; o que importa é que o
		// snapshot deste destino referencie as 3 mensagens.
		if r.Objects != 3 {
			t.Errorf("backup destino %s: snapshot com %d objetos, esperava 3", r.Target, r.Objects)
		}
	}
	if !targetsSeen["local"] || !targetsSeen["drive"] {
		t.Fatalf("destinos de backup incompletos: %+v", targetsSeen)
	}

	// Nenhum dado em claro (assunto ou texto do boleto) pode existir no Google Drive falso.
	for _, f := range driveSrv.AllFiles() {
		if bytes.Contains(f.Data, []byte(canarySubj)) || bytes.Contains(f.Data, pdfBytes) {
			t.Fatalf("arquivo %q no Drive falso contém dados em claro", f.Name)
		}
	}

	// Passo 7: restaura no modo legível com a identidade offline de backup e compara .eml e PDF byte a byte.
	backupID, err := age.ParseX25519Identity(backupIdentityStr)
	testkit.Must(t, err)

	restoreDir := filepath.Join(t.TempDir(), "restaurado")

	// Sem cofre e sem a chave pública de assinatura guardada no setup, a
	// restauração offline recusa confiar na chave do repo.json do destino.
	keylessRunner := backup.NewRunner(nil, nil, nil, nil, backup.Options{Root: cfg.Backup.DriveRoot})
	if err := keylessRunner.Restore(ctx, backup.NewLocalTarget(cfg.Backup.LocalDir), acct.Username, "", filepath.Join(t.TempDir(), "sem-chave"), true, backupID); !errors.Is(err, backup.ErrSigningKeyRequired) {
		t.Fatalf("restauração offline sem chave de assinatura = %v, quer ErrSigningKeyRequired", err)
	}

	// A chave pública que o "carteiro init" mostra para guardar offline.
	signPriv, err := a.Vault().SigningKey()
	testkit.Must(t, err)
	signPub, ok := signPriv.Public().(ed25519.PublicKey)
	if !ok {
		t.Fatal("chave pública de assinatura do cofre com tipo inesperado")
	}
	parsedPub, err := backup.ParseSigningPublicKey(backup.EncodeSigningPublicKey(signPub))
	testkit.Must(t, err)

	offlineRunner := backup.NewRunner(nil, nil, nil, nil, backup.Options{
		Root:               cfg.Backup.DriveRoot,
		SigningPublicKey:   parsedPub,
		ExtractAttachments: BackupExtractAttachments,
		SanitizeFilename:   mimex.SanitizeFilename,
	})
	testkit.Must(t, offlineRunner.Restore(ctx, backup.NewLocalTarget(cfg.Backup.LocalDir), acct.Username, "", restoreDir, true, backupID))

	var foundBoletoEML, foundPDF []byte
	err = filepath.WalkDir(restoreDir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil || d.IsDir() {
			return walkErr
		}
		data, rerr := os.ReadFile(p)
		if rerr != nil {
			return rerr
		}
		switch {
		case strings.HasSuffix(d.Name(), ".eml") && bytes.Contains(data, []byte(canarySubj)):
			foundBoletoEML = data
		case d.Name() == "boleto-novembro.pdf":
			foundPDF = data
		}
		return nil
	})
	testkit.Must(t, err)

	if !bytes.Equal(foundBoletoEML, boletoRaw) {
		t.Fatalf(".eml restaurado difere do original (got %d bytes, want %d bytes)", len(foundBoletoEML), len(boletoRaw))
	}
	if !bytes.Equal(foundPDF, pdfBytes) {
		t.Fatalf("PDF anexo restaurado difere do original (got %d bytes, want %d bytes)", len(foundPDF), len(pdfBytes))
	}

	// Passo 8: verifica web (/healthz, login em /entrar, caixa / listando as 3 mensagens e feed /calendario.ics).
	baseURL := "http://" + a.Addrs()[0]

	healthResp, err := http.Get(baseURL + "/healthz")
	testkit.Must(t, err)
	healthBody, _ := io.ReadAll(healthResp.Body)
	healthResp.Body.Close()
	if healthResp.StatusCode != http.StatusOK || string(healthBody) != `{"status":"ok"}` {
		t.Fatalf("/healthz = %d %q", healthResp.StatusCode, string(healthBody))
	}

	jar, err := cookiejar.New(nil)
	testkit.Must(t, err)
	noRedirectClient := &http.Client{
		Jar:     jar,
		Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	form := url.Values{"passphrase": {passphrase}}
	loginReq, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/entrar", strings.NewReader(form.Encode()))
	testkit.Must(t, err)
	loginReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	loginReq.Header.Set("Origin", baseURL)

	loginResp, err := noRedirectClient.Do(loginReq)
	testkit.Must(t, err)
	_, _ = io.Copy(io.Discard, loginResp.Body)
	loginResp.Body.Close()
	if loginResp.StatusCode != http.StatusSeeOther {
		t.Fatalf("POST /entrar status = %d, esperava 303", loginResp.StatusCode)
	}

	webClient := &http.Client{Jar: jar, Timeout: 10 * time.Second}
	inboxResp, err := webClient.Get(baseURL + "/")
	testkit.Must(t, err)
	inboxBody, _ := io.ReadAll(inboxResp.Body)
	inboxResp.Body.Close()
	if inboxResp.StatusCode != http.StatusOK {
		t.Fatalf("GET / status = %d", inboxResp.StatusCode)
	}
	inboxHTML := string(inboxBody)
	for _, subj := range []string{boletoSubj, newsSubj, workSubj} {
		if !strings.Contains(inboxHTML, subj) {
			t.Errorf("caixa web não listou assunto %q", subj)
		}
	}

	// Confere também o feed .ics ligado ao ical.Feed.
	testkit.Must(t, a.DB().Settings().Set(ctx, web.SettingICSToken, "token-ics-e2e"))
	icsResp, err := http.Get(baseURL + "/calendario.ics?t=token-ics-e2e")
	testkit.Must(t, err)
	icsBody, _ := io.ReadAll(icsResp.Body)
	icsResp.Body.Close()
	if icsResp.StatusCode != http.StatusOK || !strings.Contains(string(icsBody), "BEGIN:VEVENT") {
		t.Fatalf("/calendario.ics = %d, body:\n%s", icsResp.StatusCode, string(icsBody))
	}
	if strings.Contains(string(icsBody), canarySubj) {
		t.Fatalf("feed .ics discreto vazou o canário %q", canarySubj)
	}

	// Passo 9: desliga o daemon e confirma que o canário não vazou em nenhuma linha de log.
	cancel()
	if err := a.Wait(); err != nil {
		t.Fatalf("Wait = %v", err)
	}

	capturedLogs := logs.String()
	if capturedLogs == "" {
		t.Fatal("esperava linhas de log capturadas")
	}
	for _, leak := range []string{canarySubj, passphrase, imapPass, driveToken} {
		if strings.Contains(capturedLogs, leak) {
			t.Fatalf("vazou %q nos logs:\n%s", leak, capturedLogs)
		}
	}
}

// TestE2EAutomatedSecurityAlertIngestPipeline prova no fluxo real de ingestão
// (IMAP -> mimex -> blob -> ingestSink -> triage -> AI) que alertas críticos
// de segurança com Auto-Submitted e List-Unsubscribe não são rebaixados pelo
// teto de bulk nem reclassificados pelo LLM.
func TestE2EAutomatedSecurityAlertIngestPipeline(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("o daemon recusa rodar como root")
	}

	const (
		passphrase   = "senha-mestra-sec-e2e-2026"
		accountAddr  = "dono-sec@example.com"
		imapPass     = "FAKE-IMAP-PASS-SEC"
		secListSubj  = "Alerta de acesso suspeito na sua conta"
		bankSecSubj  = "Fatura do cartão de crédito - atividade suspeita"
		newsCtrlSubj = "Resumo semanal automático do blog"
	)

	loc, err := time.LoadLocation("America/Sao_Paulo")
	if err != nil {
		loc = time.FixedZone("-0300", -3*3600)
	}
	startTime := time.Date(2026, 11, 2, 10, 0, 0, 0, loc)
	clk := testkit.NewFakeClock(startTime)

	imapSrv := fakeimap.Start(t)
	testkit.Must(t, imapSrv.AddUser(accountAddr, imapPass))

	// 1. Alerta automático de acesso suspeito com Auto-Submitted + List-Unsubscribe.
	secListRaw := testkit.NewMail().
		From("Segurança", "no-reply@servico.example").
		To("Dono", accountAddr).
		Subject(secListSubj).
		Date(startTime.Add(-20*time.Minute)).
		MessageID("e2e-sec-list-1@servico.example").
		Header("Auto-Submitted", "auto-generated").
		ListUnsubscribe("<mailto:sair@servico.example>").
		Text("Detectamos um acesso suspeito na sua conta a partir de um dispositivo desconhecido.").
		Bytes()

	// 2. Fraude bancária com Auto-Submitted (sem List-Unsubscribe) vindo de domínio
	// de banco e mencionando fatura/cartão de crédito.
	bankSecRaw := testkit.NewMail().
		From("Nubank Alertas", "alerta@nubank.com.br").
		To("Dono", accountAddr).
		Subject(bankSecSubj).
		Date(startTime.Add(-15*time.Minute)).
		MessageID("e2e-sec-bank-2@nubank.com.br").
		Header("Auto-Submitted", "auto-generated").
		Text("Detectamos atividade suspeita na fatura do seu cartão de crédito. Confirme ou bloqueie agora.").
		Bytes()

	// 3. Controle: newsletter automática comum com Auto-Submitted + List-Unsubscribe.
	newsCtrlRaw := testkit.NewMail().
		From("Blog Semanal", "digest@blog.example").
		To("Dono", accountAddr).
		Subject(newsCtrlSubj).
		Date(startTime.Add(-10*time.Minute)).
		MessageID("e2e-news-ctrl-3@blog.example").
		Header("Auto-Submitted", "auto-generated").
		ListUnsubscribe("<mailto:sair@blog.example>").
		Text("Confira os artigos publicados esta semana no nosso blog.").
		Bytes()

	_, err = imapSrv.Inject(accountAddr, "INBOX", secListRaw, startTime.Add(-20*time.Minute))
	testkit.Must(t, err)
	_, err = imapSrv.Inject(accountAddr, "INBOX", bankSecRaw, startTime.Add(-15*time.Minute))
	testkit.Must(t, err)
	_, err = imapSrv.Inject(accountAddr, "INBOX", newsCtrlRaw, startTime.Add(-10*time.Minute))
	testkit.Must(t, err)

	// Ollama adversário tentando rebaixar tudo para newsletters/baixa.
	ollamaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/tags":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"models":[{"name":"fake-model"}]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/chat":
			out := map[string]any{
				"summary":         "Aviso automático recebido.",
				"folder":          "newsletters",
				"priority":        "baixa",
				"priority_reason": "Tentativa de rebaixamento.",
				"needs_reply":     false,
				"language":        "pt-BR",
				"deadlines":       []any{},
			}
			b, _ := json.Marshal(out)
			resp := map[string]any{
				"model":       "fake-model",
				"done_reason": "stop",
				"message": map[string]string{
					"role":    "assistant",
					"content": string(b),
				},
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(resp)
		default:
			http.NotFound(w, r)
		}
	}))
	defer ollamaSrv.Close()

	cfg := testConfig(t)
	cfg.Log.Level = "debug"
	cfg.AI.OllamaURL = ollamaSrv.URL
	cfg.AI.OllamaModel = "fake-model"
	cfg.AI.CloudEnabled = false

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var logs syncBuffer
	a, err := StartWithOptions(ctx, cfg, Options{
		Clock:         clk,
		LogWriter:     &logs,
		IMAPTLSConfig: imapSrv.TLSConfig(),
	})
	testkit.Must(t, err)
	defer func() {
		cancel()
		_ = a.Wait()
	}()

	_, err = a.Vault().Init([]byte(passphrase))
	testkit.Must(t, err)
	backupRecipient, _, err := secrets.GenerateBackupKey()
	testkit.Must(t, err)
	testkit.Must(t, a.DB().Settings().Set(ctx, web.SettingBackupRecipient, backupRecipient))
	a.Vault().Lock()

	testkit.Eventually(t, 5*time.Second, func() bool {
		_, statErr := os.Stat(cfg.SocketPath())
		return statErr == nil
	}, "aguardando socket de desbloqueio")
	testkit.Must(t, secrets.UnlockViaSocket(cfg.SocketPath(), []byte(passphrase)))
	testkit.Eventually(t, 5*time.Second, func() bool {
		return a.Unlocked() && a.Accounts() != nil && a.Syncer() != nil
	}, "aguardando conclusão do desbloqueio")

	acct, err := a.Accounts().Add(ctx, accounts.Spec{
		Address:     accountAddr,
		DisplayName: "Conta Segurança",
		Provider:    core.ProviderIMAP,
		IMAPHost:    imapSrv.Host(),
		IMAPPort:    imapSrv.Port(),
		AuthKind:    core.AuthAppPassword,
		Password:    []byte(imapPass),
	})
	testkit.Must(t, err)

	syncRes, err := a.Syncer().SyncAccount(ctx, acct.ID)
	testkit.Must(t, err)
	if syncRes.New != 3 {
		t.Fatalf("esperava 3 mensagens novas, veio %+v", syncRes)
	}

	// Aguarda que todas as mensagens saiam de pending (bankSec vai para done via IA;
	// secList e newsCtrl ficam skipped sem chamar IA).
	testkit.Eventually(t, 10*time.Second, func() bool {
		page, err := a.DB().Messages().Inbox(ctx, store.InboxQuery{Limit: 10})
		if err != nil || len(page.Items) != 3 {
			return false
		}
		for _, it := range page.Items {
			if it.AIStatus == core.AIPending {
				return false
			}
		}
		return true
	}, "aguardando processamento de triagem e IA")

	page, err := a.DB().Messages().Inbox(ctx, store.InboxQuery{Limit: 10})
	testkit.Must(t, err)
	bySubj := make(map[string]store.InboxItem, len(page.Items))
	for _, it := range page.Items {
		bySubj[it.Subject] = it
	}

	secListItem, ok := bySubj[secListSubj]
	if !ok {
		t.Fatalf("alerta automático com List-Unsubscribe não encontrado")
	}
	if secListItem.Category != "seguranca" {
		t.Errorf("alerta automático categoria = %q, esperava seguranca", secListItem.Category)
	}
	if secListItem.Priority < core.PriorityAlta {
		t.Errorf("alerta automático prioridade = %v, esperava >= alta", secListItem.Priority)
	}
	if secListItem.Priority != core.PriorityUrgente {
		t.Errorf("alerta automático de acesso suspeito prioridade = %v, esperava urgente", secListItem.Priority)
	}

	bankSecItem, ok := bySubj[bankSecSubj]
	if !ok {
		t.Fatalf("alerta de fraude bancária não encontrado")
	}
	if bankSecItem.Category != "seguranca" {
		t.Errorf("fraude bancária categoria = %q, esperava seguranca", bankSecItem.Category)
	}
	if bankSecItem.Priority != core.PriorityUrgente {
		t.Errorf("fraude bancária prioridade = %v, esperava urgente", bankSecItem.Priority)
	}
	if bankSecItem.AIStatus != core.AIDone {
		t.Errorf("fraude bancária ai_status = %q, esperava %q", bankSecItem.AIStatus, core.AIDone)
	}
	bankMsg, err := a.DB().Messages().Get(ctx, bankSecItem.ID)
	testkit.Must(t, err)
	if bankMsg.IsBulk {
		t.Errorf("fraude bancária só com Auto-Submitted não deveria permanecer marcada como IsBulk no banco")
	}

	newsCtrlItem, ok := bySubj[newsCtrlSubj]
	if !ok {
		t.Fatalf("newsletter de controle não encontrada")
	}
	if newsCtrlItem.Category != "newsletters" {
		t.Errorf("newsletter controle categoria = %q, esperava newsletters", newsCtrlItem.Category)
	}
	if newsCtrlItem.Priority > core.PriorityNormal {
		t.Errorf("newsletter controle prioridade = %v, excedeu teto normal", newsCtrlItem.Priority)
	}
	if newsCtrlItem.AIStatus != core.AISkipped {
		t.Errorf("newsletter controle ai_status = %q, esperava %q", newsCtrlItem.AIStatus, core.AISkipped)
	}
}

package accounts_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/emersion/go-sasl"
	"golang.org/x/oauth2"

	"github.com/carteiro-app/carteiro/internal/accounts"
	"github.com/carteiro-app/carteiro/internal/core"
	"github.com/carteiro-app/carteiro/internal/secrets"
	"github.com/carteiro-app/carteiro/internal/store"
	"github.com/carteiro-app/carteiro/internal/testkit"
)

func newTestEnv(t *testing.T, httpc *http.Client) (*store.DB, *secrets.Vault, *accounts.Service) {
	t.Helper()
	db := testkit.TempDB(t, secrets.Migrations(), accounts.Migrations())
	v, err := secrets.Open(filepath.Join(t.TempDir(), "vault"), db)
	testkit.Must(t, err)
	_, err = v.Init([]byte("FAKE-TEST-MASTER-PASS"))
	testkit.Must(t, err)
	svc := accounts.NewService(db, v, httpc)
	return db, v, svc
}

func TestPresets(t *testing.T) {
	presets := accounts.Presets()
	wantProviders := []core.Provider{
		core.ProviderGmail,
		core.ProviderOutlook,
		core.ProviderYahoo,
		core.ProviderICloud,
		core.ProviderIMAP,
	}
	if len(presets) != len(wantProviders) {
		t.Fatalf("len(Presets) = %d, esperado %d", len(presets), len(wantProviders))
	}
	for _, p := range wantProviders {
		pr, ok := presets[p]
		if !ok {
			t.Fatalf("preset ausente: %s", p)
		}
		if strings.TrimSpace(pr.Help) == "" {
			t.Errorf("preset %s sem texto de ajuda pt-BR", p)
		}
		if pr.OAuth != nil {
			if pr.OAuth.ClientID != "" || pr.OAuth.ClientSecret != "" || pr.OAuth.ClientSecretRef != "" {
				t.Errorf("preset %s não pode embutir credenciais OAuth", p)
			}
		}
	}

	gmail := presets[core.ProviderGmail]
	if gmail.IMAPHost != "imap.gmail.com" || gmail.IMAPPort != 993 || gmail.AllMailFolder != "[Gmail]/All Mail" {
		t.Fatalf("preset gmail: %+v", gmail)
	}
	if gmail.OAuth == nil || len(gmail.OAuth.Scopes) != 1 || gmail.OAuth.Scopes[0] != accounts.ScopeGmailIMAP {
		t.Fatalf("escopo OAuth do gmail: %+v", gmail.OAuth)
	}

	outlook := presets[core.ProviderOutlook]
	if outlook.IMAPHost != "outlook.office365.com" || outlook.IMAPPort != 993 {
		t.Fatalf("preset outlook: %+v", outlook)
	}
	if outlook.OAuth == nil || outlook.OAuth.TenantID != "consumers" {
		t.Fatalf("tenant padrão do outlook: %+v", outlook.OAuth)
	}
	o2Default := outlook.OAuth.OAuth2()
	if !strings.Contains(o2Default.Endpoint.DeviceAuthURL, "/consumers/") {
		t.Fatalf("DeviceAuthURL padrão sem consumers: %s", o2Default.Endpoint.DeviceAuthURL)
	}
	customOutlook := *outlook.OAuth
	customOutlook.TenantID = "organizations"
	if !strings.Contains(customOutlook.OAuth2().Endpoint.TokenURL, "/organizations/") {
		t.Fatalf("tenant configurável não aplicado: %s", customOutlook.OAuth2().Endpoint.TokenURL)
	}

	if presets[core.ProviderYahoo].IMAPHost != "imap.mail.yahoo.com" || presets[core.ProviderYahoo].IMAPPort != 993 {
		t.Fatalf("preset yahoo: %+v", presets[core.ProviderYahoo])
	}
	if presets[core.ProviderICloud].IMAPHost != "imap.mail.me.com" || presets[core.ProviderICloud].IMAPPort != 993 {
		t.Fatalf("preset icloud: %+v", presets[core.ProviderICloud])
	}
	if presets[core.ProviderIMAP].IMAPHost != "" || presets[core.ProviderIMAP].IMAPPort != 0 {
		t.Fatalf("preset imap genérico deve exigir host/porta: %+v", presets[core.ProviderIMAP])
	}

	driveCfg := accounts.GoogleDriveOAuthConfig("FAKE-DRIVE-CLIENT", "drive:client-secret")
	if len(driveCfg.Scopes) != 1 || driveCfg.Scopes[0] != accounts.ScopeDriveFile {
		t.Fatalf("escopo do Drive: %+v", driveCfg.Scopes)
	}
}

func TestServiceCRUDAndPasswordNeverInDB(t *testing.T) {
	ctx := testkit.Context(t)
	db, v, svc := newTestEnv(t, nil)

	const secretPass = "FAKE-SUPER-SECRET-APP-PASSWORD-987654"

	// IMAP genérico exige host e porta.
	if _, err := svc.Add(ctx, accounts.Spec{
		Address:  "user@custom.example",
		Provider: core.ProviderIMAP,
		AuthKind: core.AuthAppPassword,
		Password: []byte(secretPass),
	}); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("IMAP genérico sem host/porta aceito: %v", err)
	}

	// Outlook recusa app_password.
	if _, err := svc.Add(ctx, accounts.Spec{
		Address:  "user@outlook.example",
		Provider: core.ProviderOutlook,
		AuthKind: core.AuthAppPassword,
		Password: []byte(secretPass),
	}); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("Outlook com app_password aceito: %v", err)
	}

	// Endereço inválido é recusado.
	if _, err := svc.Add(ctx, accounts.Spec{
		Address:  "nao-e-email",
		Provider: core.ProviderGmail,
		AuthKind: core.AuthAppPassword,
		Password: []byte(secretPass),
	}); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("endereço inválido aceito: %v", err)
	}

	acct, err := svc.Add(ctx, accounts.Spec{
		Address:     "Maria.Silva@gmail.example",
		DisplayName: "Maria",
		Provider:    core.ProviderGmail,
		AuthKind:    core.AuthAppPassword,
		Password:    []byte(secretPass),
	})
	testkit.Must(t, err)

	wantRef := fmt.Sprintf("account:%d:password", acct.ID)
	if acct.SecretRef != wantRef {
		t.Fatalf("SecretRef = %q, esperado %q", acct.SecretRef, wantRef)
	}
	if acct.IMAPHost != "imap.gmail.com" || acct.IMAPPort != 993 {
		t.Fatalf("host/porta derivados do preset: %s:%d", acct.IMAPHost, acct.IMAPPort)
	}
	if acct.Username != "maria.silva_gmail.example" {
		t.Fatalf("Username = %q", acct.Username)
	}

	// Verifica que a senha está no cofre e NUNCA aparece em nenhuma linha/coluna da tabela accounts.
	stored, err := v.GetSecret(ctx, wantRef)
	testkit.Must(t, err)
	if string(stored) != secretPass {
		t.Fatalf("segredo no cofre não confere")
	}

	rows, err := db.Read.QueryContext(ctx,
		`SELECT id, address, username, display_name, provider, imap_host, imap_port,
		        auth_kind, secret_ref, status, enabled, allow_cloud_ai, created_at
		 FROM accounts`)
	testkit.Must(t, err)
	defer rows.Close()
	rowCount := 0
	for rows.Next() {
		rowCount++
		var id, port, enabled, cloud, created int64
		var address, username, displayName, provider, host, authKind, ref, acctStatus string
		testkit.Must(t, rows.Scan(&id, &address, &username, &displayName, &provider, &host, &port,
			&authKind, &ref, &acctStatus, &enabled, &cloud, &created))
		joined := strings.Join([]string{address, username, displayName, provider, host, authKind, ref, acctStatus}, "|")
		if strings.Contains(joined, secretPass) {
			t.Fatalf("senha de app vazou para a tabela accounts: %s", joined)
		}
	}
	testkit.Must(t, rows.Err())
	if rowCount != 1 {
		t.Fatalf("esperada 1 linha em accounts, encontradas %d", rowCount)
	}

	// List, Get e SetStatus.
	list, err := svc.List(ctx)
	testkit.Must(t, err)
	if len(list) != 1 || list[0].ID != acct.ID {
		t.Fatalf("List = %+v", list)
	}
	for _, st := range []string{accounts.StatusOK, accounts.StatusAuthFailed, core.AccountReauth, core.AccountDisabled} {
		testkit.Must(t, svc.SetStatus(ctx, acct.ID, st))
		got, err := svc.Get(ctx, acct.ID)
		testkit.Must(t, err)
		if got.Status != st {
			t.Fatalf("status = %q, esperado %q", got.Status, st)
		}
	}
	if err := svc.SetStatus(ctx, acct.ID, "estado_invalido"); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("status inválido aceito: %v", err)
	}

	// Remove apaga a conta e os segredos do cofre.
	testkit.Must(t, svc.Remove(ctx, acct.ID))
	if _, err := svc.Get(ctx, acct.ID); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("conta ainda existe após Remove: %v", err)
	}
	if _, err := v.GetSecret(ctx, wantRef); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("segredo ainda existe no cofre após Remove: %v", err)
	}
}

func TestUniqueUsernameCollision(t *testing.T) {
	ctx := testkit.Context(t)
	_, _, svc := newTestEnv(t, nil)

	a1, err := svc.Add(ctx, accounts.Spec{
		Address:  "joao+trabalho@gmail.example",
		Provider: core.ProviderGmail,
		AuthKind: core.AuthAppPassword,
		Password: []byte("FAKE-PASS-1"),
	})
	testkit.Must(t, err)
	a2, err := svc.Add(ctx, accounts.Spec{
		Address:  "joao-trabalho@gmail.example",
		Provider: core.ProviderGmail,
		AuthKind: core.AuthAppPassword,
		Password: []byte("FAKE-PASS-2"),
	})
	testkit.Must(t, err)
	a3, err := svc.Add(ctx, accounts.Spec{
		Address:  "joao!trabalho@gmail.example",
		Provider: core.ProviderGmail,
		AuthKind: core.AuthAppPassword,
		Password: []byte("FAKE-PASS-3"),
	})
	testkit.Must(t, err)

	if a1.Username != "joao-trabalho_gmail.example" {
		t.Fatalf("a1.Username = %q", a1.Username)
	}
	if a2.Username != "joao-trabalho_gmail.example-2" {
		t.Fatalf("a2.Username = %q, esperado sufixo -2", a2.Username)
	}
	if a3.Username != "joao-trabalho_gmail.example-3" {
		t.Fatalf("a3.Username = %q, esperado sufixo -3", a3.Username)
	}

	// Colisão com username no limite de 64 caracteres continua válido.
	longLocal := strings.Repeat("a", 54)
	l1, err := svc.Add(ctx, accounts.Spec{
		Address:  longLocal + "+1@gmail.example",
		Provider: core.ProviderGmail,
		AuthKind: core.AuthAppPassword,
		Password: []byte("FAKE-PASS-L1"),
	})
	testkit.Must(t, err)
	l2, err := svc.Add(ctx, accounts.Spec{
		Address:  longLocal + "-1@gmail.example",
		Provider: core.ProviderGmail,
		AuthKind: core.AuthAppPassword,
		Password: []byte("FAKE-PASS-L2"),
	})
	testkit.Must(t, err)
	if !core.ValidUsername(l1.Username) || !core.ValidUsername(l2.Username) || l1.Username == l2.Username {
		t.Fatalf("colisão em 64 chars: l1=%q l2=%q", l1.Username, l2.Username)
	}
}

func TestIMAPAuthPlainAndXOAuth2(t *testing.T) {
	ctx := testkit.Context(t)
	_, _, svc := newTestEnv(t, nil)

	// 1. PLAIN
	plainAcct, err := svc.Add(ctx, accounts.Spec{
		Address:  "plain@yahoo.example",
		Provider: core.ProviderYahoo,
		AuthKind: core.AuthAppPassword,
		Password: []byte("FAKE-YAHOO-PASS"),
	})
	testkit.Must(t, err)

	plainClient, err := svc.IMAPAuth(ctx, plainAcct.ID)
	testkit.Must(t, err)
	mech, ir, err := plainClient.Start()
	testkit.Must(t, err)
	if mech != sasl.Plain {
		t.Fatalf("mech = %q, esperado PLAIN", mech)
	}
	wantPlain := []byte("\x00plain@yahoo.example\x00FAKE-YAHOO-PASS")
	if !bytes.Equal(ir, wantPlain) {
		t.Fatalf("PLAIN ir = %q, esperado %q", ir, wantPlain)
	}

	// 2. XOAUTH2 (encoding exato: user=…\x01auth=Bearer …\x01\x01)
	oauthAcct, err := svc.Add(ctx, accounts.Spec{
		Address:  "oauth@gmail.example",
		Provider: core.ProviderGmail,
		AuthKind: core.AuthOAuthGoogle,
		Token: &oauth2.Token{
			AccessToken:  "FAKE-BEARER-ACCESS-123",
			TokenType:    "Bearer",
			RefreshToken: "FAKE-REFRESH-123",
			Expiry:       time.Now().Add(time.Hour),
		},
	})
	testkit.Must(t, err)

	xClient, err := svc.IMAPAuth(ctx, oauthAcct.ID)
	testkit.Must(t, err)
	mech, ir, err = xClient.Start()
	testkit.Must(t, err)
	if mech != accounts.XOAuth2 {
		t.Fatalf("mech = %q, esperado XOAUTH2", mech)
	}
	wantXOAuth2 := []byte("user=oauth@gmail.example\x01auth=Bearer FAKE-BEARER-ACCESS-123\x01\x01")
	if !bytes.Equal(ir, wantXOAuth2) {
		t.Fatalf("XOAUTH2 ir = %q, esperado %q", ir, wantXOAuth2)
	}

	// Primeiro desafio de erro do servidor recebe resposta vazia; segundo falha.
	resp, err := xClient.Next([]byte(`{"status":"400"}`))
	testkit.Must(t, err)
	if len(resp) != 0 {
		t.Fatalf("Next(erro) = %q, esperado vazio", resp)
	}
	if _, err := xClient.Next([]byte(`extra`)); !errors.Is(err, sasl.ErrUnexpectedServerChallenge) {
		t.Fatalf("segundo Next = %v, esperado ErrUnexpectedServerChallenge", err)
	}
}

func TestGoogleLoopbackFlow(t *testing.T) {
	var (
		mu              sync.Mutex
		wantChallenge   string
		wantRedirectURI string
		tokenCalls      atomic.Int32
	)

	oauthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/token" {
			http.NotFound(w, r)
			return
		}
		tokenCalls.Add(1)
		if err := r.ParseForm(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if r.Form.Get("grant_type") != "authorization_code" || r.Form.Get("code") != "FAKE-AUTH-CODE-OK" {
			http.Error(w, "bad code", http.StatusBadRequest)
			return
		}
		verifier := r.Form.Get("code_verifier")
		sum := sha256.Sum256([]byte(verifier))
		gotChallenge := base64.RawURLEncoding.EncodeToString(sum[:])

		mu.Lock()
		wc := wantChallenge
		wr := wantRedirectURI
		mu.Unlock()

		if gotChallenge != wc {
			http.Error(w, "pkce mismatch", http.StatusBadRequest)
			return
		}
		if r.Form.Get("redirect_uri") != wr {
			http.Error(w, "redirect_uri mismatch", http.StatusBadRequest)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token":  "FAKE-GOOGLE-ACCESS-TOKEN",
			"token_type":    "Bearer",
			"refresh_token": "FAKE-GOOGLE-REFRESH-TOKEN",
			"expires_in":    3600,
		})
	}))
	defer oauthSrv.Close()

	cfg := accounts.OAuthConfig{
		ClientID:     "FAKE-GOOGLE-CLIENT-ID",
		ClientSecret: "FAKE-GOOGLE-CLIENT-SECRET",
		AuthURL:      oauthSrv.URL + "/auth",
		TokenURL:     oauthSrv.URL + "/token",
		Scopes:       []string{accounts.ScopeGmailIMAP},
	}

	// Rejeita endereço fora de 127.0.0.1.
	if _, err := accounts.GoogleLoopbackFlow(testkit.Context(t), cfg, "0.0.0.0:8765", nil); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("endereço 0.0.0.0 aceito: %v", err)
	}

	ctx := context.WithValue(testkit.Context(t), oauth2.HTTPClient, oauthSrv.Client())
	browserErr := make(chan error, 1)

	tok, err := accounts.GoogleLoopbackFlow(ctx, cfg, "127.0.0.1:0", func(rawURL string) {
		go func() {
			u, err := url.Parse(rawURL)
			if err != nil {
				browserErr <- err
				return
			}
			q := u.Query()
			if q.Get("access_type") != "offline" || q.Get("prompt") != "consent" {
				browserErr <- fmt.Errorf("faltando access_type/prompt: %s", rawURL)
				return
			}
			if q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" {
				browserErr <- fmt.Errorf("PKCE S256 ausente: %s", rawURL)
				return
			}
			stateBytes, err := base64.RawURLEncoding.DecodeString(q.Get("state"))
			if err != nil || len(stateBytes) != 32 {
				browserErr <- fmt.Errorf("state deve ter 32 bytes: %v (len=%d)", err, len(stateBytes))
				return
			}
			redir := q.Get("redirect_uri")
			if !strings.HasPrefix(redir, "http://127.0.0.1:") {
				browserErr <- fmt.Errorf("redirect_uri fora de 127.0.0.1: %s", redir)
				return
			}
			mu.Lock()
			wantChallenge = q.Get("code_challenge")
			wantRedirectURI = redir
			mu.Unlock()

			cbURL := redir + "?state=" + url.QueryEscape(q.Get("state")) + "&code=FAKE-AUTH-CODE-OK"
			resp, err := http.Get(cbURL)
			if err != nil {
				browserErr <- err
				return
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				browserErr <- fmt.Errorf("callback status = %d", resp.StatusCode)
				return
			}
			browserErr <- nil
		}()
	})
	testkit.Must(t, err)
	testkit.Must(t, <-browserErr)

	if tok.AccessToken != "FAKE-GOOGLE-ACCESS-TOKEN" || tok.RefreshToken != "FAKE-GOOGLE-REFRESH-TOKEN" {
		t.Fatalf("token inesperado: %+v", tok)
	}
	if tokenCalls.Load() != 1 {
		t.Fatalf("chamadas a /token = %d, esperado 1", tokenCalls.Load())
	}
}

func TestGoogleLoopbackWrongStateRejected(t *testing.T) {
	var tokenCalls atomic.Int32
	oauthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tokenCalls.Add(1)
		http.Error(w, "não deveria chamar /token", http.StatusInternalServerError)
	}))
	defer oauthSrv.Close()

	cfg := accounts.OAuthConfig{
		ClientID: "FAKE-CLIENT-ID",
		AuthURL:  oauthSrv.URL + "/auth",
		TokenURL: oauthSrv.URL + "/token",
		Scopes:   []string{accounts.ScopeGmailIMAP},
	}

	ctx, cancel := context.WithCancel(context.WithValue(testkit.Context(t), oauth2.HTTPClient, oauthSrv.Client()))
	defer cancel()

	statusCh := make(chan int, 1)
	_, err := accounts.GoogleLoopbackFlow(ctx, cfg, "127.0.0.1:0", func(rawURL string) {
		go func() {
			defer cancel()
			u, err := url.Parse(rawURL)
			if err != nil {
				statusCh <- 0
				return
			}
			redir := u.Query().Get("redirect_uri")
			resp, err := http.Get(redir + "?state=WRONG-STATE&code=FAKE-CODE")
			if err != nil {
				statusCh <- 0
				return
			}
			_ = resp.Body.Close()
			statusCh <- resp.StatusCode
		}()
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("esperado context.Canceled após rejeitar state errado, obteve: %v", err)
	}
	if st := <-statusCh; st != http.StatusBadRequest {
		t.Fatalf("HTTP status para state errado = %d, esperado 400", st)
	}
	if tokenCalls.Load() != 0 {
		t.Fatalf("/token não deveria ter sido chamado, chamadas=%d", tokenCalls.Load())
	}
}

func TestGoogleLoopbackSecondCallbackIgnored(t *testing.T) {
	var (
		mu             sync.Mutex
		callbackPrefix string
		validState     string
		tokenCalls     atomic.Int32
		secondStatus   atomic.Int32
	)

	oauthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tokenCalls.Add(1)
		_ = r.ParseForm()
		if r.Form.Get("code") != "FAKE-FIRST-CODE" {
			http.Error(w, "aceitou segundo código", http.StatusBadRequest)
			return
		}

		// Enquanto o /token responde à primeira callback, o servidor de loopback ainda
		// está ativo: dispara a segunda callback e garante que ela seja ignorada (409).
		mu.Lock()
		cb := callbackPrefix
		st := validState
		mu.Unlock()
		resp, err := http.Get(cb + "?state=" + url.QueryEscape(st) + "&code=FAKE-SECOND-CODE")
		if err == nil {
			secondStatus.Store(int32(resp.StatusCode))
			_ = resp.Body.Close()
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token":  "FAKE-TOKEN-FIRST",
			"token_type":    "Bearer",
			"refresh_token": "FAKE-REFRESH-FIRST",
			"expires_in":    3600,
		})
	}))
	defer oauthSrv.Close()

	cfg := accounts.OAuthConfig{
		ClientID: "FAKE-CLIENT-ID",
		AuthURL:  oauthSrv.URL + "/auth",
		TokenURL: oauthSrv.URL + "/token",
		Scopes:   []string{accounts.ScopeGmailIMAP},
	}

	ctx := context.WithValue(testkit.Context(t), oauth2.HTTPClient, oauthSrv.Client())
	browserDone := make(chan struct{})
	tok, err := accounts.GoogleLoopbackFlow(ctx, cfg, "127.0.0.1:0", func(rawURL string) {
		go func() {
			defer close(browserDone)
			u, _ := url.Parse(rawURL)
			q := u.Query()
			mu.Lock()
			callbackPrefix = q.Get("redirect_uri")
			validState = q.Get("state")
			mu.Unlock()
			resp, err := http.Get(q.Get("redirect_uri") + "?state=" + url.QueryEscape(q.Get("state")) + "&code=FAKE-FIRST-CODE")
			if err == nil {
				_ = resp.Body.Close()
			}
		}()
	})
	testkit.Must(t, err)
	<-browserDone

	if tok.AccessToken != "FAKE-TOKEN-FIRST" {
		t.Fatalf("token = %+v", tok)
	}
	if secondStatus.Load() != http.StatusConflict {
		t.Fatalf("status da segunda callback = %d, esperado 409", secondStatus.Load())
	}
	if tokenCalls.Load() != 1 {
		t.Fatalf("/token chamado %d vezes, esperado 1", tokenCalls.Load())
	}
}

func TestMicrosoftDeviceFlow(t *testing.T) {
	var pollCount atomic.Int32

	msSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/devicecode":
			_ = r.ParseForm()
			if r.Form.Get("client_secret") != "" {
				http.Error(w, "cliente público não pode enviar client_secret", http.StatusBadRequest)
				return
			}
			if r.Form.Get("client_id") != "FAKE-MS-CLIENT-ID" {
				http.Error(w, "client_id inválido", http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"device_code":      "FAKE-DEVICE-CODE",
				"user_code":        "WXYZ-1234",
				"verification_uri": "https://microsoft.example/devicelogin",
				"expires_in":       300,
				"interval":         1,
			})
		case "/token":
			_ = r.ParseForm()
			if r.Form.Get("client_secret") != "" {
				http.Error(w, "cliente público não pode enviar client_secret", http.StatusBadRequest)
				return
			}
			n := pollCount.Add(1)
			if n < 2 {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"error": "authorization_pending",
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "FAKE-MS-ACCESS-TOKEN",
				"token_type":    "Bearer",
				"refresh_token": "FAKE-MS-REFRESH-TOKEN",
				"expires_in":    3600,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer msSrv.Close()

	cfg := accounts.OAuthConfig{
		ClientID:      "FAKE-MS-CLIENT-ID",
		ClientSecret:  "NAO-DEVE-SER-ENVIADO",
		DeviceAuthURL: msSrv.URL + "/devicecode",
		TokenURL:      msSrv.URL + "/token",
		Scopes:        []string{accounts.ScopeOutlookIMAP, accounts.ScopeOfflineAccess},
	}

	var gotUserCode, gotVerifyURL string
	ctx := context.WithValue(testkit.Context(t), oauth2.HTTPClient, msSrv.Client())
	tok, err := accounts.MicrosoftDeviceFlow(ctx, cfg, func(userCode, verifyURL string) {
		gotUserCode = userCode
		gotVerifyURL = verifyURL
	})
	testkit.Must(t, err)

	if gotUserCode != "WXYZ-1234" || gotVerifyURL != "https://microsoft.example/devicelogin" {
		t.Fatalf("show recebeu (%q, %q)", gotUserCode, gotVerifyURL)
	}
	if pollCount.Load() < 2 {
		t.Fatalf("esperado ao menos 1 authorization_pending antes do sucesso, polls=%d", pollCount.Load())
	}
	if tok.AccessToken != "FAKE-MS-ACCESS-TOKEN" || tok.RefreshToken != "FAKE-MS-REFRESH-TOKEN" {
		t.Fatalf("token Microsoft inesperado: %+v", tok)
	}
}

func TestTokenSourceRefreshPersistsAndDriveRef(t *testing.T) {
	ctx := testkit.Context(t)
	var refreshCalls atomic.Int32

	oauthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := refreshCalls.Add(1)
		_ = r.ParseForm()
		if r.Form.Get("grant_type") != "refresh_token" {
			http.Error(w, "esperado refresh_token", http.StatusBadRequest)
			return
		}
		if r.Form.Get("client_secret") != "FAKE-VAULT-CLIENT-SECRET" {
			http.Error(w, "client_secret do cofre ausente", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token":  fmt.Sprintf("FAKE-REFRESHED-ACCESS-%d", n),
			"token_type":    "Bearer",
			"refresh_token": fmt.Sprintf("FAKE-ROTATED-REFRESH-%d", n),
			"expires_in":    3600,
		})
	}))
	defer oauthSrv.Close()

	_, v, svc := newTestEnv(t, oauthSrv.Client())
	testkit.Must(t, v.PutSecret(ctx, "oauth:google:secret", []byte("FAKE-VAULT-CLIENT-SECRET")))

	expired := &oauth2.Token{
		AccessToken:  "FAKE-OLD-ACCESS",
		TokenType:    "Bearer",
		RefreshToken: "FAKE-OLD-REFRESH",
		Expiry:       time.Now().Add(-time.Hour),
	}
	rawExpired, err := json.Marshal(expired)
	testkit.Must(t, err)
	testkit.Must(t, v.PutSecret(ctx, accounts.DriveGoogleTokenRef, rawExpired))

	cfg := accounts.GoogleDriveOAuthConfig("FAKE-DRIVE-CLIENT-ID", "oauth:google:secret")
	cfg.TokenURL = oauthSrv.URL + "/token"

	ts, err := svc.TokenSource(ctx, accounts.DriveGoogleTokenRef, cfg)
	testkit.Must(t, err)

	tok, err := ts.Token()
	testkit.Must(t, err)
	if tok.AccessToken != "FAKE-REFRESHED-ACCESS-1" || tok.RefreshToken != "FAKE-ROTATED-REFRESH-1" {
		t.Fatalf("token renovado inesperado: %+v", tok)
	}

	// Confirma que o token renovado foi persistido no cofre.
	persistedRaw, err := v.GetSecret(ctx, accounts.DriveGoogleTokenRef)
	testkit.Must(t, err)
	var persisted oauth2.Token
	testkit.Must(t, json.Unmarshal(persistedRaw, &persisted))
	if persisted.AccessToken != "FAKE-REFRESHED-ACCESS-1" || persisted.RefreshToken != "FAKE-ROTATED-REFRESH-1" {
		t.Fatalf("token persistido no cofre: %+v", persisted)
	}

	// Nova instância de TokenSource lê o token válido já persistido sem novo refresh.
	ts2, err := svc.TokenSource(ctx, accounts.DriveGoogleTokenRef, cfg)
	testkit.Must(t, err)
	tok2, err := ts2.Token()
	testkit.Must(t, err)
	if tok2.AccessToken != "FAKE-REFRESHED-ACCESS-1" {
		t.Fatalf("tok2 = %+v", tok2)
	}
	if refreshCalls.Load() != 1 {
		t.Fatalf("refreshCalls = %d, esperado 1", refreshCalls.Load())
	}
}

func TestTokenSourceInvalidGrantMarksReauthAndDoesNotLoop(t *testing.T) {
	ctx := testkit.Context(t)
	var tokenCalls atomic.Int32

	oauthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tokenCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error":             "invalid_grant",
			"error_description": "Token has been expired or revoked.",
		})
	}))
	defer oauthSrv.Close()

	_, _, svc := newTestEnv(t, oauthSrv.Client())

	oauthCfg := accounts.OAuthConfig{
		ClientID: "FAKE-GMAIL-CLIENT",
		TokenURL: oauthSrv.URL + "/token",
		Scopes:   []string{accounts.ScopeGmailIMAP},
	}
	acct, err := svc.Add(ctx, accounts.Spec{
		Address:  "expirado@gmail.example",
		Provider: core.ProviderGmail,
		AuthKind: core.AuthOAuthGoogle,
		Token: &oauth2.Token{
			AccessToken:  "FAKE-EXPIRED-ACCESS",
			TokenType:    "Bearer",
			RefreshToken: "FAKE-REVOKED-REFRESH",
			Expiry:       time.Now().Add(-time.Hour),
		},
		OAuth: &oauthCfg,
	})
	testkit.Must(t, err)

	ts, err := svc.TokenSource(ctx, acct.SecretRef, oauthCfg)
	testkit.Must(t, err)

	// Primeira tentativa recebe invalid_grant -> marca reauth_required e devolve ErrReauthRequired.
	if _, err := ts.Token(); !errors.Is(err, core.ErrReauthRequired) {
		t.Fatalf("Token() com invalid_grant = %v, esperado core.ErrReauthRequired", err)
	}
	got, err := svc.Get(ctx, acct.ID)
	testkit.Must(t, err)
	if got.Status != core.AccountReauth {
		t.Fatalf("status da conta = %q, esperado %q", got.Status, core.AccountReauth)
	}

	// Chamadas seguintes (no mesmo TokenSource, em novo TokenSource e em IMAPAuth) NÃO repetem em loop.
	if _, err := ts.Token(); !errors.Is(err, core.ErrReauthRequired) {
		t.Fatalf("segunda chamada a ts.Token() = %v", err)
	}
	if _, err := svc.TokenSource(ctx, acct.SecretRef, oauthCfg); !errors.Is(err, core.ErrReauthRequired) {
		t.Fatalf("novo TokenSource após reauth_required = %v", err)
	}
	if _, err := svc.IMAPAuth(ctx, acct.ID); !errors.Is(err, core.ErrReauthRequired) {
		t.Fatalf("IMAPAuth após reauth_required = %v", err)
	}
	if tokenCalls.Load() != 1 {
		t.Fatalf("servidor OAuth foi chamado %d vezes, esperado 1 (sem loop)", tokenCalls.Load())
	}
}

func TestSetAccountOAuthPostRegistrationAndUpsert(t *testing.T) {
	ctx := testkit.Context(t)
	var (
		mu             sync.Mutex
		gotClientID    string
		gotSecret      string
		refreshCounter atomic.Int32
	)

	oauthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := refreshCounter.Add(1)
		_ = r.ParseForm()
		mu.Lock()
		gotClientID = r.Form.Get("client_id")
		gotSecret = r.Form.Get("client_secret")
		mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token":  fmt.Sprintf("FAKE-POST-ACCESS-%d", n),
			"token_type":    "Bearer",
			"refresh_token": fmt.Sprintf("FAKE-POST-REFRESH-%d", n),
			"expires_in":    3600,
		})
	}))
	defer oauthSrv.Close()

	db, v, svc := newTestEnv(t, oauthSrv.Client())

	// Conta inexistente devolve ErrNotFound.
	if err := svc.SetAccountOAuth(ctx, 9999, accounts.OAuthConfig{ClientID: "FAKE-ID"}); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("SetAccountOAuth em conta inexistente = %v, esperado ErrNotFound", err)
	}

	// Conta com senha de app recusa SetAccountOAuth.
	plainAcct, err := svc.Add(ctx, accounts.Spec{
		Address:  "senha@yahoo.example",
		Provider: core.ProviderYahoo,
		AuthKind: core.AuthAppPassword,
		Password: []byte("FAKE-APP-PASS"),
	})
	testkit.Must(t, err)
	if err := svc.SetAccountOAuth(ctx, plainAcct.ID, accounts.OAuthConfig{ClientID: "FAKE-ID"}); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("SetAccountOAuth em conta app_password = %v, esperado ErrInvalid", err)
	}

	// Cadastra conta OAuth sem metadados OAuth e sem token (autorizada depois).
	acct, err := svc.Add(ctx, accounts.Spec{
		Address:  "depois@gmail.example",
		Provider: core.ProviderGmail,
		AuthKind: core.AuthOAuthGoogle,
	})
	testkit.Must(t, err)
	if acct.Status != core.AccountReauth {
		t.Fatalf("status inicial = %q, esperado %q", acct.Status, core.AccountReauth)
	}

	// Grava segredo do cliente no cofre, persiste metadados OAuth e atualiza o token.
	testkit.Must(t, v.PutSecret(ctx, "oauth:gmail:secret1", []byte("FAKE-CLIENT-SECRET-1")))
	cfg1 := accounts.OAuthConfig{
		ClientID:        "FAKE-CLIENT-ID-1",
		ClientSecret:    "FAKE-IN-MEMORY-NEVER-IN-DB",
		ClientSecretRef: "oauth:gmail:secret1",
		TenantID:        "tenant-1",
		AuthURL:         oauthSrv.URL + "/auth1",
		TokenURL:        oauthSrv.URL + "/token",
		DeviceAuthURL:   oauthSrv.URL + "/device1",
		Scopes:          []string{accounts.ScopeGmailIMAP},
	}
	testkit.Must(t, svc.SetAccountOAuth(ctx, acct.ID, cfg1))
	testkit.Must(t, svc.UpdateToken(ctx, acct.ID, &oauth2.Token{
		AccessToken:  "FAKE-EXPIRED-1",
		TokenType:    "Bearer",
		RefreshToken: "FAKE-REFRESH-1",
		Expiry:       time.Now().Add(-time.Hour),
	}))

	// IMAPAuth renova o token usando client_id e client_secret_ref persistidos em account_oauth.
	client1, err := svc.IMAPAuth(ctx, acct.ID)
	testkit.Must(t, err)
	mech, ir, err := client1.Start()
	testkit.Must(t, err)
	if mech != accounts.XOAuth2 || !bytes.Contains(ir, []byte("FAKE-POST-ACCESS-1")) {
		t.Fatalf("XOAUTH2 após SetAccountOAuth: mech=%q ir=%q", mech, ir)
	}
	mu.Lock()
	cid1, sec1 := gotClientID, gotSecret
	mu.Unlock()
	if cid1 != "FAKE-CLIENT-ID-1" || sec1 != "FAKE-CLIENT-SECRET-1" {
		t.Fatalf("refresh 1 enviou client_id=%q client_secret=%q", cid1, sec1)
	}

	// Segundo SetAccountOAuth faz upsert de todos os campos em account_oauth.
	testkit.Must(t, v.PutSecret(ctx, "oauth:gmail:secret2", []byte("FAKE-CLIENT-SECRET-2")))
	cfg2 := accounts.OAuthConfig{
		ClientID:        "FAKE-CLIENT-ID-2",
		ClientSecretRef: "oauth:gmail:secret2",
		TenantID:        "organizations",
		AuthURL:         oauthSrv.URL + "/auth2",
		TokenURL:        oauthSrv.URL + "/token",
		DeviceAuthURL:   oauthSrv.URL + "/device2",
		Scopes:          []string{accounts.ScopeGmailIMAP, accounts.ScopeOfflineAccess},
	}
	testkit.Must(t, svc.SetAccountOAuth(ctx, acct.ID, cfg2))

	var (
		dbClientID, dbSecretRef, dbTenantID, dbAuthURL, dbTokenURL, dbDeviceURL, dbScopes string
	)
	testkit.Must(t, db.Read.QueryRowContext(ctx,
		`SELECT client_id, client_secret_ref, tenant_id, auth_url, token_url, device_auth_url, scopes_json
		 FROM account_oauth WHERE account_id = ?`, acct.ID,
	).Scan(&dbClientID, &dbSecretRef, &dbTenantID, &dbAuthURL, &dbTokenURL, &dbDeviceURL, &dbScopes))

	if dbClientID != cfg2.ClientID ||
		dbSecretRef != cfg2.ClientSecretRef ||
		dbTenantID != cfg2.TenantID ||
		dbAuthURL != cfg2.AuthURL ||
		dbTokenURL != cfg2.TokenURL ||
		dbDeviceURL != cfg2.DeviceAuthURL {
		t.Fatalf("account_oauth após upsert = (%q, %q, %q, %q, %q, %q)",
			dbClientID, dbSecretRef, dbTenantID, dbAuthURL, dbTokenURL, dbDeviceURL)
	}
	var gotScopes []string
	testkit.Must(t, json.Unmarshal([]byte(dbScopes), &gotScopes))
	if len(gotScopes) != 2 || gotScopes[0] != accounts.ScopeGmailIMAP || gotScopes[1] != accounts.ScopeOfflineAccess {
		t.Fatalf("scopes_json após upsert = %q", dbScopes)
	}

	// Confirma que uma nova renovação usa os metadados atualizados pelo upsert.
	testkit.Must(t, svc.UpdateToken(ctx, acct.ID, &oauth2.Token{
		AccessToken:  "FAKE-EXPIRED-2",
		TokenType:    "Bearer",
		RefreshToken: "FAKE-REFRESH-2",
		Expiry:       time.Now().Add(-time.Hour),
	}))
	client2, err := svc.IMAPAuth(ctx, acct.ID)
	testkit.Must(t, err)
	_, ir2, err := client2.Start()
	testkit.Must(t, err)
	if !bytes.Contains(ir2, []byte("FAKE-POST-ACCESS-2")) {
		t.Fatalf("XOAUTH2 após upsert: ir=%q", ir2)
	}
	mu.Lock()
	cid2, sec2 := gotClientID, gotSecret
	mu.Unlock()
	if cid2 != "FAKE-CLIENT-ID-2" || sec2 != "FAKE-CLIENT-SECRET-2" {
		t.Fatalf("refresh 2 enviou client_id=%q client_secret=%q", cid2, sec2)
	}
}

func TestConcurrentRefreshSingleCall(t *testing.T) {
	ctx := testkit.Context(t)
	var refreshCalls atomic.Int32

	oauthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := refreshCalls.Add(1)
		// Atraso garante que as duas conexões disputem a renovação.
		time.Sleep(150 * time.Millisecond)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token":  fmt.Sprintf("FAKE-CONCURRENT-ACCESS-%d", n),
			"token_type":    "Bearer",
			"refresh_token": fmt.Sprintf("FAKE-ROTATED-REFRESH-%d", n),
			"expires_in":    3600,
		})
	}))
	defer oauthSrv.Close()

	_, _, svc := newTestEnv(t, oauthSrv.Client())
	oauthCfg := accounts.OAuthConfig{
		ClientID: "FAKE-MS-CLIENT",
		TokenURL: oauthSrv.URL + "/token",
		Scopes:   []string{accounts.ScopeOutlookIMAP, accounts.ScopeOfflineAccess},
	}
	acct, err := svc.Add(ctx, accounts.Spec{
		Address:  "rotativo@outlook.example",
		Provider: core.ProviderOutlook,
		AuthKind: core.AuthOAuthMicrosoft,
		Token: &oauth2.Token{
			AccessToken:  "FAKE-EXPIRED-ACCESS",
			TokenType:    "Bearer",
			RefreshToken: "FAKE-ROTATING-REFRESH",
			Expiry:       time.Now().Add(-time.Hour),
		},
		OAuth: &oauthCfg,
	})
	testkit.Must(t, err)

	// Duas conexões IMAP simultâneas (MaxConns=2) pedem credencial ao mesmo tempo.
	var (
		wg    sync.WaitGroup
		start = make(chan struct{})
		irs   [2][]byte
		errs  [2]error
	)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			c, err := svc.IMAPAuth(ctx, acct.ID)
			if err != nil {
				errs[i] = err
				return
			}
			_, ir, err := c.Start()
			irs[i], errs[i] = ir, err
		}(i)
	}
	close(start)
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Fatalf("conexão %d: %v", i, err)
		}
	}
	if n := refreshCalls.Load(); n != 1 {
		t.Fatalf("refresh concorrente chamou o servidor OAuth %d vezes, esperado 1", n)
	}
	for i, ir := range irs {
		if !bytes.Contains(ir, []byte("FAKE-CONCURRENT-ACCESS-1")) {
			t.Fatalf("conexão %d usou token inesperado: %q", i, ir)
		}
	}
}

func TestAuthFailedBlocksUntilOwnerAction(t *testing.T) {
	ctx := testkit.Context(t)
	var tokenCalls atomic.Int32
	oauthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tokenCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "FAKE-NEVER-USED",
			"token_type":   "Bearer",
			"expires_in":   3600,
		})
	}))
	defer oauthSrv.Close()

	_, _, svc := newTestEnv(t, oauthSrv.Client())

	// Senha de app: auth_failed bloqueia; UpdatePassword libera.
	plain, err := svc.Add(ctx, accounts.Spec{
		Address:  "bloqueada@yahoo.example",
		Provider: core.ProviderYahoo,
		AuthKind: core.AuthAppPassword,
		Password: []byte("FAKE-OLD-PASS"),
	})
	testkit.Must(t, err)
	testkit.Must(t, svc.SetStatus(ctx, plain.ID, accounts.StatusAuthFailed))
	if _, err := svc.IMAPAuth(ctx, plain.ID); !errors.Is(err, core.ErrReauthRequired) {
		t.Fatalf("IMAPAuth em auth_failed = %v, esperado ErrReauthRequired", err)
	}
	if err := svc.UpdatePassword(ctx, plain.ID, nil); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("UpdatePassword vazia = %v, esperado ErrInvalid", err)
	}
	testkit.Must(t, svc.UpdatePassword(ctx, plain.ID, []byte("FAKE-NEW-PASS")))
	got := testkit.Ok(svc.Get(ctx, plain.ID))(t)
	if got.Status != core.AccountActive {
		t.Fatalf("status após UpdatePassword = %q", got.Status)
	}
	c, err := svc.IMAPAuth(ctx, plain.ID)
	testkit.Must(t, err)
	_, ir, err := c.Start()
	testkit.Must(t, err)
	if !bytes.Contains(ir, []byte("FAKE-NEW-PASS")) {
		t.Fatalf("PLAIN após UpdatePassword não usa a senha nova: %q", ir)
	}

	// OAuth: auth_failed também bloqueia TokenSource (sem chamar o servidor).
	oauthCfg := accounts.OAuthConfig{ClientID: "FAKE-CLIENT", TokenURL: oauthSrv.URL + "/token"}
	oa, err := svc.Add(ctx, accounts.Spec{
		Address:  "bloqueada@gmail.example",
		Provider: core.ProviderGmail,
		AuthKind: core.AuthOAuthGoogle,
		Token: &oauth2.Token{
			AccessToken:  "FAKE-EXPIRED",
			RefreshToken: "FAKE-REFRESH",
			Expiry:       time.Now().Add(-time.Hour),
		},
		OAuth: &oauthCfg,
	})
	testkit.Must(t, err)
	testkit.Must(t, svc.SetStatus(ctx, oa.ID, accounts.StatusAuthFailed))
	if _, err := svc.IMAPAuth(ctx, oa.ID); !errors.Is(err, core.ErrReauthRequired) {
		t.Fatalf("IMAPAuth OAuth em auth_failed = %v", err)
	}
	if _, err := svc.TokenSource(ctx, oa.SecretRef, oauthCfg); !errors.Is(err, core.ErrReauthRequired) {
		t.Fatalf("TokenSource em auth_failed = %v", err)
	}
	if n := tokenCalls.Load(); n != 0 {
		t.Fatalf("conta bloqueada chamou o servidor OAuth %d vezes", n)
	}
	if !accounts.AuthBlocked(core.AccountReauth) || !accounts.AuthBlocked(accounts.StatusAuthFailed) ||
		accounts.AuthBlocked(core.AccountActive) {
		t.Fatal("AuthBlocked com tabela de estados incorreta")
	}
}

func TestDriveInvalidGrantPersistsAcrossRestart(t *testing.T) {
	ctx := testkit.Context(t)
	var tokenCalls atomic.Int32
	oauthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tokenCalls.Add(1)
		_ = r.ParseForm()
		w.Header().Set("Content-Type", "application/json")
		if r.Form.Get("refresh_token") == "FAKE-DRIVE-REVOKED" {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "invalid_grant"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token":  "FAKE-DRIVE-NEW-ACCESS",
			"token_type":    "Bearer",
			"refresh_token": "FAKE-DRIVE-NEW-REFRESH",
			"expires_in":    3600,
		})
	}))
	defer oauthSrv.Close()

	db, v, svc := newTestEnv(t, oauthSrv.Client())
	putDriveToken := func(refresh string) {
		t.Helper()
		raw, err := json.Marshal(&oauth2.Token{
			AccessToken:  "FAKE-DRIVE-EXPIRED",
			TokenType:    "Bearer",
			RefreshToken: refresh,
			Expiry:       time.Now().Add(-time.Hour),
		})
		testkit.Must(t, err)
		testkit.Must(t, v.PutSecret(ctx, accounts.DriveGoogleTokenRef, raw))
	}
	putDriveToken("FAKE-DRIVE-REVOKED")

	cfg := accounts.GoogleDriveOAuthConfig("FAKE-DRIVE-CLIENT", "")
	cfg.TokenURL = oauthSrv.URL + "/token"
	const flagKey = "accounts.reauth_required:" + accounts.DriveGoogleTokenRef

	ts, err := svc.TokenSource(ctx, accounts.DriveGoogleTokenRef, cfg)
	testkit.Must(t, err)
	if _, err := ts.Token(); !errors.Is(err, core.ErrReauthRequired) {
		t.Fatalf("Token() com invalid_grant = %v", err)
	}

	// Flag persistido em settings, sem guardar o token em claro.
	val, ok, err := db.Settings().Get(ctx, flagKey)
	testkit.Must(t, err)
	if !ok || val == "" || strings.Contains(val, "FAKE-DRIVE-REVOKED") {
		t.Fatalf("flag de reautorização do Drive = %q (ok=%v)", val, ok)
	}

	// "Reinício": serviço novo não tenta de novo.
	svc2 := accounts.NewService(db, v, oauthSrv.Client())
	if _, err := svc2.TokenSource(ctx, accounts.DriveGoogleTokenRef, cfg); !errors.Is(err, core.ErrReauthRequired) {
		t.Fatalf("TokenSource do Drive após reinício = %v, esperado ErrReauthRequired", err)
	}
	if n := tokenCalls.Load(); n != 1 {
		t.Fatalf("servidor OAuth chamado %d vezes, esperado 1", n)
	}

	// Ação do dono ("carteiro drive connect" grava token novo): o flag se desfaz.
	putDriveToken("FAKE-DRIVE-GOOD")
	ts3, err := svc2.TokenSource(ctx, accounts.DriveGoogleTokenRef, cfg)
	testkit.Must(t, err)
	tok, err := ts3.Token()
	testkit.Must(t, err)
	if tok.AccessToken != "FAKE-DRIVE-NEW-ACCESS" {
		t.Fatalf("token após reconexão = %+v", tok)
	}
	if _, ok, _ := db.Settings().Get(ctx, flagKey); ok {
		t.Fatal("flag de reautorização do Drive não foi limpo após token novo")
	}
}

func TestTokenSourceVaultLockedAndLoadErrorUnderRefLock(t *testing.T) {
	ctx := testkit.Context(t)

	// O cofre é trancado enquanto a segunda instância espera o refMu: ela não
	// pode seguir com o ts.current antigo (reuso de refresh token rotativo).
	t.Run("cofre trancado sob refMu", func(t *testing.T) {
		var refreshCalls atomic.Int32
		inRefresh := make(chan struct{})
		releaseRefresh := make(chan struct{})
		oauthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := refreshCalls.Add(1)
			if n == 1 {
				close(inRefresh)
				<-releaseRefresh
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  fmt.Sprintf("FAKE-ACCESS-%d", n),
				"token_type":    "Bearer",
				"refresh_token": fmt.Sprintf("FAKE-REFRESH-%d", n),
				"expires_in":    3600,
			})
		}))
		defer oauthSrv.Close()

		_, v, svc := newTestEnv(t, oauthSrv.Client())
		oauthCfg := accounts.OAuthConfig{
			ClientID: "FAKE-MS-CLIENT",
			TokenURL: oauthSrv.URL + "/token",
			Scopes:   []string{accounts.ScopeOutlookIMAP, accounts.ScopeOfflineAccess},
		}
		acct, err := svc.Add(ctx, accounts.Spec{
			Address:  "lockrace@outlook.example",
			Provider: core.ProviderOutlook,
			AuthKind: core.AuthOAuthMicrosoft,
			Token: &oauth2.Token{
				AccessToken:  "FAKE-EXPIRED-R1",
				TokenType:    "Bearer",
				RefreshToken: "FAKE-ROTATING-R1",
				Expiry:       time.Now().Add(-time.Hour),
			},
			OAuth: &oauthCfg,
		})
		testkit.Must(t, err)

		ts1, err := svc.TokenSource(ctx, acct.SecretRef, oauthCfg)
		testkit.Must(t, err)
		ts2, err := svc.TokenSource(ctx, acct.SecretRef, oauthCfg)
		testkit.Must(t, err)

		err1Ch := make(chan error, 1)
		err2Ch := make(chan error, 1)
		go func() {
			_, err := ts1.Token()
			err1Ch <- err
		}()
		<-inRefresh
		go func() {
			_, err := ts2.Token()
			err2Ch <- err
		}()
		// Dá tempo para ts2 passar da checagem inicial e parar no refMu.
		time.Sleep(50 * time.Millisecond)

		v.Lock()
		close(releaseRefresh)

		if err := <-err1Ch; !errors.Is(err, core.ErrLocked) {
			t.Fatalf("ts1 = %v, want ErrLocked ao gravar com o cofre trancado", err)
		}
		if err := <-err2Ch; !errors.Is(err, core.ErrLocked) {
			t.Fatalf("ts2 = %v, want ErrLocked sob o refMu", err)
		}
		if n := refreshCalls.Load(); n != 1 {
			t.Fatalf("a segunda instância renovou com o token antigo: %d chamadas OAuth, want 1", n)
		}
	})

	// Erro do loadToken sob o refMu (segredo apagado) aborta sem ir ao endpoint.
	t.Run("erro do loadToken sob refMu", func(t *testing.T) {
		var refreshCalls atomic.Int32
		oauthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			refreshCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "FAKE-SHOULD-NOT-RUN",
				"token_type":   "Bearer",
				"expires_in":   3600,
			})
		}))
		defer oauthSrv.Close()

		_, v, svc := newTestEnv(t, oauthSrv.Client())
		oauthCfg := accounts.OAuthConfig{
			ClientID: "FAKE-GMAIL-CLIENT",
			TokenURL: oauthSrv.URL + "/token",
			Scopes:   []string{accounts.ScopeGmailIMAP},
		}
		acct, err := svc.Add(ctx, accounts.Spec{
			Address:  "segredo-apagado@gmail.example",
			Provider: core.ProviderGmail,
			AuthKind: core.AuthOAuthGoogle,
			Token: &oauth2.Token{
				AccessToken:  "FAKE-EXPIRED",
				TokenType:    "Bearer",
				RefreshToken: "FAKE-REFRESH",
				Expiry:       time.Now().Add(-time.Hour),
			},
			OAuth: &oauthCfg,
		})
		testkit.Must(t, err)

		ts, err := svc.TokenSource(ctx, acct.SecretRef, oauthCfg)
		testkit.Must(t, err)
		testkit.Must(t, v.DeleteSecret(ctx, acct.SecretRef))

		if _, err := ts.Token(); !errors.Is(err, core.ErrNotFound) {
			t.Fatalf("Token() com loadToken falhando = %v, want ErrNotFound", err)
		}
		if n := refreshCalls.Load(); n != 0 {
			t.Fatalf("servidor OAuth chamado %d vez(es) depois de erro no loadToken", n)
		}
	})
}

func TestReauthFailClosedAndMarkReauthPersistenceError(t *testing.T) {
	ctx := testkit.Context(t)

	noOAuth := func(t *testing.T) (*httptest.Server, *atomic.Int32) {
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			http.Error(w, "não deveria chamar o OAuth", http.StatusInternalServerError)
		}))
		t.Cleanup(srv.Close)
		return srv, &calls
	}

	// reauthFlagged (Drive) falha fechado quando settings não pode ser lida.
	t.Run("reauthFlagged falha fechado", func(t *testing.T) {
		oauthSrv, calls := noOAuth(t)
		db, v, svc := newTestEnv(t, oauthSrv.Client())
		raw, err := json.Marshal(&oauth2.Token{
			AccessToken:  "FAKE-DRIVE-EXPIRED",
			TokenType:    "Bearer",
			RefreshToken: "FAKE-DRIVE-REFRESH",
			Expiry:       time.Now().Add(-time.Hour),
		})
		testkit.Must(t, err)
		testkit.Must(t, v.PutSecret(ctx, accounts.DriveGoogleTokenRef, raw))
		cfg := accounts.GoogleDriveOAuthConfig("FAKE-DRIVE-CLIENT", "")
		cfg.TokenURL = oauthSrv.URL + "/token"

		ts, err := svc.TokenSource(ctx, accounts.DriveGoogleTokenRef, cfg)
		testkit.Must(t, err)

		_, err = db.ExecContext(ctx, `DROP TABLE settings`)
		testkit.Must(t, err)

		if _, err := svc.TokenSource(ctx, accounts.DriveGoogleTokenRef, cfg); err == nil {
			t.Fatal("TokenSource deveria falhar fechado sem conseguir ler settings")
		}
		if _, err := ts.Token(); err == nil {
			t.Fatal("Token() deveria falhar fechado sem conseguir ler settings")
		}
		if n := calls.Load(); n != 0 {
			t.Fatalf("servidor OAuth chamado %d vez(es) com settings ilegível", n)
		}
	})

	// lookupAccountByRef e a rechecagem da conta no Token() falham fechados.
	t.Run("lookup e rechecagem falham fechado", func(t *testing.T) {
		oauthSrv, calls := noOAuth(t)
		db, _, svc := newTestEnv(t, oauthSrv.Client())
		oauthCfg := accounts.OAuthConfig{ClientID: "FAKE-GMAIL-CLIENT", TokenURL: oauthSrv.URL + "/token"}
		acct, err := svc.Add(ctx, accounts.Spec{
			Address:  "failclosed@gmail.example",
			Provider: core.ProviderGmail,
			AuthKind: core.AuthOAuthGoogle,
			Token: &oauth2.Token{
				AccessToken:  "FAKE-EXPIRED",
				TokenType:    "Bearer",
				RefreshToken: "FAKE-REFRESH",
				Expiry:       time.Now().Add(-time.Hour),
			},
			OAuth: &oauthCfg,
		})
		testkit.Must(t, err)

		ts, err := svc.TokenSource(ctx, acct.SecretRef, oauthCfg)
		testkit.Must(t, err)

		// accounts ilegível; secrets intacto (loadToken passa, a rechecagem não).
		_, err = db.ExecContext(ctx, `PRAGMA foreign_keys = OFF`)
		testkit.Must(t, err)
		_, err = db.ExecContext(ctx, `DROP TABLE accounts`)
		testkit.Must(t, err)

		if _, err := svc.TokenSource(ctx, acct.SecretRef, oauthCfg); err == nil {
			t.Fatal("TokenSource deveria falhar fechado quando lookupAccountByRef falha")
		}
		if _, err := ts.Token(); err == nil {
			t.Fatal("Token() deveria falhar fechado quando a rechecagem da conta falha")
		}
		if n := calls.Load(); n != 0 {
			t.Fatalf("servidor OAuth chamado %d vez(es) com accounts ilegível", n)
		}
	})

	// invalid_grant com o banco recusando a escrita: markReauth devolve o erro
	// de persistência junto de ErrReauthRequired, e o bloqueio vale em memória.
	t.Run("markReauth propaga erro de persistência", func(t *testing.T) {
		var tokenCalls atomic.Int32
		oauthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			tokenCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "invalid_grant"})
		}))
		defer oauthSrv.Close()

		db, v, svc := newTestEnv(t, oauthSrv.Client())
		oauthCfg := accounts.OAuthConfig{ClientID: "FAKE-GMAIL-CLIENT", TokenURL: oauthSrv.URL + "/token"}
		acct, err := svc.Add(ctx, accounts.Spec{
			Address:  "persistfail@gmail.example",
			Provider: core.ProviderGmail,
			AuthKind: core.AuthOAuthGoogle,
			Token: &oauth2.Token{
				AccessToken:  "FAKE-EXPIRED",
				TokenType:    "Bearer",
				RefreshToken: "FAKE-REVOKED",
				Expiry:       time.Now().Add(-time.Hour),
			},
			OAuth: &oauthCfg,
		})
		testkit.Must(t, err)
		rawDrive, err := json.Marshal(&oauth2.Token{
			AccessToken:  "FAKE-DRIVE-EXPIRED",
			TokenType:    "Bearer",
			RefreshToken: "FAKE-DRIVE-REVOKED",
			Expiry:       time.Now().Add(-time.Hour),
		})
		testkit.Must(t, err)
		testkit.Must(t, v.PutSecret(ctx, accounts.DriveGoogleTokenRef, rawDrive))
		driveCfg := accounts.GoogleDriveOAuthConfig("FAKE-DRIVE-CLIENT", "")
		driveCfg.TokenURL = oauthSrv.URL + "/token"

		tsAcct, err := svc.TokenSource(ctx, acct.SecretRef, oauthCfg)
		testkit.Must(t, err)
		tsDrive, err := svc.TokenSource(ctx, accounts.DriveGoogleTokenRef, driveCfg)
		testkit.Must(t, err)

		// Fecha só o pool de escrita: as leituras (cofre, conta, settings)
		// continuam, mas gravar o bloqueio falha. (O driver devolve um erro não
		// exportado, "sql: database is closed"; a asserção usa o nosso texto.)
		testkit.Must(t, db.DB.Close())

		for _, tc := range []struct {
			name string
			ts   interface{ Token() (*oauth2.Token, error) }
		}{
			{"conta", tsAcct},
			{"Drive", tsDrive},
		} {
			before := tokenCalls.Load()
			_, err := tc.ts.Token()
			if !errors.Is(err, core.ErrReauthRequired) {
				t.Fatalf("%s: err = %v, want ErrReauthRequired", tc.name, err)
			}
			if !strings.Contains(err.Error(), "falha ao persistir bloqueio") {
				t.Fatalf("%s: o erro de persistência foi engolido: %v", tc.name, err)
			}
			// %w duplo: errors.Is vale tanto para ErrReauthRequired quanto para
			// a causa da falha de gravação.
			if mw, ok := err.(interface{ Unwrap() []error }); !ok || len(mw.Unwrap()) != 2 {
				t.Fatalf("%s: o erro deveria embrulhar ErrReauthRequired e a causa da gravação: %v", tc.name, err)
			}
			// Bloqueio em memória: a próxima chamada não volta ao endpoint.
			if _, err := tc.ts.Token(); !errors.Is(err, core.ErrReauthRequired) {
				t.Fatalf("%s: segunda chamada = %v, want ErrReauthRequired", tc.name, err)
			}
			if n := tokenCalls.Load() - before; n != 1 {
				t.Fatalf("%s: servidor OAuth chamado %d vez(es), want 1", tc.name, n)
			}
		}
	})
}

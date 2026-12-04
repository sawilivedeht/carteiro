# Desenvolvimento do Carteiro

Convenções para quem contribui.

## Código

- **Linguagem e formatação.** Go 1.27, `gofmt`, `go vet` sem avisos. Identificadores em inglês;
  comentários, mensagens ao usuário e documentação em português do Brasil.
- **Contexto e erros.** `context.Context` é sempre o primeiro parâmetro de quem faz I/O. Erros
  são embrulhados com `%w`; os erros sentinela ficam em `internal/core`
  (`ErrNotImplemented`, `ErrLocked`, `ErrNotFound`, `ErrReauthRequired`).
- **Sem estado global.** Dependências entram pelo construtor. Relógio e rede são injetados
  (`scheduler.Clock`, `*http.Client`, `platform.Dialer()`) para os testes rodarem sem esperar e
  sem internet.
- **Rede de saída** só pelos helpers de `internal/platform` (`Dialer`, `TLSConfig`, `HTTPClient`).
  No Android não existe `/etc/resolv.conf` e as CAs raiz ficam em outro lugar.
- **Dependências mínimas.** Antes de adicionar uma, confira se a stdlib ou `golang.org/x/...`
  resolvem. Toda dependência nova é justificada no PR, com versão fixa.

## Fronteiras entre módulos

- **Contrato.** As assinaturas públicas dos pacotes de `internal/` (os tipos de `internal/core` e
  as interfaces de cada módulo) são o contrato. Acrescentar é permitido; renomear ou remover pede
  uma mudança combinada numa issue.
- **Migrações.** Cada módulo registra as suas por `Migrations() []store.Migration`, dentro da sua
  faixa de versões. Não altere migrações já existentes; crie uma nova.
- **`go.mod`/`go.sum`.** Dependência nova só quando a stdlib não resolve, com versão fixa e a
  justificativa no PR.

## Segurança (vale para todos)

- **Logs** (`log/slog`) só com campos permitidos: IDs opacos, contagens, durações, códigos de
  erro. **Nunca** assunto, endereço de e-mail, corpo, nome de anexo, token, senha ou prompt. Um
  teste canário procura marcadores `CANARY-` nos logs.
- **Arquivos** sempre com 0600 e diretórios com 0700. Grave em arquivo temporário e faça `rename`.
- **Conteúdo vindo de e-mail é hostil**: HTML, cabeçalhos, nomes de arquivo, charsets e tamanhos.
  Aplique limites antes de alocar e nunca use dados do e-mail para montar um caminho.
- **Segredos** só no cofre (`internal/secrets`), referenciados por `*_ref`. Nada de segredo em
  config, fixture, log ou mensagem de erro. Nas fixtures, use valores falsos e reconhecíveis
  (`FAKE-...`).
- **Comparações** de tokens e MACs com `crypto/subtle` / `hmac.Equal`.
- **Regex** só com `regexp` da stdlib (RE2, tempo linear). Nada de backtracking.

## Testes

- `go test -race ./...` precisa passar **sem rede**. Servidores falsos rodam no próprio processo:
  IMAP pelo `imapmemserver` do go-imap v2; Drive, ntfy, Telegram e LLM por `httptest`.
- A interface também roda num Chrome de verdade:
  `go test -tags browser -run TestBrowser ./internal/app/` (precisa de node e Chrome).
- Banco temporário com `testkit.TempDB(t)`, relógio com `testkit.FakeClock` e e-mails sintéticos
  com `testkit.MailBuilder`.
- Testes de tabela para entradas hostis, e **fuzzing** nativo (`FuzzXxx`) para todo parser.
  O corpus de regressão fica em `testdata/fuzz/`.
- Benchmarks (`BenchmarkXxx`) nos caminhos quentes (parse, sincronização, cifra, backup) para
  medir em hardware fraco.

## Como usar a base

- **Migrações.** Cada pacote declara
  `func Migrations() []store.Migration { return []store.Migration{{Module: "secrets", Version: 100, SQL: ...}} }`.
  O `store.Open` recusa versão fora da faixa do módulo, versão repetida e SQL vazio. A lista
  completa fica em `app.AllMigrations()`.
- **Banco de teste:** `db := testkit.TempDB(t, meupacote.Migrations())`.
- **Transações.** Dentro de `db.Tx(ctx, func(tx *store.Tx) error {...})`, use só `tx` e os
  repositórios dele (`tx.Messages()` etc.). Chamar `db.Exec` dentro da transação **trava**,
  porque ela segura a única conexão de escrita.
- **Precedência já aplicada no store.** `Classifications().Put`, `Summaries().Put` e
  `Deadlines().Upsert` seguem usuário > regras > LLM > heurística. O upsert de prazo preserva o
  status, e um prazo editado pelo usuário não é mais alterado.
- **Scheduler.** `Register` e `Every` vêm antes de `Run`. `scheduler.Permanent(err)` falha sem
  nova tentativa, e `EnqueueTx` enfileira dentro de uma transação. O `testkit.FakeClock`
  implementa `scheduler.Clock`.
- **Logs.** Só aparecem os campos de `app.AllowedLogKeys`. Os outros viram `[omitido]`, e
  e-mails dentro de mensagens viram `[e-mail]`.

## Checks antes de entregar

```
gofmt -l . | (! grep .)
go vet ./...
go test -race -count=1 ./...
CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=7 go build ./...
```

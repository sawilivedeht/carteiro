# Testes de segurança, vulnerabilidade e performance

Estado em 2026-12-04. Os comandos para repetir tudo estão no fim.

## Resumo

| Camada | Ferramenta ou método | Resultado |
| --- | --- | --- |
| Testes automatizados | `go test -race ./...` (21 pacotes, com E2E offline) | ✅ todos passam |
| Interface num navegador de verdade | `go test -tags browser -run TestBrowser ./internal/app/` (Chrome headless, celular e notebook) | ✅ formulários, CSRF entre origens, links do e-mail, sair |
| Vulnerabilidades em dependências (fonte) | `govulncheck ./...` | ✅ nenhuma (depois de atualizar x/net, x/crypto e otel) |
| Vulnerabilidades no binário Android | `govulncheck -mode=binary` | ✅ nenhuma |
| Banco OSV | `osv-scanner` no `go.mod` | ✅ 0 pacotes afetados |
| Segredos no histórico | `gitleaks` (histórico inteiro, `.gitleaks.toml`) | ✅ nenhum vazamento; só fixtures `FAKE-`/`CANARY-` liberadas |
| Análise estática | `gosec` | ✅ 0 achados desde 2026-12-01 (cada exceção anotada no código com `#nosec` e motivo) |
| Fuzzing | 12 alvos nativos do Go, 30 s cada (e 60 s nos corrigidos) | ✅ 2 bugs reais achados e corrigidos |
| Revisão adversarial | revisões por área, feitas por outra família de modelos, e re-revisões cruzadas das correções | ⚠️ altas corrigidas, exceto as pendências de IMAP contra servidor hostil listadas abaixo |

## Testes de segurança automatizados (no `go test`)

- **Interface web:**
  - Host fora da lista dá 421; cabeçalhos CSP, `nosniff` e COOP conferidos por snapshot.
  - POST sem CSRF ou com `Origin` estranho dá 403. Nenhum GET altera o banco (varredura das rotas).
  - Limite de login sob **50 POSTs simultâneos**: no máximo 5 KDFs por minuto, nunca dois em paralelo.
  - Primeiro uso exige token de posse; sem ele, ou com token errado, 403.
  - Payloads de XSS (assunto, remetente, resumo, nome de anexo) saem escapados.
  - O iframe do corpo usa `sandbox` sem `allow-scripts`; os cabeçalhos do anexo trazem `attachment`, `nosniff` e `CSP: sandbox`.
- **Cripto e backup:**
  - Adulteração de 1 bit em envelope, AAD, objeto, cabeçalho age e corpo do manifesto é sempre rejeitada.
  - Troca de manifesto entre contas e rollback de `Seq` são rejeitados.
  - `repo.json` com chave trocada mais manifesto forjado: rejeitados.
  - Bomba de descompressão cai em `ErrCorrupt`.
  - `Run` concorrentes não perdem objetos.
  - Restauração legível idêntica byte a byte (E2E).
- **Cofre:**
  - Senha e código de recuperação errados são recusados, inclusive código base32 não canônico.
  - 8 `Init` concorrentes resultam em 1 cofre válido.
  - Criação exclusiva sem hard link (Android).
- **MIME:** path traversal e nomes reservados; corpus de XSS e mXSS no sanitizador; texto oculto; aninhamento, partes e cabeçalhos acima dos limites.
- **IA:**
  - Dataset com 66 e-mails, 24 deles de **injeção de prompt** (`eval/dataset_ptbr.jsonl`).
  - Matriz de precedência regra > segurança > bulk > LLM; prazo com citação inventada é rejeitado.
  - URLs estrangeiras removidas e `amount_brl` sem âncora descartado.
  - Redação para a nuvem com casos de evasão (URL com token no caminho, OTP em duas linhas, `G-`, telefone).
- **Logs:**
  - Canários (`CANARY-…`) para assunto, endereço, token do Drive, senha mestra, senha IMAP e tópico do ntfy nunca aparecem nos logs (E2E e testes de unidade).
  - Redação idempotente (`TestScrubIdempotent`).
- **Notificações:**
  - Modo discreto por padrão, inclusive com `Options` parciais.
  - Token de ação: GET não age, o token é de uso único e consumo e aplicação acontecem na mesma transação.
  - Título começando com `-` não vira opção do `termux-notification`.

## Fuzzing

Alvos:

- `backup`: `FuzzManifest`;
- `mimex`: `FuzzParse`, `FuzzSanitizeFilename`, `FuzzSanitizeHTML`, `FuzzHTMLToText`;
- `platform`: `FuzzParseResolvConf`;
- `store`: `FuzzFTSQuery`;
- `triage`: `FuzzExtractDates`, `FuzzAnalyze`, `FuzzBoleto`;
- mais os alvos da IA.

Bugs que o fuzzing achou (corrigidos; as entradas ficaram como regressão em `testdata/fuzz/`):

1. **Pânico no pré-filtro de datas** com UTF-8 inválido (`index out of range`). O `WriteRune` transformava cada byte inválido em `U+FFFD` de 3 bytes, e os índices desalinhavam.
2. **`resolv.conf` com zona IPv6 inválida** (`::%]0`) gerava o servidor `[::%]0]:53`.

## Revisão adversarial por outra família de modelos

Cada área (cofre e backup; web; IA, OAuth, IMAP, notificações e logs) passou por uma revisão adversarial
feita por um modelo de outra família, e cada rodada de correções, por uma re-revisão cruzada.

O que se confirmou como **corrigido e com teste de regressão**:

- **Backup:**
  - chave de assinatura vinda do cofre, ou explícita na restauração offline (`--signing-pubkey`), com a chave mostrada no primeiro uso pela web e em `carteiro backup key`;
  - snapshot escolhido pelo maior `Seq` assinado;
  - anti-rollback também na restauração pelo Drive;
  - limite de descompressão pelo tamanho **real** assinado;
  - lock por destino e conta cobrindo coleta, envio, manifesto, GC e restauração;
  - `backup run` recusa rodar com o daemon ativo;
  - 308 sem `Range` no Drive.
- **Cofre:** corrida no `Init`; código de recuperação não canônico; hard link proibido no Android.
- **Web:** login concorrente e OOM; primeiro uso com token de posse; GET de ação sem efeito; cookie atrás de proxy TLS; teto absoluto de sessão.
- **IA:**
  - alerta de segurança não é rebaixado (no LLM **e** no fluxo real de ingestão);
  - cabeçalhos que falham fechado;
  - redação ampliada;
  - remoção de URLs por host inteiro;
  - valor ancorado no texto;
  - retry sem ecoar texto do modelo;
  - cache por dia.
- **IMAP/OAuth (rodada 1):**
  - literal limitado ao tamanho máximo, sem gravar nada se estourar;
  - mensagens persistidas uma a uma;
  - tetos de LIST/SEARCH;
  - deadline por comando;
  - `UIDVALIDITY 0` rejeitado;
  - UID 0 filtrado;
  - sem overflow em `MaxUint32`;
  - fim do loop de reautorização;
  - refresh serializado;
  - `carteiro account password` para liberar contas paradas.
- **Logs e notificações:** redação de tokens, URLs e caminhos do ntfy/Telegram; erros sem o tópico; saída do exec limitada; modo discreto por padrão.
- **Formulários num navegador real (2026-11-30):** o primeiro uso real mostrou que nenhum formulário da interface funcionava no Chrome. Com `Referrer-Policy: no-referrer` o navegador manda `Origin: null`, e a checagem de CSRF recusava tudo com 403; os testes em Go mandavam a origem certa e não viam isso. A política global passou a `same-origin` (para outras origens continua sem Referer; o corpo do e-mail segue com `no-referrer`). Conferido no Chrome: desbloquear, entrar, sair, contas, backup, marcar como lido, leitura de e-mail HTML hostil e anexo. `Origin: null` e POST de outra porta do mesmo host continuam recusados. Falta um teste de navegador no CI.
- **`carteiro secret set` (2026-11-27):** grava no cofre só as referências que a config usa (`api_key_ref`, `ntfy_token_ref`, `telegram_token_ref`). A revisão achou que o comando não validava a config: um `api_key_ref = "system:age-identity"` sobrescreveria a identidade do backup. Agora ele valida a config antes de abrir o cofre e descarta qualquer referência com `:` (todas as internas usam `:`). O teste cobre `system:*`, `account:*`, `drive:*` e `oauth:*`, a senha mestra errada e o valor fora da saída.

## Pendências conhecidas (não corrigidas nesta entrega)

O endurecimento do IMAP contra servidor hostil teve mais duas rodadas, cada uma com revisão cruzada.

**Já corrigido:**
- `UIDVALIDITY 0`, UID 0 e `MaxUint32`;
- `searchUIDs` (formato inesperado nunca marca mensagens como removidas; `*:N` é rejeitado);
- reautorização que falha fechado e token rechecado sob lock;
- desligamento com IDLE morto e `Logout` só sem erro;
- **corrida que podia apagar o blob de uma mensagem idêntica em outra pasta** (contador de pinos);
- corridas do fallback 1 a 1;
- dreno de literal limitado a 1 MiB, com orçamento por tamanho declarado;
- `cmdErr` em LIST, SELECT e SEARCH.

Todos esses itens têm teste de regressão (`internal/mailsync/security_test.go`, com servidores IMAP brutos de teste).

**Ainda aberto**, segundo a última re-revisão:

| Severidade | Pendência | Precisa de servidor hostil? |
| --- | --- | --- |
| Média, **prioritária** | O `strayCatcher.deactivate` engole o timeout do `waitBounded`: uma mensagem pode ser pulada sem ser gravada | **Não necessariamente**: pode acontecer com um servidor só lento |
| Alta | Literal ou itens não drenados em `consumeBody`/`readBodyResp` podem travar o `bodyCmd.Next()` | Sim |
| Alta | Rajada de goroutines no `strayCatcher.dispatch` quando não há captura ativa | Sim |
| Alta (parcial) | Gotejamento e orçamento cumulativo ainda contornáveis em algum caminho; `BODY[]` antes do `UID` ainda parcial | Sim |

**Rodada 3 (2026-11-27, revertida).** Uma implementação dos 4 itens acima, com 7 testes novos, reprovou no `-race` e
foi revertida para manter a base estável.

Causa encontrada: o go-imap v2 (beta.9) chama o callback de FETCH não solicitado numa goroutine própria e coordena a entrega do literal por um canal interno. Quando a conexão é derrubada **no meio de um literal**, o leitor da biblioteca é liberado cedo e volta a ler o decodificador enquanto a nossa goroutine ainda descarta o literal. Isso é uma corrida dentro da biblioteca. Não consumir a mensagem depois do `kill()` evita a corrida, mas trava o leitor.

Caminhos para a próxima tentativa:
1. Nunca derrubar a conexão com um literal em andamento: drenar até o teto na própria goroutine que recebeu o item e só então fechar.
2. Corrigir o go-imap num fork (o `done` não deve ser liberado num erro de leitura do literal) e mandar o patch para o projeto.
3. Ler o corpo do FETCH com um leitor IMAP próprio, mínimo, só para `BODY[]`.

**Mitigação:**
- as contas são só as que o próprio usuário cadastra (Gmail/Outlook seguem o padrão);
- o TLS é verificado, então ninguém se passa pelo servidor;
- há `GOMEMLIMIT` e supervisão do runit (reinicia se cair);
- a cópia local nunca é apagada pela sincronização.

Outros riscos residuais:

- banco SQLite em claro (metadados, resumos e índice de busca), com permissões 0600 e FBE do Android;
- TOFU da chave de assinatura num aparelho novo, quando se usa `--trust-repo-key`;
- `TestWatchIdleNewMessageAndReconnect` e `TestFakeIMAPBasicAndExtensions` intermitentes sob carga, no servidor falso.

## Triagem do gosec

Desde 2026-12-01 a CI roda o `gosec` sem exceção global. Os `Close` sem erro conferido em caminho
de erro passaram a `_ = x.Close()`, e cada falso positivo tem `// #nosec Gxxx -- motivo` na linha.
Ficam fora só `tools/` e `internal/testkit/`, que não entram no binário. A tabela abaixo é a
triagem original.

| Regra | Qtde | Classificação |
| --- | --- | --- |
| G101 (credencial no código) | 8 | Falso positivo: presets OAuth (URLs de endpoint, nomes de campo `*Ref`) |
| G115 (conversão de inteiro) | 18 | Falso positivo ou tratado: UID IMAP `uint32` ↔ SQLite `int64`, faixas ASCII já checadas; o overflow real (`MaxUint32+1`) foi corrigido |
| G304 (caminho variável) | 13 | Falso positivo: caminhos montados com IDs inteiros, `ValidSHA` e `os.OpenRoot` |
| G104 (erro ignorado) | 29 | Baixo: `Close` em `defer`, limpeza de temporários |
| G117, G124, G302, G204, G404 | 10 | Falso positivo: token serializado para o cofre cifrado; cookie com `HttpOnly`/`SameSite` fixos; `0700` em diretório; exec com argumentos em array; jitter de backoff com `math/rand` |

## Como repetir

```sh
go test -race -count=1 ./...
scripts/fuzz.sh 60s
~/go/bin/govulncheck ./...
~/go/bin/govulncheck -mode=binary dist/carteiro-android-armv7
~/go/bin/osv-scanner scan source --lockfile go.mod
~/go/bin/gitleaks git --redact --config .gitleaks.toml .
~/go/bin/gosec ./...
```

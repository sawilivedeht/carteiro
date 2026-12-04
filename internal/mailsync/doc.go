// Package mailsync sincroniza as contas por IMAP (onda 2, junto com mimex).
//
// Responsabilidade: baixar mensagens novas e mudanças de flags de cada conta,
// gravar o bruto no blob (zstd+age), o texto e os metadados no store, e
// avisar o Sink (que dispara a triagem). Usa go-imap v2 (v2.0.0-beta.9).
//
// Tarefas pendentes:
//   - Conexão TLS com platform.TLSConfig e platform.Dialer (DNS e CAs do
//     Android); autenticação por accounts.Service.IMAPAuth.
//   - Pastas e UIDVALIDITY (FolderRepo.Reset quando mudar), UIDNEXT,
//     CONDSTORE/HIGHESTMODSEQ quando houver.
//   - Gmail: só [Gmail]/All Mail, labels via X-GM-LABELS, X-GM-MSGID.
//   - Janela inicial de Options.InitialDays (14) e depois o restante em
//     segundo plano, mais novo primeiro; Options.MaxMessageBytes respeitado.
//   - Download em streaming: BODY.PEEK[] → blob.Put → mimex.Parse; nada de
//     carregar a mensagem inteira na memória.
//   - Watch: IDLE com renovação a cada ~25 min e ressincronização periódica;
//     reconexão com backoff; até Options.MaxConns conexões por conta.
//   - Erros de autenticação viram core.ErrReauthRequired.
//   - Testes contra o imapmemserver do go-imap v2.
package mailsync

// Package accounts gerencia as contas de e-mail e a autenticação (onda 2,
// junto com secrets).
//
// Responsabilidade: cadastro de contas (presets por provedor), autenticação
// IMAP por senha de app (SASL PLAIN) ou OAuth2 (XOAUTH2), fluxos OAuth e
// refresh automático dos tokens, sempre guardados no cofre.
//
// Tarefas pendentes:
//   - Presets: Gmail (imap.gmail.com:993, [Gmail]/All Mail), Outlook
//     (outlook.office365.com:993), Yahoo, iCloud (imap.mail.me.com) e
//     IMAP genérico, com link para criar a senha de app.
//   - Add/List/Get/Remove/SetStatus sobre store.AccountRepo; Username
//     derivado por core.UsernameFromAddress, com sufixo em caso de colisão;
//     senha/token gravados no cofre em SecretRef ("acct/<usuario>").
//   - IMAPAuth: sasl.NewPlainClient ou XOAUTH2 (cliente próprio, go-sasl
//     não traz XOAUTH2) com token renovado pelo TokenSource.
//   - TokenSource persistente: grava o token renovado no cofre; erro
//     invalid_grant vira core.ErrReauthRequired e status
//     core.AccountReauth.
//   - GoogleLoopbackFlow (loopback 127.0.0.1 + PKCE S256 + state; o dono
//     abre a URL pelo túnel SSH) e MicrosoftDeviceFlow (device code).
//   - Tabela oauth_state (migrações 200–299) para state/PKCE pendentes.
//   - Testes com servidor OAuth falso (httptest) e imapmemserver.
package accounts

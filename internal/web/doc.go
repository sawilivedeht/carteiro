// Package web é a interface HTTP do Carteiro (onda 3): HTML renderizado no
// servidor (html/template), formulários que funcionam sem JS e JavaScript
// próprio mínimo (sem framework, npm ou CDN).
//
// Já existe: GET /healthz → 200 {"status":"ok"} (usado pelo `carteiro watch`).
//
// Tarefas pendentes:
//   - Middlewares: Host permitido (config.Server.AllowedHosts, contra DNS
//     rebinding), CSP estrita sem unsafe-inline para scripts, nosniff,
//     Referrer-Policy same-origin, frame-ancestors 'none', corpo até 1 MiB.
//   - Sessão por cookie HttpOnly + SameSite=Strict (+ Secure e __Host- com
//     TLS), inatividade de 12 h; login com hash Argon2id; 5 tentativas por
//     minuto por IP; CSRF por token sincronizado + Origin/Sec-Fetch-Site;
//     nenhum GET muda estado. Tabelas sessions e login_attempts (700–799).
//   - Bloqueado após o boot: só desbloqueio, /healthz e estáticos.
//   - Telas de §10: caixa unificada (store.MessageRepo.Inbox, 25 por página
//     com cursor), pastas, detalhe com cartão de IA, prazos, backups, contas
//     e configurações; primeiro uso.
//   - E-mail em <iframe sandbox> sem allow-scripts e sem allow-same-origin,
//     HTML de mimex.SanitizeHTML, conteúdo remoto bloqueado; anexos como
//     application/octet-stream + nosniff + CSP sandbox.
//   - Feed .ics (ical.Feed) por URL com token; orçamento de página (§10).
package web

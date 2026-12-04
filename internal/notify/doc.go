// Package notify envia os avisos de prazo (onda 3, junto com ical).
//
// Tarefas pendentes:
//   - Canais: ntfy (servidor configurável, token no cofre), Telegram (bot do
//     dono), desktop (notify-send) e Termux (termux-notification), todos por
//     platform.HTTPClient; payload discreto por padrão.
//   - PlanReminders com a cadência de §9: pagamento/renovação 7d→3d→1d→3h e
//     um por dia em atraso; reunião 1d→2h→15min; entrega na detecção e na
//     manhã do dia; resposta 24h ou 1d→3h.
//   - Dispatcher.Tick (job "notify.tick", a cada minuto): horário de silêncio
//     (22:00–07:30, exceto urgência crítica), no máximo 3 avulsos por hora
//     com agrupamento, deduplicação por (deadline_id, estágio) em
//     notifications_log UNIQUE(dedupe_key) e reminders (migrações 500–599).
//   - Dispatcher.Digest (job "notify.digest", diário às 08:30).
//   - Ações por URL com token HMAC de uso único e escopo de um prazo
//     (Concluir, Adiar +3h, Adiar +1d, Não é prazo).
//   - Ao voltar de uma parada: um aviso consolidado, não uma rajada.
package notify

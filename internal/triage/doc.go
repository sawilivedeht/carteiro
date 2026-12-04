// Package triage é a camada determinística de classificação (onda 2). Roda
// sempre, mesmo num celular fraco, sem LLM. Só funções puras: nada de I/O, relógio ou rede
// (o instante e o fuso chegam em Input).
//
// Tarefas pendentes:
//   - Regras do dono (core.Rule) primeiro; detecção de bulk (List-Unsubscribe,
//     Precedence, Auto-Submitted); bulk tem teto "normal"; segurança e VIP
//     têm piso "alta".
//   - Pasta pela taxonomia (DefaultTaxonomy, personalizável) e prioridade
//     conforme §8 do plano.
//   - ExtractDates em pt-BR: absolutas ("10/12", "10 de dezembro",
//     "vence dia 10") e relativas ("até sexta", "amanhã às 14h", "em 48
//     horas", "em 3 dias úteis", "até o fim do mês"), no fuso dado.
//   - Prazos com SourceQuote literal; AnchorDeadline valida um prazo vindo do
//     LLM: o trecho precisa existir no texto e a data é reextraída dele.
//   - Extração de boleto (linha digitável com dígito verificador), PIX e
//     códigos de rastreio; resumo extrativo.
//   - Fuzzing: FuzzExtractDates. Tabelas de casos pt-BR com gabarito.
package triage

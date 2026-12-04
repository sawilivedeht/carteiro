// Package ical gera o feed .ics dos prazos (onda 3, junto com notify): a
// rede de segurança offline na agenda do celular.
//
// Tarefas pendentes:
//   - VCALENDAR (RFC 5545) com um VEVENT por prazo aberto ou adiado, UID
//     estável por prazo, DTSTAMP, dia inteiro (VALUE=DATE) quando AllDay.
//   - VALARM conforme a cadência do notify.
//   - Texto discreto (sem valores nem remetente) por padrão; escape de
//     vírgula, ponto e vírgula, barra invertida e quebras; dobra de linhas
//     em 75 octetos; CRLF.
//   - Servido pela web por URL com token próprio (somente leitura).
package ical

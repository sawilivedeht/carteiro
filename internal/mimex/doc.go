// Package mimex interpreta mensagens MIME com limites (onda 2, junto com
// mailsync).
//
// Responsabilidade: transformar o RFC 822 bruto (hostil por definição) em
// metadados, texto limpo e lista de anexos, sem nunca usar o nome original
// de um arquivo como caminho e sem descompactar ZIP.
//
// Tarefas pendentes:
//   - Parse em streaming com Limits: mensagem até 50 MiB, parte até 25 MiB,
//     profundidade até 10, até 500 partes, cabeçalhos até 256 KiB, Timeout.
//   - Charsets (latin1, windows-1252, utf-8...), quoted-printable, base64,
//     encoded-words (RFC 2047) e nomes RFC 2231.
//   - HTML→texto; CleanText: citações ("Em ... escreveu:"), assinaturas,
//     zero-width, bidi e texto oculto removidos.
//   - Attachments com part path, MIME, tamanho, SHA-256, inline/Content-ID.
//   - Bulk: List-Unsubscribe, List-Id, Precedence, Auto-Submitted.
//   - SanitizeFilename (sem barras, sem "..", sem controle, tamanho limitado)
//     e SanitizeHTML por lista permitida (bluemonday, com justificativa) para
//     exibição em iframe sandbox, com conteúdo remoto bloqueado.
//   - Fuzzing: FuzzParse, FuzzSanitizeFilename, FuzzSanitizeHTML.
package mimex

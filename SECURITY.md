# Política de segurança

O Carteiro guarda credenciais e o conteúdo de e-mails pessoais. Falhas de segurança são
tratadas com prioridade.

## Como relatar uma vulnerabilidade

**Não abra issue pública.** Use o relato privado do GitHub (aba *Security* → *Report a
vulnerability*) neste repositório. Inclua:

- a versão (`carteiro version`) e a plataforma (Linux, Termux/Android);
- os passos para reproduzir e o impacto esperado;
- se possível, um e-mail de exemplo **sintético**. Nunca envie e-mails reais nem credenciais.

O objetivo é responder em até 7 dias e publicar a correção com um aviso (GitHub Security
Advisory) assim que houver versão corrigida.

## Escopo

Estão no escopo:

- o daemon;
- a interface web;
- o cofre de segredos;
- o formato e a restauração do backup;
- o pipeline de IA (por exemplo, injeção de prompt que altere prazos ou prioridades);
- os scripts de build e de deploy.

Estão fora do escopo:

- vulnerabilidades em provedores de e-mail, no Google Drive ou em provedores de LLM;
- ataques que exigem root no aparelho do usuário.

## Modelo de ameaças e controles

Os testes de cada controle estão em [`docs/seguranca-testes.md`](docs/seguranca-testes.md). Em
resumo:

- **Segredos e conteúdo cifrados no cliente.** Credenciais ficam num cofre cifrado com
  XChaCha20-Poly1305, com a chave derivada da senha mestra por Argon2id. Corpos e anexos ficam
  só em blobs age.
- **Backups cifrados e assinados.** São cifrados com age e assinados com Ed25519, com proteção
  contra rollback, e separados por conta.
- **Interface fechada.** Escuta só em localhost e na Tailscale, com login, CSRF e CSP estrita. O
  HTML de e-mail é sanitizado e exibido em `iframe sandbox`, com conteúdo remoto bloqueado.
- **LLM sem ferramentas.** A saída é validada por esquema, e um prazo só vale se estiver ancorado
  num trecho literal do e-mail. A nuvem é opt-in por conta, com redação de dados pessoais.

## Verificação contínua

A CI roda `go vet`, testes com `-race`, `govulncheck`, `gosec`, `osv-scanner` e `gitleaks`, mais
fuzzing noturno dos parsers.

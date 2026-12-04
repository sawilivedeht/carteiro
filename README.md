# Carteiro

Seu carteiro pessoal para e-mail. Ele lê todas as suas contas, resume cada mensagem com IA,
separa em pastas, define a prioridade, avisa dos prazos e faz backup semanal cifrado, no disco e
no Google Drive, com os anexos e uma pasta por conta.

Roda como **uma instância independente no aparelho escolhido** — no **notebook Linux** ou num
**celular Android com Termux** (também testado num celular de 32 bits). O alvo atual é o
**notebook**, com tudo local, inclusive o Ollama. Se quiser, você também pode acessar a interface
pelo navegador de outros aparelhos, pela Tailscale.

> **Estado:** MVP completo e testado sem internet. Todos os módulos existem: cofre, contas e
> OAuth, sincronização IMAP, triagem pt-BR, IA, notificações e `.ics`, backup local e no
> Drive, interface web e CLI. O binário `linux/amd64` roda sozinho no notebook (com tudo local
> por padrão: `127.0.0.1:8765`, Ollama em `127.0.0.1:11434`, dados em `~/.local/share/carteiro`),
> e o conjunto também foi testado num celular de 32 bits como referência de hardware fraco.
> Os testes de segurança e vulnerabilidade estão em
> [`docs/seguranca-testes.md`](docs/seguranca-testes.md), com **pendências conhecidas de
> endurecimento do IMAP** listadas lá. Em uso diário num notebook.

## Primeiros passos com contas reais

O passo a passo completo, com Google Drive e Telegram, está em [`docs/tutorial.md`](docs/tutorial.md).
Em resumo:

1. Copie `config.example.toml` para `~/.config/carteiro/config.toml` e rode `carteiro config check`.
   Depois, `carteiro init`: cria a senha mestra e mostra **uma vez** o código de recuperação, a
   identidade de backup e a chave de assinatura. Guarde os três offline.
2. **Gmail pessoal:** ative a verificação em duas etapas, crie uma *senha de app* e rode
   `carteiro account add --provider gmail --address voce@gmail.com`.
3. **Outlook/Hotmail:** registre um app no Entra (cliente público) e rode
   `carteiro auth microsoft --account <id> --client-id <id>`.
4. **Google Drive:** crie um cliente OAuth no modo Personal do Google (sem verificação nem
   vencimento de 7 dias; veja o tutorial) e rode
   `carteiro drive connect --client-id <id>`.
5. **Notificações:** configure `[notify]` (ntfy ou Telegram) no `config.toml`. Os tokens não vão
   no arquivo: aponte o `telegram_token_ref` (ou o `ntfy_token_ref`) para uma referência como
   `notify/telegram` e grave o valor no cofre com `carteiro secret set notify/telegram`.
   Depois teste pela tela de configurações.
6. **IA em nuvem (opcional):** a IA local (Ollama) já vem ligada. Para usar nuvem, preencha
   `[ai.openai]` ou `[ai.anthropic]` com `api_key_ref = "ai/<nome>"`, grave a chave com
   `carteiro secret set ai/<nome>`, ligue `cloud_enabled` e libere cada conta com
   `carteiro account cloud-ai <id> on`.

## O que ele faz

- **Caixa unificada** de várias contas: Gmail, Outlook/Hotmail, Yahoo, iCloud e qualquer IMAP.
- **Resumo com IA** de cada e-mail, em português. Usa o Ollama local por padrão (`gemma4:26b`
  em `http://127.0.0.1:11434`). A IA em nuvem (Claude, ou provedores compatíveis com OpenAI) só
  é usada se você ativar, conta por conta, e os dados pessoais são removidos antes do envio.
- **Pastas automáticas:** trabalho, finanças, compras, pessoal, saúde e governo, viagens,
  segurança, newsletters e outros. Você personaliza e cria regras.
- **Prioridades:** urgente, alta, normal e baixa.
- **Prazos detectados** em português ("vence dia 10", "até sexta", "em 48 horas"). A camada
  determinística roda mesmo sem IA. Linha digitável de boleto, PIX e código de rastreio têm botão
  de copiar.
- **Avisos de prazo** escalonados (7 dias → 3 dias → 1 dia → 3 horas), com resumo diário e
  horário de silêncio. Chegam pelo ntfy, Telegram ou desktop, e um feed `.ics` leva os prazos
  para a agenda do celular.
- **Backup a cada 7 dias**, no disco e no Google Drive (escopo `drive.file`), separado por conta.
  É incremental, cifrado e assinado. A restauração pode gerar uma árvore legível
  `conta/pasta/mês/*.eml` com os `anexos/`.

## Por que assim

O Carteiro roda como **uma instância independente no aparelho escolhido** — no notebook Linux
(alvo atual, com tudo local, inclusive o Ollama) ou num Android com Termux. Um único binário Go
cuida de tudo (sincronização, triagem, IA, backup e avisos) e serve a interface web, acessível no
próprio aparelho ou pelo navegador de outros dispositivos, se você ligar na Tailscale. Um app
nativo não serviria: o Android e o iOS matam processos em segundo plano, e é justamente nesse
segundo plano que ficam o IMAP IDLE, o backup e os avisos.

## Instalação (desenvolvimento)

É preciso Go 1.27 ou mais novo.

```sh
make check                 # testes e builds
bash scripts/build.sh      # gera dist/carteiro-{linux-amd64,linux-arm64,linux-armv7}
```

### Notebook Linux (caminho principal, systemd de usuário)

Os padrões já são locais (`127.0.0.1:8765`, Ollama em `http://127.0.0.1:11434` com `gemma4:26b`,
dados em `~/.local/share/carteiro`). Usando
[`deploy/systemd/carteiro.service`](deploy/systemd/carteiro.service):

```sh
install -Dm755 dist/carteiro-linux-amd64 ~/.local/bin/carteiro
install -Dm644 deploy/systemd/carteiro.service ~/.config/systemd/user/carteiro.service
mkdir -p -m 700 ~/.local/share/carteiro
systemctl --user daemon-reload
systemctl --user enable --now carteiro
```

### Android com Termux (opção, runit)

Se quiser rodar uma instância independente num celular Android com Termux:

1. com o Android NDK, gere também o binário PIE:
   `ANDROID_NDK_HOME=~/Android/Sdk/ndk/<versão> bash scripts/build.sh`;
2. copie `dist/carteiro-android-armv7` para `~/bin/carteiro`;
3. copie `deploy/termux/` para `$PREFIX/var/service/carteiro/`;
4. rode `sv-enable carteiro`.

O binário `android-armv7` roda direto no Termux. O `linux-armv7` estático precisa da variável
que o script de serviço já define.

A configuração é um TOML comentado (`carteiro config example`). Segredos (senhas de app, tokens
OAuth, chaves de API) **nunca** vão no arquivo de configuração; ficam no cofre cifrado.

## Segurança

Veja [`SECURITY.md`](SECURITY.md). Em resumo:

- tudo é cifrado no cliente;
- a interface só escuta em localhost e na Tailscale, com login;
- o HTML dos e-mails é sanitizado e isolado;
- o LLM não tem ferramentas, e a saída dele é validada.

## Contribuir

Veja [`CONTRIBUTING.md`](CONTRIBUTING.md) e [`docs/desenvolvimento.md`](docs/desenvolvimento.md).

## Licença

[GNU AGPL-3.0-or-later](LICENSE). Você pode usar, estudar, modificar e redistribuir. Se oferecer
uma versão modificada como serviço de rede, publique o código dela.

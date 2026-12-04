# Tutorial: do zero ao primeiro teste

Para o notebook Linux. Cada comando do Carteiro abaixo foi ensaiado num diretório temporário em
2026-11-30. O que depende de contas reais (login no Gmail/Outlook/Drive e envio pelo Telegram)
**ainda não foi validado**. Os nomes de menus do Google, da Microsoft e do Telegram mudam com o
tempo.

**Faça nesta ordem, com o daemon parado até a etapa 8.** Depois disso, contas, senhas, tokens e o
Drive mudados pelo terminal valem em até 1 minuto, sem reiniciar. Só uma mudança no `config.toml`
pede reinício.

## Antes de começar

- O Carteiro **só lê** as caixas: não marca como lido, não move e não apaga nada no provedor. As
  pastas e prioridades existem só dentro dele.
- **Não apague e-mails do provedor contando com este backup** enquanto estiver testando. Há uma
  pendência conhecida com servidores IMAP lentos (`docs/seguranca-testes.md`).
- Você vai criar uma **senha mestra**. Ela não tem recuperação por e-mail. Só o código de
  recuperação, mostrado uma única vez, resolve.

## 1. Instalar

Na pasta do repositório:

```sh
bash scripts/build.sh
install -Dm755 dist/carteiro-linux-amd64 ~/.local/bin/carteiro
carteiro version
```

## 2. Configurar

```sh
install -d -m 700 ~/.config/carteiro
carteiro config example > ~/.config/carteiro/config.toml
chmod 600 ~/.config/carteiro/config.toml
```

Edite `~/.config/carteiro/config.toml` e mude só estas linhas:

| Seção | Campo | Valor | Por quê |
| --- | --- | --- | --- |
| `[sync]` | `initial_days` | `3` | teste curto: baixa só os últimos 3 dias primeiro |
| `[ai]` | `timeout` | `"10m"` | a primeira chamada ao `gemma4:26b` passou de 3 min (o modelo carrega) |
| `[backup]` | `drive_enabled` | `true` | liga o destino Google Drive |

As duas linhas do Telegram entram juntas na etapa 5: uma sem a outra, o `config check` recusa.
Deixe `desktop = false` até o Telegram funcionar. O botão de teste diz "enviada" quando **um** dos
canais funciona, então o desktop esconderia uma falha do Telegram.

```sh
carteiro config check
```

Antes do `init`, ele lembra que ainda não há chave de backup: é a próxima etapa que a cria.

## 3. Criar o cofre

```sh
carteiro init
```

Ele pede a senha mestra duas vezes e mostra **uma única vez**:

1. o código de recuperação do cofre;
2. a identidade privada de backup (`AGE-SECRET-KEY-...`);
3. a **chave pública de assinatura** e, logo abaixo, a impressão digital dela (`ed25519:...`). Na
   restauração vale a chave, não a impressão digital.

Guarde os três fora do notebook. Sem o item 2, ninguém abre o backup se o notebook morrer.

## 4. Ligar a IA local

Faça isto **antes** de iniciar o daemon, num terminal separado:

```sh
ollama serve          # deixe aberto; Ctrl+C no fim do teste
ollama list           # noutro terminal: precisa aparecer gemma4:26b (senão: ollama pull gemma4:26b)
```

**Já usa o Ollama em outro projeto?** Não suba um segundo, porque a porta 11434 é uma só: use o
servidor que já existe. Dá para dividir. As chamadas entram em fila e, com o mesmo modelo e o mesmo
`num_ctx` (8192 no Carteiro), o modelo não é recarregado. O custo é espera: uma análise do Carteiro
pode atrasar a chamada do outro em até uns 2 min. Se o Ollama é uma unit de usuário
(`ollama.service`), faça o Carteiro mantê-lo no ar depois da etapa 9:

```sh
mkdir -p ~/.config/systemd/user/carteiro.service.d
printf '[Unit]\nWants=ollama.service\nAfter=ollama.service\n' \
  > ~/.config/systemd/user/carteiro.service.d/ollama.conf
systemctl --user daemon-reload
```

- **Com o Ollama desligado** o Carteiro funciona (pastas, prioridades e prazos por regras), mas a
  análise de cada e-mail desiste depois de 4 a 8 minutos e **não é refeita**.
- **Com ele ligado**, conte uns 2 min por e-mail numa placa de 6 GB.

## 5. Telegram

### Preciso de um bot novo?

Não obrigatoriamente. O Carteiro só **envia** mensagens (`sendMessage`). Ele não lê atualizações,
então pode usar um bot que você já tem sem disputar com o outro programa. Mesmo assim, um bot
dedicado é melhor: se um dia você trocar o token, não quebra o outro projeto.

### Criar o bot

1. No Telegram, abra [@BotFather](https://t.me/BotFather) e envie `/newbot`.
2. Dê um nome (livre) e um usuário (único, terminado em `bot`).
3. Ele responde com o **token** (`123456789:AA...`). Quem tem o token controla o bot.
4. **Abra a conversa com o seu bot e envie `/start`.** O bot não pode começar a conversa.

Já tem o bot e perdeu o token? No BotFather: `/mybots` → o bot → **API Token**. Para invalidar um
token vazado, use a opção de revogar nessa mesma tela, e atualize o token em tudo o que o usa.

### Descobrir o chat_id

O id da conversa privada é o seu id de usuário, o mesmo para qualquer bot. Se outro projeto seu já
tem esse número, use-o. Senão (o token não aparece na tela nem no histórico):

```sh
printf 'Token: '; stty -echo; read -r TOKEN; stty echo; echo
printf 'url = "https://api.telegram.org/bot%s/getUpdates"\n' "$TOKEN" | curl -s -K - \
  | jq -r '.result[].message.chat | select(. != null) | "\(.id)  \(.first_name // .title)"' | sort -u
unset TOKEN
```

Nada apareceu?

- envie `/start` de novo e repita, porque o Telegram guarda as mensagens por até 24 h;
- se o bot usa webhook, o `getUpdates` não funciona;
- se outro programa lê esse bot, ele consome as mensagens antes.

Nos dois últimos casos, crie um bot novo.

Acrescente as duas linhas em `[notify]` e grave o token no cofre:

```toml
telegram_token_ref = "notify/telegram"
telegram_chat_id = "123456789"   # o número que apareceu acima
```

```sh
carteiro config check
carteiro secret set notify/telegram
```

Cole o token **inteiro**, com os números e os dois-pontos do começo. Um token cortado faz o Telegram
responder 404.

O Telegram não é cifrado de ponta a ponta com bots. Mantenha `discreet = true` (padrão): o aviso
sai sem remetente e sem valores.

## 6. Google Drive

Você cria um projeto seu, e só ele acessa o seu Drive. O escopo `drive.file` deixa o Carteiro ver
**apenas o que ele mesmo criou**.

Use o **modo Personal** do Google: só a sua conta pode autorizar, e ele não pede verificação, nem
URLs de site, nem renova a cada 7 dias. Entre no console com a conta Google dona do Drive.

1. Abra `https://console.cloud.google.com/auth/overview/personal`.
2. Em projeto, deixe criar um novo (`personal-mode-app`). Um projeto já configurado como *Externo*
   não pode virar Personal.
3. **Application type: Desktop app**. Não marque a opção de agente de IA. Aceite os termos e clique
   em **Continue**.
4. Na janela *OAuth client created*, clique em **Download JSON**. O segredo só aparece aí.
5. Com esse projeto selecionado no topo, abra
   `https://console.cloud.google.com/apis/library/drive.googleapis.com` e clique em **Enable**.

Sem o modo Personal, o caminho é um app *Externo* com o escopo `drive.file`. Em *Testing* (com você
como usuário de teste) a autorização vence em 7 dias. Para publicar, o Google pede página inicial e
política de privacidade num domínio verificado.

Com o daemon parado:

```sh
J=$(ls -t ~/Downloads/client_secret_*.json | head -1)   # ajuste a pasta, se for outra
jq -r 'keys[0]' "$J"        # tem que mostrar: installed
S="$XDG_RUNTIME_DIR/carteiro-drive"          # fica na RAM, some ao desligar
(umask 077; jq -rj .installed.client_secret "$J" > "$S")
carteiro drive connect --client-id "$(jq -r .installed.client_id "$J")" --client-secret-file "$S"
rm "$S"
```

Abra a URL no navegador **do próprio notebook** e autorize com a **mesma conta** que criou o projeto
(outra conta dá `client_user_mismatch`). O Google documenta o segredo como
opcional para apps de desktop, mas é mais seguro informar. O Carteiro o guarda no cofre para
renovar o acesso. Depois disso, guarde o JSON fora do notebook ou apague-o.

## 7. Contas de e-mail

Repita para cada conta. O comando pede a senha mestra e depois a senha de app.

| Provedor | Onde criar a senha de app | Comando |
| --- | --- | --- |
| Gmail | ative a verificação em duas etapas e abra [apppasswords](https://myaccount.google.com/apppasswords) | `carteiro account add --provider gmail --address voce@gmail.com` |
| Yahoo | [segurança da conta](https://login.yahoo.com/account/security) → *Create app password* | `carteiro account add --provider yahoo --address voce@yahoo.com` |
| iCloud | [account.apple.com](https://account.apple.com) → Login e Segurança → senhas específicas | `carteiro account add --provider icloud --address voce@icloud.com` |
| Outro | painel do provedor | `carteiro account add --provider imap --host imap.exemplo.com --port 993 --address voce@exemplo.com` |

- **Gmail:** a opção não existe em conta de trabalho/escola, com Proteção Avançada ou com 2 etapas
  só por chave de segurança. Trocar a senha do Google **revoga** as senhas de app.
- **iCloud:** trocar a senha da Apple também revoga.
- `--username nome` define a pasta dessa conta no backup (padrão: derivado do endereço).

### Outlook / Hotmail (deixe por último)

Não aceita senha: exige OAuth com um app registrado por você.

1. No Outlook.com: **Configurações → Email → Encaminhamento e IMAP** → ligue *Let devices and apps
   use IMAP* (vem desligado).
2. Em [entra.microsoft.com](https://entra.microsoft.com) → **Entra ID → App registrations → New
   registration**, tipo **contas pessoais**. A Microsoft deixou de aceitar apps novos fora de um
   diretório. Se ela pedir um, é preciso criar um diretório (conta do Azure).
3. **Authentication** → *Allow public client flows*: **Yes**.
4. **API permissions** → Microsoft Graph → *Delegated* → `IMAP.AccessAsUser.All`.
5. Copie o **Application (client) ID** e rode:

```sh
carteiro account add --provider outlook --address voce@hotmail.com   # mostra o id da conta
carteiro auth microsoft --account <id> --client-id <application-id>
```

Ele mostra um endereço e um código: abra, digite e autorize.

Confira tudo com `carteiro account list`. O Gmail, o Yahoo e o iCloud aparecem `active`. O Outlook
fica `reauth_required` até o `auth microsoft`.

## 8. Ligar e testar

Primeiro teste no terminal, para ver o log:

```sh
carteiro serve
```

Noutro terminal rode `carteiro unlock`, ou abra <http://127.0.0.1:8765> e digite a senha mestra.
Depois:

| O quê | Onde | Deu certo quando |
| --- | --- | --- |
| Contas | `/contas` → **Testar / Sincronizar** em cada uma | o estado não vira `auth_failed` e os e-mails aparecem na caixa |
| Resumo da IA | abra um e-mail | o cartão do topo traz o resumo (uns 2 min por e-mail) |
| Telegram | `/configuracoes` → **Enviar notificação de teste** | a mensagem **chega no celular** |
| Prazos | `/prazos` | um e-mail com "vence dia 10/12" vira prazo |
| Backup | `/backups` → **Rodar agora** | linhas `local` e `drive` com `ok`, e a pasta `Carteiro` no Drive |

Os arquivos no Drive são cifrados: abrir pelo navegador não mostra os e-mails.

### Teste de restauração

Backup só vale se restaurar. Salve a identidade da etapa 3 num arquivo 0600 e rode:

```sh
carteiro restore --from drive --account <USUARIO> --to ~/teste-restauracao \
  --identity ~/identidade.txt --readable
```

`<USUARIO>` é a coluna USUARIO do `carteiro account list`. Com `--from local`, acrescente
`--signing-pubkey <chave pública de assinatura>`. Abra os `.eml` e os `anexos/` e confira. Depois
apague o `identidade.txt` e a pasta de teste.

## 9. Deixar rodando

```sh
install -Dm644 deploy/systemd/carteiro.service ~/.config/systemd/user/carteiro.service
systemctl --user daemon-reload
systemctl --user enable --now carteiro
carteiro unlock                              # depois de cada login ou reinício
journalctl --user -u carteiro -f
```

Volte o `initial_days` para 14 (ou mais), reinicie e desbloqueie. O backup roda sozinho a cada 7
dias. Se o notebook estava desligado, roda quando ele voltar e for desbloqueado.

## No dia a dia

```sh
carteiro status                       # daemon, contas, último backup, fila da IA, próximo resumo
carteiro account disable 2            # para de sincronizar a conta 2 (enable volta)
carteiro ai retry                     # reenfileira análises pendentes ou que falharam
```

- **Mudou o `config.toml`:** `carteiro config check`, depois
  `systemctl --user restart carteiro && carteiro unlock`.
- **Conta, senha de app, token ou Drive:** vale em até 1 minuto, sem reiniciar. Também dá para trocar
  a senha de app, ativar e editar a conta na tela `/contas`.
- **Conta parada (`auth_failed`):** o Carteiro avisa uma vez e não insiste, para o provedor não
  bloquear você. Gere outra senha de app e informe em `/contas` → **Trocar senha de app**, ou com
  `carteiro account password <id>`.

## Atualizar o Carteiro

```sh
install -Dm755 dist/carteiro-linux-amd64 ~/.local/bin/carteiro
systemctl --user restart carteiro && carteiro unlock
```

Reinicie antes de usar outros comandos: o daemon novo atualiza o banco ao subir. Com o antigo ainda
no ar, os comandos do terminal recusam rodar e pedem o reinício, para não mudar o banco embaixo dele.

## Senha mestra

```sh
carteiro vault passwd                 # troca a senha (pede a atual)
carteiro vault recover                # esqueci a senha: pede o código de recuperação
```

Os dois funcionam com o daemon ligado. O código de recuperação **não muda** e continua valendo. Sem
a senha e sem o código, o cofre não abre mais: só resta recomeçar e restaurar o backup.

## Perdi o notebook

Para restaurar num computador novo você precisa de:

1. a **identidade de backup** (`AGE-SECRET-KEY-…`) e a **chave pública de assinatura**, mostradas no
   `carteiro init`;
2. o backup: a pasta `local_dir` copiada para outro disco, ou o Google Drive;
3. para o Drive, o **mesmo projeto do Google Cloud** da etapa 6. O acesso `drive.file` só enxerga
   arquivos criados por aquele projeto: com um projeto novo o Drive parece vazio. Guarde o JSON do
   cliente OAuth (ou a conta que dá acesso ao projeto) junto com a identidade.

De uma pasta:

```sh
carteiro restore --from local --dir /media/disco/carteiro-backup --account <USUARIO> \
  --to ~/restaurado --identity ~/identidade.txt --signing-pubkey <CHAVE> --readable
```

Do Drive: `carteiro init`, `drive connect` com o cliente OAuth antigo e o mesmo comando com
`--from drive` no lugar de `--from local --dir …`. A restauração legível grava os `.eml`, os
`anexos/` e um `meta.jsonl` com classificações, resumos, prazos e regras.

## Problemas comuns

| Sintoma | Causa e saída |
| --- | --- |
| Não sei o que está parado | `carteiro status` |
| Conta em `auth_failed` | senha de app errada ou revogada: troque em `/contas` ou com `carteiro account password <id>` |
| Conta em `reauth_required` | refaça o `carteiro auth microsoft` (ou `auth google`) |
| E-mails sem resumo de IA | Ollama desligado (as análises esperam e voltam sozinhas), ou e-mail com mais de `max_age_days` (30). Em um e-mail só: botão **Refazer análise da IA** |
| Telegram: "Não foi possível enviar" | a tela mostra o motivo por canal: 404 = token incompleto; 401 = token revogado; 400 = `chat_id` errado ou faltou `/start` |
| Drive não aparece nos backups | falta `drive_enabled = true` (e reiniciar) ou o `drive connect` |
| `o daemon não está no ar` no `unlock` | suba com `systemctl --user start carteiro` ou `carteiro serve` |
| `outro processo do Carteiro já está servindo` | `sync` e `backup run` pelo terminal exigem o daemon parado; use a web |
| `configuração inválida` ao subir | `carteiro config check` diz a linha; `telegram_token_ref` e `telegram_chat_id` vêm juntos |
| Recomeçar do zero | pare o daemon e **renomeie** `~/.local/share/carteiro` (guarde até ter certeza) |

## Fontes oficiais

- Google: [senhas de app](https://support.google.com/accounts/answer/185833),
  [OAuth para desktop](https://developers.google.com/identity/protocols/oauth2/native-app),
  [validade dos tokens](https://developers.google.com/identity/protocols/oauth2),
  [clientes OAuth](https://support.google.com/cloud/answer/15549257),
  [modo Personal](https://support.google.com/cloud/answer/15544987),
  [status de publicação](https://support.google.com/cloud/answer/15549945) e
  [escopos do Drive](https://developers.google.com/workspace/drive/api/guides/api-specific-auth).
- Microsoft: [registrar app](https://learn.microsoft.com/en-us/entra/identity-platform/quickstart-register-app),
  [IMAP com OAuth](https://learn.microsoft.com/en-us/exchange/client-developer/legacy-protocols/how-to-authenticate-an-imap-pop-smtp-application-by-using-oauth),
  [mudanças no registro de apps](https://learn.microsoft.com/en-us/entra/identity-platform/reference-breaking-changes) e
  [IMAP no Outlook.com](https://support.microsoft.com/en-us/office/pop-imap-and-smtp-settings-for-outlook-com-d088b986-291d-42b8-9564-9c414e2aa040).
- Telegram: [BotFather](https://core.telegram.org/bots/features#botfather) e
  [Bot API](https://core.telegram.org/bots/api).
- [Apple](https://support.apple.com/102654) e [Yahoo](https://help.yahoo.com/kb/SLN15241.html):
  senhas de app.

# Como contribuir

Obrigado pelo interesse! O Carteiro é software livre sob a
[AGPL-3.0-or-later](LICENSE).

## Antes de começar

- Leia [`docs/desenvolvimento.md`](docs/desenvolvimento.md) (convenções, contratos, segurança e testes).
- Para mudanças grandes, abra uma issue antes para combinar a abordagem.
- Para vulnerabilidades, siga o [`SECURITY.md`](SECURITY.md). Não abra issue pública.

## Desenvolvimento

Para validar uma mudança antes de abrir o pull request:

```sh
make check          # gofmt, vet, testes com -race e builds cruzados
scripts/fuzz.sh 60s # fuzzing dos parsers
```

Regras do pull request:

- **Testes rodam sem internet.** Use os servidores falsos do `internal/testkit`.
- **Nada de dado real.** Não inclua e-mails, credenciais ou tokens reais, nem em testes. As
  fixtures usam valores `FAKE-...`.
- **Dependência nova** precisa de justificativa no PR, com a versão fixa.

## Certificado de origem (DCO)

Toda contribuição precisa do `Signed-off-by` do
[Developer Certificate of Origin 1.1](https://developercertificate.org/):

```sh
git commit -s -m "mensagem"
```

Com isso, você declara que tem o direito de enviar o código sob a licença do projeto.

## Hook de privacidade

Quem usa um hook que procura dados pessoais nos commits (e-mails, CPFs, telefones, IPs de rede local) pode
liberar, no arquivo [`.privacidade-permitido`](.privacidade-permitido), um valor de teste que o hook confunde
com dado real, um por linha (`@dominio` libera um domínio inteiro). Use só para o que não é dado de pessoa.

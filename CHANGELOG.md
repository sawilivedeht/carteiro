# Mudanças

## Não lançado

Primeira versão pública em preparação. Destaques da revisão de 2026-12-01:

### Corrigido

- A IA não desiste quando o modelo local está desligado: as análises esperam e voltam sozinhas.
- Prazos falsos: rodapé, horário comercial, recibo, promoção, período de fatura e citação não viram
  mais prazo.
- Avisos: sem reenvio infinito, sem toque antes das 9 h para prazo de dia inteiro, sem perder o
  lembrete quando o prazo muda.
- Backup interrompido volta à fila; destino trocado ou esvaziado é reenviado por inteiro; pasta do
  Drive apagada é recriada.
- Links do e-mail abrem em outra aba; imagens embutidas aparecem.
- Entrar num aparelho não derruba mais os outros; trocar a senha mestra encerra todas as sessões.
- Restauração com metadados adulterados falha (antes, só avisava).
- Comandos do terminal não migram o banco com um daemon antigo no ar: pedem para reiniciá-lo.
- Uma linha errada na config fora de `[data]` não impede `status`, `vault`, `unlock` nem `restore`.

### Novo

- `carteiro status`, `vault passwd`, `vault recover`, `ai retry`, `account enable|disable|cloud-ai`,
  `restore --dir`.
- Contas, senhas, tokens e Drive mudados pelo terminal valem sem reiniciar.
- Refazer a análise da IA, reabrir prazo, marcar como lida na lista, trocar senha de app na tela.
- Metadados do backup assinados, conferidos e restaurados em claro.
- Teste da interface num Chrome de verdade (`go test -tags browser`).
- Rodapé da web com a licença e o link do código-fonte; a release leva `LICENSE` e os avisos de
  terceiros.

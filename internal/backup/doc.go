// Package backup faz o backup cifrado por conta (onda 2, junto com drive).
//
// Formato (§6 do plano), em cada destino:
//
//	Carteiro/
//	  repo.json
//	  <usuario>/objects/<hh>/<hmac>.zst.age
//	  <usuario>/snapshots/<AAAA-MM-DDTHH-MM-SSZ>.json.age
//	  <usuario>/meta/<AAAA-MM-DDTHH-MM-SSZ>.jsonl.zst.age
//
// Garantias e decisões:
//   - Nome do objeto: HMAC-SHA256(secrets.DeriveKey("backup-dedup", conta),
//     sha256 do conteúdo); o arquivo é o próprio blob local (blob.Path), já
//     cifrado na ingestão. Sem deduplicação entre contas.
//   - Manifesto: sequência monotônica (Seq), data (CreatedAt) e entradas (hmac,
//     sha256, tamanho, pasta, uid, message-id, flags, labels, categoria, anexos),
//     assinado com Ed25519 (secrets.SigningKey) e cifrado com age.
//   - Chave que confere a assinatura: o repo.json fica no destino, que o modelo
//     de ameaças trata como hostil, então a chave dele nunca é a fonte da
//     verdade. Com o cofre (Keys) disponível, Verify e Restore usam sempre a
//     chave pública do cofre. Sem cofre (restauração com a identidade offline),
//     a chave vem de Options.SigningPublicKey (ParseSigningPublicKey aceita
//     base64 e hex; `carteiro init` e o setup web mostram a chave e a impressão
//     digital SigningKeyFingerprint para guardar offline com a identidade de
//     backup; `carteiro backup key` permite revê-las depois com o cofre
//     desbloqueado). Sem ela, a restauração falha com ErrSigningKeyRequired,
//     salvo Options.TrustRepoSigningKey, que aceita a chave do repo.json e
//     registra aviso no log. Se o repo.json declarar chave diferente da
//     conhecida, falha com ErrInvalidSignature.
//   - Escolha do snapshot "mais recente": todos os manifestos são abertos e o
//     escolhido é o válido com o maior Seq assinado. O nome do arquivo fica
//     fora da assinatura e não serve para ordenar; um manifesto cujo CreatedAt
//     assinado não corresponda ao nome é rejeitado (ErrInvalidSignature), o
//     que impede promover um snapshot antigo renomeando-o para uma data futura.
//     Verify falha se houver qualquer manifesto rejeitado; Restore ignora os
//     inválidos, registra aviso (e chama Options.OnManifestRejected), informa o
//     snapshot escolhido antes de gravar arquivos (Options.OnSnapshotSelected)
//     e devolve Seq e CreatedAt em RestoreResult.
//   - Anti-rollback e limite TOFU: Verify e Restore recusam Seq menor que o
//     último visto localmente (backup_state.last_seq). Com o cofre disponível
//     (Keys != nil), Restore sem banco local falha fechado para não desligar o
//     anti-rollback. Num aparelho novo, sem cofre e sem banco local, last_seq
//     vale 0 e não há estado externo confiável: se quem controla o destino
//     apagar (ou corromper) todos os snapshots mais novos e deixar só um antigo
//     legitimamente assinado, a restauração devolve esse estado antigo sem
//     conseguir detectar a exclusão. É confiança no primeiro uso (TOFU). Por
//     isso o Seq e a data do snapshot escolhido são mostrados ao usuário antes
//     da gravação (`carteiro restore`, Options.OnSnapshotSelected) para
//     conferência; depois da primeira verificação ou restauração com banco
//     local, last_seq bloqueia rollbacks futuros.
//   - Bomba de descompressão: a descompressão de cada objeto em Verify e
//     Restore é limitada ao tamanho assinado (io.LimitReader(zr, Size+1)) — ou
//     a Options.MaxMessageBytes (padrão 50 MiB, vindo de [sync] max_message_mb)
//     quando Size <= 0 — e falha com ErrCorrupt se o conteúdo passar dele,
//     antes de encher o disco. Manifesto e meta têm teto de 64 MiB
//     (sealManifest recusa gerar manifesto acima do teto; OpenMeta recusa ler
//     meta acima dele).
//   - Concorrência: o Runner tem um lock exclusivo por (destino, conta) que
//     cobre coleta de entradas, cálculo de Seq, envio de objetos, gravação do
//     manifesto, retenção e coleta de órfãos, além de Verify e
//     RestoreWithResult. O Seq e as entradas são lidos sob o lock, então duas
//     Run concorrentes nunca gravam o mesmo Seq nem coletam objetos uma da
//     outra, e Restore não disputa com o GC. Entre processos, `carteiro backup
//     run` recusa executar enquanto o daemon estiver servindo.
//   - Incremental via Target.Has e tabelas backup_runs e backup_objects
//     (PK target + key), migrações 600–699.
//   - Agendamento Every("backup.weekly", 168h) com recuperação do atraso.
//   - Retenção 4 semanais + 3 mensais e coleta de objetos órfãos
//     (mark-and-sweep); qualquer manifesto ilegível ou com nome divergente
//     suspende a coleta.
//   - Verify (sorteia objetos, confere decifra, tamanho, hash e assinatura) e
//     restauração de teste mensal; Restore --readable gera
//     usuario/categoria/AAAA-MM/<data>-<assunto>.eml + anexos/ só dentro da raiz
//     (os.Root, sem seguir symlinks), e usuario/meta.jsonl em claro. Anexo que
//     não se extrai vira aviso: continua dentro do .eml.
//   - meta/<UTC>.jsonl.zst.age: uma linha JSON por registro, com "type" =
//     message, classification, summary, deadline, extract; na primeira conta,
//     também prazos sem conta, rule, account (sem segredos) e setting (lista
//     fixa exportedSettingKeys). MetaSHA256 e MetaSize (do JSONL em claro) são
//     assinados no manifesto; manifestos antigos, sem eles, continuam válidos.
//   - Destino trocado: backup_state.target_id guarda o caminho local ou o ID da
//     pasta raiz no Drive. Se muda, ou se repo.json foi recriado, o registro de
//     objetos daquele destino é zerado e refeito a partir da listagem.
//   - Órfãos: a listagem completa só acontece quando um snapshot foi podado ou a
//     cada 30 dias.
//   - Execução automática pula (destino, conta) com backup ok há menos de 12 h;
//     {"manual": true} no job força.
//   - Destino local (NewLocalTarget, gravação atômica 0600); o do Drive fica
//     no pacote drive.
//   - Fuzzing: FuzzManifest.
package backup

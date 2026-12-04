// Package secrets é o cofre do Carteiro (onda 2, junto com accounts).
//
// Responsabilidade: guardar credenciais (senhas de app, tokens OAuth, chaves
// de API, token do ntfy/Telegram) cifradas no cliente e entregar material
// criptográfico derivado aos outros módulos. Nada aqui vai para logs.
//
// Tarefas pendentes:
//   - Chave mestra (MK) aleatória de 32 bytes, envelopada por Argon2id(senha)
//     (m=64 MiB, t=2, p=1, ~2,1 s num celular de 32 bits) e por uma chave de recuperação
//     mostrada uma única vez em Init; cifra XChaCha20-Poly1305
//     (golang.org/x/crypto), com AAD ligando cada envelope ao propósito.
//   - Unlock/UnlockRecovery/Lock/Locked/ChangePassphrase (troca só reenvelopa
//     a MK) e OnUnlock (callbacks disparados após o desbloqueio).
//   - PutSecret/GetSecret/DeleteSecret por referência ("acct/<usuario>",
//     "ai/openai", "notify/ntfy"...), tabela secrets (migrações 100–199),
//     cada valor cifrado com chave derivada e AAD = ref.
//   - LocalIdentity: identidade age X25519 local (guardada cifrada);
//     SigningKey: Ed25519 para os manifestos de backup.
//   - DeriveKey(purpose, conta) via HKDF-SHA256 (ex.: "backup-dedup").
//   - ServeUnlockSocket / UnlockViaSocket: socket Unix 0600 para
//     `ssh <celular> carteiro unlock` (senha pelo TTY, nunca por argumento).
//   - Zerar segredos da memória no Lock; limite de tentativas de desbloqueio.
//   - Testes: senha errada, recuperação, troca de senha, adulteração (1 bit,
//     AAD trocado), referência inexistente, cofre bloqueado.
package secrets

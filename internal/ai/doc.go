// Package ai refina a triagem de e-mails com LLM (onda 3).
//
// O modelo não tem ferramentas, rede nem poder de ação: recebe o e-mail limpo
// delimitado por um nonce aleatório por chamada e devolve JSON validado contra
// um esquema estrito gerado a partir da taxonomia ativa.
//
// # Provedores
//
//   - Ollama (local, Local()=true): padrão na rede Tailscale (ex.: gemma4:26b
//     no notebook), via POST /api/chat com structured output e GET /api/tags
//     para verificação de saúde.
//   - Compatível com OpenAI (nuvem, Local()=false): POST /chat/completions com
//     response_format json_schema estrito e chave obtida do cofre por referência.
//   - Anthropic (nuvem, Local()=false): usa o SDK oficial
//     github.com/anthropics/anthropic-sdk-go/v2 com modelo padrão
//     "claude-opus-5-5" (configurável; o usuário pode escolher "claude-haiku-5-5"
//     para menor custo), OutputConfig (Effort configurável, padrão "medium", e
//     Format JSON Schema), MaxTokens 16000 e fallback de recusa no servidor
//     ligado por padrão (beta server-side-fallback-2026-07-01, desligável via
//     AnthropicConfig.DisableFallback). Não envia temperature, top_p, thinking,
//     prefill nem tool_choice forçado.
//
// # Privacidade e defesas
//
//   - Provedores em nuvem só são usados quando Router.CloudEnabled &&
//     Account.AllowCloudAI são verdadeiros. Antes do envio a provedores não
//     locais, Redact mascara CPF, CNPJ, cartões (Luhn), códigos OTP, linhas
//     digitáveis de boleto, query strings de URLs, e-mails ([e-mail]) e
//     telefones. Anexos nunca são enviados.
//   - Pós-processamento remove URLs do resumo que não aparecem no e-mail,
//     ancora cada prazo por triage.AnchorDeadline e aplica a precedência
//     usuário > regras > LLM > heurística, mantendo os guardrails (bulk tem
//     teto normal; segurança e VIP têm piso alta).
//   - Cache em SQLite (tabela ai_cache, migração 400) e idempotência por
//     (message_id, prompt_version) evitam chamadas repetidas e preservam
//     edições do usuário e o status dos prazos.
package ai

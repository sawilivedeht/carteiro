package triage

import (
	"strings"
)

// categorySpec define os sinais determinísticos de uma pasta padrão.
// Fácil de estender: basta incluir domínios ou palavras-chave aqui.
type categorySpec struct {
	Slug         string
	Domains      []string // domínio exato ou rótulo contido no domínio do remetente
	Keywords     []string // palavras-chave em minúsculas (com e sem acento quando útil)
	DomainWeight float64
	KeyWeight    float64
}

// defaultCategorySpecs reúne os dicionários de domínio e palavras-chave das
// pastas padrão (§8 do plano). A ordem só desempata pontuações iguais.
var defaultCategorySpecs = []categorySpec{
	{
		Slug: "seguranca",
		Domains: []string{
			"accounts.google.com",
			"accountprotection.microsoft.com",
			"security.facebookmail.com",
			"auth0.com",
			"okta.com",
		},
		Keywords: []string{
			"código de verificação", "codigo de verificacao",
			"código de acesso", "codigo de acesso",
			"código de segurança", "codigo de seguranca",
			"código de confirmação", "codigo de confirmacao",
			"token de acesso", "token de segurança", "token de seguranca",
			"verificação em duas etapas", "verificacao em duas etapas",
			"autenticação em dois fatores", "autenticacao em dois fatores",
			"2fa", "otp", "one-time password", "one-time code",
			"verification code", "security code", "login code", "sign-in code",
			"acesso suspeito", "atividade suspeita",
			"novo login", "novo acesso", "novo dispositivo", "dispositivo desconhecido",
			"tentativa de login", "tentativa de acesso",
			"suspicious login", "suspicious activity", "new sign-in", "new device",
			"unrecognized device", "unauthorized access",
			"redefinir senha", "redefinição de senha", "redefinicao de senha",
			"alteração de senha", "alteracao de senha", "troca de senha",
			"reset your password", "password reset", "password changed",
			"alerta de segurança", "alerta de seguranca", "security alert",
			"conta bloqueada", "suspeita de fraude", "alerta de fraude",
		},
		DomainWeight: 4.0,
		KeyWeight:    4.5,
	},
	{
		Slug: "financas",
		Domains: []string{
			"nubank", "nu.com.br",
			"itau", "itau-unibanco",
			"bradesco",
			"santander",
			"caixa.gov.br", "caixa.com.br",
			"bb.com.br", "bancodobrasil",
			"bancointer", "inter.co",
			"c6bank",
			"picpay",
			"mercadopago",
			"btgpactual", "xp.com.br", "xpi.com.br",
			"sicredi", "sicoob", "banrisul",
			"neon.com.br", "pagbank", "pagseguro",
			"stone.com.br", "asaas", "serasa",
			"bancopan", "next.me", "willbank",
			"b3.com.br", "clear.com.br", "rico.com.vc",
			"enel", "sabesp", "cemig", "copel", "light.com.br", "comgas",
		},
		Keywords: []string{
			"fatura", "boleto", "linha digitável", "linha digitavel",
			"vencimento", "chave pix", "copia e cola", "pagamento via pix",
			"extrato", "cobrança", "cobranca", "pagamento", "parcela",
			"cartão de crédito", "cartao de credito", "anuidade",
			"nota fiscal", "nf-e", "nfe", "darf", "iptu", "ipva",
			"imposto de renda", "aluguel", "condomínio", "condominio",
			"mensalidade", "conta de luz", "conta de água", "conta de agua",
			"energia elétrica", "energia eletrica",
			"invoice", "billing", "payment due", "bank statement",
		},
		DomainWeight: 3.5,
		KeyWeight:    2.0,
	},
	{
		Slug: "compras",
		Domains: []string{
			"amazon",
			"mercadolivre", "mercadolibre",
			"shopee",
			"magalu", "magazineluiza",
			"aliexpress",
			"americanas", "submarino", "shoptime",
			"casasbahia", "pontofrio", "extra.com.br",
			"kabum", "pichau", "terabyteshop",
			"shein", "netshoes", "dafiti", "centauro",
			"renner", "riachuelo", "fastshop", "kalunga",
			"ifood", "rappi",
			"correios", "jadlog", "loggi", "totalexpress",
			"fedex", "dhl", "ups.com",
		},
		Keywords: []string{
			"seu pedido", "pedido confirmado", "compra confirmada",
			"rastreio", "rastreamento", "código de rastreio", "codigo de rastreio",
			"saiu para entrega", "objeto postado", "entrega prevista",
			"seu pacote", "encomenda", "transportadora",
			"devolução", "devolucao", "reembolso", "garantia",
			"order confirmed", "has shipped", "out for delivery",
			"tracking number", "your order", "shipment",
		},
		DomainWeight: 3.5,
		KeyWeight:    2.0,
	},
	{
		Slug: "viagens",
		Domains: []string{
			"latam",
			"voegol", "gol.com.br",
			"voeazul", "azul.com.br",
			"booking.com",
			"airbnb",
			"decolar",
			"123milhas", "maxmilhas",
			"smiles", "tudoazul",
			"hoteis.com", "hotels.com", "expedia", "trivago", "tripadvisor",
			"clickbus", "buser", "localiza", "movida", "unidas",
			"skyscanner", "kayak", "copaair", "flytap",
			"aa.com", "united.com", "delta.com", "lufthansa", "airfrance",
		},
		Keywords: []string{
			"passagem aérea", "passagem aerea", "passagens",
			"embarque", "check-in", "checkin",
			"cartão de embarque", "cartao de embarque",
			"reserva de hotel", "hospedagem", "itinerário", "itinerario",
			"localizador", "bilhete aéreo", "bilhete aereo",
			"aeroporto", "voo confirmado", "aluguel de carro",
			"boarding pass", "flight", "hotel reservation", "itinerary",
		},
		DomainWeight: 3.5,
		KeyWeight:    2.0,
	},
	{
		Slug: "saude_governo",
		Domains: []string{
			"gov.br",
			"receita.fazenda.gov.br",
			"detran",
			"inss",
			"sus",
			"unimed",
			"hapvida",
			"ecac", "e-cac",
			"amil", "sulamerica", "bradescosaude", "gndi", "notredame",
			"fleury", "dasa", "delboni", "lavoisier", "sabin",
			"einstein.br", "doctoralia",
			"jus.br", "poupatempo",
		},
		Keywords: []string{
			"gov.br", "receita federal", "detran", "inss", "e-cac", "ecac",
			"unimed", "hapvida", "plano de saúde", "plano de saude",
			"consulta médica", "consulta medica", "resultado de exame",
			"exame laboratorial", "laudo", "receita médica", "receita medica",
			"vacina", "carteirinha", "cnh", "crlv", "licenciamento",
			"multa de trânsito", "multa de transito",
			"título de eleitor", "titulo de eleitor",
			"certidão", "certidao", "passaporte", "polícia federal", "policia federal",
			"processo judicial", "intimação", "intimacao",
		},
		DomainWeight: 3.5,
		KeyWeight:    2.2,
	},
	{
		Slug: "trabalho",
		Domains: []string{
			"github.com", "gitlab.com", "bitbucket.org",
			"atlassian.net", "linear.app", "slack.com",
			"notion.so", "figma.com", "asana.com", "trello.com",
			"zoom.us", "calendly.com", "docusign.com", "docusign.net", "clicksign.com",
		},
		Keywords: []string{
			"reunião", "reuniao", "alinhamento", "sprint", "deploy",
			"pull request", "merge request", "code review",
			"proposta comercial", "contrato", "orçamento", "orcamento",
			"folha de pagamento", "holerite", "férias", "ferias",
			"recursos humanos", "entrevista", "pauta",
			"meeting", "standup", "action items", "calendar invite",
		},
		DomainWeight: 2.5,
		KeyWeight:    1.6,
	},
	{
		Slug: "pessoal",
		Keywords: []string{
			"aniversário", "aniversario", "churrasco", "casamento",
			"família", "familia", "convite", "festa",
			"jantar", "almoço", "almoco", "abraço", "abraco", "saudades",
		},
		KeyWeight: 1.5,
	},
	{
		Slug: "newsletters",
		Keywords: []string{
			"newsletter", "boletim semanal", "boletim diário", "boletim diario",
			"digest", "promoção", "promocao", "cupom de desconto",
			"oferta imperdível", "oferta imperdivel", "black friday",
			"descadastrar", "cancelar inscrição", "cancelar inscricao",
			"unsubscribe",
		},
		KeyWeight: 1.4,
	},
}

// domainMatches verifica se domain (já em minúsculas) casa com pattern.
// Padrões com ponto exigem domínio exato ou subdomínio (ex.: "gov.br" casa
// "receita.fazenda.gov.br"). Padrões sem ponto casam qualquer rótulo do domínio
// (ex.: "nubank" casa "nubank.com.br" e "mail.nubank.com", sem casar "xnu").
func domainMatches(domain, pattern string) bool {
	if domain == "" || pattern == "" {
		return false
	}
	if strings.Contains(pattern, ".") {
		return domain == pattern || strings.HasSuffix(domain, "."+pattern)
	}
	// Divide por '.' e verifica igualdade de rótulo (ou prefixo seguido de hífen).
	for len(domain) > 0 {
		label := domain
		if i := strings.IndexByte(domain, '.'); i >= 0 {
			label = domain[:i]
			domain = domain[i+1:]
		} else {
			domain = ""
		}
		if label == pattern || strings.HasPrefix(label, pattern+"-") {
			return true
		}
	}
	return false
}

// emailDomain devolve o domínio em minúsculas de um endereço de e-mail.
func emailDomain(addr string) string {
	addr = strings.TrimSpace(strings.ToLower(addr))
	at := strings.LastIndexByte(addr, '@')
	if at < 0 || at == len(addr)-1 {
		return ""
	}
	dom := strings.Trim(addr[at+1:], "> ")
	return dom
}

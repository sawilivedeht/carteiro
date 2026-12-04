// Roteiro da interface num Chrome real (headless, perfil temporário), sem
// dependências: fala o protocolo DevTools pelo WebSocket do próprio Node.
// Chamado por internal/app/browser_test.go (go test -tags browser).
//   CARTEIRO_SENHA=... node roteiro.mjs <url-base> <chrome> <dir-temporário>
import { spawn } from "node:child_process";
import http from "node:http";
import fs from "node:fs";
import path from "node:path";

const [base, chrome, tmp] = process.argv.slice(2);
const senha = process.env.CARTEIRO_SENHA;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let falhas = 0;
const confere = (ok, nome, detalhe = "") => {
  console.log(`${ok ? "ok   " : "FALHA"} ${nome}${ok || !detalhe ? "" : " -> " + detalhe}`);
  if (!ok) falhas++;
};

const perfil = path.join(tmp, "perfil");
const proc = spawn(chrome, ["--headless=new", "--no-first-run", "--disable-gpu", "--disable-dev-shm-usage", "--no-sandbox",
  "--disable-extensions", `--user-data-dir=${perfil}`, "--remote-debugging-port=0", "about:blank"], { stdio: "ignore" });
const fim = (codigo) => { proc.kill("SIGKILL"); process.exit(codigo); };
setTimeout(() => { console.log("FALHA tempo esgotado"); fim(1); }, 150000).unref();

let porta;
for (let i = 0; i < 150 && !porta; i++) {
  try { porta = fs.readFileSync(path.join(perfil, "DevToolsActivePort"), "utf8").split("\n")[0]; } catch { await sleep(100); }
}
const listar = async () => (await fetch(`http://127.0.0.1:${porta}/json/list`)).json();
const alvo = (await listar()).find((t) => t.type === "page");
const ws = new WebSocket(alvo.webSocketDebuggerUrl);
await new Promise((r) => (ws.onopen = r));
let id = 0;
const pend = new Map();
let dialogos = [], externos = [];
const cmd = (method, params = {}) => new Promise((r) => { const i = ++id; pend.set(i, r); ws.send(JSON.stringify({ id: i, method, params })); });
ws.onmessage = (m) => {
  const d = JSON.parse(m.data);
  if (d.id && pend.has(d.id)) { pend.get(d.id)(d.result ?? d); pend.delete(d.id); return; }
  if (d.method === "Page.javascriptDialogOpening") { dialogos.push(d.params.message); cmd("Page.handleJavaScriptDialog", { accept: true }); }
  if (d.method === "Network.requestWillBeSent") {
    const u = d.params.request.url;
    if (!u.startsWith(base) && /^https?:/.test(u)) externos.push(u);
  }
};
for (const d of ["Page", "Network", "Runtime"]) await cmd(d + ".enable");
const js = async (e) => (await cmd("Runtime.evaluate", { expression: e, returnByValue: true, awaitPromise: true })).result?.value;
const status = () => js("performance.getEntriesByType('navigation')[0].responseStatus");
const url = () => js("decodeURIComponent(location.pathname + location.search)");
const ir = async (p) => { await cmd("Page.navigate", { url: p.startsWith("http") ? p : base + p }); await sleep(900); };
const tela = (w, h, mobile) => cmd("Emulation.setDeviceMetricsOverride", { width: w, height: h, deviceScaleFactor: 1, mobile });
const clica = async (expr) => { const achou = await js(`(()=>{const e=${expr}; if(!e) return false; e.click(); return true;})()`); await sleep(1500); return achou; };
const botao = (t) => `[...document.querySelectorAll('button')].find(b=>b.innerText.trim()===${JSON.stringify(t)} && b.offsetParent)`;
const link = (t) => `[...document.querySelectorAll('a')].find(b=>b.innerText.includes(${JSON.stringify(t)}))`;
const enviar = async (sel, campos = {}) => {
  await js(`(()=>{const f=document.querySelector(${JSON.stringify(sel)}); for (const [k,v] of Object.entries(${JSON.stringify(campos)})) f.elements[k].value=v; f.requestSubmit();})()`);
  await sleep(1800);
};

await tela(1200, 1400, false);

// --- entrar
await ir("/prazos?tipo=pagamento");
confere((await url()).startsWith("/entrar"), "sem sessão, pede para entrar", await url());
await enviar('form[action^="/entrar"]', { passphrase: "senha errada" });
confere((await status()) === 401, "senha errada é recusada", String(await status()));
await ir("/entrar");
await enviar('form[action^="/entrar"]', { passphrase: senha });
confere((await status()) === 200 && !(await url()).startsWith("/entrar"), "formulário de login funciona num navegador", `${await status()} ${await url()}`);

// --- caixa e filtros
await ir("/");
confere((await js("document.querySelectorAll('.msg-item').length")) === 3, "a caixa mostra os 3 e-mails");
await js("document.querySelector('[name=nao_lidos]').checked = true");
await clica(botao("Filtrar"));
await clica("[...document.querySelectorAll('.msg-subject')].find(a=>a.innerText.includes('Boleto'))");
confere((await js("document.querySelector('h1').innerText")).includes("Boleto"), "abre o e-mail");
await clica(botao("Marcar como lida"));
await clica(link("← Caixa"));
confere((await url()).includes("nao_lidos=1") && (await js("document.querySelector('[name=nao_lidos]').checked")), "o filtro sobrevive a marcar como lida", await url());
confere((await js("document.querySelectorAll('.msg-item').length")) === 2, "o e-mail lido sai da lista de não lidos");

// --- e-mail hostil, links e anexo
await ir("/");
dialogos = []; externos = [];
await clica("[...document.querySelectorAll('.msg-subject')].find(a=>a.innerText.includes('Resumo semanal'))");
await sleep(800);
confere(dialogos.length === 0, "script do e-mail não roda", dialogos.join());
confere(externos.length === 0, "imagem e estilo remotos não são buscados", externos.join());
const caixa = JSON.parse(await js("JSON.stringify((()=>{const f=document.querySelector('iframe'); f.scrollIntoView({block:'start'}); const r=f.getBoundingClientRect(); return [r.x,r.y,r.height]})())"));
confere(caixa[2] > 250, "o corpo do e-mail tem altura útil", String(caixa[2]));
const abertas = async () => (await listar()).filter((t) => t.url.includes("exemplo.invalid")).length;
for (let y = 20; y < Math.min(caixa[2], 260) && !(await abertas()); y += 12) {
  for (const type of ["mousePressed", "mouseReleased"]) await cmd("Input.dispatchMouseEvent", { type, x: caixa[0] + 30, y: caixa[1] + y, button: "left", clickCount: 1 });
  await sleep(120);
}
await sleep(600);
confere((await abertas()) === 1, "clicar num link do e-mail abre outra aba");
confere((await url()).startsWith("/mensagem/"), "o link não tira o dono da página", await url());
await ir("/");
await clica("[...document.querySelectorAll('.msg-subject')].find(a=>a.innerText.includes('Boleto'))");
const anexo = await js(`fetch(document.querySelector('a[href^="/anexo/"]').href).then(r => r.status + ' ' + r.headers.get('content-disposition'))`);
confere(/^200 attachment/.test(anexo), "o anexo baixa como arquivo", anexo);

// --- prazos
await ir("/prazos?tipo=pagamento");
confere(await clica(botao("Concluir")), "há um prazo de pagamento para concluir");
confere((await url()).includes("tipo=pagamento"), "concluir mantém o tipo filtrado", await url());

// --- outras telas, formulários e largura
for (const [nome, sel, rota] of [["rodar backup", 'form[action="/backups/executar"]', "/backups"], ["testar notificação", 'form[action="/configuracoes/notificacao-teste"]', "/configuracoes"]]) {
  await ir(rota);
  await enviar(sel);
  confere((await status()) < 400, `formulário: ${nome}`, String(await status()));
}
for (const [nome, w, h, mob] of [["celular", 390, 844, true], ["notebook", 1366, 768, false]]) {
  await tela(w, h, mob);
  for (const r of ["/", "/mensagem/1", "/mensagem/2", "/prazos", "/pastas", "/backups", "/contas", "/configuracoes"]) {
    await ir(r);
    const o = JSON.parse(await js("JSON.stringify({s: performance.getEntriesByType('navigation')[0].responseStatus, sw: document.documentElement.scrollWidth, iw: innerWidth, rot: [...document.querySelectorAll('input:not([type=hidden]),select,textarea')].filter(e=>!e.labels?.length && !e.getAttribute('aria-label')).length})"));
    confere(o.s === 200 && o.sw <= o.iw && o.rot === 0, `${nome} ${r}`, JSON.stringify(o));
  }
}

// --- ataques de outra origem, com a sessão aberta
await tela(1200, 900, false);
const srv = http.createServer((q, s) => {
  s.setHeader("content-type", "text/html");
  s.end(`<form method="post" action="${base}${q.url}"><input name="csrf_token" value="x"><input name="passphrase" value="x"></form>`);
}).listen(0, "127.0.0.1");
await sleep(200);
for (const r of ["/backups/executar", "/entrar", "/mensagem/1/lido"]) {
  await ir(`http://127.0.0.1:${srv.address().port}${r}`);
  await enviar("form");
  confere((await status()) === 403, `outra origem não envia ${r}`, String(await status()));
}
srv.close();

// --- sair
await ir("/");
await enviar('form[action="/sair"]');
await ir("/");
confere((await url()).startsWith("/entrar"), "sair encerra a sessão", await url());

console.log(falhas ? `${falhas} falha(s)` : "tudo certo");
fim(falhas ? 1 : 0);

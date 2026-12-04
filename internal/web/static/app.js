(function () {
	"use strict";

	// Botões de copiar texto (boleto, PIX, rastreio, link .ics, chaves).
	document.addEventListener("click", function (ev) {
		var btn = ev.target.closest("[data-copy]");
		if (!btn) {
			return;
		}
		var text = btn.getAttribute("data-copy") || "";
		if (!text) {
			return;
		}
		var orig = btn.textContent;
		function markCopied() {
			btn.textContent = "Copiado";
			setTimeout(function () {
				btn.textContent = orig;
			}, 1500);
		}
		if (navigator.clipboard && navigator.clipboard.writeText) {
			navigator.clipboard.writeText(text).then(markCopied, function () {
				fallbackCopy(text, markCopied);
			});
		} else {
			fallbackCopy(text, markCopied);
		}
	});

	function fallbackCopy(text, done) {
		var ta = document.createElement("textarea");
		ta.value = text;
		ta.setAttribute("readonly", "");
		ta.style.position = "fixed";
		ta.style.opacity = "0";
		document.body.appendChild(ta);
		ta.select();
		try {
			document.execCommand("copy");
			done();
		} catch (e) {
			// Sem ação; o usuário pode selecionar manualmente.
		}
		document.body.removeChild(ta);
	}

	// Preenche host/porta IMAP ao trocar o provedor na tela de contas.
	var providerSel = document.getElementById("account-provider");
	if (providerSel) {
		var hostInput = document.getElementById("account-imap-host");
		var portInput = document.getElementById("account-imap-port");
		providerSel.addEventListener("change", function () {
			var opt = providerSel.options[providerSel.selectedIndex];
			if (!opt) {
				return;
			}
			var host = opt.getAttribute("data-host") || "";
			var port = opt.getAttribute("data-port") || "";
			if (hostInput) {
				hostInput.value = host;
			}
			if (portInput) {
				portInput.value = port !== "0" ? port : "";
			}
		});
	}

	// Evita envio duplicado de formulários e reabilita os botões ao voltar (bfcache).
	function resetSubmittingForms() {
		var forms = document.querySelectorAll("form[data-submitting]");
		for (var i = 0; i < forms.length; i++) {
			forms[i].removeAttribute("data-submitting");
		}
		var btns = document.querySelectorAll("[data-disabled-on-submit]");
		for (var j = 0; j < btns.length; j++) {
			btns[j].disabled = false;
			btns[j].removeAttribute("data-disabled-on-submit");
		}
	}

	document.addEventListener("submit", function (ev) {
		var form = ev.target;
		if (!form || form.tagName !== "FORM") {
			return;
		}
		if (form.getAttribute("data-submitting") === "1") {
			ev.preventDefault();
			return;
		}
		form.setAttribute("data-submitting", "1");
		// Desabilita após o navegador montar o payload (preserva name/value do botão clicado).
		setTimeout(function () {
			var buttons = form.querySelectorAll('button[type="submit"], button:not([type]), input[type="submit"]');
			for (var i = 0; i < buttons.length; i++) {
				if (!buttons[i].disabled) {
					buttons[i].disabled = true;
					buttons[i].setAttribute("data-disabled-on-submit", "1");
				}
			}
		}, 0);
	});

	window.addEventListener("pageshow", resetSubmittingForms);

	// Limpa parâmetros transitórios aviso/erro da URL sem recarregar a página.
	if (window.history && typeof window.history.replaceState === "function" && window.location.search) {
		try {
			var currentURL = new URL(window.location.href);
			if (currentURL.searchParams.has("aviso") || currentURL.searchParams.has("erro")) {
				currentURL.searchParams.delete("aviso");
				currentURL.searchParams.delete("erro");
				var qs = currentURL.searchParams.toString();
				var cleanURL = currentURL.pathname + (qs ? "?" + qs : "") + currentURL.hash;
				window.history.replaceState(window.history.state, "", cleanURL);
			}
		} catch (e) {
			// Ignora se URL/history não estiver disponível.
		}
	}

	// Registra Service Worker quando o navegador estiver em contexto seguro.
	if ("serviceWorker" in navigator && window.isSecureContext) {
		window.addEventListener("load", function () {
			navigator.serviceWorker.register("/sw.js").catch(function () {});
		});
	}
})();

/* Preço Fácil no site — Bonito Fertilizantes.
 *
 * O catálogo chega cifrado (AES-256-GCM). A senha de cada usuário gera, com
 * PBKDF2-SHA256, a chave que abre a chave do catálogo. Tudo acontece neste
 * navegador: a senha não é enviada a lugar nenhum.
 *
 * Edição: quando ativada, o catálogo cifrado também guarda uma chave de
 * acesso do GitHub (só para o repositório do site). Ao salvar, o site lê a
 * versão mais recente direto do GitHub, aplica a alteração, cifra de novo com
 * a mesma chave do catálogo e grava. O programa da loja traz essas alterações
 * para o computador na próxima sincronização.
 */
"use strict";

const SITE = { repo: "zTThaM/bonito-precos", branch: "main", file: "data/catalogo.json" };
const CATALOG_URL = "data/catalogo.json";
const SESSION_KEY = "precofacil.session";
const AAD_USER = "precofacil-site-v1:user:";
const AAD_DATA = "precofacil-site-v1:catalog";
const REFRESH_MS = 5 * 60 * 1000;
const MAX_PRICE_CENTS = 99999999;
const MAX_QUANTITY = 1000000;

const $ = (id) => document.getElementById(id);
const enc = new TextEncoder();
const dec = new TextDecoder();
let products = [];
let session = null;      // { uid, kek }
let editor = null;       // { token, repo, branch, file } quando a edição está ativada
let refreshTimer = null;
let editing = null;      // produto aberto no formulário (null = novo)
let busy = false;

function b64(text) {
  const bin = atob(text.replace(/\s+/g, ""));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
function toB64(bytes) {
  let s = "";
  bytes.forEach((b) => { s += String.fromCharCode(b); });
  return btoa(s);
}
function normalize(text) {
  return (text || "").normalize("NFD").replace(/[̀-ͯ]/g, "").toLowerCase().replace(/\s+/g, " ").trim();
}
function clean(text) {
  return (text || "").replace(/\s+/g, " ").trim();
}
async function userId(username) {
  const digest = await crypto.subtle.digest("SHA-256", enc.encode("precofacil-site:" + normalize(username)));
  return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, "0")).join("").slice(0, 24);
}
function localStamp() {
  const d = new Date();
  const p = (n, w = 2) => String(n).padStart(w, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}:` +
    `${p(d.getSeconds())}.${p(d.getMilliseconds(), 3)}`;
}

/* ------------------------------------------------------------ leitura */
/* Versão mais nova do catálogo: direto do GitHub (o repositório é público e o
   arquivo é cifrado); se a API não responder, usa a cópia publicada do site,
   que pode levar alguns minutos para se atualizar. */
async function fetchEnvelope() {
  try {
    return (await fetchFresh(editor || {})).env;
  } catch (e) {
    if (e.message === "format") throw e;
    return fetchPublished();
  }
}

async function fetchPublished() {
  const resp = await fetch(CATALOG_URL + "?t=" + Date.now(), { cache: "no-store", credentials: "omit" });
  if (resp.status === 404) throw new Error("not-published");
  if (!resp.ok) throw new Error("network");
  const env = await resp.json();
  if (env.format !== "precofacil-site" || env.v !== 1) throw new Error("format");
  return env;
}

function ghTarget(w) {
  return { repo: w.repo || SITE.repo, branch: w.branch || SITE.branch, file: w.file || SITE.file };
}
async function gh(w, method, body) {
  const t = ghTarget(w);
  const url = `https://api.github.com/repos/${t.repo}/contents/${t.file.split("/").map(encodeURIComponent).join("/")}` +
    (method === "GET" ? `?ref=${encodeURIComponent(t.branch)}&t=${Date.now()}` : "");
  let resp;
  try {
    resp = await fetch(url, {
      method, cache: "no-store", credentials: "omit",
      headers: {
        ...(w.token ? { Authorization: "Bearer " + w.token } : {}),
        Accept: "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        ...(body ? { "Content-Type": "application/json" } : {}),
      },
      body: body ? JSON.stringify({ ...body, branch: t.branch }) : undefined,
    });
  } catch (e) {
    throw new Error("network");
  }
  let data = {};
  try { data = await resp.json(); } catch (e) { /* sem corpo */ }
  if (resp.ok) return data;
  if (resp.status === 409 || (resp.status === 422 && /sha/i.test(data.message || ""))) throw new Error("conflict");
  if (resp.status === 401) throw new Error("gh-401");
  if (resp.status === 403) throw new Error("gh-403");
  if (resp.status === 404) throw new Error("gh-404");
  throw new Error("gh-other");
}
async function fetchFresh(w) {
  const data = await gh(w, "GET");
  const env = JSON.parse(dec.decode(b64(data.content || "")));
  if (env.format !== "precofacil-site" || env.v !== 1) throw new Error("format");
  return { env, sha: data.sha };
}

async function deriveKek(password, entry) {
  const base = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: b64(entry.salt), iterations: entry.iterations }, base, 256);
  return new Uint8Array(bits);
}

async function openCatalog(env, uid, kekBytes) {
  const entry = env.users.find((u) => u.id === uid);
  if (!entry) throw new Error("denied");
  const kek = await crypto.subtle.importKey("raw", kekBytes, "AES-GCM", false, ["decrypt"]);
  let dekBytes;
  try {
    dekBytes = new Uint8Array(await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: b64(entry.iv), additionalData: enc.encode(AAD_USER + uid) }, kek, b64(entry.key)));
  } catch (e) {
    throw new Error("denied");
  }
  const dek = await crypto.subtle.importKey("raw", dekBytes, "AES-GCM", false, ["decrypt", "encrypt"]);
  const plain = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: b64(env.iv), additionalData: enc.encode(AAD_DATA) }, dek, b64(env.data));
  return { catalog: JSON.parse(dec.decode(plain)), dek };
}

async function sealCatalog(env, dek, catalog) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: enc.encode(AAD_DATA) }, dek, enc.encode(JSON.stringify(catalog))));
  return { ...env, iv: toB64(iv), data: toB64(ct) };
}


/* ------------------------------------------------------------- telas */
let filter = "all";      // all | baixo | esgotado (como os indicadores do programa)
let selected = null;     // código do produto selecionado
let found = [];

function show(section) {
  for (const id of ["login", "catalog", "status"]) $(id).hidden = id !== section;
  $("head-actions").hidden = section !== "catalog";
  $("enable-bar").hidden = section !== "catalog" || !!editor;
}
function showStatus(text) {
  $("status-text").textContent = text;
  show("status");
}
function loginError(text) {
  $("login-error").textContent = text;
  $("login-error").hidden = !text;
}
let toastTimer = null;
function toast(text, bad) {
  const t = $("toast");
  t.textContent = text;
  t.classList.toggle("bad", !!bad);
  t.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { t.hidden = true; }, bad ? 6000 : 4000);
}

function formatPrice(cents) {
  return "R$ " + (cents / 100).toLocaleString("pt-BR", { minimumFractionDigits: 2, maximumFractionDigits: 2 });
}
function formatUnits(n) {
  return n.toLocaleString("pt-BR") + (n === 1 ? " unidade" : " unidades");
}
function formatUpdated(iso) {
  const d = new Date(iso);
  if (isNaN(d)) return "";
  return "Atualizado em " + d.toLocaleDateString("pt-BR") + " às " +
    d.toLocaleTimeString("pt-BR", { hour: "2-digit", minute: "2-digit" });
}
function statusOf(p) {
  if (typeof p.q !== "number") return p.s;
  if (p.q <= 0) return "esgotado";
  if (p.m !== null && p.m !== undefined && p.q <= p.m) return "baixo";
  return "ok";
}
function displayName(p) {
  return p.e ? `${p.n} · ${p.e}` : p.n;
}
function short(text, n = 40) {
  return text.length <= n ? text : text.slice(0, n - 1) + "…";
}

function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text; // nunca innerHTML: nomes não viram código
  return e;
}

function searchProducts(term) {
  const tokens = normalize(term).split(" ").filter(Boolean);
  let list = products.filter((p) => tokens.every((t) => p._key.includes(t)));
  const compact = term.replace(/\s/g, "").toUpperCase();
  if (compact) {
    // Leitor de código de barras ou código exato: esse produto vem primeiro.
    const exact = list.filter((p) => (p.b || "").toUpperCase() === compact || (p.c || "").toUpperCase() === compact);
    if (exact.length) list = [...exact, ...list.filter((p) => !exact.includes(p))];
  }
  return list;
}

function render() {
  const term = $("search").value;
  const matches = searchProducts(term);
  const counts = { all: products.length, baixo: 0, esgotado: 0 };
  for (const p of products) {
    const st = statusOf(p);
    if (st === "baixo") counts.baixo++;
    else if (st === "esgotado") counts.esgotado++;
  }
  $("n-all").textContent = counts.all.toLocaleString("pt-BR");
  $("n-low").textContent = counts.baixo.toLocaleString("pt-BR");
  $("n-out").textContent = counts.esgotado.toLocaleString("pt-BR");
  document.querySelectorAll(".stat").forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.filter === filter)));

  found = filter === "all" ? matches : matches.filter((p) => statusOf(p) === filter);
  if (!found.some((p) => p.c === selected)) selected = found.length ? found[0].c : null;

  const list = $("results");
  list.replaceChildren();
  for (const p of found.slice(0, 500)) {
    const st = statusOf(p);
    const li = el("li", "row" + (p.c === selected ? " selected" : ""));
    li.dataset.code = p.c;
    li.setAttribute("role", "option");
    li.setAttribute("aria-selected", String(p.c === selected));
    li.tabIndex = p.c === selected ? 0 : -1;
    const info = el("div", "info");
    info.append(el("div", "name", p.n));
    const meta = ["Cód. " + p.c];
    if (p.g) meta.push(p.g);
    info.append(el("div", "code", meta.join("  ·  ")));
    if (p.e) info.append(el("div", "pack-inline", p.e));
    li.append(info);
    li.append(el("div", "pack", p.e || "—"));
    const stockBox = el("div", "stockbox");
    if (typeof p.q === "number") stockBox.append(el("div", "stock " + st, p.q.toLocaleString("pt-BR") + " un."));
    if (st === "esgotado") stockBox.append(el("span", "badge out", "Esgotado"));
    else if (st === "baixo") stockBox.append(el("span", "badge low", "Estoque baixo"));
    li.append(stockBox);
    li.append(el("div", "price", formatPrice(p.v)));
    list.append(li);
  }

  const n = found.length;
  $("count").textContent = `${n} ${n === 1 ? "produto" : "produtos"}` +
    (term.trim() || filter !== "all" ? ` de ${products.length}` : "");
  showEmpty(term.trim(), n);
  updateActionBar();
}

function showEmpty(term, n) {
  const box = $("empty");
  box.hidden = n > 0;
  if (n > 0) return;
  const btn = $("empty-btn");
  btn.hidden = !editor;
  if (term) {
    $("empty-title").textContent = `Nenhum produto encontrado para “${short(term, 50)}”`;
    $("empty-text").textContent = filter !== "all"
      ? "Um filtro de estoque está ativo. Toque em “Produtos” para ver o catálogo completo."
      : (editor ? "Confira a digitação ou cadastre este produto agora." : "Confira a digitação.");
    btn.textContent = `+ Cadastrar “${short(term)}”`;
  } else if (filter === "baixo") {
    $("empty-title").textContent = "Nenhum produto com estoque baixo";
    $("empty-text").textContent = "Tudo certo por aqui.";
    btn.hidden = true;
  } else if (filter === "esgotado") {
    $("empty-title").textContent = "Nenhum produto esgotado";
    $("empty-text").textContent = "Tudo certo por aqui.";
    btn.hidden = true;
  } else {
    $("empty-title").textContent = "Nenhum produto cadastrado ainda";
    $("empty-text").textContent = editor
      ? "Comece cadastrando os produtos da loja com nome, preço e quantidade."
      : "Os produtos aparecem aqui quando a loja cadastrar.";
    btn.textContent = "+ Cadastrar produto";
  }
}

function currentProduct() {
  return products.find((p) => p.c === selected) || null;
}

function updateActionBar() {
  const p = currentProduct();
  if (!p) {
    $("sel-name").textContent = "Nenhum produto selecionado";
    $("sel-detail").textContent = editor ? "Selecione um item da lista para dar entrada, saída ou editar."
      : "Selecione um item da lista para ver os detalhes.";
  } else {
    $("sel-name").textContent = displayName(p);
    const parts = ["Cód. " + p.c, formatPrice(p.v)];
    if (typeof p.q === "number") parts.push("Estoque: " + formatUnits(p.q));
    if (p.m !== null && p.m !== undefined) parts.push("aviso em " + p.m.toLocaleString("pt-BR"));
    $("sel-detail").textContent = parts.join("  ·  ");
  }
  $("btn-in").disabled = !p;
  $("btn-out").disabled = !p || !(p.q > 0);
  $("btn-out").title = p && !(p.q > 0) ? "Produto esgotado: não há o que dar saída." : "";
  $("btn-edit").disabled = !p;
}

function select(code, focus) {
  selected = code;
  document.querySelectorAll("#results .row").forEach((li) => {
    const on = li.dataset.code === code;
    li.classList.toggle("selected", on);
    li.setAttribute("aria-selected", String(on));
    li.tabIndex = on ? 0 : -1;
    if (on && focus) { li.focus(); li.scrollIntoView({ block: "nearest" }); }
  });
  updateActionBar();
}

function loadCatalog(catalog) {
  editor = catalog.w && catalog.w.token ? catalog.w : null;
  products = (catalog.products || []).map((p) => ({
    ...p, _key: normalize([p.n, p.e, p.g, p.c, p.b].join(" ")),
  }));
  products.sort((a, b) => normalize(a.n + " " + a.e).localeCompare(normalize(b.n + " " + b.e), "pt-BR"));
  $("updated").textContent = formatUpdated(catalog.updated);
  document.body.classList.toggle("can-edit", !!editor);
  $("enable-bar").hidden = $("catalog").hidden || !!editor;
  fillSuggestions();
  render();
}

function fillSuggestions() {
  const fill = (id, values) => {
    const list = $(id);
    list.replaceChildren();
    [...new Set(values.filter(Boolean))].sort((a, b) => a.localeCompare(b, "pt-BR")).forEach((v) => {
      const o = document.createElement("option");
      o.value = v;
      list.append(o);
    });
  };
  fill("packs", ["Saco 25 kg", "Saco 40 kg", "Saco 50 kg", "Frasco 1 L", "Galão 5 L", "Unidade", ...products.map((p) => p.e)]);
  fill("cats", products.map((p) => p.g));
}

/* ------------------------------------------------------------ sessão */
function saveSession(uid, kekBytes) {
  sessionStorage.setItem(SESSION_KEY, JSON.stringify({ uid, kek: toB64(kekBytes) }));
}
function readSession() {
  try {
    const s = JSON.parse(sessionStorage.getItem(SESSION_KEY) || "null");
    return s && s.uid && s.kek ? { uid: s.uid, kek: b64(s.kek) } : null;
  } catch (e) {
    return null;
  }
}
function logout() {
  sessionStorage.removeItem(SESSION_KEY);
  session = null;
  editor = null;
  products = [];
  selected = null;
  filter = "all";
  document.body.classList.remove("can-edit");
  $("results").replaceChildren();
  $("search").value = "";
  $("pass").value = "";
  clearInterval(refreshTimer);
  for (const d of document.querySelectorAll("dialog")) if (d.open) d.close();
  show("login");
  $("user").focus();
}

async function loadLatest(quiet) {
  try {
    const opened = await openCatalog(await fetchEnvelope(), session.uid, session.kek);
    loadCatalog(opened.catalog);
    return true;
  } catch (e) {
    if (e.message === "denied") { logout(); loginError("Seu acesso foi alterado. Entre de novo."); return false; }
    if (!quiet) handleLoadError(e);
    return false;
  }
}

function handleLoadError(e) {
  if (e.message === "not-published") showStatus("O catálogo ainda não foi publicado pela loja.");
  else if (e.message === "format") showStatus("O arquivo do catálogo está em um formato desconhecido.");
  else showStatus("Não foi possível carregar o catálogo. Verifique a internet e recarregue a página.");
}

function anyDialogOpen() {
  return [...document.querySelectorAll("dialog")].some((d) => d.open);
}

function startAutoRefresh() {
  clearInterval(refreshTimer);
  refreshTimer = setInterval(() => {
    if (document.visibilityState === "visible" && !anyDialogOpen() && !busy) loadLatest(true);
  }, REFRESH_MS);
}

async function onLogin(ev) {
  ev.preventDefault();
  const username = $("user").value;
  const password = $("pass").value;
  if (!username.trim() || !password) { loginError("Informe usuário e senha."); return; }
  loginError("");
  const btn = $("login-btn");
  btn.disabled = true;
  btn.textContent = "Verificando…";
  try {
    const env = await fetchEnvelope();
    const uid = await userId(username);
    const entry = env.users.find((u) => u.id === uid);
    // Mesmo sem usuário, deriva uma chave: a resposta leva o mesmo tempo.
    const kek = await deriveKek(password, entry || { salt: env.users[0] ? env.users[0].salt : "AAAAAAAAAAAAAAAAAAAAAA==", iterations: 600000 });
    const opened = await openCatalog(env, uid, kek);
    session = { uid, kek };
    saveSession(uid, kek);
    $("pass").value = "";
    show("catalog");
    loadCatalog(opened.catalog);
    startAutoRefresh();
    $("search").focus();
  } catch (e) {
    if (e.message === "denied") {
      loginError("Usuário ou senha incorretos.");
      $("pass").select();
    } else if (e.message === "not-published") {
      loginError("O catálogo ainda não foi publicado pela loja.");
    } else {
      loginError("Não foi possível carregar o catálogo. Verifique a internet.");
    }
  } finally {
    btn.disabled = false;
    btn.textContent = "Entrar";
  }
}

/* ------------------------------------------------------------ edição */
function explainSaveError(e) {
  switch (e.message) {
    case "gh-401": return "A chave de acesso do GitHub expirou ou foi cancelada. Use “Ativar edição” com uma chave nova.";
    case "gh-403": return "A chave do GitHub não tem permissão de gravação (precisa de Contents: Read and write).";
    case "gh-404": return "O GitHub não encontrou o repositório do site com essa chave. Confira se ela dá acesso a bonito-precos.";
    case "network": return "Sem conexão com a internet. Nada foi salvo; tente de novo.";
    case "conflict": return "O catálogo foi alterado ao mesmo tempo em outro lugar. Tente salvar de novo.";
    case "denied": return "Seu acesso foi alterado. Saia e entre de novo.";
    default: return e.userMessage || "Não foi possível salvar. Tente de novo.";
  }
}

class UserError extends Error {
  constructor(message, field) {
    super("user");
    this.userMessage = message;
    this.field = field;
  }
}

/* Aplica uma alteração sobre a versão mais nova do catálogo e grava. */
async function commitChange(w, mutate, message) {
  for (let attempt = 0; attempt < 3; attempt++) {
    const { env, sha } = await fetchFresh(w);
    const { catalog, dek } = await openCatalog(env, session.uid, session.kek);
    catalog.products = catalog.products || [];
    const result = mutate(catalog);
    for (const p of catalog.products) p.s = statusOf(p);
    catalog.updated = localStamp();
    const sealed = await sealCatalog(env, dek, catalog);
    try {
      await gh(w, "PUT", { message, sha, content: btoa(JSON.stringify(sealed)) });
    } catch (e) {
      if (e.message === "conflict") continue;
      throw e;
    }
    loadCatalog(catalog);
    return result;
  }
  throw new Error("conflict");
}

function parsePrice(text) {
  let t = (text || "").replace(/R\$|\s/gi, "");
  if (!t) return NaN;
  if (t.includes(",")) t = t.replace(/\./g, "").replace(",", ".");
  if (!/^\d+(\.\d{1,2})?$/.test(t)) return NaN;
  return Math.round(parseFloat(t) * 100);
}
function parseCount(text, optional) {
  const t = (text || "").replace(/[\s.]/g, "");
  if (!t) return optional ? null : 0;
  if (!/^\d+$/.test(t)) return NaN;
  return parseInt(t, 10);
}

function setBusy(on, buttonId, label) {
  busy = on;
  const b = $(buttonId);
  b.disabled = on;
  b.textContent = label;
}

/* --- cadastro / edição */
function formError(text, field) {
  $("pd-error").textContent = text;
  $("pd-error").hidden = !text;
  if (field) { $(field).focus(); if ($(field).select) $(field).select(); }
}

function openProduct(code, initialName) {
  if (!editor) return;
  const p = code ? products.find((x) => x.c === code) : null;
  editing = p || null;
  $("pd-title").textContent = p ? "Editar produto" : "Cadastrar produto";
  $("pd-sub").textContent = p ? `Cód. ${p.c}  ·  Estoque atual: ${formatUnits(p.q || 0)}` : "O código é criado automaticamente.";
  $("f-name").value = p ? p.n : clean(initialName || "");
  $("f-pack").value = p ? p.e || "" : "";
  $("f-cat").value = p ? p.g || "" : "";
  $("f-price").value = p ? (p.v / 100).toLocaleString("pt-BR", { minimumFractionDigits: 2 }) : "";
  $("f-stock").value = p && typeof p.q === "number" ? String(p.q) : "";
  $("f-stock").disabled = !!p;
  $("f-stock-label").textContent = p ? "Estoque atual" : "Quantidade em estoque";
  $("f-stock-hint").hidden = !p;
  $("f-min").value = p && p.m !== null && p.m !== undefined ? String(p.m) : "";
  $("f-barcode").value = p ? p.b || "" : "";
  $("pd-delete").hidden = !p;
  formError("");
  $("product-dialog").showModal();
  (p ? $("f-price") : $("f-name")).focus();
}

function readForm(isNew) {
  const name = clean($("f-name").value);
  const pack = clean($("f-pack").value);
  const cat = clean($("f-cat").value);
  const barcode = $("f-barcode").value.replace(/\s/g, "").toUpperCase();
  const price = parsePrice($("f-price").value);
  const stock = parseCount($("f-stock").value, false);
  const min = parseCount($("f-min").value, true);
  if (!name) throw new UserError("Informe o nome do produto.", "f-name");
  if (!(price > 0)) throw new UserError("Informe um preço de venda maior que zero (ex.: 34,50).", "f-price");
  if (price > MAX_PRICE_CENTS) throw new UserError("Preço muito alto. Confira o valor digitado.", "f-price");
  if (isNew && (Number.isNaN(stock) || stock > MAX_QUANTITY)) throw new UserError("A quantidade deve ser um número inteiro, 0 ou mais.", "f-stock");
  if (Number.isNaN(min) || (min !== null && min > MAX_QUANTITY)) throw new UserError("O aviso de estoque deve ser um número inteiro.", "f-min");
  if (barcode && !/^[0-9A-Z\-.]{1,48}$/.test(barcode)) throw new UserError("Código de barras inválido. Use apenas números e letras.", "f-barcode");
  const fields = { n: name, e: pack, g: cat, b: barcode, v: price, m: min };
  if (isNew) fields.q = stock;
  return fields;
}

function checkUnique(list, fields, code) {
  const key = normalize(fields.n + " " + fields.e);
  const dup = list.find((p) => p.c !== code && normalize(p.n + " " + (p.e || "")) === key);
  if (dup) throw new UserError(`Já existe o produto “${displayName(dup)}” (cód. ${dup.c}).`, "f-name");
  if (fields.b) {
    const other = list.find((p) => p.c !== code && (p.b || "").toUpperCase() === fields.b);
    if (other) throw new UserError(`Este código de barras já está cadastrado em “${other.n}”.`, "f-barcode");
  }
}

function nextCode(list) {
  let max = 0;
  for (const p of list) {
    const m = /^W(\d+)$/.exec(p.c || "");
    if (m) max = Math.max(max, parseInt(m[1], 10));
  }
  return "W" + String(max + 1).padStart(4, "0");
}

async function onSaveProduct(ev) {
  ev.preventDefault();
  if (busy) return;
  const code = editing ? editing.c : null;
  let fields;
  try {
    fields = readForm(!code);
  } catch (e) {
    formError(e.userMessage, e.field);
    return;
  }
  setBusy(true, "pd-save", "Salvando…");
  try {
    const saved = await commitChange(editor, (catalog) => {
      checkUnique(catalog.products, fields, code);
      const stamp = localStamp();
      if (code) {
        const p = catalog.products.find((x) => x.c === code);
        if (!p) throw new UserError("Este produto foi excluído em outro lugar.");
        Object.assign(p, fields, { u: stamp });
        return code;
      }
      const newCode = nextCode(catalog.products);
      catalog.products.push({ c: newCode, ...fields, u: stamp });
      return newCode;
    }, `${code ? "Altera" : "Cadastra"} produto pelo site`);
    $("product-dialog").close();
    if (!code) {
      filter = "all";
      $("search").value = displayName({ n: fields.n, e: fields.e });
    }
    render();
    select(saved, true);
    const shown = displayName({ n: fields.n, e: fields.e });
    toast(code ? `“${shown}” atualizado: ${formatPrice(fields.v)}.`
      : `“${shown}” cadastrado por ${formatPrice(fields.v)}.`);
  } catch (e) {
    formError(explainSaveError(e), e.field);
  } finally {
    setBusy(false, "pd-save", "Salvar produto");
  }
}

async function onDeleteProduct() {
  if (!editing || busy) return;
  const p = editing;
  if (!window.confirm(`Excluir “${displayName(p)}”?\n\nEle sai do site e do programa da loja. Esta ação não pode ser desfeita.`)) return;
  setBusy(true, "pd-delete", "Excluindo…");
  try {
    await commitChange(editor, (catalog) => {
      catalog.products = catalog.products.filter((x) => x.c !== p.c);
    }, "Exclui produto pelo site");
    $("product-dialog").close();
    toast(`“${displayName(p)}” foi excluído.`);
  } catch (e) {
    formError(explainSaveError(e));
  } finally {
    setBusy(false, "pd-delete", "Excluir produto");
  }
}

/* --- entrada / saída de estoque (como no programa) */
let stockKind = "in";

function openStock(kind) {
  const p = currentProduct();
  if (!editor || !p) return;
  if (kind === "out" && !(p.q > 0)) {
    toast(`“${displayName(p)}” está esgotado. Não há o que dar saída.`, true);
    return;
  }
  stockKind = kind;
  const isIn = kind === "in";
  $("sd-title").textContent = isIn ? "Entrada de estoque" : "Saída de estoque";
  $("sd-name").textContent = displayName(p);
  $("sd-info").textContent = `Cód. ${p.c}  ·  ${formatPrice(p.v)}  ·  Estoque atual: ${formatUnits(p.q || 0)}`;
  $("f-qty-label").textContent = isIn ? "Quantidade que entrou" : "Quantidade que saiu";
  $("sd-save").textContent = isIn ? "Confirmar entrada" : "Confirmar saída";
  $("f-qty").value = "";
  $("sd-error").hidden = true;
  updateStockPreview();
  $("stock-dialog").showModal();
  $("f-qty").focus();
}

function stockPreview() {
  const p = currentProduct();
  const word = stockKind === "in" ? "entrada" : "saída";
  const text = $("f-qty").value.trim();
  const now = p ? p.q || 0 : 0;
  if (!text) return { ok: false, bad: false, text: `Estoque após a ${word}: ${formatUnits(now)}` };
  const qty = parseCount(text, false);
  if (Number.isNaN(qty)) return { ok: false, bad: true, text: "Use apenas números inteiros." };
  if (qty <= 0) return { ok: false, bad: true, text: "A quantidade deve ser maior que zero." };
  if (qty > MAX_QUANTITY) return { ok: false, bad: true, text: "Quantidade muito alta. Confira o valor digitado." };
  const after = stockKind === "in" ? now + qty : now - qty;
  if (after < 0) return { ok: false, bad: true, text: `Não há estoque suficiente. Disponível: ${formatUnits(now)}.` };
  return { ok: true, bad: false, qty, text: `Estoque após a ${word}: ${formatUnits(after)}` };
}

function updateStockPreview() {
  const r = stockPreview();
  $("sd-preview").textContent = r.text;
  $("sd-preview").classList.toggle("bad", r.bad);
  if (!busy) $("sd-save").disabled = !r.ok;
}

async function onSaveStock(ev) {
  ev.preventDefault();
  const r = stockPreview();
  const p = currentProduct();
  if (busy || !r.ok || !p) return;
  const isIn = stockKind === "in";
  const label = isIn ? "Confirmar entrada" : "Confirmar saída";
  setBusy(true, "sd-save", "Salvando…");
  try {
    const after = await commitChange(editor, (catalog) => {
      const fresh = catalog.products.find((x) => x.c === p.c);
      if (!fresh) throw new UserError("Este produto foi excluído em outro lugar.");
      const now = typeof fresh.q === "number" ? fresh.q : 0;
      const next = isIn ? now + r.qty : now - r.qty;
      if (next < 0) throw new UserError(`Não há estoque suficiente para esta saída. Disponível: ${formatUnits(now)}.`);
      if (next > MAX_QUANTITY) throw new UserError("Quantidade muito alta. Confira o valor digitado.");
      fresh.q = next;
      fresh.u = localStamp();
      return next;
    }, `${isIn ? "Entrada" : "Saída"} de ${r.qty} un. pelo site`);
    $("stock-dialog").close();
    select(p.c, true);
    toast(`${isIn ? "Entrada" : "Saída"} registrada. “${displayName(p)}” agora tem ${formatUnits(after)}.`);
  } catch (e) {
    $("sd-error").textContent = explainSaveError(e);
    $("sd-error").hidden = false;
  } finally {
    setBusy(false, "sd-save", label);
    updateStockPreview();
  }
}

/* --- lista de preços para imprimir / salvar em PDF */
function printPriceList() {
  const box = $("printlist");
  box.replaceChildren();
  const head = el("div", "pl-head");
  const logo = el("img", "pl-logo");
  logo.src = "logo.png";
  logo.alt = "";
  head.append(logo);
  const titles = el("div");
  titles.append(el("div", "pl-store", "Bonito Fertilizantes"));
  const now = new Date();
  titles.append(el("div", "pl-sub", `Lista de preços  ·  ${now.toLocaleDateString("pt-BR")} às ` +
    now.toLocaleTimeString("pt-BR", { hour: "2-digit", minute: "2-digit" })));
  head.append(titles);
  box.append(head);

  const groups = new Map();
  for (const p of products) {
    const g = p.g || "Outros produtos";
    if (!groups.has(g)) groups.set(g, []);
    groups.get(g).push(p);
  }
  const names = [...groups.keys()].sort((a, b) =>
    (a === "Outros produtos") - (b === "Outros produtos") || a.localeCompare(b, "pt-BR"));
  for (const g of names) {
    box.append(el("h3", "pl-cat", g));
    const table = el("table", "pl-table");
    const thead = el("tr");
    thead.append(el("th", "", "Cód."), el("th", "", "Produto"), el("th", "", "Embalagem"), el("th", "num", "Preço"));
    table.append(thead);
    for (const p of groups.get(g)) {
      const tr = el("tr", statusOf(p) === "esgotado" ? "out" : "");
      const name = el("td");
      name.append(document.createTextNode(p.n));
      if (statusOf(p) === "esgotado") name.append(el("span", "pl-out", "ESGOTADO"));
      tr.append(el("td", "code", p.c), name, el("td", "", p.e || "—"), el("td", "num", formatPrice(p.v)));
      table.append(tr);
    }
    box.append(table);
  }
  if (!products.length) box.append(el("p", "", "Nenhum produto cadastrado."));
  box.append(el("p", "pl-foot", `${products.length} ${products.length === 1 ? "produto" : "produtos"}  ·  Preços sujeitos a alteração.`));
  const run = () => window.print();
  if (logo.complete) run(); else { logo.onload = run; logo.onerror = run; }
}

/* --- cópia de segurança: planilha (abre no Excel) */
function downloadBackup() {
  const q = (v) => {
    const s = v === null || v === undefined ? "" : String(v);
    return /[";\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
  };
  const rows = [["Código", "Produto", "Embalagem", "Categoria", "Código de barras", "Preço", "Estoque", "Avisar quando chegar a", "Situação"]];
  for (const p of products) {
    const st = statusOf(p);
    rows.push([p.c, p.n, p.e, p.g, p.b, (p.v / 100).toFixed(2).replace(".", ","),
      typeof p.q === "number" ? p.q : "", p.m, st === "esgotado" ? "Esgotado" : st === "baixo" ? "Estoque baixo" : "Normal"]);
  }
  const csv = "﻿" + rows.map((r) => r.map(q).join(";")).join("\r\n");
  const url = URL.createObjectURL(new Blob([csv], { type: "text/csv;charset=utf-8" }));
  const a = document.createElement("a");
  const d = new Date();
  const p2 = (n) => String(n).padStart(2, "0");
  a.href = url;
  a.download = `preco-facil-copia-${d.getFullYear()}-${p2(d.getMonth() + 1)}-${p2(d.getDate())}.csv`;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
  toast("Cópia baixada: planilha com todos os produtos, preços e estoque.");
}

/* --- ativar edição */
function openTokenDialog() {
  $("f-token").value = "";
  $("td-error").hidden = true;
  $("token-dialog").showModal();
  $("f-token").focus();
}

async function onSaveToken(ev) {
  ev.preventDefault();
  if (busy) return;
  const token = $("f-token").value.trim();
  const err = (text) => { $("td-error").textContent = text; $("td-error").hidden = false; };
  if (!/^(github_pat_|ghp_)[A-Za-z0-9_]{20,}$/.test(token)) {
    err("Cole o token gerado no GitHub (começa com “github_pat_”).");
    return;
  }
  const w = { token, ...SITE };
  setBusy(true, "td-save", "Verificando…");
  try {
    await commitChange(w, (catalog) => { catalog.w = w; }, "Ativa a edição pelo site");
    $("f-token").value = "";
    $("token-dialog").close();
    toast("Edição ativada.");
  } catch (e) {
    err(e.message === "gh-401" ? "O GitHub não aceitou este token. Confira se copiou o token inteiro."
      : e.message === "gh-404" ? "Este token não dá acesso ao repositório bonito-precos. Gere outro marcando esse repositório."
      : explainSaveError(e));
  } finally {
    setBusy(false, "td-save", "Ativar");
  }
}

/* -------------------------------------------------------------- início */
function onAction(action) {
  if (action === "new") openProduct(null, "");
  else if (action === "print") printPriceList();
  else if (action === "backup") downloadBackup();
}

function onListKey(e) {
  const idx = found.findIndex((p) => p.c === selected);
  if (e.key === "ArrowDown" || e.key === "ArrowUp") {
    e.preventDefault();
    if (e.key === "ArrowUp" && idx <= 0) { $("search").focus(); return; }
    const next = found[Math.min(found.length - 1, Math.max(0, idx + (e.key === "ArrowDown" ? 1 : -1)))];
    if (next) select(next.c, true);
  } else if (e.key === "Enter") {
    e.preventDefault();
    openProduct(selected);
  } else if (e.key === "+") {
    e.preventDefault();
    openStock("in");
  } else if (e.key === "-") {
    e.preventDefault();
    openStock("out");
  } else if (e.key.length === 1 && !e.ctrlKey && !e.metaKey && !e.altKey) {
    $("search").focus();
  }
}

async function init() {
  if (!window.crypto || !crypto.subtle) {
    showStatus("Este navegador é muito antigo para abrir o catálogo com segurança. Use Chrome, Edge, Firefox ou Safari atualizados.");
    return;
  }
  $("login-form").addEventListener("submit", onLogin);
  $("logout").addEventListener("click", logout);
  $("search").addEventListener("input", render);
  $("search").addEventListener("keydown", (e) => {
    if (e.key === "Escape") { e.target.value = ""; render(); }
    else if (e.key === "ArrowDown" && selected) { e.preventDefault(); select(selected, true); }
    else if (e.key === "Enter" && selected) { e.preventDefault(); select(selected, true); }
  });
  document.querySelectorAll("[data-action]").forEach((b) => b.addEventListener("click", () => onAction(b.dataset.action)));
  document.querySelectorAll(".stat").forEach((b) => b.addEventListener("click", () => {
    // Como no programa: o indicador ativo volta para o catálogo completo.
    filter = b.dataset.filter === filter ? "all" : b.dataset.filter;
    if (b.dataset.filter === "all") $("search").value = "";
    render();
  }));
  const list = $("results");
  list.addEventListener("click", (e) => {
    const li = e.target.closest(".row");
    if (li) select(li.dataset.code, false);
  });
  list.addEventListener("dblclick", (e) => {
    const li = e.target.closest(".row");
    if (li) openProduct(li.dataset.code);
  });
  list.addEventListener("keydown", onListKey);
  $("empty-btn").addEventListener("click", () => openProduct(null, $("search").value));
  $("btn-in").addEventListener("click", () => openStock("in"));
  $("btn-out").addEventListener("click", () => openStock("out"));
  $("btn-edit").addEventListener("click", () => openProduct(selected));
  $("enable-edit").addEventListener("click", openTokenDialog);
  $("product-form").addEventListener("submit", onSaveProduct);
  $("pd-cancel").addEventListener("click", () => $("product-dialog").close());
  $("pd-delete").addEventListener("click", onDeleteProduct);
  $("stock-form").addEventListener("submit", onSaveStock);
  $("f-qty").addEventListener("input", updateStockPreview);
  $("sd-cancel").addEventListener("click", () => $("stock-dialog").close());
  $("token-form").addEventListener("submit", onSaveToken);
  $("td-cancel").addEventListener("click", () => $("token-dialog").close());
  for (const d of document.querySelectorAll("dialog")) {
    d.addEventListener("cancel", (e) => { if (busy) e.preventDefault(); });
  }

  session = readSession();
  if (session) {
    showStatus("Carregando catálogo…");
    if (await loadLatest(false)) {
      show("catalog");
      startAutoRefresh();
      $("search").focus();
    }
    return; // em caso de falha, loadLatest() já mostrou o login ou o aviso
  }
  show("login");
  $("user").focus();
}

document.addEventListener("DOMContentLoaded", init);

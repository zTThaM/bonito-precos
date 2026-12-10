/* Consulta e edição de preços — Bonito Fertilizantes.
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
function show(section) {
  for (const id of ["login", "catalog", "status"]) $(id).hidden = id !== section;
  $("logout").hidden = section !== "catalog";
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
  toastTimer = setTimeout(() => { t.hidden = true; }, bad ? 6000 : 3500);
}

function formatPrice(cents) {
  return "R$ " + (cents / 100).toLocaleString("pt-BR", { minimumFractionDigits: 2, maximumFractionDigits: 2 });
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

function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text; // nunca innerHTML: nomes não viram código
  return e;
}

function render() {
  const tokens = normalize($("search").value).split(" ").filter(Boolean);
  const list = $("results");
  list.replaceChildren();
  const found = products.filter((p) => tokens.every((t) => p._key.includes(t)));
  for (const p of found.slice(0, 300)) {
    const li = el("li", "row");
    const info = el("div", "info");
    info.append(el("div", "name", p.n));
    const meta = ["Cód. " + p.c];
    if (p.g) meta.push(p.g);
    if (editor && typeof p.q === "number") meta.push("Estoque: " + p.q.toLocaleString("pt-BR"));
    info.append(el("div", "code", meta.join("  ·  ")));
    if (p.e) info.append(el("div", "pack-inline", p.e));
    li.append(info);
    li.append(el("div", "pack", p.e || ""));
    const priceBox = el("div", "pricebox");
    priceBox.append(el("div", "price", formatPrice(p.v)));
    const st = statusOf(p);
    if (st === "esgotado") priceBox.append(el("span", "badge out", "Esgotado"));
    else if (st === "baixo") priceBox.append(el("span", "badge low", "Últimas unidades"));
    li.append(priceBox);
    if (editor) {
      li.tabIndex = 0;
      li.setAttribute("role", "button");
      li.setAttribute("aria-label", `Editar ${p.n}${p.e ? " " + p.e : ""}`);
      li.addEventListener("click", () => openProduct(p.c));
      li.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); openProduct(p.c); } });
    }
    list.append(li);
  }
  const n = found.length;
  $("count").textContent = tokens.length
    ? `${n} ${n === 1 ? "resultado" : "resultados"}`
    : `${n} ${n === 1 ? "produto" : "produtos"}`;
  const empty = $("empty");
  empty.hidden = n > 0;
  empty.textContent = products.length === 0
    ? (editor ? "Nenhum produto cadastrado. Use “+ Novo produto”." : "Nenhum produto publicado ainda.")
    : "Nenhum produto encontrado. Confira a digitação.";
}

function loadCatalog(catalog) {
  editor = catalog.w && catalog.w.token ? catalog.w : null;
  products = (catalog.products || []).map((p) => ({
    ...p, _key: normalize([p.n, p.e, p.g, p.c, p.b].join(" ")),
  }));
  products.sort((a, b) => normalize(a.n + " " + a.e).localeCompare(normalize(b.n + " " + b.e), "pt-BR"));
  $("updated").textContent = formatUpdated(catalog.updated);
  $("new-product").hidden = !editor;
  $("enable-edit").hidden = !!editor;
  $("edit-hint").hidden = !editor;
  $("catalog").classList.toggle("editable", !!editor);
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
  $("results").replaceChildren();
  $("search").value = "";
  $("pass").value = "";
  clearInterval(refreshTimer);
  for (const d of ["product-dialog", "token-dialog"]) if ($(d).open) $(d).close();
  show("login");
  $("user").focus();
}

/* Lê o catálogo: com a edição ativada, direto do GitHub (sem esperar o site
   ser republicado); sem ela, a cópia publicada. */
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

function startAutoRefresh() {
  clearInterval(refreshTimer);
  refreshTimer = setInterval(() => {
    const dialogOpen = $("product-dialog").open || $("token-dialog").open;
    if (document.visibilityState === "visible" && !dialogOpen && !busy) loadLatest(true);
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
    await openCatalog(env, uid, kek);
    session = { uid, kek };
    saveSession(uid, kek);
    $("pass").value = "";
    await loadLatest(false);
    show("catalog");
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
    mutate(catalog);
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
    return;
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

function formError(text, field) {
  $("pd-error").textContent = text;
  $("pd-error").hidden = !text;
  if (field) { $(field).focus(); $(field).select && $(field).select(); }
}

function openProduct(code) {
  const p = code ? products.find((x) => x.c === code) : null;
  editing = p || null;
  $("pd-title").textContent = p ? "Editar produto" : "Novo produto";
  $("pd-sub").textContent = p ? "Cód. " + p.c : "O código é criado automaticamente.";
  $("f-name").value = p ? p.n : clean($("search").value);
  $("f-pack").value = p ? p.e || "" : "";
  $("f-cat").value = p ? p.g || "" : "";
  $("f-price").value = p ? (p.v / 100).toLocaleString("pt-BR", { minimumFractionDigits: 2 }) : "";
  $("f-stock").value = p && typeof p.q === "number" ? String(p.q) : "";
  $("f-min").value = p && p.m !== null && p.m !== undefined ? String(p.m) : "";
  $("f-barcode").value = p ? p.b || "" : "";
  $("pd-delete").hidden = !p;
  formError("");
  $("product-dialog").showModal();
  (p ? $("f-price") : $("f-name")).focus();
}

function readForm() {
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
  if (Number.isNaN(stock) || stock > MAX_QUANTITY) throw new UserError("O estoque deve ser um número inteiro, 0 ou mais.", "f-stock");
  if (Number.isNaN(min) || (min !== null && min > MAX_QUANTITY)) throw new UserError("O aviso de estoque deve ser um número inteiro.", "f-min");
  if (barcode && !/^[0-9A-Z\-.]{1,48}$/.test(barcode)) throw new UserError("Código de barras inválido. Use apenas números e letras.", "f-barcode");
  return { n: name, e: pack, g: cat, b: barcode, v: price, q: stock, m: min };
}

function checkUnique(list, fields, code) {
  const key = normalize(fields.n + " " + fields.e);
  const dup = list.find((p) => p.c !== code && normalize(p.n + " " + (p.e || "")) === key);
  if (dup) throw new UserError(`Já existe o produto “${dup.n}${dup.e ? " · " + dup.e : ""}” (cód. ${dup.c}).`, "f-name");
  if (fields.b) {
    const other = list.find((p) => p.c !== code && (p.b || "").toUpperCase() === fields.b);
    if (other) throw new UserError(`Este código de barras já está em “${other.n}”.`, "f-barcode");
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
  let fields;
  try {
    fields = readForm();
  } catch (e) {
    formError(e.userMessage, e.field);
    return;
  }
  const code = editing ? editing.c : null;
  setBusy(true, "pd-save", "Salvando…");
  let savedCode = code;
  try {
    await commitChange(editor, (catalog) => {
      checkUnique(catalog.products, fields, code);
      const stamp = localStamp();
      if (code) {
        const p = catalog.products.find((x) => x.c === code);
        if (!p) throw new UserError("Este produto foi excluído em outro lugar.");
        Object.assign(p, fields, { u: stamp });
      } else {
        savedCode = nextCode(catalog.products);
        catalog.products.push({ c: savedCode, ...fields, u: stamp });
      }
    }, `${code ? "Altera" : "Cadastra"} produto pelo site`);
    $("product-dialog").close();
    toast(code ? `“${fields.n}” atualizado: ${formatPrice(fields.v)}.` : `“${fields.n}” cadastrado (cód. ${savedCode}).`);
  } catch (e) {
    formError(explainSaveError(e), e.field);
  } finally {
    setBusy(false, "pd-save", "Salvar");
  }
}

async function onDeleteProduct() {
  if (!editing || busy) return;
  const p = editing;
  if (!window.confirm(`Excluir “${p.n}${p.e ? " · " + p.e : ""}”?\n\nEle sai do site e do programa da loja.`)) return;
  setBusy(true, "pd-delete", "Excluindo…");
  try {
    await commitChange(editor, (catalog) => {
      catalog.products = catalog.products.filter((x) => x.c !== p.c);
    }, "Exclui produto pelo site");
    $("product-dialog").close();
    toast(`“${p.n}” foi excluído.`);
  } catch (e) {
    formError(explainSaveError(e));
  } finally {
    setBusy(false, "pd-delete", "Excluir");
  }
}

function setBusy(on, buttonId, label) {
  busy = on;
  const b = $(buttonId);
  b.disabled = on;
  b.textContent = label;
}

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
    toast("Edição ativada. Toque em um produto para alterá-lo.");
  } catch (e) {
    err(e.message === "gh-401" ? "O GitHub não aceitou este token. Confira se copiou o token inteiro."
      : e.message === "gh-404" ? "Este token não dá acesso ao repositório bonito-precos. Gere outro marcando esse repositório."
      : explainSaveError(e));
  } finally {
    setBusy(false, "td-save", "Ativar");
  }
}

/* -------------------------------------------------------------- início */
async function init() {
  if (!window.crypto || !crypto.subtle) {
    showStatus("Este navegador é muito antigo para abrir o catálogo com segurança. Use Chrome, Edge, Firefox ou Safari atualizados.");
    return;
  }
  $("login-form").addEventListener("submit", onLogin);
  $("logout").addEventListener("click", logout);
  $("search").addEventListener("input", render);
  $("search").addEventListener("keydown", (e) => { if (e.key === "Escape") { e.target.value = ""; render(); } });
  $("new-product").addEventListener("click", () => openProduct(null));
  $("enable-edit").addEventListener("click", openTokenDialog);
  $("product-form").addEventListener("submit", onSaveProduct);
  $("pd-cancel").addEventListener("click", () => $("product-dialog").close());
  $("pd-delete").addEventListener("click", onDeleteProduct);
  $("token-form").addEventListener("submit", onSaveToken);
  $("td-cancel").addEventListener("click", () => $("token-dialog").close());
  for (const d of ["product-dialog", "token-dialog"]) {
    $(d).addEventListener("cancel", (e) => { if (busy) e.preventDefault(); });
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

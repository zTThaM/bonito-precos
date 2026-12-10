/* Consulta de preços — Bonito Fertilizantes.
 *
 * O catálogo chega cifrado (AES-256-GCM). A senha de cada usuário gera, com
 * PBKDF2-SHA256, a chave que abre a chave do catálogo. Tudo acontece neste
 * navegador: a senha não é enviada a lugar nenhum.
 */
"use strict";

const CATALOG_URL = "data/catalogo.json";
const SESSION_KEY = "precofacil.session";
const AAD_USER = "precofacil-site-v1:user:";
const AAD_DATA = "precofacil-site-v1:catalog";
const REFRESH_MS = 5 * 60 * 1000;

const $ = (id) => document.getElementById(id);
const enc = new TextEncoder();
const dec = new TextDecoder();
let products = [];
let refreshTimer = null;

function b64(text) {
  const bin = atob(text);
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
async function userId(username) {
  const digest = await crypto.subtle.digest("SHA-256", enc.encode("precofacil-site:" + normalize(username)));
  return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, "0")).join("").slice(0, 24);
}

async function fetchEnvelope() {
  const resp = await fetch(CATALOG_URL + "?t=" + Date.now(), { cache: "no-store", credentials: "omit" });
  if (resp.status === 404) throw new Error("not-published");
  if (!resp.ok) throw new Error("network");
  const env = await resp.json();
  if (env.format !== "precofacil-site" || env.v !== 1) throw new Error("format");
  return env;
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
    dekBytes = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: b64(entry.iv), additionalData: enc.encode(AAD_USER + uid) }, kek, b64(entry.key));
  } catch (e) {
    throw new Error("denied");
  }
  const dek = await crypto.subtle.importKey("raw", dekBytes, "AES-GCM", false, ["decrypt"]);
  const plain = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: b64(env.iv), additionalData: enc.encode(AAD_DATA) }, dek, b64(env.data));
  return JSON.parse(dec.decode(plain));
}

/* ----------------------------------------------------------------- telas */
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

function formatPrice(cents) {
  return "R$ " + (cents / 100).toLocaleString("pt-BR", { minimumFractionDigits: 2, maximumFractionDigits: 2 });
}
function formatUpdated(iso) {
  const d = new Date(iso);
  if (isNaN(d)) return "";
  return "Atualizado em " + d.toLocaleDateString("pt-BR") + " às " +
    d.toLocaleTimeString("pt-BR", { hour: "2-digit", minute: "2-digit" });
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
    const meta = [ "Cód. " + p.c ];
    if (p.g) meta.push(p.g);
    info.append(el("div", "code", meta.join("  ·  ")));
    if (p.e) info.append(el("div", "pack-inline", p.e));
    li.append(info);
    li.append(el("div", "pack", p.e || ""));
    const priceBox = el("div", "pricebox");
    priceBox.append(el("div", "price", formatPrice(p.v)));
    if (p.s === "esgotado") priceBox.append(el("span", "badge out", "Esgotado"));
    else if (p.s === "baixo") priceBox.append(el("span", "badge low", "Últimas unidades"));
    li.append(priceBox);
    list.append(li);
  }
  const n = found.length;
  $("count").textContent = tokens.length
    ? `${n} ${n === 1 ? "resultado" : "resultados"}`
    : `${n} ${n === 1 ? "produto" : "produtos"}`;
  const empty = $("empty");
  empty.hidden = n > 0;
  empty.textContent = products.length === 0 ? "Nenhum produto publicado ainda."
    : "Nenhum produto encontrado. Confira a digitação.";
}

function loadProducts(catalog) {
  products = (catalog.products || []).map((p) => ({
    ...p, _key: normalize([p.n, p.e, p.g, p.c, p.b].join(" ")),
  }));
  products.sort((a, b) => normalize(a.n + " " + a.e).localeCompare(normalize(b.n + " " + b.e), "pt-BR"));
  $("updated").textContent = formatUpdated(catalog.updated);
  render();
}

/* ---------------------------------------------------------------- sessão */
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
  products = [];
  $("results").replaceChildren();
  $("search").value = "";
  $("pass").value = "";
  clearInterval(refreshTimer);
  show("login");
  $("user").focus();
}

async function refresh(session, quiet) {
  try {
    const env = await fetchEnvelope();
    loadProducts(await openCatalog(env, session.uid, session.kek));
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

function startAutoRefresh(session) {
  clearInterval(refreshTimer);
  refreshTimer = setInterval(() => {
    if (document.visibilityState === "visible") refresh(session, true);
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
    const catalog = await openCatalog(env, uid, kek);
    saveSession(uid, kek);
    $("pass").value = "";
    loadProducts(catalog);
    show("catalog");
    startAutoRefresh({ uid, kek });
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

async function init() {
  if (!window.crypto || !crypto.subtle) {
    showStatus("Este navegador é muito antigo para abrir o catálogo com segurança. Use Chrome, Edge, Firefox ou Safari atualizados.");
    return;
  }
  $("login-form").addEventListener("submit", onLogin);
  $("logout").addEventListener("click", logout);
  $("search").addEventListener("input", render);
  $("search").addEventListener("keydown", (e) => { if (e.key === "Escape") { e.target.value = ""; render(); } });

  const session = readSession();
  if (session) {
    showStatus("Carregando catálogo…");
    if (await refresh(session, false)) {
      show("catalog");
      startAutoRefresh(session);
      $("search").focus();
    }
    return; // em caso de falha, refresh() já mostrou o login ou o aviso
  }
  show("login");
  $("user").focus();
}

document.addEventListener("DOMContentLoaded", init);

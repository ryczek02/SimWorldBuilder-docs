// Service worker of the password-protected documentation site (GitHub Pages).
// Every file of the Zensical site lies encrypted (AES-256-GCM, IV || ciphertext) under c/<path>.bin.
// The gate page (index.html / 404.html) derives the key from the password and stores it in IndexedDB;
// this worker serves every request under its scope by decrypting the matching c/<path>.bin.
// <base>wyloguj forgets the key.

const BASE = new URL("./", self.location).pathname;
const PASS = new Set([BASE + "sw.js", BASE + "gate.json", BASE + "check.bin", BASE + "robots.txt"]);
const TYPES = {
  html: "text/html; charset=utf-8", css: "text/css; charset=utf-8", js: "text/javascript; charset=utf-8",
  mjs: "text/javascript; charset=utf-8", json: "application/json; charset=utf-8", xml: "application/xml",
  txt: "text/plain; charset=utf-8", svg: "image/svg+xml", png: "image/png", jpg: "image/jpeg",
  jpeg: "image/jpeg", gif: "image/gif", webp: "image/webp", avif: "image/avif", ico: "image/x-icon",
  woff: "font/woff", woff2: "font/woff2", ttf: "font/ttf", mp4: "video/mp4", webm: "video/webm",
  pdf: "application/pdf", zip: "application/zip", map: "application/json",
};

self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", e => e.waitUntil(self.clients.claim()));

function db() {
  return new Promise((ok, fail) => {
    const r = indexedDB.open("swb-docs", 1);
    r.onupgradeneeded = () => r.result.createObjectStore("k");
    r.onsuccess = () => ok(r.result);
    r.onerror = () => fail(r.error);
  });
}
async function idb(mode, fn) {
  const d = await db();
  return new Promise((ok, fail) => {
    const t = d.transaction("k", mode);
    const q = fn(t.objectStore("k"));
    t.oncomplete = () => ok(q && q.result);
    t.onerror = () => fail(t.error);
  });
}
const getKey = () => idb("readonly", s => s.get("key"));
const delKey = () => idb("readwrite", s => s.delete("key"));

self.addEventListener("fetch", e => {
  const u = new URL(e.request.url);
  if (u.origin !== self.location.origin || e.request.method !== "GET") return;
  if (!u.pathname.startsWith(BASE) || PASS.has(u.pathname) || u.pathname.startsWith(BASE + "c/")) return;
  e.respondWith(serve(u, e.request));
});

const blob = rel => BASE + "c/" + rel.split("/").map(encodeURIComponent).join("/") + ".bin";

async function serve(u, req) {
  if (u.pathname === BASE + "wyloguj") {
    await delKey();
    return Response.redirect(BASE, 302);
  }
  const key = await getKey().catch(() => null);
  if (!key) return fetch(req);  // the server answers with the gate page

  let rel = decodeURIComponent(u.pathname.slice(BASE.length));
  if (rel === "" || rel.endsWith("/")) rel += "index.html";
  let status = 200;
  let r = await fetch(blob(rel));
  if (r.status === 404 && !/\.[A-Za-z0-9]+$/.test(rel)) {
    // Directory URL without the trailing slash: redirect like a static server does.
    const dir = await fetch(blob(rel + "/index.html"), { method: "HEAD" });
    if (dir.ok) return Response.redirect(u.pathname + "/" + u.search + u.hash, 301);
  }
  if (r.status === 404) {
    rel = "404.html";
    status = 404;
    r = await fetch(blob(rel));
  }
  if (!r.ok) return new Response("Błąd serwera: " + r.status, { status: r.status });

  const buf = await r.arrayBuffer();
  let plain;
  try {
    plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: buf.slice(0, 12) }, key, buf.slice(12));
  } catch {
    // The password changed since the key was stored: forget it and show the gate.
    await delKey();
    return fetch(BASE);
  }
  const ext = (rel.match(/\.([A-Za-z0-9]+)$/) || [, ""])[1].toLowerCase();
  return new Response(plain, {
    status,
    headers: { "Content-Type": TYPES[ext] || "application/octet-stream", "Cache-Control": "no-cache" },
  });
}

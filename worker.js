// Cloudflare Worker: serves the static Painel de Corretores app, and
// implements the small key/value storage API the frontend calls at
// "/.netlify/functions/storage?key=..." (originally a Netlify Function).
//
// Storage backend: a single Durable Object (PainelStorage) instead of
// Workers KV. KV is only *eventually* consistent (writes can take up to
// ~60s to reach every Cloudflare location), which is why edits made on
// one machine weren't showing up right away on another. A Durable Object
// is a single, strongly-consistent instance: every read/write for this
// panel goes through the same instance, so a saved change is visible to
// every device immediately.
//
// The old KV namespace (env.STORAGE, if still bound) is kept only as a
// one-time migration source: the first time a key is read and it's not
// yet in the Durable Object, we fall back to the old KV value and copy
// it over. After that, KV is no longer touched.

import { AuthStore, authRoutes, currentUser, store } from "./auth.js";
export { AuthStore };

export class PainelStorage {
  constructor(ctx, env) {
    this.ctx = ctx;
    this.env = env;
  }

  async fetch(request) {
    const url = new URL(request.url);
    const key = url.searchParams.get("key");
    if (!key) {
      return new Response(JSON.stringify({ error: "missing key" }), {
        status: 400,
        headers: { "content-type": "application/json" },
      });
    }

    const hasBody = request.method !== "GET" && request.method !== "HEAD";
    const bodyText = hasBody ? await request.text() : "";
    const valueParam = url.searchParams.get("value");
    const isWrite = bodyText.length > 0 || valueParam !== null;

    if (isWrite) {
      const toStore = bodyText.length > 0 ? bodyText : valueParam;
      await this.ctx.storage.put(key, toStore);
      return new Response(JSON.stringify({ ok: true }), {
        headers: { "content-type": "application/json" },
      });
    }

    let stored = await this.ctx.storage.get(key);

    // migração única: se ainda não existir no Durable Object, busca no
    // namespace KV antigo (dados de antes da migração) e copia pra cá
    if (stored === undefined && this.env.STORAGE) {
      const legacy = await this.env.STORAGE.get(key);
      if (legacy !== null) {
        stored = legacy;
        await this.ctx.storage.put(key, legacy);
      }
    }

    return new Response(stored === undefined ? "null" : stored, {
      status: stored === undefined ? 404 : 200,
      headers: { "content-type": "application/json" },
    });
  }
}

// Durable Object dedicado às Fichas de Credenciamento (Helbor).
// Cada envio do formulário vira uma chave "ficha:<timestamp>_<random>"
// guardando o JSON completo dos dados preenchidos. GET lista tudo,
// POST adiciona uma nova ficha.
export class FichasStorage {
  constructor(ctx, env) {
    this.ctx = ctx;
    this.env = env;
  }

  async fetch(request) {
    if (request.method === "POST") {
      let dados;
      try {
        dados = await request.json();
      } catch (e) {
        return new Response(JSON.stringify({ error: "JSON inválido" }), {
          status: 400,
          headers: { "content-type": "application/json" },
        });
      }
      const key =
        "ficha:" + Date.now() + "_" + Math.random().toString(36).slice(2, 8);
      dados.recebidoEm = new Date().toISOString();
      await this.ctx.storage.put(key, JSON.stringify(dados));
      return new Response(JSON.stringify({ ok: true, key }), {
        headers: { "content-type": "application/json" },
      });
    }

    if (request.method === "GET") {
      const map = await this.ctx.storage.list({ prefix: "ficha:" });
      const fichas = [];
      for (const [key, value] of map) {
        try {
          fichas.push({ key, ...JSON.parse(value) });
        } catch (e) {
          // ignora registro corrompido
        }
      }
      fichas.sort(
        (a, b) => new Date(b.recebidoEm) - new Date(a.recebidoEm)
      );
      return new Response(JSON.stringify(fichas), {
        headers: { "content-type": "application/json" },
      });
    }

    return new Response("Method not allowed", { status: 405 });
  }
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const p = url.pathname;

    // ---- login individual ----
    if (p === "/api/login" || p === "/api/logout" || p === "/api/me" || p === "/api/change-password" || p.startsWith("/api/admin/")) {
      const r = await authRoutes(request, env, url);
      if (r) return r;
    }
    // arquivos de código do Worker nunca são entregues como página
    if (p === "/worker.js" || p === "/auth.js" || p === "/wrangler.jsonc" || p.startsWith("/.git") || p === "/.assetsignore") {
      return new Response("Not found", { status: 404 });
    }
    // Públicas: tela de login e o fluxo de credenciamento (ficha, API de fichas, modelos).
    // Todo o resto (Painel de Corretores, busca, API do painel, admin) exige login.
    const publica =
      p === "/login.html" || p === "/login" ||
      p.startsWith("/ficha-credenciamento") || p.startsWith("/ficha-admin") ||
      p.startsWith("/api/fichas") || p.startsWith("/modelos/");
    let protegida = false;
    if (!publica) {
      const me = await currentUser(request, env);
      if (!me) {
        if (p.startsWith("/api/") || p.startsWith("/.netlify/")) {
          return new Response(JSON.stringify({ error: "não autenticado" }), { status: 401, headers: { "content-type": "application/json", "cache-control": "no-store" } });
        }
        const next = encodeURIComponent(p + url.search);
        return new Response(null, { status: 302, headers: { location: "/login.html?next=" + next, "cache-control": "no-store" } });
      }
      const ehTroca = p === "/trocar-senha.html" || p === "/trocar-senha";
      if (me.mustChange && !ehTroca) {
        // primeiro acesso: só libera a tela de troca de senha
        if (p.startsWith("/api/") || p.startsWith("/.netlify/")) {
          return new Response(JSON.stringify({ error: "troque a senha" }), { status: 403, headers: { "content-type": "application/json", "cache-control": "no-store" } });
        }
        return new Response(null, { status: 302, headers: { location: "/trocar-senha.html", "cache-control": "no-store" } });
      }
      if (me.role !== "admin" && !ehTroca) {
        // corretores veem somente a busca de empreendimentos
        const okCorretor = p === "/busca" || p === "/busca/" || p.startsWith("/busca/");
        if (!okCorretor) {
          if (p.startsWith("/api/") || p.startsWith("/.netlify/")) {
            return new Response(JSON.stringify({ error: "sem permissão" }), { status: 403, headers: { "content-type": "application/json", "cache-control": "no-store" } });
          }
          return new Response(null, { status: 302, headers: { location: "/busca/", "cache-control": "no-store" } });
        }
      }
      protegida = true;
      if (request.method === "GET" && (p === "/" || p === "/busca" || p === "/busca/")) {
        const pr = store(env).logAccess(me.username, me.name, "página", p).catch(() => {});
        if (ctx && ctx.waitUntil) ctx.waitUntil(pr); else await pr;
      }
    }

    if (url.pathname === "/.netlify/functions/storage") {
      // um único Durable Object global para todo o painel: todo mundo
      // lê/escreve na mesma instância, então não há atraso de propagação
      const id = env.PAINEL_STORAGE.idFromName("painel-desidera");
      const stub = env.PAINEL_STORAGE.get(id);
      return stub.fetch(request);
    }

    if (url.pathname === "/api/fichas") {
      const id = env.FICHAS_STORAGE.idFromName("fichas-helbor");
      const stub = env.FICHAS_STORAGE.get(id);
      return stub.fetch(request);
    }

    if (url.pathname.startsWith("/api/fichas/pdf/")) {
      const chave = decodeURIComponent(url.pathname.slice("/api/fichas/pdf/".length));
      if (!chave) {
        return new Response(JSON.stringify({ error: "chave ausente" }), {
          status: 400,
          headers: { "content-type": "application/json" },
        });
      }

      if (!env.FICHAS_PDF) {
        return new Response(JSON.stringify({ error: "bucket FICHAS_PDF não está vinculado ao worker" }), {
          status: 500,
          headers: { "content-type": "application/json" },
        });
      }

      if (request.method === "PUT") {
        try{
          await env.FICHAS_PDF.put(chave, request.body, {
            httpMetadata: { contentType: "application/pdf" },
          });
          return new Response(JSON.stringify({ ok: true, chave }), {
            headers: { "content-type": "application/json" },
          });
        } catch(err){
          return new Response(JSON.stringify({ error: "falha ao salvar no R2: " + err.message }), {
            status: 500,
            headers: { "content-type": "application/json" },
          });
        }
      }

      if (request.method === "GET") {
        try{
          const objeto = await env.FICHAS_PDF.get(chave);
          if (!objeto) {
            return new Response("PDF não encontrado (chave: " + chave + ")", { status: 404 });
          }
          return new Response(objeto.body, {
            headers: {
              "content-type": "application/pdf",
              "content-disposition": `inline; filename="${chave}"`,
              "cache-control": "public, max-age=31536000, immutable",
            },
          });
        } catch(err){
          return new Response("Erro ao ler do R2: " + err.message, { status: 500 });
        }
      }

      return new Response("Method not allowed", { status: 405 });
    }

    const resp = await env.ASSETS.fetch(request);
    if (protegida) {
      const r2 = new Response(resp.body, resp);
      r2.headers.set("cache-control", "private, no-store");
      return r2;
    }
    return resp;
  },
};

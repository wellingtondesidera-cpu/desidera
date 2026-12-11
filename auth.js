// Login individual (usuário + senha) para as páginas internas.
// Senhas guardadas só como hash PBKDF2; sessões em cookie HttpOnly.
import { DurableObject } from "cloudflare:workers";

const ITER = 100000;
const SESSION_DAYS = 30;
const MAX_FAILS = 5;
const LOCK_MIN = 15;

// Primeiro acesso: se não existir nenhum usuário, cria o administrador abaixo.
// (só o hash da senha fica aqui; a senha em si foi entregue ao dono)
const SEED_ADMIN = {
  username: "wellington",
  name: "Wellington Desiderá",
  role: "admin",
  active: true,
  rev: 2,
  salt: "e1c853c074fc2f017276eaea206150e5",
  hash: "ad9d27d621a915e8ffe61b5c97fdacdf0a20121058fd66cb51db488114552e5b",
};

const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
const unhex = (s) => new Uint8Array(s.match(/../g).map((h) => parseInt(h, 16)));

export async function hashPassword(password, saltHex) {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: unhex(saltHex), iterations: ITER }, key, 256);
  return hex(bits);
}
function randHex(n) {
  return hex(crypto.getRandomValues(new Uint8Array(n)));
}
export function genPassword() {
  const alpha = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ23456789";
  const r = crypto.getRandomValues(new Uint8Array(10));
  return [...r].map((b) => alpha[b % alpha.length]).join("");
}
export function slugUser(name) {
  return name.normalize("NFD").replace(/[̀-ͯ]/g, "").toLowerCase().replace(/[^a-z0-9]+/g, ".").replace(/^\.+|\.+$/g, "").slice(0, 32);
}
function safeEq(a, b) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}

export class AuthStore extends DurableObject {
  async seed() {
    const any = await this.ctx.storage.list({ prefix: "u:", limit: 1 });
    if (any.size === 0) {
      await this.ctx.storage.put("u:" + SEED_ADMIN.username, { ...SEED_ADMIN, created: Date.now() });
      await this.ctx.storage.put("meta:adminrev", SEED_ADMIN.rev);
      return;
    }
    // Recuperação do administrador: ao subir o número "rev" acima, a senha do
    // admin volta para a do seed (e o bloqueio por tentativas é limpo).
    const rev = (await this.ctx.storage.get("meta:adminrev")) || 1;
    if (rev < SEED_ADMIN.rev) {
      const cur = (await this.ctx.storage.get("u:" + SEED_ADMIN.username)) || { created: Date.now() };
      await this.ctx.storage.put("u:" + SEED_ADMIN.username, { ...cur, ...SEED_ADMIN, created: cur.created });
      await this.ctx.storage.delete("f:" + SEED_ADMIN.username);
      await this.killSessions(SEED_ADMIN.username);
      await this.ctx.storage.put("meta:adminrev", SEED_ADMIN.rev);
    }
  }
  async getUser(u) { return (await this.ctx.storage.get("u:" + u)) || null; }
  async listUsers() {
    const m = await this.ctx.storage.list({ prefix: "u:" });
    return [...m.values()].map(({ salt, hash, ...rest }) => rest);
  }
  async putUser(u, rec) { await this.ctx.storage.put("u:" + u, rec); }
  async delUser(u) { await this.ctx.storage.delete("u:" + u); await this.killSessions(u); }
  async killSessions(u) {
    const m = await this.ctx.storage.list({ prefix: "s:" });
    for (const [k, v] of m) if (v.user === u) await this.ctx.storage.delete(k);
  }
  async logAccess(u, name, ev, path) {
    const ts = Date.now();
    await this.ctx.storage.put("l:" + String(ts).padStart(15, "0") + randHex(2), { ts, user: u, name, ev, path });
    const rec = await this.getUser(u);
    if (rec) { rec.lastSeen = ts; if (ev === "página") rec.visits = (rec.visits || 0) + 1; await this.putUser(u, rec); }
    const n = ((await this.ctx.storage.get("meta:logn")) || 0) + 1;
    await this.ctx.storage.put("meta:logn", n);
    if (n % 200 === 0) {
      const keys = [...(await this.ctx.storage.list({ prefix: "l:" })).keys()];
      if (keys.length > 3000) {
        const old = keys.slice(0, keys.length - 2000);
        for (let i = 0; i < old.length; i += 100) await this.ctx.storage.delete(old.slice(i, i + 100));
      }
    }
  }
  async listLog(n) {
    const m = await this.ctx.storage.list({ prefix: "l:", reverse: true, limit: n });
    return [...m.values()];
  }
  async newSession(u) {
    const t = randHex(32);
    await this.ctx.storage.put("s:" + t, { user: u, exp: Date.now() + SESSION_DAYS * 864e5 });
    return t;
  }
  async getSession(t) {
    const s = await this.ctx.storage.get("s:" + t);
    if (!s) return null;
    if (s.exp < Date.now()) { await this.ctx.storage.delete("s:" + t); return null; }
    const u = await this.getUser(s.user);
    if (!u || !u.active) return null;
    return { username: u.username, name: u.name, role: u.role, mustChange: !!u.mustChange };
  }
  async delSession(t) { await this.ctx.storage.delete("s:" + t); }
  async locked(u) {
    const f = await this.ctx.storage.get("f:" + u);
    return f && f.until > Date.now() ? Math.ceil((f.until - Date.now()) / 60000) : 0;
  }
  async fail(u) {
    const f = (await this.ctx.storage.get("f:" + u)) || { n: 0, until: 0 };
    f.n += 1;
    if (f.n >= MAX_FAILS) { f.until = Date.now() + LOCK_MIN * 60000; f.n = 0; }
    await this.ctx.storage.put("f:" + u, f);
  }
  async clearFail(u) { await this.ctx.storage.delete("f:" + u); }
}

export function store(env) {
  return env.AUTH_STORE.get(env.AUTH_STORE.idFromName("acesso-desidera"));
}

const json = (o, status = 200, extra = {}) =>
  new Response(JSON.stringify(o), { status, headers: { "content-type": "application/json", "cache-control": "no-store", ...extra } });

export function getCookie(request, name) {
  const c = request.headers.get("cookie") || "";
  const m = c.match(new RegExp("(?:^|;\\s*)" + name + "=([^;]+)"));
  return m ? m[1] : null;
}
export async function currentUser(request, env) {
  const t = getCookie(request, "sid");
  if (!t || !/^[0-9a-f]{64}$/.test(t)) return null;
  return store(env).getSession(t);
}
const cookie = (t, maxAge) => `sid=${t}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`;

// Rotas /api/login, /api/logout, /api/me, /api/admin/*
export async function authRoutes(request, env, url) {
  const st = store(env);
  await st.seed();

  if (url.pathname === "/api/login" && request.method === "POST") {
    let b; try { b = await request.json(); } catch { return json({ error: "dados inválidos" }, 400); }
    const username = String(b.username || "").trim().toLowerCase();
    const password = String(b.password || "");
    if (!username || !password) return json({ error: "Informe usuário e senha." }, 400);
    const wait = await st.locked(username);
    if (wait) return json({ error: `Muitas tentativas. Tente de novo em ${wait} min.` }, 429);
    const u = await st.getUser(username);
    // calcula o hash mesmo se o usuário não existir (tempo parecido)
    const h = await hashPassword(password, u ? u.salt : "00".repeat(16));
    if (!u || !u.active || !safeEq(h, u.hash)) {
      if (u) await st.fail(username);
      return json({ error: "Usuário ou senha incorretos." }, 401);
    }
    await st.clearFail(username);
    u.lastLogin = Date.now();
    await st.putUser(username, u);
    await st.logAccess(username, u.name, "login", "/login");
    const t = await st.newSession(username);
    return json({ ok: true, name: u.name, role: u.role, mustChange: !!u.mustChange }, 200, { "set-cookie": cookie(t, SESSION_DAYS * 86400) });
  }

  if (url.pathname === "/api/logout") {
    const t = getCookie(request, "sid");
    if (t) await st.delSession(t);
    return new Response(null, { status: 302, headers: { location: "/login.html", "set-cookie": cookie("", 0), "cache-control": "no-store" } });
  }

  const me = await currentUser(request, env);
  if (url.pathname === "/api/me") return me ? json(me) : json({ error: "não autenticado" }, 401);


  if (url.pathname === "/api/change-password" && request.method === "POST") {
    if (!me) return json({ error: "não autenticado" }, 401);
    let b; try { b = await request.json(); } catch { return json({ error: "dados inválidos" }, 400); }
    const cur = String(b.current || ""), nova = String(b.password || "");
    const u = await st.getUser(me.username);
    if (!u) return json({ error: "usuário não encontrado" }, 404);
    if (!safeEq(await hashPassword(cur, u.salt), u.hash)) return json({ error: "A senha atual está incorreta." }, 400);
    if (nova.length < 8) return json({ error: "A nova senha precisa ter pelo menos 8 caracteres." }, 400);
    if (nova === cur) return json({ error: "Escolha uma senha diferente da atual." }, 400);
    u.salt = randHex(16);
    u.hash = await hashPassword(nova, u.salt);
    u.mustChange = false;
    await st.putUser(me.username, u);
    await st.killSessions(me.username);
    const t = await st.newSession(me.username);
    return json({ ok: true, role: u.role }, 200, { "set-cookie": cookie(t, SESSION_DAYS * 86400) });
  }

  if (url.pathname.startsWith("/api/admin/")) {
    if (!me) return json({ error: "não autenticado" }, 401);
    if (me.role !== "admin") return json({ error: "sem permissão" }, 403);

    if (url.pathname === "/api/admin/log" && request.method === "GET") {
      return json(await st.listLog(300));
    }
    if (url.pathname === "/api/admin/users" && request.method === "GET") {
      const list = await st.listUsers();
      list.sort((a, b) => a.name.localeCompare(b.name, "pt-BR"));
      return json(list);
    }
    if (url.pathname === "/api/admin/users" && request.method === "POST") {
      let b; try { b = await request.json(); } catch { return json({ error: "dados inválidos" }, 400); }
      const name = String(b.name || "").trim().slice(0, 80);
      if (!name) return json({ error: "Informe o nome." }, 400);
      let username = slugUser(String(b.username || name));
      if (!username) return json({ error: "Nome inválido." }, 400);
      if (await st.getUser(username)) return json({ error: "Já existe o usuário " + username + "." }, 409);
      const custom = b.password ? String(b.password) : "";
      if (custom && custom.length < 8) return json({ error: "A senha precisa ter pelo menos 8 caracteres." }, 400);
      const password = custom || genPassword();
      const salt = randHex(16);
      const rec = { username, name, role: b.admin ? "admin" : "corretor", active: true, mustChange: true, salt, hash: await hashPassword(password, salt), created: Date.now() };
      await st.putUser(username, rec);
      return json({ ok: true, username, name, password });
    }
    if (url.pathname === "/api/admin/users/bulk" && request.method === "POST") {
      let b; try { b = await request.json(); } catch { return json({ error: "dados inválidos" }, 400); }
      const linhas = (Array.isArray(b.lines) ? b.lines : []).map((l) => String(l).trim()).filter(Boolean).slice(0, 200);
      if (!linhas.length) return json({ error: "Cole pelo menos um nome." }, 400);
      const out = [];
      for (const l of linhas) {
        const [nomeRaw, senhaRaw] = l.split(";");
        const name = (nomeRaw || "").trim().slice(0, 80);
        const username = slugUser(name);
        if (!username) { out.push({ name: l, status: "nome inválido" }); continue; }
        if (await st.getUser(username)) { out.push({ name, username, status: "já existe" }); continue; }
        const custom = (senhaRaw || "").trim();
        if (custom && custom.length < 8) { out.push({ name, username, status: "senha curta (mín. 8)" }); continue; }
        const password = custom || genPassword();
        const salt = randHex(16);
        await st.putUser(username, { username, name, role: "corretor", active: true, mustChange: true, salt, hash: await hashPassword(password, salt), created: Date.now() });
        out.push({ name, username, password, status: "criado" });
      }
      return json({ ok: true, results: out });
    }
    const m = url.pathname.match(/^\/api\/admin\/users\/([a-z0-9.]+)\/(reset|block|unblock|delete)$/);
    if (m && request.method === "POST") {
      const [, uname, action] = m;
      const u = await st.getUser(uname);
      if (!u) return json({ error: "usuário não encontrado" }, 404);
      if (uname === me.username && (action === "block" || action === "delete")) return json({ error: "Você não pode bloquear ou apagar o próprio acesso." }, 400);
      if (action === "reset") {
        let b2 = {}; try { b2 = await request.json(); } catch {}
        const custom = b2.password ? String(b2.password) : "";
        if (custom && custom.length < 8) return json({ error: "A senha precisa ter pelo menos 8 caracteres." }, 400);
        const password = custom || genPassword();
        u.salt = randHex(16);
        u.hash = await hashPassword(password, u.salt);
        u.active = true;
        u.mustChange = true;
        await st.putUser(uname, u);
        await st.killSessions(uname);
        await st.clearFail(uname);
        return json({ ok: true, username: uname, password });
      }
      if (action === "block") { u.active = false; await st.putUser(uname, u); await st.killSessions(uname); return json({ ok: true }); }
      if (action === "unblock") { u.active = true; await st.putUser(uname, u); await st.clearFail(uname); return json({ ok: true }); }
      if (action === "delete") { await st.delUser(uname); return json({ ok: true }); }
    }
    return json({ error: "rota não encontrada" }, 404);
  }
  return null;
}

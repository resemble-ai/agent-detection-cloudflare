import assert from "node:assert/strict";
import { test } from "node:test";
import worker, { VERSION, handle, issuePass, readPass, issueNonce, ipScope, isProtected, config, resetSettingsForTests, cspNonce, keepPrivate } from "../src/worker.js";

const SECRET = "sk_ident_secret_for_tests";
const env = { RAD_GATEWAY_URL: "https://rad.example/", RAD_SITE_KEY: "pk_live_testkey123", RAD_SITE_SECRET: SECRET };
const enforce = { ...env, RAD_MODE: "enforce", RAD_PROTECT: "/login, /api/*, POST *" };
const html = () => new Response("<html></html>", { headers: { "content-type": "text/html; charset=utf-8", "x-origin": "1" } });
const ctx = () => { const waits = []; return { waits, waitUntil: (p) => waits.push(p) }; };
const IP = "1.2.3.4";
const CHROME = { "user-agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36",
                 accept: "text/html", "sec-fetch-dest": "document", "cf-connecting-ip": IP };

// Settings fetches are kept apart from what the Worker reports, so each test sees only the calls it's about.
function withGateway(fn, reply = () => new Response("{}"), dashboard = () => new Response(JSON.stringify({ managed: false, ttl: 300 }))) {
  return async () => {
    const sent = [], fetched = [], real = globalThis.fetch;
    resetSettingsForTests();
    globalThis.fetch = async (url, init) => {
      if (String(url).endsWith("/v1/edge/config")) { fetched.push({ url: String(url), init }); return dashboard(); }
      sent.push({ url: String(url), init });
      return reply(String(url), init);
    };
    try { await fn(sent, fetched); } finally { globalThis.fetch = real; resetSettingsForTests(); }
  };
}
const page = (path = "/pricing?x=1", headers = {}, init = {}) => new Request(`https://shop.example${path}`, { headers, ...init });
const withPass = async (outcome, ip = IP, ua = CHROME["user-agent"]) => `__Host-rad_pass=${await issuePass(SECRET, outcome, "sid1", ip, ua)}`;
const withNonce = async (ip = IP, ua = CHROME["user-agent"]) => `__Host-rad_n=${await issueNonce(SECRET, ip, ua)}`;
const reports = (sent) => sent.filter((s) => s.url.endsWith("/v1/page-requests")).map((s) => JSON.parse(s.init.body).requests[0]);

test("a page is answered and reported, with its cookie and what it would do", withGateway(async (sent) => {
  const c = ctx();
  const out = await handle(page("/pricing?x=1", { "user-agent": "UA", "signature-agent": '"https://chatgpt.com"', cookie: "a=b", authorization: "Bearer c", "cf-connecting-ip": IP }), env, c, async () => html());
  assert.equal(await out.text(), "<html></html>");
  assert.equal(out.headers.get("x-origin"), "1");
  const id = out.headers.getSetCookie().find((c) => c.startsWith("rad_pr=")).match(/^rad_pr=([a-f0-9]{32}); Path=\/; Max-Age=120; SameSite=Lax; Secure$/)[1];
  await Promise.all(c.waits);
  assert.equal(sent[0].url, "https://rad.example/v1/page-requests");
  assert.equal(sent[0].init.headers["x-agent-detection-secret"], SECRET);
  const [request] = reports(sent);
  assert.equal(request.id, id);
  assert.equal(request.ip, IP);
  assert.equal(request.pass, "none");
  assert.equal(request.protected, false);
  assert.equal(request.headers.cookie, undefined);
  assert.equal(request.headers.authorization, undefined);
}));

test("watch mode never blocks, even an agent on a protected path", withGateway(async (sent) => {
  const c = ctx();
  const out = await handle(page("/login", { ...CHROME, cookie: await withPass("agent") }), { ...env, RAD_PROTECT: "/login" }, c, async () => html());
  assert.equal(out.status, 200);
  await Promise.all(c.waits);
  const [request] = reports(sent);
  assert.equal(request.pass, "agent");
  assert.equal(request.protected, true);
}));

test("watch mode reports protected API calls and form posts too, so the dashboard shows what enforce would stop", withGateway(async (sent) => {
  const c = ctx();
  const json = async () => new Response('{"ok":true}', { headers: { "content-type": "application/json" } });
  const out = await handle(page("/api/transfer", { "user-agent": "curl/8" }, { method: "POST", body: "{}" }), { ...env, RAD_PROTECT: "POST /api/*" }, c, json);
  assert.equal(out.status, 200);
  assert.equal(await out.text(), '{"ok":true}');
  const agent = await handle(page("/api/transfer", { ...CHROME, cookie: await withPass("agent") }, { method: "POST", body: "{}" }), { ...env, RAD_PROTECT: "POST /api/*" }, c, json);
  assert.equal(agent.status, 200);
  await handle(page("/api/open", { "user-agent": "curl/8" }, { method: "POST", body: "{}" }), { ...env, RAD_PROTECT: "/login" }, c, json);
  await Promise.all(c.waits);
  const sentNow = reports(sent);
  assert.deepEqual(sentNow.map((r) => [r.method, r.protected, r.pass, r.document]), [["POST", true, "none", false], ["POST", true, "agent", false]]);
}));

test("enforce: an agent's pass is blocked on a protected path, without asking anyone", withGateway(async (sent) => {
  let reached = false;
  const c = ctx();
  const out = await handle(page("/login", { ...CHROME, cookie: await withPass("agent") }), enforce, c, async () => { reached = true; return html(); });
  assert.equal(out.status, 403);
  assert.match(out.headers.get("x-rad-edge"), /block; reason=rad_verdict/);
  assert.equal(reached, false);
  await Promise.all(c.waits);
  assert.equal(sent.filter((s) => s.url.endsWith("/v1/edge/decide")).length, 0);
  assert.equal(reports(sent)[0].enforced, "block:rad_verdict");
}));

test("enforce: a person's pass goes straight through", withGateway(async (sent) => {
  const out = await handle(page("/login", { ...CHROME, cookie: await withPass("human") }), enforce, ctx(), async () => html());
  assert.equal(out.status, 200);
  assert.equal(sent.filter((s) => s.url.endsWith("/v1/edge/decide")).length, 0);
}));

test("enforce: unprotected paths are never held up", withGateway(async (sent) => {
  const out = await handle(page("/pricing", { ...CHROME, cookie: await withPass("agent") }), enforce, ctx(), async () => html());
  assert.equal(out.status, 200);
}));

test("enforce: no pass asks RAD-S1, and a challenge is a page that runs our script", withGateway(async (sent) => {
  const out = await handle(page("/login", CHROME), enforce, ctx(), async () => html());
  assert.equal(out.status, 403);
  assert.match(out.headers.get("x-rad-edge"), /challenge; reason=no_pass/);
  const body = await out.text();
  assert.match(body, /src="\/__rad\/sdk.js" data-resemble-key="pk_live_testkey123" data-resemble-endpoint="\/__rad\/v1\/events"/);
  const asked = JSON.parse(sent.find((s) => s.url === "https://rad.example/v1/edge/decide").init.body);
  assert.equal(asked.ip, IP);
  assert.equal(asked.headers.cookie, undefined);
}, (url) => new Response(JSON.stringify(url.endsWith("/decide") ? { success: true, action: "challenge", reason: "no_pass" } : {}))));

test("enforce: a challenge on an API call is a plain block", withGateway(async () => {
  const out = await handle(page("/api/transfer", { ...CHROME, accept: "application/json", "sec-fetch-dest": "empty" }, { method: "POST", body: "{}" }), enforce, ctx(), async () => html());
  assert.equal(out.status, 403);
  assert.equal(out.headers.get("content-type"), "application/json");
  assert.equal((await out.json()).reason, "no_pass");
}, () => new Response(JSON.stringify({ action: "challenge", reason: "no_pass" }))));

test("enforce: a blocked claim and a verified crawler", withGateway(async () => {
  const blocked = await handle(page("/login", { "user-agent": "curl/8.0", "cf-connecting-ip": IP }), enforce, ctx(), async () => html());
  assert.equal(blocked.status, 403);
  assert.match(blocked.headers.get("x-rad-edge"), /http_client/);
}, () => new Response(JSON.stringify({ action: "block", reason: "http_client" }))));

test("enforce: RAD-S1 unreachable lets the request through", withGateway(async () => {
  const out = await handle(page("/login", CHROME), enforce, ctx(), async () => html());
  assert.equal(out.status, 200);
}, () => { throw new Error("down"); }));

test("batches are relayed with the visitor's address and come back with a pass", withGateway(async (sent) => {
  const request = new Request("https://shop.example/__rad/v1/events?z=1", { method: "POST", body: "gz", headers: { ...CHROME, origin: "https://shop.example", cookie: `s=1; ${await withNonce()}`, "content-type": "application/json" } });
  const out = await handle(request, env, ctx(), async () => assert.fail("origin is never called"));
  assert.equal(out.status, 200);
  const relayed = sent[0];
  assert.equal(relayed.url, "https://rad.example/v1/edge/events?z=1");
  assert.equal(relayed.init.headers.get("x-rad-visitor-ip"), IP);
  assert.equal(relayed.init.headers.get("x-agent-detection-secret"), SECRET);
  assert.equal(relayed.init.headers.get("origin"), "https://shop.example");
  assert.equal(relayed.init.headers.get("cookie"), null);
  const cookie = out.headers.get("set-cookie");
  assert.match(cookie, /^__Host-rad_pass=[^;]+; Path=\/; Max-Age=86400; Secure; HttpOnly; SameSite=Lax$/);
  const held = await readPass(SECRET, cookie.split(";")[0], IP, CHROME["user-agent"]);
  assert.equal(held.state, "agent");
  assert.equal(relayed.init.headers.get("x-rad-edge-unproven"), null);
}, () => new Response(JSON.stringify({ session_id: "s", settled: "agent", need_env: false }), { headers: { "content-type": "application/json" } })));

test("a batch with no verdict yet gets a pending pass", withGateway(async () => {
  const request = new Request("https://shop.example/__rad/v1/events", { method: "POST", body: "{}", headers: { ...CHROME, cookie: await withNonce() } });
  const out = await handle(request, env, ctx(), async () => html());
  assert.equal((await readPass(SECRET, out.headers.get("set-cookie").split(";")[0], IP, CHROME["user-agent"])).state, "pending");
}, () => new Response(JSON.stringify({ session_id: "s", settled: null, need_env: false }))));

test("no first pass until RAD-S1 has the browser's fingerprint", withGateway(async () => {
  const request = new Request("https://shop.example/__rad/v1/events", { method: "POST", body: "{}", headers: { ...CHROME, cookie: await withNonce() } });
  const out = await handle(request, env, ctx(), async () => html());
  assert.equal(out.status, 200);
  assert.equal(out.headers.get("set-cookie"), null);
}, () => new Response(JSON.stringify({ session_id: "s", settled: null, need_env: true }))));

test("a pass can't be forged, moved to another network or browser, or kept past its time", async () => {
  const UA = CHROME["user-agent"];
  const good = await issuePass(SECRET, "human", "s", IP, UA);
  assert.equal((await readPass(SECRET, `__Host-rad_pass=${good}`, IP, UA)).state, "human");
  assert.equal((await readPass("another_secret_here", `__Host-rad_pass=${good}`, IP, UA)).state, "invalid");
  assert.equal((await readPass(SECRET, `__Host-rad_pass=${good}`, "5.6.7.8", UA)).state, "moved");
  assert.equal((await readPass(SECRET, `__Host-rad_pass=${good}`, IP, "curl/8")).state, "moved");
  const [body, sig] = (await issuePass(SECRET, "agent", "s", IP, UA)).split(".");
  const forged = Buffer.from(JSON.stringify({ ...JSON.parse(Buffer.from(body, "base64url")), o: "human" })).toString("base64url");
  assert.equal((await readPass(SECRET, `__Host-rad_pass=${forged}.${sig}`, IP, UA)).state, "invalid");
  const nonceAsPass = (await withNonce()).replace("__Host-rad_n", "__Host-rad_pass");
  assert.equal((await readPass(SECRET, nonceAsPass, IP, UA)).state, "invalid");
  const old = await issuePass(SECRET, "human", "s", IP, UA, Date.now() - 9 * 3600e3);
  assert.equal((await readPass(SECRET, `__Host-rad_pass=${old}`, IP, UA)).state, "expired");
  assert.equal((await readPass(SECRET, "", IP, UA)).state, "none");
});

test("a batch from a client that never loaded a page gets no pass, and is flagged", withGateway(async (sent) => {
  const request = new Request("https://shop.example/__rad/v1/events", { method: "POST", body: "{}", headers: CHROME });
  const out = await handle(request, env, ctx(), async () => html());
  assert.equal(out.status, 200);
  assert.equal(out.headers.get("set-cookie"), null);
  assert.equal(sent[0].init.headers.get("x-rad-edge-unproven"), "1");
}, () => new Response(JSON.stringify({ session_id: "s", settled: null }))));

test("a nonce from another network earns nothing", withGateway(async () => {
  const request = new Request("https://shop.example/__rad/v1/events", { method: "POST", body: "{}", headers: { ...CHROME, cookie: await withNonce("9.9.9.9") } });
  const out = await handle(request, env, ctx(), async () => html());
  assert.equal(out.headers.get("set-cookie"), null);
}, () => new Response(JSON.stringify({ session_id: "s", settled: null }))));

test("a held pass renews itself without a nonce", withGateway(async () => {
  const request = new Request("https://shop.example/__rad/v1/events", { method: "POST", body: "{}", headers: { ...CHROME, cookie: await withPass("pending") } });
  const out = await handle(request, env, ctx(), async () => html());
  assert.equal((await readPass(SECRET, out.headers.get("set-cookie").split(";")[0], IP, CHROME["user-agent"])).state, "human");
}, () => new Response(JSON.stringify({ session_id: "s", settled: "human" }))));

test("oversized batches are refused before they're read", withGateway(async (sent) => {
  const request = new Request("https://shop.example/__rad/v1/events", { method: "POST", body: "x".repeat(600 * 1024), headers: CHROME });
  const out = await handle(request, env, ctx(), async () => html());
  assert.equal(out.status, 413);
  assert.equal(sent.length, 0);
}));

test("pages without a pass get the nonce; pages with one aren't reported", withGateway(async (sent) => {
  const c1 = ctx();
  const fresh = await handle(page("/pricing", CHROME), env, c1, async () => html());
  assert.match(fresh.headers.get("set-cookie"), /__Host-rad_n=[^;]+; Path=\/; Max-Age=600; Secure; HttpOnly; SameSite=Lax/);
  await Promise.all(c1.waits);
  const c2 = ctx();
  const known = await handle(page("/pricing", { ...CHROME, cookie: await withPass("human") }), env, c2, async () => html());
  assert.equal(known.headers.get("set-cookie"), null);
  assert.equal(c2.waits.length, 0);
  assert.equal(reports(sent).length, 1);
}));

test("a form post without a pass gets a check page that goes back to the form", withGateway(async () => {
  const out = await handle(page("/login", { ...CHROME, "sec-fetch-dest": "document" }, { method: "POST", body: "u=a" }), enforce, ctx(), async () => html());
  assert.equal(out.status, 403);
  const body = await out.text();
  assert.match(body, /location\.replace\(document\.referrer/);
  assert.match(out.headers.get("set-cookie"), /__Host-rad_n=/);
}, () => new Response(JSON.stringify({ action: "challenge", reason: "no_pass" }))));

test("a reason from the gateway can't inject anything", withGateway(async () => {
  const out = await handle(page("/login", CHROME), enforce, ctx(), async () => html());
  assert.match(out.headers.get("x-rad-edge"), /reason=unknown$/);
  assert.doesNotMatch(await out.text(), /<img/);
}, () => new Response(JSON.stringify({ action: "challenge", reason: "<img src=x onerror=alert(1)>" }))));

test("a misconfigured key or short secret turns the Worker off", withGateway(async (sent) => {
  for (const e of [{ ...env, RAD_SITE_KEY: "sk_live_x" }, { ...env, RAD_SITE_SECRET: "short" }, { ...env, RAD_GATEWAY_URL: "http://plain.example" }]) {
    const original = html();
    assert.equal(await handle(page(), e, ctx(), async () => original), original);
  }
  assert.equal(sent.length, 0);
}));

test("an IPv6 pass survives a new address in the same /64", async () => {
  assert.equal(ipScope("2001:db8:1:2::5"), ipScope("2001:0db8:0001:0002:aaaa:bbbb:cccc:dddd"));
  const p = await issuePass(SECRET, "human", "s", "2001:db8:1:2::5", "UA");
  assert.equal((await readPass(SECRET, `__Host-rad_pass=${p}`, "2001:db8:1:2:ffff::1", "UA")).state, "human");
  assert.equal((await readPass(SECRET, `__Host-rad_pass=${p}`, "2001:db8:1:3::5", "UA")).state, "moved");
});

test("protected paths", () => {
  const { protect } = config(enforce);
  assert.ok(isProtected("GET", "/login", protect));
  assert.ok(!isProtected("GET", "/login/help", protect));
  assert.ok(isProtected("GET", "/api/v1/x", protect));
  assert.ok(isProtected("POST", "/anything", protect));
  assert.ok(!isProtected("GET", "/anything", protect));
});

test("images and scripts are left alone", withGateway(async (sent) => {
  const c = ctx();
  const image = new Response("x", { headers: { "content-type": "image/png" } });
  const out = await handle(page("/a.png"), env, c, async () => image);
  assert.equal(out, image);
  assert.equal(sent.length + c.waits.length, 0);
}));

test("a form post isn't reported", withGateway(async (sent) => {
  const c = ctx();
  await handle(new Request("https://shop.example/submit", { method: "POST", body: "email=a" }), env, c, async () => html());
  assert.equal(sent.length + c.waits.length, 0);
}));

test("the gateway failing can't touch the page", withGateway(async () => {
  const c = ctx();
  const out = await handle(page(), env, c, async () => html());
  assert.equal(out.status, 200);
  await Promise.all(c.waits);
}, () => { throw new Error("gateway down"); }));

test("off, or no key and secret, means nothing changes", withGateway(async (sent) => {
  for (const e of [{}, { ...env, RAD_MODE: "off" }]) {
    const original = html();
    assert.equal(await handle(page(), e, ctx(), async () => original), original);
  }
  assert.equal(sent.length, 0);
}));

test("protected paths can't be dodged by encoding, case, slashes, dot segments or ;params", () => {
  const rules = [{ method: null, path: "/crud/*" }, { method: null, path: "/login" }, { method: "POST", path: "/api/*" }, { method: "GET", path: "/account" }];
  const yes = [["GET", "/%63rud/users/"], ["GET", "/%2563rud/users/"], ["GET", "/CRUD/users/"], ["GET", "//crud/users/"], ["GET", "/x/../crud/users/"],
    ["GET", "/crud/users;jsessionid=1"], ["GET", "/crud"], ["GET", "/login/"], ["GET", "/LOGIN"], ["GET", "/log%69n"], ["POST", "/API/x"], ["HEAD", "/account"]];
  const no = [["GET", "/crudx"], ["GET", "/login2"], ["GET", "/"], ["GET", "/api/x"], ["GET", "/%E0%A4%A"]];
  for (const [m, p] of yes) assert.equal(isProtected(m, p, rules), true, `${m} ${p} should be protected`);
  for (const [m, p] of no) assert.equal(isProtected(m, p, rules), false, `${m} ${p} should not be protected`);
});


// ------------------------------------------------------------------ 1.1: settings from the dashboard, health, CSP, caching

const managed = (over = {}) => () => new Response(JSON.stringify({ managed: true, ttl: 30, mode: "enforce", protect: ["/login"], hostnames: ["shop.example"], inject: true, rev: 5, ...over }));

test("dashboard settings replace the Worker's own and are fetched once per isolate", withGateway(async (sent, fetched) => {
  // The Worker's variables say watch with nothing protected; the dashboard says enforce /login.
  let out = await handle(page("/login", { "user-agent": "curl/8", "cf-connecting-ip": IP }), env, ctx(), async () => html());
  assert.equal(out.status, 403);
  out = await handle(page("/login", { "user-agent": "curl/8", "cf-connecting-ip": IP }), env, ctx(), async () => html());
  assert.equal(fetched.length, 1);
  assert.equal(fetched[0].init.headers["x-agent-detection-secret"], SECRET);
}, (url) => new Response(JSON.stringify(url.endsWith("/v1/edge/decide") ? { action: "block", reason: "http_client" } : {})), managed()));

test("RAD_MODE=off on the Worker beats the dashboard", withGateway(async (sent, fetched) => {
  let reached = false;
  const out = await handle(page("/login", { "user-agent": "curl/8" }), { ...env, RAD_MODE: "off" }, ctx(), async () => { reached = true; return html(); });
  assert.equal(out.status, 200);
  assert.equal(reached, true);
  assert.equal(fetched.length + sent.length, 0);
}, undefined, managed()));

test("the dashboard can switch the Worker off", withGateway(async (sent) => {
  const c = ctx();
  const out = await handle(page("/login", { ...CHROME, cookie: "__Host-rad_n=x; a=b" }), env, c, async (req) => { assert.equal(req.headers.get("cookie"), "a=b"); return html(); });
  assert.equal(out.status, 200);
  assert.equal(await out.text(), "<html></html>");
  assert.equal(out.headers.getSetCookie().length, 0);
  await Promise.all(c.waits);
  assert.equal(sent.length, 0);
}, undefined, managed({ mode: "off", protect: [] })));

test("hosts outside the chosen hostnames are left alone", withGateway(async (sent) => {
  const req = new Request("https://other.example/login", { headers: { "user-agent": "curl/8" } });
  const out = await handle(req, env, ctx(), async () => html());
  assert.equal(out.status, 200);
  assert.equal(sent.length, 0);
}, undefined, managed()));

test("RAD-S1 down: the Worker falls back to its own variables and never blocks a page", withGateway(async () => {
  const out = await handle(page("/login", { "user-agent": "curl/8" }), env, ctx(), async () => html());
  assert.equal(out.status, 200);
}, () => { throw new Error("down"); }, () => { throw new Error("down"); }));

test("the health check proves the secret without revealing it, and works when switched off", withGateway(async () => {
  const c = "ab".repeat(16);
  const reply = await (await handle(page(`/__rad/health?c=${c}`), env, ctx(), async () => html())).json();
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(SECRET), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const want = Buffer.from(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(`rad-edge-health-v1.shop.example.${c}`))).toString("base64url");
  assert.deepEqual(reply, { version: VERSION, host: "shop.example", mode: "off", rev: 5, managed: true, proof: want });
  const bare = await (await handle(page("/__rad/health"), env, ctx(), async () => html())).json();
  assert.deepEqual(bare, { version: VERSION });
}, undefined, managed({ mode: "off", protect: [] })));

test("our cookies never reach the site's server", withGateway(async () => {
  const cookie = `${await withPass("human")}; session=abc; rad_pr=1; __Host-rad_n=2`;
  await handle(page("/pricing", { ...CHROME, cookie }), env, ctx(), async (req) => { assert.equal(req.headers.get("cookie"), "session=abc"); return html(); });
}));

test("the tag takes the page's CSP nonce", () => {
  const r = (csp) => new Response("", { headers: { "content-security-policy": csp } });
  assert.equal(cspNonce(r("default-src 'self'; script-src 'self' 'nonce-AbC123+/=xyz' 'strict-dynamic'")), "AbC123+/=xyz");
  assert.equal(cspNonce(r("script-src-elem 'nonce-elem12345'; script-src 'nonce-other12345'")), "elem12345");
  assert.equal(cspNonce(r("default-src 'nonce-dflt12345'")), "dflt12345");
  assert.equal(cspNonce(r("script-src 'self'")), "");
  assert.equal(cspNonce(r("script-src 'nonce-\"><x'")), "");
});

test("a page we add cookies to can't be kept by a shared cache", () => {
  const h = (v) => { const x = new Headers(v ? { "cache-control": v } : {}); keepPrivate(x); return x.get("cache-control"); };
  assert.equal(h("public, max-age=600, s-maxage=3600"), "private, max-age=600");
  assert.equal(h("no-store"), "no-store");
  assert.equal(h("private, max-age=0"), "private, max-age=0");
  assert.equal(h(null), null);
});

test("a secret RAD-S1 no longer accepts switches the Worker off", withGateway(async (sent) => {
  let reached = false;
  const c = ctx();
  const out = await handle(page("/login", { "user-agent": "curl/8", cookie: await withPass("agent") }), enforce, c, async () => { reached = true; return html(); });
  assert.equal(out.status, 200);
  assert.equal(reached, true);
  await Promise.all(c.waits);
  assert.equal(sent.length, 0);
}, undefined, () => new Response("{}", { status: 401 })));

// ------------------------------------------------------------------ RAD-S1 failing must never reach visitors

test("a RAD-S1 that can't give settings is asked once, then left alone for a while", withGateway(async (sent, fetched) => {
  for (let i = 0; i < 5; i++) {
    const out = await handle(page("/", CHROME), enforce, ctx(), async () => html());
    assert.equal(out.status, 200);
  }
  assert.equal(fetched.length, 1);
}, () => new Response("{}"), () => { throw new Error("timed out"); }));

test("after RAD-S1 fails to decide, protected requests go through without asking it again", withGateway(async (sent) => {
  for (let i = 0; i < 4; i++) {
    const out = await handle(page("/login", { ...CHROME, "user-agent": `UA ${i}` }), enforce, ctx(), async () => html());
    assert.equal(out.status, 200);
  }
  assert.equal(sent.filter((s) => s.url.endsWith("/v1/edge/decide")).length, 1);
}, (url) => (url.endsWith("/v1/edge/decide") ? new Response("oops", { status: 502 }) : new Response("{}"))));

test("a decide answer that isn't an answer counts as RAD-S1 being down", withGateway(async (sent) => {
  for (const ua of ["curl/1", "curl/2"]) {
    const out = await handle(page("/login", { "user-agent": ua }), enforce, ctx(), async () => html());
    assert.equal(out.status, 200);
  }
  assert.equal(sent.filter((s) => s.url.endsWith("/v1/edge/decide")).length, 1);
}, (url) => (url.endsWith("/v1/edge/decide") ? new Response("null") : new Response("{}"))));

test("our script is cached only when it's good; otherwise it's a harmless 503", withGateway(async () => {
  const bad = await handle(page("/__rad/sdk.js"), env, ctx(), async () => html());
  assert.equal(bad.status, 503);
  assert.equal(bad.headers.get("cache-control"), "no-store");
}, (url) => (url.endsWith("/sdk/agent-detection.js") ? new Response("Internal Server Error", { status: 500 }) : new Response("{}"))));

test("our script, when RAD-S1 serves it", withGateway(async (sent) => {
  const good = await handle(page("/__rad/sdk.js"), env, ctx(), async () => html());
  assert.equal(good.status, 200);
  assert.equal(await good.text(), "/*sdk*/");
  assert.equal(good.headers.get("cache-control"), "public, max-age=300");
  assert.deepEqual(sent[0].init.cf.cacheTtlByStatus, { "200-299": 300, "300-599": 0 });
  assert.ok(sent[0].init.signal);
}, () => new Response("/*sdk*/")));

test("our script unreachable is a 503, not an error page", withGateway(async () => {
  const out = await handle(page("/__rad/sdk.js"), env, ctx(), async () => html());
  assert.equal(out.status, 503);
}, () => { throw new Error("down"); }));

test("batches give up on RAD-S1 after a few seconds", withGateway(async (sent) => {
  const out = await handle(page("/__rad/v1/events", { ...CHROME, "content-type": "application/json" }, { method: "POST", body: "{}" }), env, ctx(), async () => html());
  assert.equal(out.status, 200);
  assert.ok(sent.find((s) => s.url.endsWith("/v1/edge/events")).init.signal);
}));

test("if anything in the Worker throws, Cloudflare passes the request to the site", withGateway(async () => {
  let passed = false;
  const c = { ...ctx(), passThroughOnException: () => { passed = true; } };
  const out = await worker.fetch(new Request("https://shop.example/"), {}, c);
  assert.equal(out.status, 200);
  assert.equal(passed, true);
}));

test("the built-in gateway is Resemble's own address", () => {
  assert.equal(config({ RAD_SITE_KEY: "pk_live_testkey123", RAD_SITE_SECRET: SECRET }).gateway, "https://rad.resemble.ai");
});

// A tiny stand-in for Cloudflare's per-data-centre cache, shared by every isolate there.
function fakeCaches() {
  const held = new Map();
  return { default: {
    match: async (req) => { const v = held.get(req.url); return v ? new Response(v) : undefined; },
    put: async (req, res) => { held.set(req.url, await res.text()); },
  } };
}

test("RAD-S1 failing in one isolate spares the other isolates in the data centre", withGateway(async (sent, fetched) => {
  const real = globalThis.caches;
  globalThis.caches = fakeCaches();
  try {
    const first = ctx();
    assert.equal((await handle(page("/login", { "user-agent": "curl/1" }), enforce, first, async () => html())).status, 200);
    await Promise.all(first.waits);
    resetSettingsForTests();   // a fresh isolate: nothing in memory, the data centre's cache still there
    const second = ctx();
    assert.equal((await handle(page("/login", { "user-agent": "curl/2" }), enforce, second, async () => html())).status, 200);
    await Promise.all(second.waits);
    assert.equal(sent.filter((s) => s.url.endsWith("/v1/edge/decide")).length, 1);
    assert.equal(fetched.length, 1);
  } finally { globalThis.caches = real; }
}, (url) => (url.endsWith("/v1/edge/decide") ? new Response("down", { status: 503 }) : new Response("{}")), () => { throw new Error("timed out"); }));

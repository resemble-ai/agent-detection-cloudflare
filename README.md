<p align="center"><img src=".github/assets/banner-agents-edge.png" alt="Resemble × Cloudflare: detect AI agents at the edge" width="100%"></p>

# Resemble Agent Detection for Cloudflare

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/resemble-ai/agent-detection-cloudflare)

One Cloudflare Worker that runs Resemble Agent Detection in front of your site. You don't change your site's code.

- **Adds our script for you.** The Worker adds the Agent Detection script to every HTML page and serves it from your own domain, under `/__rad/`. Your Content Security Policy needs no new hosts.
- **Blocks agents at the edge.** On the paths you protect, it blocks visits Agent Detection has called agents. It also blocks requests that announce themselves as agents or aren't browsers, unless they're verified (by [Web Bot Auth](https://datatracker.ietf.org/wg/webbotauth/about/) or a crawler's published addresses). Every other request without a pass gets a short check page.
- **Watch first.** In `watch` mode it blocks nothing and records what it would have done.
- **Never breaks a page.** If the Worker hits an error, Cloudflare hands the request to your site as if the Worker weren't there. If Resemble is slow or down, requests go through after at most 1.5 s, and only the first visitor in each Cloudflare data centre waits; the rest aren't held up.
- **Checks itself.** `GET /__rad/health` on your site returns the Worker's version, so you can see it's in front of your site.

> **Pilot.** This version runs against Resemble's pilot server, which only knows Resemble pilot projects. Keys from app.resemble.ai don't work with it yet. Ask your Resemble contact for a pilot site key and identity secret.

## Install

### With the button

1. In [Resemble Agent Detection](https://app.resemble.ai/hub/agent-detection), open your project, then **Install → At the edge → Deploy it yourself**. Enter the hostname the Worker will sit in front of. Resemble shows every value the next step asks for, each under its field name, with a Copy button.
2. Click **Deploy to Cloudflare** (here or in Resemble), sign in to Cloudflare, and paste each value into the field of the same name.
3. In Cloudflare, open **Workers & Pages → resemble-agent-detection → Settings → Domains & Routes**. Add a route for your site, such as `www.example.com/*`. The hostname needs the orange cloud (proxied).
4. Back in Resemble, open your site once and click **Check now** to verify. Then you can switch to enforce.

### With Wrangler

```sh
git clone https://github.com/resemble-ai/agent-detection-cloudflare
cd agent-detection-cloudflare
npm install
# Edit wrangler.jsonc: set RAD_SITE_KEY, RAD_PROTECT and your route.
npx wrangler secret put RAD_SITE_SECRET
npx wrangler deploy
```

Start in `watch` mode. When the results look right, set `RAD_MODE` to `enforce` and deploy again.

## Settings

| Variable | What it does |
| --- | --- |
| `RAD_SITE_KEY` | Your publishable key, `pk_live_...` |
| `RAD_SITE_SECRET` | Secret. The Worker secret Resemble shows under **Deploy it yourself** (your project's identity secret also works). If it or the key is missing, the Worker passes every request through untouched |
| `RAD_MODE` | `watch` (default) records only. `enforce` acts on protected paths. `off` passes everything through, so it's your kill switch, and it always wins |
| `RAD_PROTECT` | Comma-separated paths. `/login` matches that path exactly, `/api/*` matches everything under `/api/`, and `*` matches every path. Put a method in front, as in `POST *`, to limit a rule to that method. Empty protects nothing |
| `RAD_HOSTNAMES` | Optional. Comma-separated hostnames the Worker acts on. Requests for any other hostname pass through untouched. Empty means every hostname the Worker's routes send it |
| `RAD_INJECT` | `false` if you add the script tag yourself. Then set the tag's `data-resemble-endpoint` to `/__rad/v1/events` |
| `RAD_GATEWAY_URL` | The Resemble server the Worker talks to |
| `RAD_DEBUG` | `true` adds an `x-rad-edge` header to every page, showing the pass and the decision |

Example: `RAD_PROTECT = "/login, /signup, /checkout/*, POST /api/*"`

### Settings from the Resemble dashboard

The Worker asks Resemble for its settings every 30 seconds or so. If your project's Cloudflare settings are managed in the Resemble dashboard, they replace `RAD_MODE`, `RAD_PROTECT`, `RAD_HOSTNAMES` and `RAD_INJECT`, with one exception: `RAD_MODE = "off"` here always wins, so you can switch the Worker off from Cloudflare at any time. If Resemble stops accepting the Worker's secret, the Worker switches itself off and passes everything through. Without dashboard settings, the variables above apply.

## On a protected path

| The request | What happens |
| --- | --- |
| Has a pass, and the visit was called an agent | Blocked (`403`) |
| Has any other valid pass | Allowed |
| Is a verified agent | Allowed |
| Announces an AI agent, automation tool or HTTP client, comes from a headless browser, carries an unverified signature, or isn't a browser | Blocked (`403`) |
| Anything else without a pass | Page navigations get a short check page that continues once the browser has a pass. API calls get a `403` |

Every `403` has an `x-rad-edge` header that names the reason, and the block page shows a reference code. API calls get JSON.

In `watch` mode, the same decisions are recorded, including API calls on protected paths, but nothing is blocked.

## Native mobile apps

Native apps call your APIs directly and never load a web page, so they never get a pass. Don't protect API paths that your iOS or Android apps use.

## What leaves your site

- **Sent to Resemble:** a fixed list of request headers (listed in `src/worker.js`), the method and URL, and the visitor's IP address. Resemble hashes the address, keeps only the URL's path, and uses the full URL only to check a signature.
- **Never sent:** cookies, authorization headers, or page content.
- **Set on your pages:** `__Host-rad_pass` (the pass, HttpOnly), `__Host-rad_n` (proof that a page came through the Worker, 10 minutes, HttpOnly) and `rad_pr` (a random id that links a request to the visit, 2 minutes).

## Limits

- The edge sees a request's headers and network, not how the visitor behaves. AI browsers and computer-use agents run a real browser and pass the check page. They're blocked on their next protected request once Agent Detection calls the visit an agent. Protect the actions that matter, such as sign-in, sign-up and payment.
- If you rotate your identity secret, update `RAD_SITE_SECRET` straight away. Until then, pages still load but nothing is enforced.

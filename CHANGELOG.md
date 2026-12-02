# Changelog

## 1.1.2

- If the Worker hits an error, Cloudflare hands the request to your site as if the Worker weren't there, instead of showing a 500 (error 1101).
- If Resemble is slow or down, only the first visitor in each Cloudflare data centre waits. The failure is remembered for 30 s (settings) or 10 s (decisions).
- Our script gives up after 3 s and only a good copy is cached. Batches give up after 5 s.
- The built-in gateway is `https://rad.resemble.ai`.

## 1.1.1

- Switches itself off if Resemble stops accepting its secret.
- Watch mode also records protected API calls and form posts.
- Blocks and challenges are no longer also counted as would-blocks.

## 1.1.0

- Settings managed from the Resemble dashboard: mode, protected paths, hostnames and tag injection.
- `GET /__rad/health` proves the Worker holds your secret, without revealing it.

## 1.0.1

- Protected paths match after decoding, case-folding and slash and dot cleanup, so a path can't be reached by spelling it differently.

## 1.0.0

- First release: adds the script to your pages, serves it from your domain, signed passes, and watch and enforce modes on the paths you protect.

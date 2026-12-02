# Contributing

Thanks for helping. Issues and pull requests are welcome.

- **Bugs and questions:** open an [issue](https://github.com/resemble-ai/agent-detection-cloudflare/issues/new/choose). Never include a real `RAD_SITE_SECRET`, cookies or authorization headers.
- **Security issues:** report them privately. See [SECURITY.md](SECURITY.md).
- **Pull requests:** this Worker is also shipped by the Resemble dashboard, so we maintain it alongside that copy. When we accept a change, we may port it there and release it from our side, crediting you.

## Working on the code

```sh
npm ci
npm test                                   # unit tests, no network
npx wrangler deploy --dry-run --outdir dist # checks it builds for Cloudflare
```

All the code is in `src/worker.js`, with no runtime dependencies. Keep it that way. Every behaviour change needs a test in `test/worker.test.mjs`. CI runs both on every pull request.

## Releases

1. Bump the version in `package.json` and `VERSION` in `src/worker.js`, and add a section to `CHANGELOG.md`.
2. Merge to `main`, then push a tag such as `v1.1.3`. The release workflow checks the versions agree, runs the tests and publishes the release.

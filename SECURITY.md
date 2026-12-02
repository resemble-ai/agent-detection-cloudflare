# Security

## Reporting a vulnerability

Please report it privately through **[GitHub's private vulnerability reporting](https://github.com/resemble-ai/agent-detection-cloudflare/security/advisories/new)**. Don't open a public issue, and don't include a real `RAD_SITE_SECRET` or anyone's cookies.

Tell us what you found, how to reproduce it, and the Worker version (`GET /__rad/health`). We'll confirm we've received it within 2 business days, keep you updated while we fix it, and credit you in the advisory if you'd like.

## Supported versions

We fix security issues in the latest release. Update to it with **Upgrade** in the Resemble dashboard, or by deploying the latest [release](https://github.com/resemble-ai/agent-detection-cloudflare/releases).

## What's in scope

- Getting past the Worker on a protected path in `enforce` mode, for example by forging, replaying or moving a pass, or by spelling a path differently.
- Anything that leaks `RAD_SITE_SECRET`, or sends cookies, authorization headers or page content to Resemble.
- The Worker breaking or changing a customer's pages beyond adding the script tag and its own cookies.

Known limits, such as AI browsers passing the check page before Resemble has a verdict, are listed under [Limits](README.md#limits) in the README.

## How the Worker keeps your site safe

- It never sends cookies, authorization headers or page content to Resemble. [What leaves your site](README.md#what-leaves-your-site) lists exactly what it sends.
- Its passes are HttpOnly, `__Host-` cookies, signed with HMAC-SHA256 and tied to the visitor's network and browser.
- If the Worker hits an error, or Resemble can't be reached, the request goes to your site. See [How it works](README.md#how-it-works).
- It has no runtime dependencies.

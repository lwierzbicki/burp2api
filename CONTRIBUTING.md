# Contributing

burp2api is open source, not open contribution. External pull requests and suggested code patches or implementations are not needed or accepted, and pull requests are restricted to the maintainer.

## What helps

Open an [Issue](https://github.com/lwierzbicki/burp2api/issues) with any of:

- a clear bug report with reproduction steps;
- a test case: the exact API call (method, path, body) and the response you got against the one you expected;
- real-world diagnostics: the `GET /health` output, the Burp Suite version and edition, the Java version, and the extension's Output and Errors log;
- a feature or design direction: what you are trying to do and why the current API gets in the way.

Describe the problem rather than the fix. Code attached to an issue is not merged.

## Before you post

Never attach captured target traffic, API tokens, cookies, or client data. Redact first, or rebuild the case against a synthetic target.

Report security problems privately, as described in [SECURITY.md](SECURITY.md).

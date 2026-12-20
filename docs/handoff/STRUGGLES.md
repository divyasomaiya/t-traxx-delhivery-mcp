# Struggles — 20 December 2026
All times UTC unless specified; unknown times are deliberately not invented.
- 3–4 December: original PC-off logistics integration objective.
- 20 December: dedicated Cloudflare account created after business-domain signup rejection. Local uvx Python 3.15 installation failed; Python 3.12 pin fixed it.
- V1.1 custom OAuth: connector failures, placeholder allowlist, missing tool discovery. GitHub integration writes returned 403.
- 14:26:13: V1.1 corrected allowlist deployed; remote still failed.
- 14:44:22: V1.2 official SDK deployed after startup validation rejected missing resourceMetadata.resource.
- 15:02:10: commit 23c544e deployed with diagnostics; OAuth successful, tools/list failed.
- 15:06:09: ddf93da deployed; three token mint failures before HTTP response, JSON-RPC -32603.
- 15:13:50: 2c24653 deployed; both native fetch references replaced with globalThis.fetch wrappers. Subsequent live token and tool calls succeeded. Exact pre-fix exception was not captured, but evidence strongly supports receiver binding defect.
- By 20:47 IST: Claude remote success confirmed, then ChatGPT live wallet success in subsequent turn.
Lesson: mocked tests and health checks do not prove live integration. Avoid repeated reconnects without diagnostic evidence.

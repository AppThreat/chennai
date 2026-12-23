---
name: chennai-ssrf
description: "Hunts for server-side request forgery and unsafe outbound requests: addresses taken from input, redirects, webhooks, link previews, PDF and image fetchers, and proxies that reach internal services or cloud metadata. Use when the user asks about SSRF, open redirects, webhooks or where a service connects to."
---

# Hunt for unsafe outbound requests

Read [../../reference/safety.md](../../reference/safety.md) first and follow its rules. [../../reference/tools.md](../../reference/tools.md) lists the tools.

1. Find the clients with `callsites`: HTTP libraries, URL openers, headless browsers, image, PDF and XML libraries, SMTP and database connections. `evidence_query` with kind `service` lists services that a BOM tool saw.
2. Ask `flows` for each. Control over the host is the serious case. Control over only the path or the query matters when the other service trusts this one.
3. Read the check and try to pass it on paper:
   - a text comparison of the host, with user information (`https://good@evil`), a trailing dot, or a name such as `good.example.evil`
   - loopback and private ranges in other notations, IPv6, and link-local addresses such as `169.254.169.254`
   - a check on the first address only, while the client follows redirects
   - a name that is resolved for the check and again for the request, and gives another address the second time
   A sound check resolves once, tests the address, connects to that address, and repeats this for each redirect.
4. Look at what comes back: the full answer, an error that differs, or only the time it takes. This decides how much an attacker learns.
5. Call `report_finding` with the request as `sink_call`. Name what the service can reach from where it runs, if the project says so, and do not guess it.

Do not send requests to test an address.

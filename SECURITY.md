# Security policy

Badger is an authorized Android security-testing tool. It executes high-impact
operations against devices and the network: Frida injection, certificate
installation, HTTPS interception, APK extraction and decompilation, shell
commands, UI automation, file upload/download/delete, and collection of device
information such as contacts, SMS, location and Wi-Fi state.

## Intended use

- Only use Badger on devices and applications you own, or for which you have
  explicit written permission from the owner.
- Do not use it for unauthorized penetration testing, cracking, surveillance,
  data theft, DRM/paywall bypass, or any other unlawful activity.
- The user is responsible for complying with applicable law, contracts, and
  scope agreements. Badger is provided without warranty; device damage, data
  loss, service interruption, or legal consequences are the user's
  responsibility.

## Local-only defaults

- The MCP HTTP server and ADBSpy bind loopback (`127.0.0.1`) only. Do not
  expose them to a LAN or the public internet.
- ADBSpy generates a random token per run and exchanges it for an
  `HttpOnly; SameSite=Strict` cookie. Static files, APIs and WebSockets require
  that token; non-loopback `Host` headers and cross-site WebSocket `Origin`
  headers are rejected.
- Badger itself does not upload captures, APKs, source code, or device data.
  Configured AI clients, upstream proxies (Burp/Yakit), and third-party
  services may transmit data; review them before use.
- Captures may contain credentials, session cookies, personal data, and
  production secrets. Store and share them according to your authorization
  and data-handling rules.

## Reporting a vulnerability in Badger

Do not open a public issue for a vulnerability that can be directly exploited.
Report it privately to the maintainers through GitHub Security Advisories:

https://github.com/24-2021/Badger/security/advisories/new

Include:

- affected version and platform;
- reproduction steps or a minimal proof of concept;
- impact and any known preconditions;
- whether the issue also affects the packaged executable.

Please allow reasonable time for a fix before public disclosure. Reports about
third-party components (adb, Frida, jadx, xterm.js) should also be sent to
their respective maintainers.

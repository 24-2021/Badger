# ADBSpy frontend attribution

The files in this directory are derived from the browser UI of the local
`24adbspy-3.0` project (https://github.com/24-2021/adbspy, if published by its
author). They are bundled with Badger with attribution.

- `index.html`, `app.js`, `style.css`: 24adbspy web frontend.
- `lib/xterm.js`, `lib/xterm.css`: xterm.js, MIT License,
  https://github.com/xtermjs/xterm.js.
- `lib/xterm-addon-fit.js`: xterm.js fit addon, MIT License.

Badger changes:

- rebranded the page title/heading to `ADBSpy · Badger`;
- serves the files from Badger's loopback-only HTTP server instead of the Go
  backend;
- all API and WebSocket requests require Badger's per-run token cookie.

The upstream ADBSpy repository does not include an explicit license file. If
you redistribute these assets outside Badger, confirm the upstream terms with
the original author first.

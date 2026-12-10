# TTM

Keeps Claude Code **remote-control** sessions alive on every computer (Linux, macOS, Windows), one per project folder, across reboots, crashes and network drops. You manage it from the Claude app itself.

## How it works

- A small daemon per computer starts on login or boot. It keeps one `claude remote-control --name <pc>/<project>` running in each folder you register and restarts it if it exits. In the app you can open new sessions in any of those folders.
- Each computer also gets a **control session** (`<pc> · TTM`). Open it from your phone and say *"host ~/code/foo"*. Claude runs `ttm add`, and `<pc>/foo` appears in the app.
- **Folder trust without a trip to the office:** `ttm trust DIR` (or `add --trust`) records the same "yes" as Claude's trust prompt. Trusting a parent folder covers everything below it, so `ttm install --trust ~/code` once is enough.
- **Outages longer than 4 hours:** remote control only reconnects sessions for about 4 hours. `ttm resume NAME [ID|latest]` pins any saved conversation as its own host (`claude --resume ID --remote-control`, run in a hidden terminal). It comes back after every restart for as long as the conversation stays on disk (Claude's `cleanupPeriodDays`, default 30).

## Setup on a new computer (on site, once)

```sh
claude auth login        # TTM deliberately doesn't handle login
claude remote-control    # only if this PC never used RC: answer "Enable?", then Ctrl+C
```

Linux / macOS:
```sh
curl -fsSL https://github.com/KilianSen/ttm/releases/latest/download/install.sh | sh -s -- --trust ~/code
```
Windows (PowerShell):
```powershell
irm https://github.com/KilianSen/ttm/releases/latest/download/install.ps1 | iex
ttm trust C:\code
```
The installer verifies the SHA256 checksum, copies `ttm` into `~/.local/bin` (`%LOCALAPPDATA%\Programs\ttm` on Windows), registers autostart and starts the control session.

| OS | Autostart | Unattended reboot |
|---|---|---|
| Linux | systemd user service (+ `loginctl enable-linger`); crontab `@reboot` if systemd is missing | yes, with linger |
| macOS | LaunchAgent `com.ttm.daemon` | needs automatic login |
| Windows | per-user `Run` registry entry (no admin needed); adds itself to the user PATH | needs automatic sign-in |

## Updates

The daemon checks GitHub releases every 6 hours and updates itself. A release is installed only if its `SHA256SUMS` carries valid **ed25519 and ML-DSA-65 signatures** from the TTM release key (public keys are built into `release_keys.go`; the private key exists only as the `TTM_SIGNING_SEED` secret of the release workflow). Downloads go over HTTPS to GitHub only, the binary must match its checksum, and it must run before it replaces the old one. Server-mode sessions **stay connected** through an update: the new daemon adopts the running `claude` processes. Pinned conversations (`ttm resume`) restart and resume automatically. You can also run `ttm update`, or tell the control session "update ttm". Turn it off per PC with `ttm autoupdate off`.

The install scripts check the SHA-256 checksum over HTTPS. They don't check the signature: the first install trusts GitHub, and every update after that is verified.

To release a new version, push a tag: `git tag v0.2.0 && git push --tags`. The GitHub Actions workflow builds all six binaries along with `SHA256SUMS`, its signature `SHA256SUMS.sig` (from the `TTM_SIGNING_SEED` secret) and the install scripts.

## Looking into a session from a terminal

There are two kinds of hosts:
- **Server hosts** (`ttm add DIR`) let the app start any number of sessions in a folder. Those sessions run headless, so there is **no terminal** to look into. Use the app.
- **Terminal hosts** (`ttm add DIR --terminal`) and **pinned conversations** (`ttm resume …`) are one interactive Claude session each. It runs in a hidden terminal that TTM keeps open, and it's connected to the app at the same time.

You can attach to terminal hosts and pinned conversations from any terminal, locally or from a paired computer:

```sh
ttm attach --list              # which hosts you can attach to (terminal and pinned ones)
ttm attach api                 # interactive: see the live session and type into it
ttm attach api --view          # watch only; keystrokes are ignored
ttm @office-pc attach api      # same, on another computer (over the post-quantum connection)
ttm logs api -f                # or just follow the output as text
```

Ctrl+] detaches, and the session keeps running. Several people can watch at once, and the last interactive client to resize sets the terminal size. Local attach uses a socket that only your user can open. Remote attach requires a paired computer, and each attach is logged on the target.

## Adopting sessions started outside TTM

```sh
ttm adopt --list              # Claude processes not managed by TTM
ttm adopt 12745               # take one over (asks first if it is in someone's terminal)
ttm adopt 12745 --yes --name api
ttm @office-pc adopt --list   # on another computer
```

- **Terminal sessions** (Claude running in a terminal): the conversation becomes a pinned host, so it survives reboots and you can attach to it. The original process is asked to exit first, because two processes on one conversation would conflict. That needs `--yes`, or a "y" at the prompt.
- **Remote-control servers** (`claude rc` started by hand): TTM stops them gracefully and restarts them in the same folder, with the same `--spawn`, `--capacity` and `--permission-mode`, so their open sessions reconnect.
- Sessions a server started are adopted along with it. TTM never lists its own processes or the session you run `ttm` from.
- How it finds them: Claude Code's registry of running instances (`~/.claude/sessions/*.json`) plus the process list. The token files in that folder are never read. On Windows, a server only shows up while it has at least one session open.

## Managing other computers (peer-to-peer, no server)

Computers running TTM find each other on the local network via mDNS. Once paired, any of them can manage the others, including from the app: open **any** computer's `· TTM` control session and say *"start a session on the laptop in ~/code/shop"*. Claude runs `ttm @laptop add '~/code/shop' --trust`.

```sh
ttm pair --accept                 # on computer A: one-time code + QR code for the iOS app
ttm pair A 7KQ4-M2XD-9PRT         # on computer B (or `ttm pair 192.168.1.20 CODE`; leave out CODE to type it at a prompt)
ttm peers                         # paired + discovered computers, online status
ttm @A ls   /   ttm @all ls       # run commands on one or all computers
ttm unpair A                      # revoke
ttm peer addr A 100.64.0.5        # computers on other networks, e.g. over Tailscale
```

- **Security: hybrid post-quantum.**
  - *Encryption:* TLS 1.3 restricted to the hybrid **X25519 + ML-KEM-768** key exchange (SecP384r1 + ML-KEM-1024 also accepted). Classical-only handshakes are refused, so recorded traffic stays safe against a future quantum computer.
  - *Authentication, which needs both checks to pass:* each computer has an **ECDSA P-384** key, used for the TLS certificates and pinned at pairing (P-384 rather than Ed25519, because Apple's TLS can't use Ed25519), plus an **ML-DSA-65** key (FIPS 204). On every connection each side signs that connection's TLS exporter value with ML-DSA, and the other side verifies it against the pinned key. An attacker would have to break both. There is no CA and no shared secret.
  - *Pairing:* the code is 60 bits, works once and expires after 10 minutes. Both sides prove they know it with an HMAC over all four public keys as seen on that connection, so a machine in the middle can't pair itself in. After 5 wrong guesses the code is used up. To a stranger, "wrong code", "used up" and "no code active" all look the same. HMAC with a secret code is not weakened by quantum computers.
  - *Protecting the first message:* on every connection, the first request is `/v1/auth`. The client sends its real request only after the server has proven its ML-DSA identity, so even someone who could break the classical keys and impersonate the server never sees a command.
  - The wire format is specified in [PROTOCOL.md](PROTOCOL.md) for other clients, such as the iOS companion.
  - Everything uses Go's standard library: `crypto/tls`, `crypto/mlkem` (inside TLS) and `crypto/mldsa`.
- **What a paired computer can run:** ls, add, rm, start, stop, restart, logs (not `-f`), trust, sessions, resume, adopt, doctor, update, autoupdate and version, plus `attach` to terminal sessions. It cannot run install, uninstall, pair, unpair or net, and it cannot chain `@` commands. Every remote command and every attach is logged on the target computer (`ttm logs daemon`). Remote command output is capped at 1 MiB, with at most 4 running at once. Failed authentication attempts are rate limited, and no signature work happens until a peer is authenticated.
- **Off by default.** Nothing listens until you pair or run `ttm net on`. It uses TCP port 47821 (`ttm net on --port N` to change it) plus mDNS on UDP 5353. By default it listens on all addresses; `ttm net on --bind 100.64.0.5` limits it to one (a LAN or Tailscale address, say), and the pairing QR code then offers only that address. This computer's keys live in `identity.pem` in the config folder: keep it private, and if it's lost, paired computers have to re-pair.
- **Windows:** the first time TTM listens, Windows Firewall asks whether to allow it. Allow it on private networks, which needs admin once.

## Commands

```
ttm ls [--json]                status of every host
ttm add DIR [--name N] [--trust] [--terminal] [--spawn same-dir|worktree|session]
            [--capacity N] [--permission-mode acceptEdits]
ttm rm NAME
ttm start | stop | restart NAME|all
ttm logs NAME|daemon [-n 40] [-f]
ttm update [--check] [--force]
ttm net [on [--port N] [--bind IP] | off]
ttm trust DIR
ttm sessions NAME|DIR          saved conversations for that folder

Listing commands take --json for scripts and other tools (the iOS app, say):
ls, sessions, attach --list, adopt --list and peers. All but peers also work
over the network: ttm @office-pc sessions api --json.
ttm resume NAME [ID|latest] [--as NEW]
ttm doctor                     claude, login, daemon, trust, sign-in expiry
ttm uninstall
```

Files live in `~/.config/ttm` on Linux, `~/Library/Application Support/ttm` on macOS and `%AppData%\ttm` on Windows: `config.json`, `logs/`, `state/` and `control/`.

## Build

```sh
for t in linux/amd64 linux/arm64 darwin/arm64 darwin/amd64 windows/amd64 windows/arm64; do
  GOOS=${t%/*} GOARCH=${t#*/} go build -trimpath -ldflags="-s -w" -o dist/ttm-${t%/*}-${t#*/}$([ ${t%/*} = windows ] && echo .exe) .
done
```

## Control session permissions

The control session runs read-only commands (`ls`, `logs`, `sessions`, `peers`, `doctor`, `version`, `adopt --list`, `update --check`) without asking. Anything that changes this or another computer, such as `add`, `trust`, `rm`, `adopt`, `pair`, `net` or `@PC …`, shows a permission prompt in the app. That way a confused or prompt-injected session can't act alone.

## Development

`go test -race ./...` runs the unit tests plus an end-to-end test (`e2e_test.go`). The end-to-end test builds `ttm`, starts two daemons on loopback and checks pairing, wrong codes, impostors, unpairing and the remote command allowlist. CI runs the tests on Linux, macOS and Windows before every release.

## Known limits

- The Linux behaviour was tested end to end on Claude Code 2.1.341. The macOS and Windows builds compile but haven't been run yet. On Windows, sessions can only be force-stopped, so after a stop or reboot they may not reconnect, and `ttm resume` is the fallback.
- Sign-ins expire on their own schedule. `ttm doctor` flags the warning, and you renew with `claude auth login`.
- `--name` is used when a session is first created. A server that reconnects old sessions keeps their old names.

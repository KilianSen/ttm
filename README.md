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

The daemon checks GitHub releases every 6 hours and updates itself (checksum verified, test-run before swapping). Server-mode sessions **stay connected** through an update: the new daemon adopts the running `claude` processes. Pinned conversations (`ttm resume`) restart and resume automatically. You can also run `ttm update`, or tell the control session "update ttm". Turn it off per PC with `ttm autoupdate off`.

To release a new version, push a tag: `git tag v0.2.0 && git push --tags`. The GitHub Actions workflow builds all six binaries along with `SHA256SUMS` and the install scripts.

## Commands

```
ttm ls                         status of every host
ttm add DIR [--name N] [--trust] [--spawn worktree] [--permission-mode acceptEdits]
ttm rm | start | stop | restart NAME|all
ttm logs NAME|daemon [-n 40]
ttm trust DIR
ttm sessions NAME|DIR          saved conversations for that folder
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

## Known limits

- The Linux behaviour was tested end to end on Claude Code 2.1.341. The macOS and Windows builds compile but haven't been run yet. On Windows, sessions can only be force-stopped, so after a stop or reboot they may not reconnect, and `ttm resume` is the fallback.
- Sign-ins expire on their own schedule. `ttm doctor` flags the warning, and you renew with `claude auth login`.
- `--name` is used when a session is first created. A server that reconnects old sessions keeps their old names.

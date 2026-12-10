# TTM peer protocol (v2, TTM ≥ 0.8)

This is the wire protocol between TTM computers. It's written so that other clients, like the iOS companion app, can implement it exactly. A client that follows this page is a full peer: it can pair, run commands and attach to sessions.

## 1. Keys and encodings

Every participant has two long-term keys:

| Key | Use | Encoding on the wire / in JSON |
|---|---|---|
| **ECDSA P-384** | TLS certificate (classical identity) | Uncompressed point `0x04‖X‖Y`, **97 bytes**: what `SecKeyCopyExternalRepresentation` returns |
| **ML-DSA-65** (FIPS 204) | Post-quantum identity | Raw public key, **1952 bytes** (`MLDSA65.PublicKey.rawRepresentation`) |

- JSON byte fields (`mac`, `mldsa_pubkey`) use **standard base64 with padding**, and so do the `X-Ttm-Mldsa-Sig` header and mDNS TXT values.
- **Fingerprint**, the ID shown to users: `base32(SHA-256(p384 ‖ mldsa))`, standard alphabet without padding. Take the first 16 characters and group them by 4: `ABCD-EFGH-IJKL-MNOP`.

On iOS the ML-DSA key can live in the Secure Enclave (`SecureEnclave.MLDSA65.PrivateKey`). The Secure Enclave supports only P-256, so the P-384 key has to be a normal keychain key.

## 2. Transport

- **TLS 1.3 only.** The server accepts only the hybrid groups **X25519MLKEM768** and SecP384r1MLKEM1024. iOS 26 offers X25519MLKEM768 by default in Network.framework, so iOS 26 is the minimum.
- **Both sides present a self-signed ECDSA P-384 certificate.** Subject and validity don't matter. There is **no CA**: each side checks the other's P-384 key against the key it pinned at pairing.
  - On iOS: `sec_protocol_options_set_local_identity` for your identity, and `sec_protocol_options_set_verify_block` to compare the server's leaf key with the pinned 97 bytes. Don't evaluate the chain.
- The default port is TCP **47821**.
- **HTTP/1.1** runs over the TLS connection. Every request is `POST` with a JSON body and `Content-Type: application/json`. Keep the connection open for the follow-up request (keep-alive).

## 3. Channel binding (post-quantum authentication)

Once the handshake completes, both sides compute:

```
EKM = TLS-Exporter(label = "EXPORTER-ttm-auth-v2", context = empty, length = 32)
```

On iOS this is `sec_protocol_metadata_create_secret(metadata, label, 32)`. Go and OpenSSL give identical values (tested).

- **Client signature:** `ML-DSA-65.Sign(EKM, context = "ttm-client")`, which is CryptoKit's `signature(for: ekm, context: "ttm-client")`. Send it in the header `X-Ttm-Mldsa-Sig: <base64>` on **every** request on that connection. The value stays the same for the whole connection.
- **Server signature:** `ML-DSA-65.Sign(EKM, context = "ttm-server")`, returned in the same header on authenticated responses. Verify it with the server's pinned ML-DSA key.

The signature is bound to this TLS session, so it can't be replayed on another connection.

### Order on every connection to a paired computer, protecting the first message

1. `POST /v1/auth` with body `{}` and your signature header.
2. Expect `200` **with** a server signature header, and verify it. If verification fails, close the connection.
3. Only then send the real request (`/v1/exec`, `/v1/hello`, `/v1/attach`) on the **same** connection.

This order matters even though TLS is already encrypted. If someone could break P-384 in the future and impersonate the server, they would get only a signature bound to their own connection, never your command.

## 4. Responses and errors

| Status | Meaning |
|---|---|
| 200 + signature | OK |
| 403 **without** signature | You're not paired on that side (unpaired or reinstalled). Pair again. |
| 404 on `/v1/auth` | The server runs TTM older than 0.8 |
| 426 | The handshake didn't use a post-quantum group |
| 429 **without** signature | Too many failed requests from your address (IPv6: your /64). Retry later. |
| 429 **with** signature | `/v1/exec` is busy: 4 commands are already running there. Verify the signature, then retry. |
| 503 + signature on `/v1/attach` | 16 attach streams are already open on that computer. Retry later. |
| Other non-200 **with** signature | A real answer from the paired computer (`{"error": …}`): show it, and don't retry its other addresses. |

## 5. Endpoints

- **`/v1/hello`** `{}` → `{"name": "office-pc", "version": "0.9.4", "protocol": 2}`. `protocol` is this document's version; it's missing before TTM 0.9.4.
- **`/v1/exec`** `{"args": ["ls"]}` → `{"output": "...", "code": 0, "error": ""}`
  - Allowed commands: `ls`, `add`, `rm`, `start`, `stop`, `restart`, `logs` (not `-f`), `trust`, `sessions`, `resume`, `adopt`, `doctor`, `update`, `autoupdate`, `version`.
  - Output is capped at 1 MiB, and a server runs at most 4 commands at once (429 when busy).
  - A command that runs longer than 3 minutes is stopped: `code` is 124 and `error` says it timed out.
  - `ls --json` gives machine-readable status.
- **`/v1/attach`** `{"name": "api", "interactive": true, "cols": 100, "rows": 30}`
  - On success the server writes exactly this response head and nothing else HTTP-shaped afterwards:
    ```
    HTTP/1.1 200 OK\r\n
    X-Ttm-Mldsa-Sig: <signature>\r\n
    Content-Type: application/x-ttm-stream\r\n
    \r\n
    ```
    There's no `101 Upgrade`, no `Content-Length` and no chunking. Verify the signature, then treat every following byte in both directions as **frames** until either side closes the connection. Don't send further HTTP requests on it.
  - A non-200 answer (404 unknown host, 503 full) is an ordinary HTTP response with a JSON body, and the connection is then closed.
  - Limits: 16 streams per computer, at most 4 of them from the same peer. A viewer that doesn't read for 30 seconds is disconnected.
  - Each frame is `type (1 byte) ‖ length (uint32, big-endian) ‖ payload`. Payloads are at most 1 MiB.

    | Type | Client → server | Server → client |
    |---|---|---|
    | `'d'` (0x64) | Keystrokes, ignored when `interactive` is false | Terminal output (raw VT100/ANSI) |
    | `'r'` (0x72) | Resize: `cols uint16 BE ‖ rows uint16 BE` | (not sent) |
    | `'x'` (0x78) | Detach | Session ended. The payload is the reason. |

  - Ignore frame types you don't know. `'r'` from a view-only client is ignored, and so is an empty `'d'` frame.
  - Only terminal and pinned hosts can be attached to. Asking for a server host returns 404 with an explanation.

## 6. Pairing

1. **On the computer:** `ttm pair --accept` shows a code like `7KQ4-M2XD-9PRT`. It uses the base32 alphabet `A–Z2–7`, holds 60 bits, and is valid for 10 minutes and 5 wrong guesses. On a terminal it also shows a **QR code** of the pairing link, and it always prints the link as text:
   ```
   ttm://pair?v=1&name=office-pc&code=7KQ4-M2XD-9PRT&addr=192.168.1.20:47821,10.0.0.5:47821&kc=<b64url>&km=<b64url>
   ```
   - The parameters are URL-encoded, and `addr` is a comma-separated list.
   - `kc` is `SHA-256(S_cl)` and `km` is `SHA-256(S_ml)`, both as base64url without padding.
   - Register the URL scheme `ttm` so that tapping the link (for example in the Claude app) opens your app.
2. **The app connects** to one of the addresses in `addr`, or to one found via Bonjour, and reads the server's P-384 key `S_cl` from its certificate.
   - **With a link or QR:** check that `SHA-256(S_cl) == kc` in the verify block, *before anything is sent*, and close the connection if it doesn't match.
   - **Without one** (the code was typed in): accept the key and rely on the MAC check in step 5.
3. The app computes:
   ```
   code' = uppercase(code) with "-" and spaces removed
   K     = SHA-256("ttm-pair-v2:" ‖ code')
   lp(x) = ASCII(decimal len(x)) ‖ ":" ‖ x          (length prefix)
   mac_c = HMAC-SHA256(K, "client" ‖ lp(S_cl) ‖ lp(C_cl) ‖ lp(C_ml))
   ```
   Here `C_cl` and `C_ml` are the app's own P-384 and ML-DSA public keys.
4. **`POST /v1/pair`** goes out directly, with no `/v1/auth` first, because the app can't verify the server yet. It carries the client signature header (section 3) and this body:
   ```json
   {"name": "iphone", "port": 0, "mldsa_pubkey": "<C_ml>", "mac": "<mac_c>"}
   ```
   `port: 0` marks a client-only peer, such as a phone that doesn't accept connections.
5. **The response** is `200` `{"name": "office-pc", "mldsa_pubkey": "<S_ml>", "mac": "<mac_s>"}` with the server signature header. The app must check both of the following:
   ```
   mac_s == HMAC-SHA256(K, "server" ‖ lp(S_cl) ‖ lp(C_cl) ‖ lp(C_ml) ‖ lp(S_ml))
   ```
   and the server signature verifies with `S_ml`. With a link or QR, also check `SHA-256(S_ml) == km`. If any check fails, the app is **not paired**. Only then does it store `{name, S_cl, S_ml, address}`.

A wrong code gets `403` with an `error` message. So that nobody can probe whether a computer is currently pairing, the answer is exactly the same when no code is active. A request that isn't well-formed gets 400 and doesn't count as a guess.

## 7. Discovery (Bonjour/mDNS)

- **Service type:** `_ttm._tcp`, with the computer's name as the instance name.
- **TXT records:** `id=<base64 P-384 point>` and `v=<version>`.
- **iOS:** use `NWBrowser`. `Info.plist` needs `NSBonjourServices = ["_ttm._tcp"]` and an `NSLocalNetworkUsageDescription`.
- **Matching:** match discovered computers to paired ones by `id`. Never trust a discovered computer just because of its name.

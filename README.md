# TokenAnchor

**Device-bound session tokens for desktop apps.** A stolen session file stops working on
another machine within minutes, because renewing the session requires a signature from a key
that lives inside the victim's TPM chip and cannot be copied.

Proof of concept: Node.js server, Electron chat client, C++ native module that drives the TPM
through Windows CNG, and a scripted infostealer attack that targets this app only.

```
configuration                                       right after theft   after token expiry
classic mode (long-lived bearer token)              ATTACK WORKS        ATTACK WORKS
protected mode + software key (INSECURE fallback)   ATTACK WORKS        ATTACK WORKS
protected mode + TPM key                            ATTACK WORKS        REJECTED
```

---

## The problem

Many desktop apps built on Electron (Discord is the best-known example) keep a long-lived
session token in a file under the user profile and send it in an HTTP header on every request.
The server checks that the token is valid. It does not check where it comes from.

The token is a **bearer token**: whoever presents it is trusted. Infostealer malware
copies these files, uploads them, and the attacker then uses the account from their own machine,
with no password and no 2FA prompt. The session stays usable until it expires, often weeks later.

## The idea

Bind the session to the device, following the model of
[DBSC](https://github.com/WICG/dbsc) (Device Bound Session Credentials, shipped in Chrome for
cookies) and [DPoP](https://www.rfc-editor.org/rfc/rfc9449) (RFC 9449), adapted to a desktop
app that sends a token in a header:

1. At login, the client creates an **ECDSA P-256 key pair inside the TPM**. The private key is
   non-exportable. The server stores the public key.
2. The server issues a **short-lived access token** (5 minutes).
3. To renew it, the client must **sign a fresh random challenge** with the TPM key. The server
   verifies the signature against the stored public key before issuing a new token.

A stolen session file still holds a valid access token, but only until it expires. After that,
the attacker cannot answer the challenge, because the key never left the victim's TPM.

## Protocol

```mermaid
sequenceDiagram
    autonumber
    participant C as Client (Electron + TPM)
    participant S as Server
    participant A as Attacker (stolen files)

    Note over C,S: Login (once)
    C->>S: GET /challenge
    S-->>C: nonce N1 (random, single-use, expires in 60 s)
    Note over C: TPM creates the P-256 key (private part never leaves the chip)<br/>TPM signs proof {purpose: login, nonce: N1}
    C->>S: POST /login {user, password, publicKey, proof}
    Note over S: check password, verify proof with publicKey,<br/>store sid -> {user, publicKey}
    S-->>C: sid + access token (JWT, 5 min)

    Note over C,S: Normal use
    C->>S: GET /messages (Authorization: Bearer access-token)
    S-->>C: 200 OK

    Note over C,S: Refresh (when the access token has expired)
    C->>S: GET /challenge
    S-->>C: nonce N2
    Note over C: TPM signs proof {purpose: refresh, sid, nonce: N2}
    C->>S: POST /refresh {sid, proof}
    Note over S: nonce known and unexpired, then deleted<br/>signature valid for the publicKey stored for sid
    S-->>C: new access token (5 min)

    Note over A,S: Attacker with the stolen session.json
    A->>S: GET /messages with the stolen access token
    S-->>A: 200 OK, but only until it expires (at most 5 min)
    A->>S: POST /refresh {sid, proof signed with another key}
    S-->>A: 401 Unauthorized
```

**Proof format.** A proof is a compact JWS ([RFC 7515](https://www.rfc-editor.org/rfc/rfc7515)),
`ES256`, header `typ: tokenanchor-proof+jwt`, payload `{purpose, nonce, sid, iat}`.
The TPM returns ECDSA signatures as raw `r||s`, which is exactly the JWS `ES256` format, so the
server verifies proofs with the standard [`jose`](https://github.com/panva/jose) library.

**Design choices**

| Choice | Why |
|---|---|
| Sign at refresh time, not on every request (DBSC model rather than DPoP) | A TPM signature takes about 200 ms on this laptop. That is fine every 5 minutes and too slow for every chat message. The cost is a window of up to 5 minutes where a stolen access token still works. |
| Proof of possession at login | The server only registers a public key after the client signs a server-issued challenge with it. |
| Single-use nonces that expire after 60 s | A captured proof cannot be replayed. |
| `purpose` field in the proof | A proof made for login cannot be reused for refresh, or the reverse. |
| No long-lived refresh token | The only long-lived secret is the TPM key. The `sid` is not a secret: it is useless without the key. |
| Access tokens: HS256 JWT, algorithm pinned on verification | The server both issues and verifies them, so a server-side HMAC secret is enough. Pinning `algorithms: ['HS256']` blocks algorithm-confusion attacks ([RFC 8725](https://www.rfc-editor.org/rfc/rfc8725)). |
| Logout deletes the server-side session | Every access token of that session stops working immediately. |
| Fail closed when no TPM is available | The client refuses to start instead of silently downgrading. The software key is used only when explicitly requested (`--software-key`). |
| No custom crypto | ECDSA P-256, SHA-256, JWS/JWT, scrypt for passwords. Every primitive comes from Windows CNG, Node `crypto` or `jose`. |

## Threat model

| | |
|---|---|
| **Attacker** | A one-shot infostealer: runs once with the user's privileges, copies known files from the user profile, uploads them, exits. The attacker then replays the stolen session from their own machine. |
| **What it can steal** | Any file in the profile: the session file (access token + `sid`) and, in the software fallback, the private key file. |
| **What is protected** | Using the session from another machine beyond the access token lifetime (at most 5 minutes). Renewal requires a signature that only the victim's TPM can produce. |

**What is NOT protected (by design, documented and tested):**

1. **Malware that stays on the machine.** The TPM key is usable by any process running as the
   same Windows user. Malware that keeps running can ask the TPM to sign, or relay challenges
   to the attacker, and keep the session alive. What it cannot do is copy the key and leave:
   **access ends when the malware is removed**, whereas a stolen classic token stays valid for
   weeks. A test demonstrates this limit
   (`step 3 - TPM key: stolen session is rejected, real client keeps refreshing`).
2. **The access token window.** An automated attacker can use the stolen access token for up to
   5 minutes.
3. **Password theft.** A keylogger or a phishing page gives the attacker the password, and they
   log in from their own machine with their own key. That is the job of 2FA, out of scope here.
4. **The software key fallback.** The private key is a plain file and is stolen along with the
   session. It gives almost no protection against an infostealer, which is why it is marked
   `INSECURE` and is off unless explicitly requested.
5. **Out of scope:** server compromise, physical attacks on the TPM, network attacks (the demo
   runs over plain HTTP on localhost; production would require HTTPS).

## Results

### Scripted demo (`npm run demo`)

The demo starts its own server (access token lifetime reduced to 5 s) and a headless victim
client that writes its files exactly like the Electron app, in a temporary `%APPDATA%`. The same
attack runs against each configuration: the stealer copies the files, then the attacker replays
them right away and again after the access token has expired. Real output:

```
=== 1. classic mode (long-lived bearer token) ===
  victim logged in as alice; infostealer runs:
    [stealer] copied %APPDATA%\TokenAnchor\session.json -> attack/loot/session.json
  attacker replays right away (other machine):
    [attacker] stolen classic session of alice
    [attacker] read 0 messages as alice
    [attacker] posted a message as alice
  ... 6 s later (access tokens live 5 s here, 5 min by default) ...
    [attacker] stolen classic session of alice
    [attacker] read 1 messages as alice
    [attacker] posted a message as alice

=== 2. protected mode + software key (INSECURE fallback) ===
  victim logged in as alice; infostealer runs:
    [stealer] copied %APPDATA%\TokenAnchor\session.json -> attack/loot/session.json
    [stealer] copied %APPDATA%\TokenAnchor\device-key.json -> attack/loot/device-key.json
  attacker replays right away (other machine):
    [attacker] stolen protected session of alice
    [attacker] read 2 messages as alice
    [attacker] posted a message as alice
  ... 6 s later (access tokens live 5 s here, 5 min by default) ...
    [attacker] stolen protected session of alice
    [attacker] access token expired
    [attacker] found the victim's device key in the loot, signing the challenge with it
    [attacker] refresh accepted, got a fresh access token
    [attacker] read 3 messages as alice
    [attacker] posted a message as alice
  meanwhile the victim's own app refreshes its token: HTTP 200

=== 3. protected mode + TPM key ===
  victim logged in as alice; infostealer runs:
    [stealer] copied %APPDATA%\TokenAnchor\session.json -> attack/loot/session.json
  attacker replays right away (other machine):
    [attacker] stolen protected session of alice
    [attacker] read 4 messages as alice
    [attacker] posted a message as alice
  ... 6 s later (access tokens live 5 s here, 5 min by default) ...
    [attacker] stolen protected session of alice
    [attacker] access token expired
    [attacker] no device key in the loot, signing the challenge with my own key
    [attacker] REJECTED: POST /refresh -> HTTP 401
  meanwhile the victim's own app refreshes its token: HTTP 200
```

### Tests (`npm test`)

```
✔ step 3 - TPM key is persisted, hardware-backed and not exportable
✔ step 3 - TPM signature verifies with standard crypto (ECDSA P-256)
ℹ one TPM signature took 233 ms
✔ step 1 - classic mode: stolen token is accepted from another client
✔ step 2 - protected mode: legit client refreshes after expiry
✔ step 2 - protected mode: refresh rejects bad proofs
✔ step 2 - protected mode: login requires proof of key possession
✔ step 2 - stolen session WITHOUT the device key is useless after expiry
✔ step 3 - TPM key: stolen session is rejected, real client keeps refreshing
✔ step 2 - HONEST LIMIT: stolen session WITH the software key file still works
ℹ tests 9
ℹ pass 9
ℹ fail 0
```

- **Bad proofs rejected:** a replayed proof (nonce reused), a proof signed by another key, a
  login proof sent to `/refresh`, and a nonce the server never issued.
- **Hardware-backed key:** Windows itself reports the key's provider as hardware
  (`NCRYPT_IMPL_HARDWARE_FLAG`) and the key's export policy as not allowing export, and an
  attempt to export the private key fails.

### Measurements

Windows 11 laptop with a TPM 2.0:

| Operation | Time |
|---|---|
| Create the TPM key (once per device) | ~370 ms |
| One TPM signature (once per refresh) | ~200-230 ms |

## Project structure

```
server/server.js        Express server: /login, /challenge, /refresh, /messages, /logout
server/server.test.js   protocol and attack tests (node:test)
client/main.js          Electron main process: networking, session file, device key
client/keystore.js      tpmKey() / softwareKey() (INSECURE) + proof (JWS) builder
client/preload.js       minimal bridge exposed to the page (contextIsolation)
client/index.html       chat UI (+ renderer.js), strict CSP, no innerHTML
native/tpm.cc           C++ module (node-addon-api + Windows CNG, Platform Crypto Provider)
native/tpm.test.js      TPM tests: persisted, hardware-backed, non-exportable, valid signatures
attack/steal.js         simulated infostealer: copies ONLY this app's files
attack/replay.js        attacker client: uses ONLY the stolen files
attack/demo.js          scripted end-to-end demo of the three configurations
```

## Run it

**Requirements:** Windows 10/11 with a TPM 2.0 (check with `tpm.msc`), Node.js 22.12+, Python 3,
and [Visual Studio Build Tools](https://visualstudio.microsoft.com/downloads/) with the
"Desktop development with C++" workload (only needed to compile the TPM module).

```bash
npm install
node node_modules/electron/install.js   # only if npm skipped Electron's binary download
npm run build:native                    # compile the TPM module
npm test
npm run demo
```

**Interactive demo** (demo users: `alice` / `alice-pass`, `bob` / `bob-pass`):

```bash
# terminal 1: 30-second access tokens so you don't wait 5 minutes (PowerShell syntax)
$env:ACCESS_TTL=30; npm run server

# terminal 2: pick one client
npm run client            # protected mode, TPM key
npm run client:software   # protected mode, INSECURE software key
npm run client:classic    # classic long-lived token

# terminal 3: log in with the client first, then:
npm run steal             # simulated infostealer
npm run replay            # attacker client; run it again after 30 s
```

## Future work

- **TPM key attestation.** The server currently trusts the client to use a TPM. With
  attestation, the TPM proves, through a certificate chain from its manufacturer, that the key
  was generated inside it, and the server can reject software keys.
- **User presence for local use.** Requiring Windows Hello for some signatures would stop
  malware on the machine from using the key silently (limit 1 above).
- **Per-request proofs for sensitive actions** (DPoP style), such as changing the password or
  the 2FA settings, to close the access-token window where it matters most.
- **Production hardening:** HTTPS, persistent storage, rate limiting on `/login` and
  `/challenge`, asynchronous TPM signing so the UI thread never blocks.

## How this project was built

I built this project with an AI coding assistant, Claude (Anthropic), working under my
direction. I led the project and made the decisions:

- **Concept and scope.** I identified the problem (desktop apps' bearer session tokens harvested
  by infostealers) and chose the approach: adapt DBSC and DPoP to a desktop app, with the
  session bound to a TPM key.
- **Architecture.** I defined the components: an Express server with short-lived tokens and
  challenge-based renewal, a C++ native module driving the TPM through Windows CNG and the
  Platform Crypto Provider, an Electron client with a vulnerable mode and a protected mode, and
  an attack demo that replays stolen files from another client.
- **Security requirements.** I set the rules: standard algorithms and libraries only
  (ECDSA P-256, JWT, no custom crypto), a software-key fallback clearly marked as insecure,
  attack scripts limited to this project, and an honest account of what the design does not
  protect.
- **Method.** I required the protocol and the threat model in writing before any code, then a
  step-by-step build from the simplest piece to the hardest. Each step had to be proven by a test
  and approved by me before the next one started.

Claude wrote most of the code, tests and documentation, and proposed implementation details
such as the proof format and nonce handling, which I approved at each step. Working this way
let me spend my effort on the security design, the threat model and checking every claim
against a test, and ship a working proof of concept on real TPM hardware.

## Ethics and scope

`attack/steal.js` and `attack/replay.js` target only this project's own files, at a
hardcoded path, and this project's own local server. They are not meant to be, and must not be,
adapted to real applications or accounts.

## References

- [Device Bound Session Credentials (DBSC)](https://github.com/WICG/dbsc)
- [RFC 9449: OAuth 2.0 Demonstrating Proof of Possession (DPoP)](https://www.rfc-editor.org/rfc/rfc9449)
- [RFC 7515: JSON Web Signature](https://www.rfc-editor.org/rfc/rfc7515) and [RFC 7519: JSON Web Token](https://www.rfc-editor.org/rfc/rfc7519)
- [RFC 8725: JSON Web Token Best Current Practices](https://www.rfc-editor.org/rfc/rfc8725)
- [Microsoft: CNG Key Storage Providers](https://learn.microsoft.com/en-us/windows/win32/seccng/key-storage-and-retrieval)

## License

[MIT](LICENSE)

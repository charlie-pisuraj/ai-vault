# AI Vault — design plan

Status: version 0.1 built in Swift (see section 10). Last updated 2026-12-26.

Build: `scripts/build-app.sh` makes `dist/AI Vault.app`. Test: `swift test --parallel`.

## 1. Goal

A local secrets vault for a Mac that AI tools can use without ever seeing a secret value.

- Secrets are stored encrypted on disk, with keys guarded by the Secure Enclave and Touch ID.
- AI agents can search secrets by description and ask the vault to run a command with secrets injected. They get back metadata, exit codes and scrubbed output only.
- A desktop app lets the owner view and manage secrets. Every decrypt needs Touch ID.
- Selected secrets can be packaged into a passphrase-encrypted bundle and shared with another person.
- When the owner is away from the Mac (Remote Control), a 6-digit authenticator code can approve a limited set of runs.
- Everything runs locally. No server, no cloud component.

## 2. Principles

1. **No tool returns a value to an AI.** The AI surface has no `get`. The only thing an agent can do with a secret is name it in a `run` request.
2. **The vault runs the command, not the agent.** Secrets go from the vault straight into the child process (env or stdin), never through the agent's context and never in argv.
3. **Hardware enforces the local path.** Decrypt needs a Secure Enclave operation that demands user presence. No long-lived unlocked master key sits in memory.
4. **Metadata is not secret.** Names, descriptions and tags live in a plaintext index so search needs no unlock.
5. **Policy bounds what approval can do.** Each secret has an allowlist of commands. Approval prompts show the exact command.
6. **Everything is logged.**

## 3. Architecture

```
  AI agent (MCP)        Terminal (CLI)        Desktop app (you)
        |                     |                      |
        +----------+----------+----------------------+
                   v
  +-------------------- Vault app (one signed local binary) -------------------+
  |                                                                            |
  |   Policy and approval      Injector and scrubber        Bundles            |
  |   allowlist, Touch ID,     decrypt, inject, redact      export, import     |
  |   OTP, lockout                                                             |
  |                                                                            |
  |   Index (plaintext)        Secret store (encrypted)     Audit log          |
  |   names, tags, notes       one key per secret           every use          |
  |                                   ^                                        |
  |                            Secure Enclave key                              |
  |                            Touch ID per decrypt                            |
  +------------------------------+----------------------------+----------------+
                                 v                            v
                      Command (secret in env/stdin)     Bundle file (age, passphrase)
```

All Swift. One signed binary is the app, the CLI and the MCP server (stdio). There is no background service: each process opens the store itself, and shows its own approval window.

## 4. Storage and keys

| Item | Where | Protection |
|---|---|---|
| Metadata | plain text in each secret's file | readable by anyone on this account, but authenticated: changing a name, description or policy on disk makes the secret undecryptable |
| Value | same file, `secrets/<hash of name>.json` | AES-256-GCM under its own random key |
| Per-secret key | same file, wrapped twice with HPKE | once to the Secure Enclave key, once to the recovery public key |
| Vault identity (enclave key handle, recovery public key) | login Keychain, readable only by the signed app | in the Keychain rather than a file so another program cannot swap in its own keys |
| Secure Enclave key | Secure Enclave | never leaves the chip; each unlock needs Touch ID, Apple Watch or the Mac password |
| Recovery private key | `recovery.age` | encrypted with the recovery passphrase (age format, scrypt) |
| Authenticator seed, used codes, wrong-code count | login Keychain, readable only by the signed app | |
| Keys released for remote use | login Keychain, only while armed | erased on expiry, disarm or five wrong codes |
| Audit log | `audit.jsonl` | never contains values; not tamper-proof |

Adding a secret needs no unlock, because it only uses public keys. It can never overwrite an existing one. Reading, editing, exporting and deleting need an unlock.

Editing re-encrypts under a new key, so a key released earlier by arming stops working.

The vault lives in `~/Library/Application Support/AIVault`. `AIVAULT_HOME` selects a separate vault for testing.

## 5. Interfaces

### 5.1 MCP tools (AI surface)

| Tool | Input | Returns |
|---|---|---|
| `search` | free-text query | matching names, descriptions, tags |
| `describe` | secret name | metadata, policy, last used, remote-enabled flag |
| `run` | command as argv array, cwd, secret mappings, reason | `ok` with exit code and scrubbed output; or `pending` with `request_id`; or `denied` with reason |
| `status` | none | whether remote approval is armed, and any waiting request |
| `approve` | `request_id`, 6-digit code | result of the run, or refusal |
| `cancel` | `request_id` | whether it was cancelled |
| `request_new` | description of a secret the agent needs | opens a native dialog where the owner types the value; agent gets the new name only |

`run` request shape:

```json
{
  "command": ["wrangler", "secret", "put", "STRIPE_API_KEY"],
  "cwd": "~/code/my-worker",
  "secrets": [
    { "name": "cloudflare/api-token", "as": "env", "var": "CLOUDFLARE_API_TOKEN" },
    { "name": "stripe/live-key", "as": "stdin" }
  ],
  "reason": "Set STRIPE_API_KEY on the my-worker Worker"
}
```

- `command` is an argv array and is executed without a shell. This stops `; curl ...` style injection and makes allowlist matching sound.
- Delivery modes: `env` (named variable), `stdin` (piped to the child), `file` (temp file, mode 0600, deleted after the run; path goes in a variable or replaces `{{file:NAME}}` in an argument).
- Commands are looked up in a fixed list of system folders, not the caller's PATH, and run with a small fixed environment. An agent cannot substitute its own `wrangler`.
- `approval` is `touch` (default) or `code` for remote use.
- Secrets are never substituted into argv, because argv is visible in `ps`.

### 5.2 CLI

Same broker, for the owner and for scripts.

```
aivault list | search <words> | show <name> | log
aivault add <name>                     # value typed in a window, or --stdin
aivault run --env VAR=name --stdin name -- <command...>
aivault allow <name> [--cwd DIR] -- <command...>
aivault remove <name>
aivault export <names...> -o FILE      # passphrase shown in a window
aivault import FILE
aivault remote arm [hours] | disarm | status
aivault mcp
```

The CLI has no reveal or copy, and never prints a passphrase: an agent may be reading the terminal. Those happen in windows only.

### 5.3 Desktop app

- Secret list and search (from the index, no unlock).
- Detail pane: description, env var, allowed commands, approval mode, remote-enabled flag, last used.
- **Reveal:** Touch ID, value visible for 30 s, then masked.
- **Copy:** Touch ID, or no further touch while the value is already revealed. Clipboard cleared after 30 s and flagged as concealed so clipboard managers skip it.
- **Approval window:** pops up for each request with the exact command, program path, folder and secrets. Deny, Allow Once or Always Allow This Command. No answer within 2 minutes counts as no.
- **Appearance:** match system, light or dark.
- **Activity log.**
- Remote approval setup and arming, sharing, importing, first-run setup and recovery.
- The window asks macOS to exclude it from screen capture (set, but not yet confirmed against a screenshot tool).

## 6. Flows

### 6.1 Agent runs a command with a secret (at the Mac)

Example: set a Cloudflare Worker secret from a value held in the vault.

1. Agent calls `search("stripe live key")` and `search("cloudflare api token")`. It gets names and descriptions.
2. Agent calls `describe` on each to read policy: which commands are allowed, how the secret is usually delivered.
3. Agent calls `run` with the request shown in 5.1. The Cloudflare token goes in as an env var so `wrangler` can authenticate; the Stripe key goes in on stdin, which is where `wrangler secret put` reads the value.
4. Vault checks policy: is this binary and subcommand on the allowlist for both secrets?
5. Vault shows a Touch ID prompt with the exact command, the cwd, the secrets by name and the requesting process. One touch covers both secrets in this request.
6. Vault decrypts, spawns the child without a shell, sets the env var, pipes the value to stdin, closes stdin.
7. Vault captures stdout and stderr, replaces any occurrence of either value (raw, base64, hex, URL-encoded) with `[redacted:name]`, and returns exit code plus scrubbed output.
8. Audit log records the request, the approval method and the result.

The agent's context ends up containing: two secret names, the command, and something like `Success! Uploaded secret STRIPE_API_KEY`.

If the command is not on the allowlist, the prompt says so and offers "allow once" or "always allow for this secret". Remotely, a non-allowlisted command is refused.

Note for this example: the same `wrangler secret put` command uploads to a different Worker or account depending on the cwd and its config. The approval prompt must therefore show the cwd, and allowlist entries can pin it.

Project convention: use `wrangler` when the project has a Wrangler config file, otherwise the `cf` CLI. The flow is identical; only the argv changes (exact `cf` syntax to be confirmed when building).

### 6.2 Owner views a secret

Select in the app -> Reveal or Copy -> Touch ID -> value shown for 30 s or copied with auto-clear -> logged.

### 6.3 Share a bundle

1. Pick secrets by name or tag.
2. Vault generates a strong passphrase and encrypts values plus metadata into one file in age passphrase format.
3. Send the file by any channel. Send the passphrase by a different channel.
4. Recipient runs import, sees the list of names first, then confirms. Existing names are skipped, and imported secrets start with no allowed commands and no remote use. A recipient without the vault can still open the file with `age`.

Later option: encrypt to the recipient's public key instead of a shared passphrase.

### 6.4 Remote approval with an authenticator code

For use over Remote Control, when Touch ID is out of reach.

1. Before leaving, the owner arms remote mode with Touch ID. It expires (default 8 h).
2. Agent calls `run`. Vault returns `pending` with a `request_id`.
3. Agent tells the owner what it queued. Owner reads a code from the authenticator app and gives it to the agent.
4. Agent calls `approve(request_id, code)`.
5. Vault verifies the code (standard TOTP, so Google Authenticator works), marks it used, releases the remote key for the secrets in that request, runs, scrubs, returns.

Rules:

- Opt-in per secret (remote-enabled flag). Others stay Touch ID only.
- Allowlisted commands only. No "allow once" remotely.
- Run only. No reveal, copy, export, policy edit or enrolment by code.
- One code approves one request and is never accepted twice. Only one request can wait at a time.
- Five wrong codes disables remote approval until Touch ID at the Mac.
- Every remote run is logged with its approval method.

## 7. Policy model (per secret)

```yaml
name: stripe/live-key
description: Stripe live API key for the shop backend
tags: [payments, prod]
delivery: stdin            # default delivery; env/file also allowed
env_var: STRIPE_API_KEY
allow:
  - argv: ["wrangler", "secret", "put", "*"]
    cwd: "~/code/my-worker"
remote_enabled: false
```

## 8. Leak barriers and known limits

Barriers:

- No value-returning tool on the AI surface.
- No shell; argv array only; secrets via env, stdin or temp file.
- Output scrubbing for raw and common encoded forms.
- Per-secret allowlist and exact-command approval prompt.
- Reveal and copy time out; clipboard is cleared.
- Audit log.

Known limits:

- **An approved command can still send a secret elsewhere.** Once a secret is inside a process, that process can post it to another host, write it to a file, or print it in an encoding the scrubber does not recognise. The allowlist and the approval prompt are the real defence; scrubbing is best-effort.
- **A revealed value on screen can be read by screenshot-taking tools**, including AI computer-use tools. Capture exclusion is best-effort. Prefer Copy or `run` over Reveal.
- **The remote path is software-enforced.** For remote-enabled secrets, protection while armed is the app's code signature and Keychain access control, not the Secure Enclave. While disarmed it is the Secure Enclave as usual.
- **A code is not bound to a command.** Remotely, the owner sees only what the agent says it queued. A confused or prompt-injected agent could spend a code on a different queued request. The allowlist limits what that request can be.
- **Other programs on the same account can look.** While a command runs, its environment and temporary files can be read by other programs running as the same user. Standard input is the safest delivery.
- **Someone who can sign code with the owner's signing identity can pose as the app** to the Keychain. That exposes the remote path while armed, not the Touch ID path.
- **Metadata is visible to agents.** Do not put sensitive details in names or descriptions.

## 9. Decisions

| Decision | Built | Alternative |
|---|---|---|
| Stack | All Swift, one signed app | Rust core with a thin UI shell |
| No-sensor fallback | Mac password or Apple Watch | Strict biometric-only; locks out in clamshell mode |
| AI approval at the Mac | Touch ID every run | Short cache per secret and command |
| Remote code scope | One code per run | One code opens a short session |
| Remote arming | Touch ID, 1 to 24 hours in the app (up to 72 in the CLI) | Always on for remote-enabled secrets |
| Sharing | Passphrase bundles | Add recipient public-key bundles |

## 10. State of the build

Checked by automated tests (36): encryption, tampering, recovery, bundles, policy matching, output scrubbing, timeouts, remote codes and lockout, the MCP server, and drawing every window in light and dark.

Checked by hand with the signed app and a sample key: creating a vault, adding, revealing and copying with Touch ID, and an agent `run` over MCP that tried to print the key plainly, in base64 and in hex.

Not yet checked for real:

- Remote approval with a phone authenticator.
- Sharing and importing through the windows, and opening a bundle with the official `age` tool (only with an independent script).
- Recovery on a second Mac.
- Whether screenshot tools can see the app's windows.
- A real `wrangler secret put`.

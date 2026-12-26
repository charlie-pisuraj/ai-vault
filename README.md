# AI Vault

A local secrets vault for macOS that AI agents can use but not read.

An agent can search secrets by description and ask the vault to run a command with secrets injected. It gets back the exit code and scrubbed output. No tool returns a secret value to the agent.

- Secrets are encrypted on disk under a key held in the Secure Enclave. Each use needs Touch ID, Apple Watch or the Mac password.
- The vault runs the command itself, with no shell. Secrets reach the child process by environment variable, stdin or a temporary file, and never appear in argv.
- Each secret has an allowlist of commands. The approval prompt shows the exact command and folder.
- Output is scrubbed for the raw value and its base64, hex and URL-encoded forms.
- Everything runs locally. There is no server.

One signed binary is the desktop app, the CLI and the MCP server.

> **Status: version 0.1, not audited.** Read [Known limits](PLAN.md#8-leak-barriers-and-known-limits) before trusting it with anything that matters. [PLAN.md](PLAN.md) has the full design and what has and has not been tested.

## Requirements

- macOS 14 or later, on a Mac with a Secure Enclave
- Swift 6 toolchain (Xcode 16 or later)
- A code signing identity (Apple Development or Developer ID). The Keychain recognises the vault by its signature, so an unsigned build will not work.

## Build

```bash
scripts/build-app.sh
```

This makes `dist/AI Vault.app`. Set `AIVAULT_SIGN_IDENTITY` to pick a signing identity; otherwise the first one found is used.

```bash
swift test --parallel
```

## Use

Open the app once to create the vault and set a recovery passphrase. Then add secrets in the app or from the terminal:

```
aivault add stripe/live-key --description "Stripe live API key" --as stdin
aivault allow stripe/live-key --cwd ~/code/my-worker -- wrangler secret put '*'
aivault run --stdin stripe/live-key -- wrangler secret put STRIPE_API_KEY
```

`aivault` is the binary at `dist/AI Vault.app/Contents/MacOS/aivault`. Run `aivault help` for every command. The CLI never prints a value; reveal and copy happen in the app only.

### With an AI agent

`aivault mcp` is an MCP server on stdin/stdout. For Claude Code:

```bash
claude mcp add aivault -- "/path/to/AI Vault.app/Contents/MacOS/aivault" mcp
```

The agent gets `search`, `describe`, `run`, `status`, `approve`, `cancel` and `request_new`. Each `run` opens an approval window on the Mac.

### Away from the Mac

Remote approval lets a 6-digit authenticator code approve one allowlisted run for secrets you have opted in. It is off until you arm it with Touch ID, and it expires. See [section 6.4](PLAN.md#64-remote-approval-with-an-authenticator-code).

## Where things live

The vault is in `~/Library/Application Support/AIVault`. Set `AIVAULT_HOME` to use a separate vault for testing.

## License

Copyright (C) 2026 charlie-pisuraj

AI Vault is free software under the [GNU Affero General Public License v3.0](LICENSE). If you change it and distribute it, or let others use it over a network, you must publish your changes under the same license.

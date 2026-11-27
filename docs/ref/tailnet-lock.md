# Tailnet Lock

Tailnet Lock (backed by the Tailnet Key Authority, or TKA) lets Tailscale nodes verify peer WireGuard public keys against a distributed chain of Authority Update Messages (AUMs) signed by trusted node-signing keys, rather than trusting the control plane alone.

For background on Tailnet Lock concepts, recovery, and client commands, see [Tailscale's Tailnet Lock documentation](https://tailscale.com/kb/1226/tailnet-lock).

## Enabling Tailnet Lock in Headscale

1. Enable the Tailnet Lock endpoints and client capability in `config.yaml`, and optionally restrict first-time initialization to designated admin `tlpub:...` keys:

   ```yaml
   tailnet_lock:
     enabled: true
     allowed_init_keys:
       - tlpub:<admin-signing-key-hex>
   ```

2. Restart Headscale so connected clients receive the `tailnet-lock` capability in their self `CapMap`.

3. If upgrading an existing Headscale tailnet where nodes registered on older releases without recording a Network Lock key (`NLKey`), run `tailscale up` (or verify `/debug/tka` shows `nl=tlpub:...`) on existing nodes before initializing so their initial signatures include a rotation `WrappingPubkey` for seamless future key rotations.

4. Collect the Tailnet Lock public keys (`tlpub:...`) from the nodes you want to designate as signing nodes:

   ```bash
   tailscale lock status
   ```

5. Initialize Tailnet Lock from one of the designated signing nodes (whose `tlpub:...` is included in `allowed_init_keys` if configured, and in the initial trusted key set), and save the printed disablement secrets in a safe offline location:

   ```bash
   tailscale lock init --confirm <tlpub:key1> <tlpub:key2>
   ```

!!! warning "Support disablement secrets are rejected"

    Headscale intentionally rejects `--gen-disablement-for-support` during `tailscale lock init`. Do not pass that flag; store the operator disablement secrets output by `tailscale lock init` instead.

## Day-to-Day Operations

All signing, key management, revocation, and disablement operations are performed from trusted Tailscale clients using the `tailscale lock` CLI:

- **Inspect lock status on a client**:

  ```bash
  tailscale lock status
  ```

- **Sign a newly joined unsigned node**:

  New nodes are permitted to register without a signature and remain quarantined by locked peers until a signing node authorizes their `nodekey:...` (and `tlpub:...` rotation key; always include `<tlpub:hex>` for nodes that need seamless key rotation or will be promoted to signing nodes via `tailscale lock add`):

  ```bash
  tailscale lock sign nodekey:<hex> <tlpub:hex>
  ```

- **Pre-sign a Headscale pre-auth key**:

  Upstream `tailscale lock sign` checks for a `tskey-auth-` prefix, whereas Headscale issues `hskey-auth-...` keys. Use `tailscale lock tskey-wrap`, which accepts Headscale's `hskey-auth-` prefix directly:

  ```bash
  tailscale lock tskey-wrap hskey-auth-...
  ```

  Pass the resulting `hskey-auth-...--TL...` key to `tailscale up --authkey=...` so the new node registers already signed.

- **Add or remove signing keys**:

  ```bash
  tailscale lock add tlpub:<hex>
  tailscale lock remove tlpub:<hex>
  ```

  When removing a signing key, `tailscale lock remove` queries Headscale for affected node signatures and automatically re-signs currently authorized nodes before publishing the removal AUM.

- **Revoke a compromised signing key (co-signed recovery)**:

  Follow `tailscale lock revoke-keys` across your remaining trusted signing nodes; Headscale accepts fork-resolution recovery AUMs over `/machine/tka/sync/send`.

- **Disable Tailnet Lock**:

  ```bash
  tailscale lock disable <disablement-secret>
  ```

  Keep `tailnet_lock.enabled: true` until you have run `tailscale lock disable` (Headscale refuses to boot if `tailnet_lock.enabled` is turned off while an authority is still active in the database). Once disabled via `tailscale lock disable`, Headscale retains the disablement secret in the database and continues serving `/machine/tka/bootstrap` even if `tailnet_lock.enabled` is later set back to `false`, so nodes that were offline during disablement still unlock cleanly when they reconnect.

## Server-Side Diagnostics

Headscale exposes read-only Tailnet Lock diagnostics on the private debug HTTP server (`metrics_listen_addr`, default `127.0.0.1:9090`) at `/debug/tka`:

```bash
# Plain-text summary
curl http://127.0.0.1:9090/debug/tka

# Structured JSON
curl -H "Accept: application/json" http://127.0.0.1:9090/debug/tka
```

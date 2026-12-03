# Plan: set up a service from the panel alone (gateway tokens), bootstrap kept as backup

Status: PLAN, nothing implemented. Code base: `feat/ztlp-bootstrap` (the NS, panel and CLI the
production name server runs). Every NS claim below was checked against THAT branch.

## Goal

Setting up a service today on a closed-registration NS:

1. Panel: Services -> Add, show install script, run it on the gateway box.
2. Find the new gateway key on that box, SSH to the NS box, run
   `sudo ./ztlp-bootstrap --allow-gateway <svc>.<zone>=<64-hex key>`.

After this plan:

- Normal path: the install script the panel shows carries a one-time gateway token and
  reserves the name itself. Add service -> copy script -> run it -> done. No NS box login.
- Backup path: `ztlp-bootstrap --allow-gateway` stays exactly as it is. The panel and the
  install script hand the operator the complete, filled-in command, so using it is one
  copy-paste instead of hunting for the key.

## Why a token, and not the panel writing the reservation

Two other designs were checked against the code and rejected:

- Panel writes the reservation over the wire: the NS gives wire registrations a 24 h TTL
  (`RegistrationAuth.refresh_ttl(name, type, default_ttl)`), and closed mode refuses to
  re-create an expired KEY (`check_closed_registration`: `existing == nil` + governed name ->
  unauthorized). A gateway offline for a day would be locked out for good.
- Panel generates the gateway identity: the panel DB would then hold the gateway's X25519
  private key, so anyone with the DB could impersonate the gateway without a visible change.

With a token, the key is generated on the gateway box and never leaves it, and the NS writes
the reservation itself with TTL 0, the same record `--allow-gateway` writes today.

## How it works

```
panel (show install script)    gateway box (install script)              NS
---------------------------    ----------------------------              --
mint gateway token  ---------> keygen (only if no identity.json)
 bound to <svc>.<zone>          ztlp gateway enroll --token-file ...  -->  check MAC, expiry, use count,
 single use, <= 24 h                                                     name == token name,
                                                                         name free or same key
                                <-- ok / already yours / error -------  write KEY <svc>.<zone>
                                shred token file                         {public_key: ed25519, ...}
                                docker compose up -d                     ttl 0 (permanent)
                                gateway publishes KEY + SVC (owner) -->  accepted (self-registration,
                                                                         refresh keeps ttl 0)
```

### 1. Token format: one new flag (proto + NS + panel, shared fixture)

The v1 token gets `FLAG_BOUND_NAME = 0x20` followed by `[name_len::16 name]`, after the 0x10
NS-key field and inside the MAC. A token with this flag:

- is valid ONLY for that exact name (device tokens let the client pick a name; a gateway token
  must not, or a leaked token could claim `admin.<zone>`);
- registers a GATEWAY reservation, never a device.

The NS (`parse_token`: `band(flags, bnot(0x1B)) != 0` -> reject) and the CLI (`enrollment.rs`:
`flags & !KNOWN_FLAGS != 0` -> error) already reject unknown flags. A gateway token sent to an
old NS therefore gets a clean `0x08 0x06` (invalid format), which the CLI turns into the backup
instructions (section 3).

Files: `proto/src/enrollment.rs` (KNOWN_FLAGS, parse/serialize), `ns/lib/ztlp_ns/enrollment.ex`
(`parse_token`, mask 0x3B), `admin/app/services/ztlp/token_minter.rb` (`bound_name:` kwarg),
shared vectors in `proto/tests/fixtures/enrollment_token_*.hex` plus a new one with the name
field that all three test suites load.

### 2. NS: gateway enrollment (ns/lib/ztlp_ns/enrollment.ex)

In `do_process_enroll`, a token with 0x20 goes to a new `register_gateway` branch:

- The request MUST carry the Ed25519 signing key (the optional trailing field of the 0x07
  format since v0.35.19). Missing -> `0x08 0x06`. No legacy no-signing-key retry.
- The requested name must equal the token's bound name, else `0x08 0x04`.
- Existing KEY at the name:
  - same `public_key` (this gateway's Ed25519 key) -> success, nothing rewritten (re-running
    the install script on the same box is a no-op);
  - different key -> `0x08 0x05` (name taken). Never overwrite.
- No KEY: insert in-process with the NS key, the same way `preregister_gateway` in the
  bootstrap does:

  ```
  KEY <svc>.<zone>  ttl 0
  { "algorithm" => "Ed25519",
    "public_key" => <signing key hex>,          # the key the gateway signs its publishes with
    "node_id" => <node id hex>,
    "registered_by" => "gateway-token",
    "enrollment_ref" => enrollment_ref(nonce) } # lets the panel see which token was used
  ```

- No SVC record: the gateway publishes its own SVC (addresses, cert pin).
- The use count is decremented only after all checks pass, so a refused attempt does not burn
  the token.
- Logged as `registration_accepted` with `via: gateway_token`; the enrollment-log entry gets
  `kind: gateway` so the panel's device pickup ignores it.

Why the rest already works (checked): the gateway's later KEY/SVC publishes pass
self-registration (`existing public_key == signer`), closed mode allows owner refreshes, and
`refresh_ttl` keeps a TTL-0 record at 0. This is the path the 9 bootstrap-reserved gateways use
today.

Known limit: token use counts live in ETS, so an NS restart resets them. After first use the
name binding makes a replay harmless (the name belongs to another key). An unused token stays
valid until it expires (24 h max), the same exposure as the install script, which already
carries the relay secret.

### 3. CLI: `ztlp gateway enroll` (proto/src/bin/ztlp-cli.rs)

```
ztlp gateway enroll --token-file /data/gateway.token --key /data/identity.json \
                    --name <svc>.<zone> --ns-server <ns:port>
```

- Reuses the existing ENROLL sender (`build_enroll_body`, ztlp-cli.rs ~10470) with the signing
  key always included and no legacy fallback.
- Before sending, look up KEY `<name>`. If it already holds this identity's Ed25519 key, print
  "already registered to this gateway" and exit 0 without spending the token, so the script is
  safe to re-run. This also covers names reserved earlier with `--allow-gateway`.
- Messages a person can act on:
  - name taken by another key: "<name> belongs to a different gateway key (<first 12>...).
    Remove the old gateway in the panel, or install with that gateway's existing identity."
  - expired / used: "this install script's token has expired or was used. In the panel press
    Regenerate and run the new script."
  - old NS (`0x08 0x06`) or NS unreachable for enrollment: print the backup command, filled in:
    ```
    This name server cannot take a gateway token. Reserve the name instead.
    On the name server box, run:
      sudo ./ztlp-bootstrap --allow-gateway <svc>.<zone>=<this gateway's full 64-hex key>
    Or paste this key on the service page in the panel:
      <64-hex key>
    Then run this install script again.
    ```
- The script owns token cleanup (shreds the file); the CLI never deletes it.

### 4. Panel: install script does it all, backup one click away

#### 4a. Install script (admin/app/services/ztlp/gateway_install.rb)

`ServicesController#install_script` mints the token when it shows the script, and again on
Regenerate, never at Add-service time, so a token exists only while someone can use it:
`TokenMinter.mint(zone, bound_name: gw.ns_name, max_uses: 1, expires_at: 24.hours.from_now,
ns_key_hex: zone.ns_pubkey_hex)`. The gateway row stores only the token fingerprint
(`gateway_token_ref`); the audit row says a token was minted, never its value.

New block between keygen and `compose up`:

```bash
[ -s data/identity.json ] || docker run --rm --user 0:0 -v "$DIR/data:/data" --entrypoint ztlp "$IMAGE" keygen --output /data/identity.json

cat > data/gateway.token <<'ZTLP_TOKEN'
<token>
ZTLP_TOKEN
chmod 600 data/gateway.token
chown -R 1000:1000 data
if ! docker run --rm --user 1000:1000 -v "$DIR/data:/data" --entrypoint ztlp "$IMAGE" \
     gateway enroll --token-file /data/gateway.token --key /data/identity.json \
     --name <svc>.<zone> --ns-server <ns>; then
  shred -u data/gateway.token 2>/dev/null || rm -f data/gateway.token
  echo "The gateway was not registered (see above). Nothing was started." >&2
  exit 1
fi
shred -u data/gateway.token 2>/dev/null || rm -f data/gateway.token

docker compose up -d
```

- Fail closed: if the reservation fails, the container is not started. Today a gateway without
  a reservation restart-loops and keeps the NS rate-limit table busy, which looks broken in a
  different, confusing way.
- The token is a printable string (`ztlp://enroll/...` URI, same parser as devices), checked by
  `check_secret!`, written through a quoted heredoc like every other secret in the script.
- Version gate (same pattern as `NS_KEY_MIN_VERSION`): the block is written only when the
  gateway image is at or above the first release with `ztlp gateway enroll`. For older images
  the script instead ends with a step that prints the gateway's key and the filled-in
  `--allow-gateway` command (key read from identity.json in the container), then starts the
  gateway as today.

#### 4b. Backup path in the UI (service page)

A "Name reservation" panel on the service page, operator-only:

- State line, filled by Check now (KEY lookup at `ns_name` over the NS admin API):
  - "Reserved for key <first 12>..." when a KEY exists;
  - "Not reserved yet" when there is no KEY.
  (Which path made the reservation cannot be shown: the gateway's first self-publish replaces
  the record data, and the NS sets `registered_by` to the signer, so "gateway-token" /
  "zone-authority" survive only until the gateway starts.)
- When not reserved: a single field "Gateway key (64 hex)", filled from the install script's
  output. On submit the panel checks the format and shows the exact command to copy, for
  example:
  ```
  sudo ./ztlp-bootstrap --allow-gateway files.example.ztlp=<64-hex key>
  ```
  plus "Run this in /home/ubuntu on the name server box, then press Check now." The panel does
  not run it, so the bootstrap stays the one tool that writes permanent reservations by hand.
  The key is public, so it is fine to show and to audit (first 12 chars in the audit row).
- When reserved for a key that differs from what the gateway reports (SVC `registered_by` /
  node id), show it as a mismatch with both key prefixes, so a wrong `--allow-gateway` paste is
  visible instead of a silent restart-loop.

Unchanged: relay secret, header secret, policy file, image build, bind port, compose shape.
Open (non-closed) NSes work too: the reservation just appears earlier than the gateway would
have created it.

## What stays

- `ztlp-bootstrap --allow-gateway` is unchanged and remains the backup. No code in this plan
  removes or wraps it; the panel and CLI only print it filled in.
- The 9 gateways already reserved with TTL 0 need nothing. Re-running a new install script on
  those boxes keeps `identity.json`; the CLI sees "already yours" and spends no token.

## Rollout (prod NS box changes need Steven's OK)

The NS change needs a new `ztlp-ns` image on the production name server and the panel change a new
`ztlp-admin` image, via the in-place upgrade procedure: `./ztlp-bootstrap --backup` first, build
only ns + admin locally, load, edit image tags, `docker compose up -d ns`, then `web jobs`. An NS
restart clears ETS (enrollment log, rate table, token use counts); records persist. The gateway
image needs a ZTLP release with `ztlp gateway enroll`.

Order: ZTLP release (CLI + token flag) -> NS image -> panel image. Each step is backward
compatible: an old panel never mints 0x20 tokens, a new script falls back on old images, and a
new token on an old NS lands in the backup path with the filled-in command.

The service-page backup panel (4b) needs no NS or CLI change and can ship first, on its own:
it already removes the "where do I find the key / what exactly do I type" part of today's flow.

## Slices (TDD; RED first, then GREEN)

1. Panel 4b alone: reservation state line, key field, filled-in `--allow-gateway` command,
   mismatch display. Ships without NS/CLI changes.
2. Token flag 0x20 in proto + NS + panel, shared fixture vector in all three suites. Tests:
   round-trip, MAC covers the name, 0x40 still rejected.
3. NS `register_gateway`: success (TTL 0, exact data shape), same-key re-run is a no-op,
   different key -> 0x05, name mismatch -> 0x04, missing signing key -> 0x06, token not burned
   on refusal, no SVC written, device pickup ignores it, the gateway's next self-publish is
   accepted and keeps TTL 0.
4. CLI `ztlp gateway enroll`: already-yours short-circuit with no write, every message
   including the filled-in backup command, no legacy retry. Integration test against a
   throwaway NS container.
5. Panel 4a: TokenMinter `bound_name:`, script rendering (block present/absent by image
   version, token through `check_secret!`, shred on both paths), Regenerate mints a new token,
   no token value in the audit log.
6. Live: throwaway NS (closed mode, same image) first, then the production name server with a canary
   service (whoami page): Add service -> run script -> Check now -> online, no SSH to the NS
   box. Then re-run the same script (no-op), an expired token (message), an old-image install
   (backup command printed, paste into the panel, command shown, run it, Check now -> online),
   and the gateway stopped past 24 h on the throwaway NS (name still its own).

## Open questions

- Token text in the script: the device `ztlp://enroll/<base64url>` URI (one parser) or raw
  base64url. Lean: the URI.
- Bind port defaults to 23097 for every service. Now that the panel drives the whole install,
  should it pick a free port when another gateway runs on the same box? That needs a real
  "host" field (host_note is free text). Out of scope here, same kind of friction.

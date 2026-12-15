# ballet-bip38

A BIP38 **EC-multiply** decryptor and passphrase-search harness for Ballet wallet
cards. Pure-Rust crypto (no C dependencies), so one source tree compiles to a
single CLI binary on **Linux and Windows**.

Ballet cards print a BIP38 EC-multiply encrypted key (prefix `0x0143`, base58
begins `6Pn`) plus the Bitcoin address, with the passphrase hidden under a
scratch panel. Each candidate is verified against the card's **own embedded
4-byte address-hash**, so no network or external data is needed to confirm a hit.

## Build

Linux:
```
cargo build --release
# -> target/release/ballet
```

Windows (native, on a Windows box):
```
cargo build --release
# -> target\release\ballet.exe
```

Windows (cross-compiled from Linux; needs the gnu target + mingw):
```
rustup target add x86_64-pc-windows-gnu      # once
cargo build --release --target x86_64-pc-windows-gnu
# -> target/x86_64-pc-windows-gnu/release/ballet.exe
```

## Commands

```
ballet selftest
ballet decrypt  --key <6P...> --passphrase <PHRASE>
ballet bench    [--key <6P...>] [--count N] [--threads N]
ballet search   [--key <6P...>] --pattern <PAT> [--charset full|observed|<chars>]
                [--digits <chars>] [--start IDX] [--count N] [--threads N]
ballet serve    [--key ...] [--pattern ...] [--charset ...] [--bind ADDR:PORT]
                [--block-size N] [--order sequential|random] [--lease-secs S]
                [--state FILE] [--token <worker-secret>]
                [--admin-token <admin-password>] [--reset]
ballet work     --server http://HOST:PORT [--token <worker-secret>] [--name NAME] [--threads N]
```

`--key` defaults to Ballet card **AA009926** (the unsolved 1-BTC target).

### selftest
Validates the decryptor end to end against two official BIP38 EC-multiply test
vectors and the real **solved** Ballet card AA007448. Pass criterion is
non-circular: the private key (WIF) must match the authoritative source, and the
derived address must match the key's embedded cryptographic address-hash.

### Pattern syntax (search)
A pattern is the 24-character card string including dashes. Each position is:

| token | meaning                                   |
|-------|-------------------------------------------|
| `d`   | one digit from `--digits` (default 0-9)   |
| `*`   | one char from `--charset`                 |
| `a`   | one letter from `--charset` (non-digit)   |
| other | that exact literal character (incl. `-`)  |

Example — "first block is three digits then Y, everything else unknown":
```
ballet search --pattern "dddY-****-****-****-****" --charset full
```

Charsets:
- `full` (default, 33 chars): `0123456789ABCDEFGHJKLMNPQRSTVWXYZ` (digits + A-Z minus I,O,U).
- `observed` (23 chars): only the characters seen across the two known passphrases.
- any literal string you pass.

### Sharding across machines / a GPU fleet
The space is enumerated as a mixed-radix index `[0, total)`. Split it with
`--start` / `--count` to hand disjoint ranges to different machines (or, later, a
GPU port of the scrypt kernel). The same index always maps to the same
passphrase, on any platform.

## Fleet: coordinator + workers

For more than a couple of machines, run one **coordinator** and point **workers**
at it instead of hand-partitioning ranges. The coordinator owns the single ledger
and hands out disjoint leased blocks on demand; a worker that dies has its block
reclaimed after `--lease-secs` and re-handed, so nothing is lost or double-ground.

```
# coordinator (the box behind your reverse proxy)
ballet serve --token <worker-secret> --admin-token <admin-password>

# each worker, anywhere
ballet work --server http://coordinator-host:8099 --token <worker-secret>
```

Progress is checkpointed to the `--state` JSON ledger and resumes on restart.
The ledger carries a fingerprint of key+pattern+charset+digits; resuming against a
different space is refused unless you pass `--reset`, and a worker that sees a
changed fingerprint bails out. That guard keeps a multi-machine search honest.

Every flag also reads an env var: `BALLET_TOKEN`, `BALLET_ADMIN_TOKEN`,
`BALLET_SERVER`, `BALLET_WORKER_NAME`.

## Web dashboard & admin

`ballet serve` serves a live web dashboard at `/`. Because an exposed coordinator
should never leak progress, **viewing is gated**:

- **Workers** authenticate with the `--token` secret via the `X-Ballet-Token`
  header on `POST /claim` and `POST /report`.
- **Admins** authenticate with `--admin-token` via HTTP Basic Auth (any username,
  that password) on the dashboard `/`, the JSON `GET /api/status`,
  `POST /admin/enqueue`, and `POST /admin/order`. With no `--admin-token` set,
  those endpoints return 403 (the secure default for an exposed box).

The dashboard shows a progress bar, block/candidate/lease/hit stats, the hits
table, and a **"designate next blocks"** form: enter a candidate `start` index and
a `count`, and those blocks jump to the front of the work queue, so the next
workers to ask get that range before the sequential frontier. Blocks already
finished, leased, or queued are skipped.

## Block allocation order

`--order sequential` (default) hands fresh blocks out front to back (0, 1, 2, ...).
`--order random` hands out a uniformly random unclaimed block each time. Both
modes still prefer reclaimed (dead-worker) blocks first and never double-hand a
block that is done or leased, so coverage within the fleet stays disjoint either
way, and the mode is purely how the *remaining* space is chosen.

You can flip the mode on a **live** coordinator with no restart, either from the
dashboard's "Allocation order" button or directly:

```sh
curl -u admin:$BALLET_ADMIN_TOKEN -H 'Content-Type: application/json' \
     -d '{"order":"random"}' https://your-host/admin/order
```

Switching is always safe: every hand-out skips done and leased blocks regardless
of mode, so a flip only changes which unclaimed block comes next and never loses
or re-grinds progress. The live mode is not persisted, so a restart reverts to
the `--order` flag the coordinator was launched with.

Order does not change the space fingerprint and is not stored in the ledger, so
you can also flip it on a restart without a reset. For a solo exhaustive search the
expected time to a hit is identical. Random mode is cheap insurance for one case:
if other searchers grind the same space in order, the untouched probability mass
drifts into the space's tail, and random sampling puts you there instead of
re-covering ground a sequential crowd has already eliminated. It is not a
speedup; the lever that actually shrinks the odds is constraining the space.

Note: in random mode the contiguous completion frontier rarely advances, so the
ledger tracks finished blocks individually (`completed_above`). That set grows by
one entry per completed block, which is negligible against a real Ballet space
that is never meaningfully exhausted.

The server speaks plain HTTP. Terminate TLS with your own HTTPS reverse proxy
in front of it (Basic Auth over plain HTTP is only safe behind TLS).

## Widening the space without losing work

The ledger is fingerprinted to its exact space (key + pattern + charset + digits),
so a worker can never grind against the wrong definition. Changing the pattern
therefore changes the fingerprint. Normally that forces `--reset`, but there is one
transition handled losslessly: **widening a space you have fully searched.**

If the saved space is a strict subset of the new one (same key, same slot layout,
every old slot's characters still allowed) and it was searched to completion, then
restarting `serve` with the wider pattern is recognized as a *widening*. The old
space is carried forward as a **completed exclusion** instead of being reset:

```
# finished 'dddY-****-****-****-****' and found nothing? open the first group up:
ballet serve --pattern '***Y-****-****-****-****' --state ballet.state.json ...
# -> "WIDENING: saved space '...' was fully searched; carrying it forward
#     as a completed exclusion (no reset)."
```

Workers are handed the exclusions and **skip** any candidate that falls inside one,
before any crypto, so already-cleared ground is never re-ground. The dashboard shows
the carried subspaces and the total candidates skipped.

Two guards keep this honest: a **partial** space is refused (its progress can't be
remapped onto the wider index space, so finish it or pass `--reset`), and a
**narrowing** or a different key is refused (that genuinely invalidates the ledger).

## Backing up the ledger

The state file is written atomically (temp + rename), and the coordinator also keeps
a rotating set of timestamped snapshots under a `backups/` directory beside it
(half-hourly, last 48 kept), plus a one-off `*.prewiden.*` copy taken before any
widening. For an **off-box** backup, pull the live ledger over the admin lock:

```
curl -u admin:$BALLET_ADMIN_TOKEN https://your-host/api/state > ballet.state.backup.json
```

Run that from cron on another machine for durable, off-volume history. To restore,
drop the file in as the `--state` path and start `serve`.

## Deploy with Docker

```
cp .env.example .env     # set at least BALLET_ADMIN_TOKEN
docker compose up -d      # builds the image, starts the coordinator
```

The coordinator is published on `127.0.0.1:8099` and persists its ledger to the
`ballet-state` named volume (mounted at `/data`). Front it with your HTTPS reverse
proxy. If the proxy is on another host, change the published port in
`docker-compose.yml` to `0.0.0.0:8099`.

Pre-built images are published to the GitHub Container Registry on every push:
```
docker run -e BALLET_ADMIN_TOKEN=... -p 127.0.0.1:8099:8099 \
  -v ballet-state:/data ghcr.io/adamsih300u/ballet:latest
```

## CI / releases (GitHub Actions)

- **ci** — on every push/PR: `cargo fmt --check`, `clippy -D warnings`, release
  build, and `ballet selftest`.
- **docker** — builds and pushes the image to `ghcr.io/adamsih300u/ballet`
  (`latest` on `main`, plus branch/tag/sha tags).
- **release** — on a `v*` tag (or manual run): cross-compiles worker binaries for
  Linux `x86_64`/`aarch64` (musl, static), Windows `x86_64`, and macOS `aarch64`,
  and attaches them to the GitHub Release.

## Performance and the honest math

Per-candidate cost is dominated by the heavy scrypt (N=16384, r=8, p=8) that
BIP38 mandates; this is deliberate, memory-hard key stretching. Measured ~20
candidates/sec total on an 8-core CPU.

That is the wall. The constrained space `dddY-****-****-****-****` with the full
33-char alphabet is `1000 x 33^16 ~= 7.3e27` candidates. Even a generous
GPU/fleet speedup of 100-1000x leaves the runtime far beyond the age of the
universe. **The only lever that makes AA009926 winnable is revealed characters**
(a photo of the scratch-off): each known character divides the space by ~33.
This tool is built to exploit exactly that the moment any character surfaces,
via the `--pattern` constraints.

## Data (public challenge cards, July 2020, Bobby Lee)

- **AA007448** (solved): `335Y-K745-C8WT-4D2W-80WP` -> addr `1LL6Xy92LwGDRfQP9fBU7f1477cEKctr7c`
- **AA009926** (target): key `6PnQmAyBky9ZXJyZBv9QSGRUXkKh9HfnVsZWPn4YtcwoKy5vufUgfA3Ld7`, addr `1JxWyNrkgYvgsHu8hVQZqTXEB9RftRGP5m`

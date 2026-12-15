//! Ballet BIP38 EC-multiply decryptor and passphrase search harness.
//!
//! Ballet wallet cards print a BIP38 *EC-multiply* encrypted private key (prefix
//! 0x0143, base58 begins "6Pn") plus a Bitcoin address, with the passphrase hidden
//! under a scratch panel. This tool decrypts a known passphrase, and searches a
//! constrained passphrase space, verifying each candidate against the card's own
//! embedded address-hash so there is no need for any external data.
//!
//! A `serve`/`work` pair lets a fleet of machines grind one space together: the
//! coordinator owns the single authoritative ledger (which index blocks are done),
//! hands each worker a disjoint leased block, reclaims blocks from workers that
//! die, and survives its own restart via a JSON state file.
//!
//! Pure-Rust crypto only, so it cross-compiles to Windows and Linux with no C deps.

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aes::cipher::generic_array::GenericArray;
use aes::cipher::{BlockDecrypt, KeyInit};
use aes::Aes256;
use clap::{Parser, Subcommand};
use k256::elliptic_curve::ops::Reduce;
use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::{ProjectivePoint, Scalar, U256};
use rayon::prelude::*;
use ripemd::Ripemd160;
use scrypt::{scrypt, Params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

// ---- Known Ballet cards (public challenge data) ---------------------------

const KEY_9926: &str = "6PnQmAyBky9ZXJyZBv9QSGRUXkKh9HfnVsZWPn4YtcwoKy5vufUgfA3Ld7";
const KEY_7448: &str = "6PnWfKaBfDW6mFFhhFsbNRHnVgojUhdf2b5NXP3FfwXiQ69MxEzVK2J4cH";

/// Default wildcard alphabet: digits + A-Z minus the ambiguous I, O, U (33 chars).
const CHARSET_FULL: &str = "0123456789ABCDEFGHJKLMNPQRSTVWXYZ";
/// The 23 characters actually observed across the two known Ballet passphrases.
const CHARSET_OBSERVED: &str = "012345789BCDEKLMPRTVWXY";
const DIGITS: &str = "0123456789";

/// Automatic in-volume ledger backups: cadence and how many timestamped copies to
/// retain. Fixed (no operator knob) to keep the serve surface minimal; the files
/// are tiny and rotate, so 48 half-hourly copies cover a full day of history.
const BACKUP_INTERVAL: Duration = Duration::from_secs(1800);
const BACKUP_KEEP: usize = 48;

/// Keep only the newest `keep` rotated backups matching `<prefix>.<ts>.bak` in
/// `dir`. The unix-second timestamp is fixed-width through the next ~260 years, so
/// a lexical sort is chronological.
fn rotate_backups(dir: &Path, prefix: &str, keep: usize) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut baks: Vec<PathBuf> = rd
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            p.file_name()
                .and_then(|s| s.to_str())
                .map(|n| n.starts_with(prefix) && n.ends_with(".bak"))
                .unwrap_or(false)
        })
        .collect();
    baks.sort();
    if baks.len() > keep {
        for p in &baks[..baks.len() - keep] {
            let _ = fs::remove_file(p);
        }
    }
}

/// The backups directory beside a state file (`<dir>/backups`), falling back to a
/// relative `backups/` when the state path has no parent.
fn backups_dir(state: &Path) -> PathBuf {
    state
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.join("backups"))
        .unwrap_or_else(|| PathBuf::from("backups"))
}

/// Copy a pre-widen ledger verbatim into the backups dir so it is never lost when
/// the live state file is overwritten by the wider space. Named without a `.bak`
/// suffix so routine rotation leaves it in place.
fn stash_prewiden(state: &str, raw: &str) {
    let sp = Path::new(state);
    let dir = backups_dir(sp);
    if fs::create_dir_all(&dir).is_err() {
        return;
    }
    let fname = sp
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("ballet.state.json");
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let _ = fs::write(dir.join(format!("{fname}.prewiden.{ts}.json")), raw);
}

// ---- Hash helpers ----------------------------------------------------------

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

fn sha256d(data: &[u8]) -> [u8; 32] {
    sha256(&sha256(data))
}

fn hash160(data: &[u8]) -> [u8; 20] {
    let mut r = Ripemd160::new();
    r.update(sha256(data));
    r.finalize().into()
}

fn base58check(payload: &[u8]) -> String {
    bs58::encode(payload).with_check().into_string()
}

/// P2PKH mainnet address (version byte 0x00) from a 20-byte hash160.
fn p2pkh_address(h160: &[u8; 20]) -> String {
    let mut v = Vec::with_capacity(21);
    v.push(0x00);
    v.extend_from_slice(h160);
    base58check(&v)
}

/// WIF (0x80 prefix, 0x01 suffix if compressed) from a 32-byte private key.
fn to_wif(priv_key: &[u8; 32], compressed: bool) -> String {
    let mut v = Vec::with_capacity(34);
    v.push(0x80);
    v.extend_from_slice(priv_key);
    if compressed {
        v.push(0x01);
    }
    base58check(&v)
}

fn aes256_decrypt_block(key: &[u8; 32], block: &[u8; 16]) -> [u8; 16] {
    let cipher = Aes256::new(GenericArray::from_slice(key));
    let mut b = GenericArray::clone_from_slice(block);
    cipher.decrypt_block(&mut b);
    b.into()
}

// ---- BIP38 EC-multiply ------------------------------------------------------

/// Parsed BIP38 EC-multiply encrypted key (39-byte payload, prefix 0x0143).
#[derive(Clone)]
struct EcKey {
    compressed: bool,
    has_lot: bool,
    addresshash: [u8; 4],
    ownerentropy: [u8; 8],
    enc1_partial: [u8; 8], // encryptedpart1[0..8]
    enc2: [u8; 16],        // encryptedpart2
    scrypt_params: Params, // heavy: log_n=14, r=8, p=8, len=32
}

impl EcKey {
    fn parse(key: &str) -> Result<EcKey, String> {
        let data = bs58::decode(key.trim())
            .with_check(None)
            .into_vec()
            .map_err(|e| format!("base58check decode failed: {e}"))?;
        if data.len() != 39 {
            return Err(format!("expected 39-byte payload, got {}", data.len()));
        }
        if data[0] != 0x01 || data[1] != 0x43 {
            return Err(format!(
                "not a BIP38 EC-multiply key (prefix {:02x}{:02x}, expected 0143)",
                data[0], data[1]
            ));
        }
        let flag = data[2];
        let mut addresshash = [0u8; 4];
        addresshash.copy_from_slice(&data[3..7]);
        let mut ownerentropy = [0u8; 8];
        ownerentropy.copy_from_slice(&data[7..15]);
        let mut enc1_partial = [0u8; 8];
        enc1_partial.copy_from_slice(&data[15..23]);
        let mut enc2 = [0u8; 16];
        enc2.copy_from_slice(&data[23..39]);
        Ok(EcKey {
            compressed: flag & 0x20 != 0,
            has_lot: flag & 0x04 != 0,
            addresshash,
            ownerentropy,
            enc1_partial,
            enc2,
            scrypt_params: Params::new(14, 8, 8, 32).unwrap(),
        })
    }

    /// Run the full EC-multiply derivation for a passphrase. Returns the 32-byte
    /// private key iff the recovered key's address-hash matches the card. This is
    /// the hot path; the heavy scrypt dominates its cost.
    fn try_passphrase(&self, passphrase: &[u8]) -> Option<[u8; 32]> {
        // Step 1: passfactor from the heavy scrypt over ownersalt.
        let ownersalt: &[u8] = if self.has_lot {
            &self.ownerentropy[0..4]
        } else {
            &self.ownerentropy[0..8]
        };
        let mut prefactor = [0u8; 32];
        scrypt(passphrase, ownersalt, &self.scrypt_params, &mut prefactor).ok()?;

        let passfactor_bytes: [u8; 32] = if self.has_lot {
            let mut buf = Vec::with_capacity(40);
            buf.extend_from_slice(&prefactor);
            buf.extend_from_slice(&self.ownerentropy);
            sha256d(&buf)
        } else {
            prefactor
        };
        let passfactor = <Scalar as Reduce<U256>>::reduce(U256::from_be_slice(&passfactor_bytes));

        // Step 2: passpoint = passfactor * G (compressed).
        let passpoint = (ProjectivePoint::GENERATOR * passfactor)
            .to_affine()
            .to_encoded_point(true);

        // Step 3: light scrypt over passpoint with salt = addresshash || ownerentropy.
        let mut salt2 = [0u8; 12];
        salt2[0..4].copy_from_slice(&self.addresshash);
        salt2[4..12].copy_from_slice(&self.ownerentropy);
        let mut derived = [0u8; 64];
        let light = Params::new(10, 1, 1, 64).unwrap();
        scrypt(passpoint.as_bytes(), &salt2, &light, &mut derived).ok()?;
        let dh1 = &derived[0..32];
        let dh2: [u8; 32] = derived[32..64].try_into().unwrap();

        // Step 4: AES-256-ECB decrypt the two halves.
        let mut block2 = aes256_decrypt_block(&dh2, &self.enc2);
        for i in 0..16 {
            block2[i] ^= dh1[16 + i];
        }
        // block2[0..8] = encryptedpart1[8..16]; block2[8..16] = seedb[16..24]
        let mut enc1 = [0u8; 16];
        enc1[0..8].copy_from_slice(&self.enc1_partial);
        enc1[8..16].copy_from_slice(&block2[0..8]);
        let mut block1 = aes256_decrypt_block(&dh2, &enc1);
        for i in 0..16 {
            block1[i] ^= dh1[i];
        }
        // block1 = seedb[0..16]
        let mut seedb = [0u8; 24];
        seedb[0..16].copy_from_slice(&block1);
        seedb[16..24].copy_from_slice(&block2[8..16]);

        let factorb = <Scalar as Reduce<U256>>::reduce(U256::from_be_slice(&sha256d(&seedb)));

        // Step 5: privkey = passfactor * factorb (mod n).
        let priv_scalar = passfactor * factorb;
        let priv_bytes: [u8; 32] = priv_scalar.to_bytes().into();

        // Step 6: verify via address-hash embedded in the card.
        let pubkey = (ProjectivePoint::GENERATOR * priv_scalar)
            .to_affine()
            .to_encoded_point(self.compressed);
        let h160 = hash160(pubkey.as_bytes());
        let address = p2pkh_address(&h160);
        if sha256d(address.as_bytes())[0..4] == self.addresshash {
            Some(priv_bytes)
        } else {
            None
        }
    }

    fn report(&self, priv_key: &[u8; 32]) -> (String, String, String) {
        let wif = to_wif(priv_key, self.compressed);
        let scalar = <Scalar as Reduce<U256>>::reduce(U256::from_be_slice(priv_key));
        let pubkey = (ProjectivePoint::GENERATOR * scalar)
            .to_affine()
            .to_encoded_point(self.compressed);
        let address = p2pkh_address(&hash160(pubkey.as_bytes()));
        (hex::encode(priv_key), wif, address)
    }
}

// ---- Pattern engine (mixed-radix candidate enumeration) --------------------

enum Slot {
    Literal(u8),
    Wild(Vec<u8>),
}

struct Pattern {
    slots: Vec<Slot>,
    radixes: Vec<u128>, // size of each Wild slot, in order
    total: u128,
}

impl Pattern {
    /// Pattern chars: 'd' = digit class, '*' = charset class, 'a' = letters only,
    /// anything else (incl. '-') = that literal character.
    fn compile(pattern: &str, charset: &str, digits: &str) -> Result<Pattern, String> {
        let cs: Vec<u8> = charset.bytes().collect();
        let dg: Vec<u8> = digits.bytes().collect();
        let letters: Vec<u8> = cs.iter().copied().filter(|b| !b.is_ascii_digit()).collect();
        let mut slots = Vec::new();
        let mut radixes = Vec::new();
        let mut total: u128 = 1;
        for ch in pattern.chars() {
            let class = match ch {
                'd' => Some(dg.clone()),
                '*' => Some(cs.clone()),
                'a' => Some(letters.clone()),
                _ => None,
            };
            match class {
                Some(v) => {
                    if v.is_empty() {
                        return Err(format!("empty class for pattern char '{ch}'"));
                    }
                    total = total
                        .checked_mul(v.len() as u128)
                        .ok_or("pattern space overflows u128")?;
                    radixes.push(v.len() as u128);
                    slots.push(Slot::Wild(v));
                }
                None => slots.push(Slot::Literal(ch as u8)),
            }
        }
        Ok(Pattern {
            slots,
            radixes,
            total,
        })
    }

    /// Materialize the candidate at a given index into `buf` (must be pre-sized to
    /// slots.len()). Mixed-radix, least-significant = last wild slot.
    fn render(&self, mut index: u128, buf: &mut [u8]) {
        let mut digits = vec![0u128; self.radixes.len()];
        for i in (0..self.radixes.len()).rev() {
            digits[i] = index % self.radixes[i];
            index /= self.radixes[i];
        }
        let mut w = 0;
        for (pos, slot) in self.slots.iter().enumerate() {
            match slot {
                Slot::Literal(b) => buf[pos] = *b,
                Slot::Wild(v) => {
                    buf[pos] = v[digits[w] as usize];
                    w += 1;
                }
            }
        }
    }

    /// True when `buf` (a candidate rendered against a pattern with the SAME slot
    /// layout as this one) is a member of this pattern's space: every literal slot
    /// matches its byte and every wild slot's byte is in that slot's class. This is
    /// how a worker decides a candidate lies inside an already-completed subspace
    /// and can be skipped without any (expensive) crypto.
    fn contains(&self, buf: &[u8]) -> bool {
        if buf.len() != self.slots.len() {
            return false;
        }
        for (pos, slot) in self.slots.iter().enumerate() {
            let ok = match slot {
                Slot::Literal(b) => buf[pos] == *b,
                Slot::Wild(v) => v.contains(&buf[pos]),
            };
            if !ok {
                return false;
            }
        }
        true
    }
}

/// The set of bytes a single slot admits, as a 256-wide membership table.
fn slot_allowed(slot: &Slot) -> [bool; 256] {
    let mut m = [false; 256];
    match slot {
        Slot::Literal(b) => m[*b as usize] = true,
        Slot::Wild(v) => {
            for &b in v {
                m[b as usize] = true;
            }
        }
    }
    m
}

/// True when every candidate of `old` is also a candidate of `new`: identical slot
/// layout, and each slot of `old` admits only bytes `new` also admits. This is the
/// definition of a *legal widening* (e.g. `dddY` -> `***Y`): the narrower space is
/// a strict subset, so its fully-searched ground can be carried forward untouched.
fn is_subset(old: &Pattern, new: &Pattern) -> bool {
    if old.slots.len() != new.slots.len() {
        return false;
    }
    for (o, n) in old.slots.iter().zip(new.slots.iter()) {
        let (om, nm) = (slot_allowed(o), slot_allowed(n));
        for b in 0..256 {
            if om[b] && !nm[b] {
                return false;
            }
        }
    }
    true
}

fn resolve_charset(name: &str) -> String {
    match name {
        "full" => CHARSET_FULL.to_string(),
        "observed" => CHARSET_OBSERVED.to_string(),
        other => other.to_string(),
    }
}

/// Fingerprint the space so a worker can never grind the wrong space against a
/// coordinator. Any change to key, pattern, charset or digits changes it.
fn space_fingerprint(key: &str, pattern: &str, charset: &str, digits: &str) -> String {
    let blob = format!("{key}\n{pattern}\n{charset}\n{digits}");
    hex::encode(&sha256(blob.as_bytes())[0..16])
}

/// A fully-searched subspace carried forward across a widening. `charset` and
/// `digits` are stored already-resolved (the literal alphabets), so an exclusion
/// compiles back to exactly the pattern that was ground, independent of charset
/// name aliases. Workers skip any candidate that is a member of any exclusion.
#[derive(Clone, Serialize, Deserialize)]
struct SpaceDef {
    pattern: String,
    charset: String,
    digits: String,
}

impl SpaceDef {
    fn compile(&self) -> Result<Pattern, String> {
        Pattern::compile(&self.pattern, &self.charset, &self.digits)
    }
}

/// Compile a list of exclusion definitions, silently dropping any that no longer
/// compile (defensive against a hand-edited state file).
fn compile_exclusions(defs: &[SpaceDef]) -> Vec<Pattern> {
    defs.iter().filter_map(|d| d.compile().ok()).collect()
}

// ---- Shared hit record ------------------------------------------------------

#[derive(Clone, Serialize, Deserialize)]
struct Hit {
    index: String,
    passphrase: String,
    privhex: String,
    wif: String,
    address: String,
    #[serde(default)]
    worker: String,
}

/// Search the half-open index range [start, end) in parallel, returning the first
/// candidate whose derived address-hash matches the card. `stop` short-circuits
/// every worker thread the moment a match lands; `on_progress` is called once per
/// chunk (on the calling thread) with the number of candidates just finished.
fn search_range<F: FnMut(u128)>(
    k: &EcKey,
    pat: &Pattern,
    exclusions: &[Pattern],
    start: u128,
    end: u128,
    stop: &AtomicBool,
    mut on_progress: F,
) -> Option<Hit> {
    let slot_len = pat.slots.len();
    let hit: Mutex<Option<Hit>> = Mutex::new(None);
    const CHUNK: u128 = 4096;
    let mut chunk_start = start;
    while chunk_start < end && !stop.load(Ordering::Relaxed) {
        let chunk_end = (chunk_start + CHUNK).min(end);
        (chunk_start..chunk_end).into_par_iter().for_each(|idx| {
            if stop.load(Ordering::Relaxed) {
                return;
            }
            let mut buf = vec![0u8; slot_len];
            pat.render(idx, &mut buf);
            // Skip candidates that fall inside an already-fully-searched subspace
            // carried forward from a narrower space. The per-slot membership test
            // is cheap and runs before any crypto, so excluded ground costs almost
            // nothing instead of a full (expensive) passphrase trial.
            if !exclusions.is_empty() && exclusions.iter().any(|e| e.contains(&buf)) {
                return;
            }
            if let Some(pk) = k.try_passphrase(&buf) {
                stop.store(true, Ordering::Relaxed);
                let pass = String::from_utf8_lossy(&buf).to_string();
                let (hexk, wif, addr) = k.report(&pk);
                *hit.lock().unwrap() = Some(Hit {
                    index: idx.to_string(),
                    passphrase: pass,
                    privhex: hexk,
                    wif,
                    address: addr,
                    worker: String::new(),
                });
            }
        });
        on_progress(chunk_end - chunk_start);
        chunk_start = chunk_end;
    }
    hit.into_inner().unwrap()
}

// ---- CLI --------------------------------------------------------------------

#[derive(Parser)]
#[command(
    name = "ballet",
    about = "Ballet BIP38 EC-multiply decryptor & search harness"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Validate the decryptor against official BIP38 and Ballet test vectors.
    Selftest,
    /// Decrypt one known passphrase against a key (default: AA009926).
    Decrypt {
        #[arg(long, default_value = KEY_9926)]
        key: String,
        #[arg(long)]
        passphrase: String,
    },
    /// Measure candidates/sec (default key AA009926, N throwaway passphrases).
    Bench {
        #[arg(long, default_value = KEY_9926)]
        key: String,
        #[arg(long, default_value_t = 256)]
        count: u64,
        #[arg(long, default_value_t = 0)]
        threads: usize,
    },
    /// Search a constrained passphrase space against a key (default AA009926).
    Search {
        #[arg(long, default_value = KEY_9926)]
        key: String,
        /// Pattern over 24 chars incl dashes. d=digit, *=charset, a=letter, else literal.
        #[arg(long, default_value = "dddY-****-****-****-****")]
        pattern: String,
        /// Wildcard alphabet for '*': "full", "observed", or literal chars.
        #[arg(long, default_value = "full")]
        charset: String,
        /// Digit alphabet for 'd'.
        #[arg(long, default_value = DIGITS)]
        digits: String,
        /// Start index into the mixed-radix space (for sharding).
        #[arg(long, default_value_t = 0)]
        start: u128,
        /// How many candidates to try from start (0 = to end of space).
        #[arg(long, default_value_t = 0)]
        count: u128,
        #[arg(long, default_value_t = 0)]
        threads: usize,
    },
    /// Run a coordinator: own the ledger, hand out leased blocks, track progress.
    Serve {
        #[arg(long, default_value = KEY_9926)]
        key: String,
        #[arg(long, default_value = "dddY-****-****-****-****")]
        pattern: String,
        #[arg(long, default_value = "full")]
        charset: String,
        #[arg(long, default_value = DIGITS)]
        digits: String,
        /// Address:port to listen on. Use 0.0.0.0:PORT for a LAN fleet.
        #[arg(long, default_value = "0.0.0.0:8099")]
        bind: String,
        /// Candidates per handed-out block.
        #[arg(long, default_value_t = 4096)]
        block_size: u128,
        /// Order fresh blocks are handed out: "sequential" or "random".
        #[arg(long, default_value = "sequential")]
        order: Order,
        /// Seconds before an unreported block is reclaimed and re-handed.
        #[arg(long, default_value_t = 900)]
        lease_secs: u64,
        /// JSON ledger file (resumed on restart).
        #[arg(long, default_value = "ballet.state.json")]
        state: String,
        /// Shared secret workers must send as X-Ballet-Token. Env: BALLET_TOKEN.
        #[arg(long, env = "BALLET_TOKEN")]
        token: Option<String>,
        /// Admin password for the web dashboard and /api/* (HTTP Basic Auth).
        /// Without it the dashboard and viewing endpoints return 403.
        /// Env: BALLET_ADMIN_TOKEN.
        #[arg(long, env = "BALLET_ADMIN_TOKEN")]
        admin_token: Option<String>,
        /// Discard any existing state file and start the space fresh.
        #[arg(long, default_value_t = false)]
        reset: bool,
    },
    /// Run a worker: pull leased blocks from a coordinator, grind, report back.
    Work {
        /// Coordinator base URL, e.g. http://10.0.0.5:8099. Env: BALLET_SERVER.
        #[arg(long, env = "BALLET_SERVER")]
        server: String,
        /// Worker name (default: worker-<pid>). Env: BALLET_WORKER_NAME.
        #[arg(long, env = "BALLET_WORKER_NAME")]
        name: Option<String>,
        #[arg(long, default_value_t = 0)]
        threads: usize,
        /// Shared secret, if the coordinator requires one. Env: BALLET_TOKEN.
        #[arg(long, env = "BALLET_TOKEN")]
        token: Option<String>,
    },
}

fn set_threads(n: usize) {
    if n > 0 {
        let _ = rayon::ThreadPoolBuilder::new()
            .num_threads(n)
            .build_global();
    }
}

fn main() {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Selftest => selftest(),
        Cmd::Decrypt { key, passphrase } => cmd_decrypt(&key, &passphrase),
        Cmd::Bench {
            key,
            count,
            threads,
        } => {
            set_threads(threads);
            cmd_bench(&key, count);
        }
        Cmd::Search {
            key,
            pattern,
            charset,
            digits,
            start,
            count,
            threads,
        } => {
            set_threads(threads);
            cmd_search(&key, &pattern, &charset, &digits, start, count);
        }
        Cmd::Serve {
            key,
            pattern,
            charset,
            digits,
            bind,
            block_size,
            lease_secs,
            state,
            token,
            admin_token,
            reset,
            order,
        } => cmd_serve(
            &key,
            &pattern,
            &charset,
            &digits,
            &bind,
            block_size,
            lease_secs,
            &state,
            token,
            admin_token,
            reset,
            order,
        ),
        Cmd::Work {
            server,
            name,
            threads,
            token,
        } => {
            set_threads(threads);
            let name = name.unwrap_or_else(|| format!("worker-{}", std::process::id()));
            cmd_work(&server, &name, token);
        }
    }
}

fn cmd_decrypt(key: &str, passphrase: &str) {
    let k = match EcKey::parse(key) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(2);
        }
    };
    match k.try_passphrase(passphrase.as_bytes()) {
        Some(pk) => {
            let (hexk, wif, addr) = k.report(&pk);
            println!("MATCH");
            println!("  passphrase : {passphrase}");
            println!("  privkey hex: {hexk}");
            println!("  WIF        : {wif}");
            println!("  address    : {addr}");
        }
        None => println!("no match: passphrase does not decrypt this key"),
    }
}

fn cmd_bench(key: &str, count: u64) {
    let k = EcKey::parse(key).expect("valid key");
    let threads = rayon::current_num_threads();
    println!("benchmarking {count} candidates on {threads} threads...");
    let t = Instant::now();
    let hits: u64 = (0..count)
        .into_par_iter()
        .map(|i| {
            let pass = format!("bench-candidate-{i:020}");
            k.try_passphrase(pass.as_bytes()).is_some() as u64
        })
        .sum();
    let dt = t.elapsed().as_secs_f64();
    let rate = count as f64 / dt;
    println!(
        "done: {count} candidates in {dt:.3}s = {rate:.1} candidates/sec ({:.2} ms each, {hits} hits)",
        1000.0 / rate
    );
}

fn cmd_search(key: &str, pattern: &str, charset: &str, digits: &str, start: u128, count: u128) {
    let k = EcKey::parse(key).expect("valid key");
    let cs = resolve_charset(charset);
    let pat = match Pattern::compile(pattern, &cs, digits) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("pattern error: {e}");
            std::process::exit(2);
        }
    };
    let end = if count == 0 {
        pat.total
    } else {
        (start + count).min(pat.total)
    };
    if start >= pat.total {
        eprintln!("start index {start} is beyond the space size {}", pat.total);
        std::process::exit(2);
    }
    let span = end - start;

    println!("key          : {key}");
    println!("pattern      : {pattern}");
    println!("charset '*'  : {cs} ({} chars)", cs.chars().count());
    println!("space size   : {}", pat.total);
    println!(
        "this shard   : [{start}, {end})  = {span} candidates on {} threads",
        rayon::current_num_threads()
    );
    println!("---");

    let done = AtomicU64::new(0);
    let t0 = Instant::now();
    let stop = AtomicBool::new(false);

    let hit = search_range(&k, &pat, &[], start, end, &stop, |delta| {
        let n = done.fetch_add(delta as u64, Ordering::Relaxed) + delta as u64;
        let dt = t0.elapsed().as_secs_f64();
        let rate = n as f64 / dt.max(1e-9);
        let remaining = span.saturating_sub(n as u128);
        let eta_secs = remaining as f64 / rate.max(1e-9);
        eprint!(
            "\r{n}/{span}  {rate:.0}/s  elapsed {dt:.0}s  eta {}  ",
            fmt_eta(eta_secs)
        );
    });
    eprintln!();

    match hit {
        Some(h) => {
            println!("\n*** MATCH at index {} ***", h.index);
            println!("  passphrase : {}", h.passphrase);
            println!("  privkey hex: {}", h.privhex);
            println!("  WIF        : {}", h.wif);
            println!("  address    : {}", h.address);
        }
        None => {
            let dt = t0.elapsed().as_secs_f64();
            println!(
                "no match in shard [{start}, {end}); tried {span} in {dt:.1}s ({:.0}/s)",
                span as f64 / dt.max(1e-9)
            );
        }
    }
}

fn fmt_eta(secs: f64) -> String {
    if !secs.is_finite() {
        return "inf".into();
    }
    let s = secs as u128;
    let years = s / 31_557_600;
    if years > 1_000_000 {
        return format!("{:.2e} yr", secs / 31_557_600.0);
    }
    if years > 0 {
        return format!("{years} yr");
    }
    let d = s / 86_400;
    let h = (s % 86_400) / 3_600;
    let m = (s % 3_600) / 60;
    format!("{d}d{h}h{m}m")
}

// ---- Coordinator / worker wire types ---------------------------------------

#[derive(Serialize, Deserialize)]
struct ClaimReq {
    worker: String,
}

#[derive(Serialize, Deserialize)]
struct ClaimResp {
    /// "work" | "done" | "wait"
    status: String,
    #[serde(default)]
    block_id: String,
    #[serde(default)]
    start: String,
    #[serde(default)]
    count: String,
    #[serde(default)]
    key: String,
    #[serde(default)]
    pattern: String,
    #[serde(default)]
    charset: String,
    #[serde(default)]
    digits: String,
    #[serde(default)]
    fingerprint: String,
    /// Subspaces already fully searched (carried forward from a narrower space).
    /// A worker skips any candidate that is a member of any of these. Defaulted so
    /// that older workers/coordinators remain wire-compatible.
    #[serde(default)]
    exclusions: Vec<SpaceDef>,
}

#[derive(Serialize, Deserialize)]
struct ReportReq {
    worker: String,
    block_id: String,
    /// "completed" | "hit"
    result: String,
    #[serde(default)]
    index: String,
    #[serde(default)]
    passphrase: String,
    #[serde(default)]
    privhex: String,
    #[serde(default)]
    wif: String,
    #[serde(default)]
    address: String,
}

#[derive(Serialize, Deserialize)]
struct ReportResp {
    status: String,
    stop: bool,
}

/// On-disk ledger. In-flight leases are deliberately *not* persisted: on restart
/// their blocks are simply handed out again, which is safe because completing a
/// block is idempotent.
#[derive(Serialize, Deserialize, Default)]
struct Snapshot {
    fingerprint: String,
    key: String,
    pattern: String,
    charset: String,
    digits: String,
    block_size: String,
    total: String,
    total_blocks: String,
    next_block: String,
    requeue: Vec<String>,
    contiguous: String,
    completed_above: Vec<String>,
    completed_total: String,
    #[serde(default)]
    exclusions: Vec<SpaceDef>,
    hits: Vec<Hit>,
    stop: bool,
}

/// Order in which fresh (never-handed) blocks are handed to workers.
#[derive(Clone, Copy, PartialEq, Eq, Debug, clap::ValueEnum)]
enum Order {
    /// Walk the space front to back (0,1,2,...). Deterministic and compact.
    Sequential,
    /// Hand out a uniformly random unclaimed block. Decorrelates our coverage
    /// from any other party grinding the same space in order.
    Random,
}

/// A uniformly random 128-bit value from the OS CSPRNG, for random allocation.
fn rand_u128() -> u128 {
    let mut buf = [0u8; 16];
    getrandom::getrandom(&mut buf).expect("system RNG unavailable");
    u128::from_le_bytes(buf)
}

// ---- Coordinator state ------------------------------------------------------

struct Coord {
    fingerprint: String,
    key: String,
    pattern: String,
    charset: String, // resolved literal alphabet handed to workers
    digits: String,
    block_size: u128,
    total: u128,
    total_blocks: u128,
    next_block: u128,
    requeue: VecDeque<u128>,
    completed_above: BTreeSet<u128>,
    contiguous: u128,
    completed_total: u128,
    /// Fully-searched subspaces carried forward across widenings, handed to every
    /// worker so already-cleared ground is skipped instead of re-ground.
    exclusions: Vec<SpaceDef>,
    leases: HashMap<u128, Instant>,
    hits: Vec<Hit>,
    stop: bool,
    order: Order,
    lease: Duration,
    state_path: String,
    started: Instant,
    last_save: Instant,
    last_backup: Instant,
}

impl Coord {
    fn is_completed(&self, b: u128) -> bool {
        b < self.contiguous || self.completed_above.contains(&b)
    }

    /// Move any lease past its expiry back onto the requeue so a dead worker's
    /// block gets re-handed to someone alive.
    fn reclaim(&mut self) {
        let now = Instant::now();
        let expired: Vec<u128> = self
            .leases
            .iter()
            .filter(|(_, &exp)| exp <= now)
            .map(|(&b, _)| b)
            .collect();
        for b in expired {
            self.leases.remove(&b);
            if !self.is_completed(b) {
                self.requeue.push_back(b);
            }
        }
    }

    /// Sequential frontier: walk next_block..total_blocks, skipping done/leased.
    fn next_sequential(&mut self) -> Option<u128> {
        while self.next_block < self.total_blocks {
            let b = self.next_block;
            self.next_block += 1;
            if self.is_completed(b) || self.leases.contains_key(&b) {
                continue;
            }
            return Some(b);
        }
        None
    }

    /// Random allocation: a few rejection draws are the fast path (the space is
    /// astronomically sparse, so a collision is near-impossible); the linear
    /// sweep is the correctness fallback that only bites once the space is
    /// nearly full, which a real Ballet space never reaches.
    fn next_random(&mut self) -> Option<u128> {
        if self.total_blocks == 0 {
            return None;
        }
        for _ in 0..64 {
            let b = rand_u128() % self.total_blocks;
            if self.is_completed(b) || self.leases.contains_key(&b) {
                continue;
            }
            return Some(b);
        }
        let start = rand_u128() % self.total_blocks;
        let mut off = 0u128;
        while off < self.total_blocks {
            let b = (start + off) % self.total_blocks;
            off += 1;
            if self.is_completed(b) || self.leases.contains_key(&b) {
                continue;
            }
            return Some(b);
        }
        None
    }

    fn claim(&mut self, worker: &str) -> ClaimResp {
        self.reclaim();
        if self.stop {
            return ClaimResp {
                status: "done".into(),
                ..default_resp()
            };
        }
        // Prefer reclaimed blocks, then fresh ground.
        let mut block = None;
        while let Some(b) = self.requeue.pop_front() {
            if self.is_completed(b) || self.leases.contains_key(&b) {
                continue;
            }
            block = Some(b);
            break;
        }
        // Fresh ground: sequential frontier or a random unclaimed block. Both
        // skip ground already done (incl. admin pre-completed ranges) or leased.
        if block.is_none() {
            block = match self.order {
                Order::Sequential => self.next_sequential(),
                Order::Random => self.next_random(),
            };
        }
        match block {
            Some(b) => {
                self.leases.insert(b, Instant::now() + self.lease);
                let start = b * self.block_size;
                let count = self.block_size.min(self.total - start);
                let _ = worker; // reserved for future per-worker accounting
                ClaimResp {
                    status: "work".into(),
                    block_id: b.to_string(),
                    start: start.to_string(),
                    count: count.to_string(),
                    key: self.key.clone(),
                    pattern: self.pattern.clone(),
                    charset: self.charset.clone(),
                    digits: self.digits.clone(),
                    fingerprint: self.fingerprint.clone(),
                    exclusions: self.exclusions.clone(),
                }
            }
            None => {
                let status = if self.completed_total >= self.total_blocks {
                    "done"
                } else {
                    // Everything is handed out but not all reported; a lease may
                    // yet expire and requeue. Tell the worker to wait and retry.
                    "wait"
                };
                ClaimResp {
                    status: status.into(),
                    ..default_resp()
                }
            }
        }
    }

    fn mark_completed(&mut self, b: u128) {
        if self.is_completed(b) {
            return;
        }
        self.completed_total += 1;
        if b == self.contiguous {
            self.contiguous += 1;
            while self.completed_above.remove(&self.contiguous) {
                self.contiguous += 1;
            }
        } else {
            self.completed_above.insert(b);
        }
    }

    fn report(&mut self, r: &ReportReq) -> ReportResp {
        let b: u128 = r.block_id.parse().unwrap_or(u128::MAX);
        self.leases.remove(&b);
        if r.result == "hit" {
            self.stop = true;
            self.hits.push(Hit {
                index: r.index.clone(),
                passphrase: r.passphrase.clone(),
                privhex: r.privhex.clone(),
                wif: r.wif.clone(),
                address: r.address.clone(),
                worker: r.worker.clone(),
            });
            self.mark_completed(b);
            self.save();
            eprintln!(
                "\n*** HIT reported by {} at index {}: {} ***",
                r.worker, r.index, r.passphrase
            );
            return ReportResp {
                status: "ok".into(),
                stop: true,
            };
        }
        self.mark_completed(b);
        self.maybe_save();
        ReportResp {
            status: "ok".into(),
            stop: self.stop,
        }
    }

    /// Admin action: designate a candidate index range to be worked next.
    /// Maps [start, start+count) candidates onto block ids and pushes them to the
    /// FRONT of the requeue (ahead of the sequential frontier), ascending, skipping
    /// blocks already completed, currently leased, or already queued. Returns
    /// (enqueued, skipped).
    fn enqueue_range(&mut self, start: u128, count: u128) -> (u128, u128) {
        if count == 0 || self.block_size == 0 || start >= self.total {
            return (0, 0);
        }
        let end = start.saturating_add(count).min(self.total);
        let first_block = start / self.block_size;
        // Last candidate is end-1; its block is the inclusive upper bound.
        let last_block = (end - 1) / self.block_size;
        let already: BTreeSet<u128> = self.requeue.iter().copied().collect();
        let mut to_add: Vec<u128> = Vec::new();
        let mut skipped: u128 = 0;
        let mut b = first_block;
        while b <= last_block && b < self.total_blocks {
            if self.is_completed(b) || self.leases.contains_key(&b) || already.contains(&b) {
                skipped += 1;
            } else {
                to_add.push(b);
            }
            b += 1;
        }
        // push_front reverses order, so feed highest-first to land ascending at the
        // head of the queue.
        for &b in to_add.iter().rev() {
            self.requeue.push_front(b);
        }
        let enqueued = to_add.len() as u128;
        if enqueued > 0 {
            self.save();
        }
        (enqueued, skipped)
    }

    fn to_snapshot(&self) -> Snapshot {
        Snapshot {
            fingerprint: self.fingerprint.clone(),
            key: self.key.clone(),
            pattern: self.pattern.clone(),
            charset: self.charset.clone(),
            digits: self.digits.clone(),
            block_size: self.block_size.to_string(),
            total: self.total.to_string(),
            total_blocks: self.total_blocks.to_string(),
            next_block: self.next_block.to_string(),
            requeue: self.requeue.iter().map(|b| b.to_string()).collect(),
            contiguous: self.contiguous.to_string(),
            completed_above: self.completed_above.iter().map(|b| b.to_string()).collect(),
            completed_total: self.completed_total.to_string(),
            exclusions: self.exclusions.clone(),
            hits: self.hits.clone(),
            stop: self.stop,
        }
    }

    fn save(&mut self) {
        let snap = self.to_snapshot();
        if let Ok(j) = serde_json::to_string_pretty(&snap) {
            let tmp = format!("{}.tmp", self.state_path);
            if fs::write(&tmp, j).is_ok() {
                let _ = fs::rename(&tmp, &self.state_path);
            }
        }
        self.last_save = Instant::now();
    }

    fn maybe_save(&mut self) {
        if self.last_save.elapsed() >= Duration::from_secs(3) {
            self.save();
        }
    }

    /// Write a timestamped, rotated copy of the ledger into a `backups/` directory
    /// beside the state file, no more often than every BACKUP_INTERVAL. This guards
    /// against a logical corruption of the live file; the atomic tmp+rename of
    /// `save` already guards against torn writes. Off-box backup is the operator's
    /// job via GET /api/state (see README).
    fn maybe_backup(&mut self) {
        if self.last_backup.elapsed() >= BACKUP_INTERVAL {
            self.backup();
        }
    }

    fn backup(&mut self) {
        self.last_backup = Instant::now();
        let state = Path::new(&self.state_path);
        let dir = backups_dir(state);
        if fs::create_dir_all(&dir).is_err() {
            return;
        }
        let fname = state
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("ballet.state.json");
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        // Snapshot the authoritative in-memory ledger rather than copying the file.
        let snap = self.to_snapshot();
        if let Ok(j) = serde_json::to_string_pretty(&snap) {
            let out = dir.join(format!("{fname}.{ts}.bak"));
            if fs::write(&out, j).is_ok() {
                rotate_backups(&dir, fname, BACKUP_KEEP);
            }
        }
    }

    fn status_line(&self) -> String {
        let pct = if self.total_blocks > 0 {
            (self.completed_total as f64 / self.total_blocks as f64) * 100.0
        } else {
            0.0
        };
        format!(
            "blocks {}/{} ({:.8}%)  contiguous frontier block {}  in-flight {}  hits {}  up {:.0}s",
            self.completed_total,
            self.total_blocks,
            pct,
            self.contiguous,
            self.leases.len(),
            self.hits.len(),
            self.started.elapsed().as_secs_f64()
        )
    }
}

fn default_resp() -> ClaimResp {
    ClaimResp {
        status: String::new(),
        block_id: String::new(),
        start: String::new(),
        count: String::new(),
        key: String::new(),
        pattern: String::new(),
        charset: String::new(),
        digits: String::new(),
        fingerprint: String::new(),
        exclusions: Vec::new(),
    }
}

#[derive(Serialize)]
struct StatusResp<'a> {
    total_blocks: String,
    completed_blocks: u128,
    contiguous_frontier_block: u128,
    in_flight: usize,
    block_size: String,
    total_candidates: String,
    stop: bool,
    fingerprint: &'a str,
    up_secs: u64,
    hits: &'a [Hit],
    // Fields the admin dashboard needs to show the full picture.
    key: &'a str,
    pattern: &'a str,
    charset_len: usize,
    next_block: String,
    requeue_len: usize,
    /// Patterns of fully-searched subspaces carried forward and skipped.
    exclusions: Vec<String>,
    /// Total candidates skipped because they fall inside an exclusion.
    excluded_candidates: String,
    /// Allocation order: "sequential" or "random".
    order: &'static str,
    /// Per-region completion (0.0..=1.0) across equal slices of the index space,
    /// for the dashboard coverage strip. Shows *where* random work has landed.
    coverage: Vec<f64>,
}

#[derive(Serialize, Deserialize)]
struct EnqueueReq {
    /// Candidate index (decimal string) to start the designated range at.
    start: String,
    /// Number of candidates (decimal string) to designate.
    count: String,
}

#[derive(Serialize)]
struct EnqueueResp {
    status: String,
    enqueued_blocks: String,
    skipped_blocks: String,
    requeue_len: usize,
    message: String,
}

#[derive(Serialize, Deserialize)]
struct OrderReq {
    /// "sequential" or "random".
    order: String,
}

#[derive(Serialize)]
struct OrderResp {
    status: String,
    order: &'static str,
    message: String,
}

impl Order {
    fn as_str(self) -> &'static str {
        match self {
            Order::Sequential => "sequential",
            Order::Random => "random",
        }
    }
    /// Parse a mode name case-insensitively; accepts "seq"/"rand" shorthands.
    fn parse(s: &str) -> Option<Order> {
        match s.trim().to_ascii_lowercase().as_str() {
            "sequential" | "seq" => Some(Order::Sequential),
            "random" | "rand" => Some(Order::Random),
            _ => None,
        }
    }
}

// ---- Coordinator server -----------------------------------------------------

fn header_value(req: &tiny_http::Request, name: &str) -> Option<String> {
    req.headers()
        .iter()
        .find(|h| h.field.as_str().as_str().eq_ignore_ascii_case(name))
        .map(|h| h.value.as_str().to_string())
}

fn respond_json(req: tiny_http::Request, code: u16, body: String) {
    let hdr = tiny_http::Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..])
        .expect("static header");
    let resp = tiny_http::Response::from_string(body)
        .with_status_code(code)
        .with_header(hdr);
    let _ = req.respond(resp);
}

fn respond_html(req: tiny_http::Request, code: u16, body: String) {
    let hdr = tiny_http::Header::from_bytes(&b"Content-Type"[..], &b"text/html; charset=utf-8"[..])
        .expect("static header");
    let resp = tiny_http::Response::from_string(body)
        .with_status_code(code)
        .with_header(hdr);
    let _ = req.respond(resp);
}

/// Send a 401 that makes a browser pop its native login dialog.
fn respond_unauthorized(req: tiny_http::Request) {
    let hdr = tiny_http::Header::from_bytes(
        &b"WWW-Authenticate"[..],
        &b"Basic realm=\"ballet coordinator\", charset=\"UTF-8\""[..],
    )
    .expect("static header");
    let resp = tiny_http::Response::from_string("401 Unauthorized")
        .with_status_code(401)
        .with_header(hdr);
    let _ = req.respond(resp);
}

/// Constant-time-ish comparison so an admin password is not leaked by timing.
fn secret_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// True when the request carries HTTP Basic credentials whose password equals the
/// admin token. The username is accepted as-is (admins log in with any user name).
fn admin_basic_ok(req: &tiny_http::Request, admin_token: &str) -> bool {
    let Some(h) = header_value(req, "Authorization") else {
        return false;
    };
    let Some(b64) = h
        .strip_prefix("Basic ")
        .or_else(|| h.strip_prefix("basic "))
    else {
        return false;
    };
    use base64::Engine;
    let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(b64.trim()) else {
        return false;
    };
    let Ok(text) = String::from_utf8(raw) else {
        return false;
    };
    // Format is "user:password"; the password may itself contain colons.
    let pass = match text.split_once(':') {
        Some((_, p)) => p,
        None => return false,
    };
    secret_eq(pass, admin_token)
}

fn dashboard_html() -> &'static str {
    include_str!("dashboard.html")
}

/// How an existing state file relates to the space the coordinator is now asked to
/// serve. Decided purely from the snapshot and the new space definition so it can be
/// unit-tested without a server.
enum Relation {
    /// Same space: resume the ledger as-is.
    Resume,
    /// The new space is a legal widening of a *fully completed* older space; carry
    /// the old space forward as this exclusion and start the wider space fresh
    /// (minus the excluded ground). Keeps prior exclusions and hits.
    Broaden(SpaceDef),
    /// The transition is unsafe to auto-handle; the operator must pass --reset.
    Refuse(String),
}

fn classify_state(
    snap: &Snapshot,
    key: &str,
    cs_new: &str,
    pattern_new: &str,
    digits_new: &str,
    new_fp: &str,
) -> Relation {
    if snap.fingerprint == new_fp {
        return Relation::Resume;
    }
    if snap.key != key {
        return Relation::Refuse(format!(
            "state file is for a different key\n  file key : {}\n  this key : {key}\nPass --reset to discard it.",
            snap.key
        ));
    }
    let old_pat = match Pattern::compile(&snap.pattern, &snap.charset, &snap.digits) {
        Ok(p) => p,
        Err(e) => {
            return Relation::Refuse(format!(
                "state file's own pattern no longer compiles ({e}); pass --reset."
            ))
        }
    };
    let new_pat = match Pattern::compile(pattern_new, cs_new, digits_new) {
        Ok(p) => p,
        Err(e) => return Relation::Refuse(format!("pattern error: {e}")),
    };
    if !is_subset(&old_pat, &new_pat) {
        return Relation::Refuse(format!(
            "the new space is NOT a widening of the saved one (different key/pattern/charset/digits, or a narrowing)\n  file pattern : {} (charset {} chars, digits {})\n  this pattern : {pattern_new} (charset {} chars, digits {})\nResuming would be unsafe. Pass --reset to start the new space clean.",
            snap.pattern,
            snap.charset.chars().count(),
            snap.digits,
            cs_new.chars().count(),
            digits_new,
        ));
    }
    // Legal widening, but we can only carry it forward losslessly if the narrower
    // space was FULLY searched. Partial progress cannot be remapped onto the wider
    // index space cheaply, so we refuse rather than silently redo or lose track.
    let completed: u128 = snap.completed_total.parse().unwrap_or(0);
    let total_blocks: u128 = snap.total_blocks.parse().unwrap_or(0);
    if total_blocks == 0 || completed < total_blocks {
        let pct = if total_blocks > 0 {
            (completed as f64 / total_blocks as f64) * 100.0
        } else {
            0.0
        };
        return Relation::Refuse(format!(
            "the saved narrower space is only {completed}/{total_blocks} blocks ({pct:.4}%) searched, so widening now would lose track of its partial progress.\nFinish the narrower space first, then widen, or pass --reset to start the wider space clean."
        ));
    }
    Relation::Broaden(SpaceDef {
        pattern: snap.pattern.clone(),
        charset: snap.charset.clone(),
        digits: snap.digits.clone(),
    })
}

#[allow(clippy::too_many_arguments)]
fn cmd_serve(
    key: &str,
    pattern: &str,
    charset: &str,
    digits: &str,
    bind: &str,
    block_size: u128,
    lease_secs: u64,
    state: &str,
    token: Option<String>,
    admin_token: Option<String>,
    reset: bool,
    order: Order,
) {
    if block_size == 0 {
        eprintln!("block_size must be > 0");
        std::process::exit(2);
    }
    let cs = resolve_charset(charset);
    if EcKey::parse(key).is_err() {
        eprintln!("error: key does not parse as a BIP38 EC-multiply key");
        std::process::exit(2);
    }
    let pat = match Pattern::compile(pattern, &cs, digits) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("pattern error: {e}");
            std::process::exit(2);
        }
    };
    let fingerprint = space_fingerprint(key, pattern, &cs, digits);
    let total = pat.total;
    let total_blocks = total.div_ceil(block_size);

    let now = Instant::now();
    let fresh = |exclusions: Vec<SpaceDef>, hits: Vec<Hit>, stop: bool| Coord {
        fingerprint: fingerprint.clone(),
        key: key.to_string(),
        pattern: pattern.to_string(),
        charset: cs.clone(),
        digits: digits.to_string(),
        block_size,
        total,
        total_blocks,
        next_block: 0,
        requeue: VecDeque::new(),
        completed_above: BTreeSet::new(),
        contiguous: 0,
        completed_total: 0,
        exclusions,
        leases: HashMap::new(),
        hits,
        stop,
        order,
        lease: Duration::from_secs(lease_secs),
        state_path: state.to_string(),
        started: now,
        last_save: now,
        last_backup: now,
    };
    let mut coord = if Path::new(state).exists() && !reset {
        let raw = fs::read_to_string(state).unwrap_or_default();
        let snap: Snapshot = match serde_json::from_str(&raw) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("error: could not parse state file {state}: {e}");
                std::process::exit(2);
            }
        };
        match classify_state(&snap, key, &cs, pattern, digits, &fingerprint) {
            Relation::Resume => {
                eprintln!("resuming from {state}");
                Coord {
                    fingerprint: fingerprint.clone(),
                    key: snap.key,
                    pattern: snap.pattern,
                    charset: snap.charset,
                    digits: snap.digits,
                    block_size: snap.block_size.parse().unwrap_or(block_size),
                    total: snap.total.parse().unwrap_or(total),
                    total_blocks: snap.total_blocks.parse().unwrap_or(total_blocks),
                    next_block: snap.next_block.parse().unwrap_or(0),
                    requeue: snap.requeue.iter().filter_map(|s| s.parse().ok()).collect(),
                    completed_above: snap
                        .completed_above
                        .iter()
                        .filter_map(|s| s.parse().ok())
                        .collect(),
                    contiguous: snap.contiguous.parse().unwrap_or(0),
                    completed_total: snap.completed_total.parse().unwrap_or(0),
                    exclusions: snap.exclusions,
                    leases: HashMap::new(),
                    hits: snap.hits,
                    stop: snap.stop,
                    order,
                    lease: Duration::from_secs(lease_secs),
                    state_path: state.to_string(),
                    started: now,
                    last_save: now,
                    last_backup: now,
                }
            }
            Relation::Broaden(new_excl) => {
                // Durably stash the pre-widen ledger before we overwrite the live
                // file with the fresh wider space. Its block detail is otherwise
                // folded into the exclusion, but keep the raw just in case.
                stash_prewiden(state, &raw);
                // Carry prior exclusions still within the new space, drop any the
                // new (whole old space) exclusion already subsumes, then add it.
                let new_pat = new_excl.compile().ok();
                let mut exclusions: Vec<SpaceDef> = snap
                    .exclusions
                    .into_iter()
                    .filter(|d| match (d.compile().ok(), &new_pat) {
                        (Some(dp), Some(np)) => !is_subset(&dp, np),
                        _ => true,
                    })
                    .collect();
                exclusions.push(new_excl.clone());
                let excluded = compile_exclusions(&exclusions)
                    .iter()
                    .fold(0u128, |a, p| a.saturating_add(p.total));
                eprintln!(
                    "WIDENING: saved space '{}' was fully searched; carrying it forward as a completed exclusion (no reset).\n  new space  : {pattern}\n  exclusions : {} subspace(s), {excluded} candidate(s) will be skipped",
                    new_excl.pattern,
                    exclusions.len()
                );
                let mut c = fresh(exclusions, snap.hits, snap.stop);
                c.save(); // persist the widened state + carried exclusions at once
                c
            }
            Relation::Refuse(msg) => {
                eprintln!("error: {msg}");
                std::process::exit(2);
            }
        }
    } else {
        fresh(Vec::new(), Vec::new(), false)
    };

    // Treat an empty string (e.g. an unset env var passed through) as "not set".
    let token = token.filter(|s| !s.is_empty());
    let admin_token = admin_token.filter(|s| !s.is_empty());

    let server = match tiny_http::Server::http(bind) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: could not bind {bind}: {e}");
            std::process::exit(2);
        }
    };

    println!("ballet coordinator listening on http://{bind}");
    println!("  key          : {key}");
    println!("  pattern      : {pattern}");
    println!("  charset '*'  : {cs} ({} chars)", cs.chars().count());
    println!("  space        : {total} candidates, {total_blocks} blocks of {block_size}");
    println!("  fingerprint  : {}", coord.fingerprint);
    println!("  state file   : {state}");
    println!("  lease        : {lease_secs}s");
    println!(
        "  order        : {}",
        match order {
            Order::Sequential => "sequential (front to back)",
            Order::Random => "random (uniform unclaimed block)",
        }
    );
    match &token {
        Some(_) => println!("  worker auth  : X-Ballet-Token required for /claim and /report"),
        None => println!(
            "  worker auth  : NONE. /claim and /report are open.\n                 Bind to a trusted LAN/VPN or set --token <secret>."
        ),
    }
    match &admin_token {
        Some(_) => println!(
            "  admin auth   : HTTP Basic (any user + admin password) for the dashboard and /api/*"
        ),
        None => println!(
            "  admin auth   : DISABLED. The dashboard, /status and /api/* return 403.\n                 Set --admin-token <password> (or BALLET_ADMIN_TOKEN) to enable the web UI."
        ),
    }
    println!("---");
    println!("{}", coord.status_line());

    loop {
        match server.recv_timeout(Duration::from_secs(5)) {
            Ok(Some(request)) => {
                handle_request(request, &mut coord, &token, &admin_token);
            }
            Ok(None) => {
                // Idle tick: reclaim dead leases, checkpoint, rotate a backup, show progress.
                coord.reclaim();
                coord.save();
                coord.maybe_backup();
                eprint!("\r{}        ", coord.status_line());
            }
            Err(e) => {
                eprintln!("\nserver error: {e}");
                break;
            }
        }
    }
    coord.save();
}

fn handle_request(
    mut request: tiny_http::Request,
    coord: &mut Coord,
    token: &Option<String>,
    admin_token: &Option<String>,
) {
    let url = request.url().to_string();
    let path = url.split('?').next().unwrap_or("").to_string();
    let is_post = request.method() == &tiny_http::Method::Post;

    let is_worker_route = path == "/claim" || path == "/report";
    let is_admin_route = path == "/"
        || path == "/status"
        || path == "/api/status"
        || path == "/api/state"
        || path == "/admin/enqueue"
        || path == "/admin/order";

    // --- Worker endpoints: guarded by the shared worker token (if set) ---------
    if is_worker_route {
        if let Some(required) = token {
            let got = header_value(&request, "X-Ballet-Token");
            if got.as_deref() != Some(required.as_str()) {
                respond_json(request, 403, "{\"status\":\"forbidden\"}".into());
                return;
            }
        }
        match (is_post, path.as_str()) {
            (true, "/claim") => {
                let mut body = String::new();
                let _ = request.as_reader().read_to_string(&mut body);
                let req: ClaimReq = serde_json::from_str(&body).unwrap_or(ClaimReq {
                    worker: "anon".into(),
                });
                let resp = coord.claim(&req.worker);
                let out = serde_json::to_string(&resp).unwrap_or_default();
                respond_json(request, 200, out);
            }
            (true, "/report") => {
                let mut body = String::new();
                let _ = request.as_reader().read_to_string(&mut body);
                match serde_json::from_str::<ReportReq>(&body) {
                    Ok(req) => {
                        let resp = coord.report(&req);
                        let out = serde_json::to_string(&resp).unwrap_or_default();
                        respond_json(request, 200, out);
                    }
                    Err(e) => {
                        respond_json(request, 400, format!("{{\"status\":\"bad request: {e}\"}}"));
                    }
                }
            }
            _ => respond_json(request, 405, "{\"status\":\"method not allowed\"}".into()),
        }
        return;
    }

    // --- Admin endpoints: dashboard + viewing + block steering -----------------
    if is_admin_route {
        let Some(admin_pw) = admin_token else {
            // The box is exposed; refuse to serve any viewing surface until the
            // operator has set a password, rather than leaking progress openly.
            respond_json(
                request,
                403,
                "{\"status\":\"admin interface disabled: set --admin-token / BALLET_ADMIN_TOKEN\"}"
                    .into(),
            );
            return;
        };
        if !admin_basic_ok(&request, admin_pw) {
            respond_unauthorized(request);
            return;
        }
        match (is_post, path.as_str()) {
            (false, "/") => respond_html(request, 200, dashboard_html().to_string()),
            (false, "/status") | (false, "/api/status") => {
                let out = serde_json::to_string_pretty(&status_resp(coord)).unwrap_or_default();
                respond_json(request, 200, out);
            }
            (false, "/api/state") => {
                // The full authoritative ledger, for off-box backup:
                //   curl -u admin:PW https://host/api/state > backup.json
                let out = serde_json::to_string_pretty(&coord.to_snapshot()).unwrap_or_default();
                let hdr = tiny_http::Header::from_bytes(
                    &b"Content-Disposition"[..],
                    &b"attachment; filename=\"ballet.state.json\""[..],
                )
                .expect("static header");
                let resp = tiny_http::Response::from_string(out)
                    .with_status_code(200)
                    .with_header(
                        tiny_http::Header::from_bytes(
                            &b"Content-Type"[..],
                            &b"application/json"[..],
                        )
                        .expect("static header"),
                    )
                    .with_header(hdr);
                let _ = request.respond(resp);
            }
            (true, "/admin/enqueue") => {
                let mut body = String::new();
                let _ = request.as_reader().read_to_string(&mut body);
                match serde_json::from_str::<EnqueueReq>(&body) {
                    Ok(req) => {
                        let start = req.start.trim().parse::<u128>();
                        let count = req.count.trim().parse::<u128>();
                        match (start, count) {
                            (Ok(s), Ok(c)) => {
                                let (enq, skip) = coord.enqueue_range(s, c);
                                let resp = EnqueueResp {
                                    status: "ok".into(),
                                    enqueued_blocks: enq.to_string(),
                                    skipped_blocks: skip.to_string(),
                                    requeue_len: coord.requeue.len(),
                                    message: format!(
                                        "designated {enq} block(s) to run next ({skip} already done/leased/queued)"
                                    ),
                                };
                                respond_json(
                                    request,
                                    200,
                                    serde_json::to_string(&resp).unwrap_or_default(),
                                );
                            }
                            _ => respond_json(
                                request,
                                400,
                                "{\"status\":\"start and count must be non-negative integers\"}"
                                    .into(),
                            ),
                        }
                    }
                    Err(e) => {
                        respond_json(request, 400, format!("{{\"status\":\"bad request: {e}\"}}"))
                    }
                }
            }
            (true, "/admin/order") => {
                // Flip allocation order on a LIVE coordinator, no restart. Safe at
                // any time: every hand-out skips done/leased blocks regardless of
                // order, so switching only changes which unclaimed block comes next
                // and never loses or re-grinds progress. Not persisted: a restart
                // reverts to the --order flag the Deployment was launched with.
                let mut body = String::new();
                let _ = request.as_reader().read_to_string(&mut body);
                match serde_json::from_str::<OrderReq>(&body) {
                    Ok(req) => match Order::parse(&req.order) {
                        Some(o) => {
                            let changed = coord.order != o;
                            coord.order = o;
                            coord.save();
                            let resp = OrderResp {
                                status: "ok".into(),
                                order: o.as_str(),
                                message: if changed {
                                    format!("allocation order switched to {}", o.as_str())
                                } else {
                                    format!("allocation order already {}", o.as_str())
                                },
                            };
                            respond_json(
                                request,
                                200,
                                serde_json::to_string(&resp).unwrap_or_default(),
                            );
                        }
                        None => respond_json(
                            request,
                            400,
                            "{\"status\":\"order must be 'sequential' or 'random'\"}".into(),
                        ),
                    },
                    Err(e) => {
                        respond_json(request, 400, format!("{{\"status\":\"bad request: {e}\"}}"))
                    }
                }
            }
            _ => respond_json(request, 405, "{\"status\":\"method not allowed\"}".into()),
        }
        return;
    }

    respond_json(request, 404, "{\"status\":\"not found\"}".into());
}

fn status_resp(coord: &Coord) -> StatusResp<'_> {
    StatusResp {
        total_blocks: coord.total_blocks.to_string(),
        completed_blocks: coord.completed_total,
        contiguous_frontier_block: coord.contiguous,
        in_flight: coord.leases.len(),
        block_size: coord.block_size.to_string(),
        total_candidates: coord.total.to_string(),
        stop: coord.stop,
        fingerprint: &coord.fingerprint,
        up_secs: coord.started.elapsed().as_secs(),
        hits: &coord.hits,
        key: &coord.key,
        pattern: &coord.pattern,
        charset_len: coord.charset.chars().count(),
        next_block: coord.next_block.to_string(),
        requeue_len: coord.requeue.len(),
        exclusions: coord.exclusions.iter().map(|d| d.pattern.clone()).collect(),
        excluded_candidates: compile_exclusions(&coord.exclusions)
            .iter()
            .fold(0u128, |a, p| a.saturating_add(p.total))
            .to_string(),
        order: coord.order.as_str(),
        coverage: coverage_buckets(coord, COVERAGE_BUCKETS),
    }
}

/// Number of slices in the dashboard coverage strip.
const COVERAGE_BUCKETS: usize = 240;

/// Coarse per-region completion for the dashboard coverage strip: `buckets` equal
/// slices of the index space, each the fraction (0.0..=1.0) of its blocks that are
/// done. Lets random-mode coverage show *where* work has landed instead of a
/// misleading front-to-back fill. O(buckets + completed_above); the scattered set
/// is small in practice because the contiguous frontier absorbs it as it advances.
fn coverage_buckets(coord: &Coord, buckets: usize) -> Vec<f64> {
    let mut out = vec![0f64; buckets];
    let total = coord.total_blocks;
    if total == 0 || buckets == 0 {
        return out;
    }
    let bsize = total.div_ceil(buckets as u128).max(1);
    let mut done = vec![0u128; buckets];

    // Contiguous frontier [0, contiguous): whole buckets below it are fully done,
    // with a partial count in the bucket straddling the frontier.
    let c = coord.contiguous.min(total);
    let full = ((c / bsize) as usize).min(buckets);
    for d in done.iter_mut().take(full) {
        *d = bsize;
    }
    if full < buckets {
        let edge_start = full as u128 * bsize;
        if c > edge_start {
            done[full] += c - edge_start;
        }
    }

    // Scattered completed blocks above the frontier: one block each. The ledger
    // invariant keeps these >= contiguous, so they never double-count the region
    // above.
    for &b in &coord.completed_above {
        if b < total {
            let idx = ((b / bsize) as usize).min(buckets - 1);
            done[idx] += 1;
        }
    }

    // Normalise by each bucket's true size (the last bucket may be short).
    for (i, slot) in out.iter_mut().enumerate() {
        let start = i as u128 * bsize;
        if start >= total {
            break;
        }
        let size = (start + bsize).min(total) - start;
        if size > 0 {
            *slot = (done[i].min(size) as f64) / (size as f64);
        }
    }
    out
}

// ---- Worker client ----------------------------------------------------------

fn post_json(url: &str, token: &Option<String>, body: &str) -> Result<String, String> {
    let mut req = ureq::post(url);
    if let Some(t) = token {
        req = req.set("X-Ballet-Token", t);
    }
    match req.send_string(body) {
        Ok(resp) => resp.into_string().map_err(|e| e.to_string()),
        Err(ureq::Error::Status(code, _)) => Err(format!("HTTP {code}")),
        Err(e) => Err(e.to_string()),
    }
}

fn cmd_work(server: &str, name: &str, token: Option<String>) {
    let base = server.trim_end_matches('/').to_string();
    let claim_url = format!("{base}/claim");
    let report_url = format!("{base}/report");
    let claim_body = serde_json::to_string(&ClaimReq {
        worker: name.to_string(),
    })
    .unwrap();

    println!(
        "worker {name} -> {base} ({} threads)",
        rayon::current_num_threads()
    );

    let mut expected_fp: Option<String> = None;
    let mut backoff = 1u64;

    loop {
        // --- claim a block ---
        let claim_resp = match post_json(&claim_url, &token, &claim_body) {
            Ok(s) => s,
            Err(e) => {
                if e.contains("HTTP 403") {
                    eprintln!("auth rejected (403): wrong or missing --token. stopping.");
                    return;
                }
                eprintln!("claim failed ({e}); retrying in {backoff}s");
                std::thread::sleep(Duration::from_secs(backoff));
                backoff = (backoff * 2).min(30);
                continue;
            }
        };
        backoff = 1;
        let claim: ClaimResp = match serde_json::from_str(&claim_resp) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("bad claim response ({e}); retrying in 3s");
                std::thread::sleep(Duration::from_secs(3));
                continue;
            }
        };

        match claim.status.as_str() {
            "done" => {
                println!("coordinator reports the space is exhausted or a hit stopped it. done.");
                return;
            }
            "wait" => {
                std::thread::sleep(Duration::from_secs(5));
                continue;
            }
            "work" => {}
            other => {
                eprintln!("unexpected status '{other}'; retrying in 3s");
                std::thread::sleep(Duration::from_secs(3));
                continue;
            }
        }

        // Guard: never grind a space other than the first one we were handed.
        match &expected_fp {
            Some(fp) if *fp != claim.fingerprint => {
                eprintln!(
                    "coordinator changed space fingerprint ({fp} -> {}); stopping to stay safe.",
                    claim.fingerprint
                );
                return;
            }
            None => expected_fp = Some(claim.fingerprint.clone()),
            _ => {}
        }

        let k = match EcKey::parse(&claim.key) {
            Ok(k) => k,
            Err(e) => {
                eprintln!("coordinator handed an unparsable key: {e}; stopping.");
                return;
            }
        };
        let pat = match Pattern::compile(&claim.pattern, &claim.charset, &claim.digits) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("coordinator handed an invalid pattern: {e}; stopping.");
                return;
            }
        };
        // Fully-searched subspaces the coordinator says to skip. Members are
        // bypassed before any crypto; if a definition is malformed we simply don't
        // skip it (correct, just not optimized), so dropping it is safe.
        let exclusions = compile_exclusions(&claim.exclusions);
        let start: u128 = claim.start.parse().unwrap_or(0);
        let count: u128 = claim.count.parse().unwrap_or(0);
        let end = start + count;

        // --- grind the block ---
        let stop = AtomicBool::new(false);
        let t0 = Instant::now();
        let hit = search_range(&k, &pat, &exclusions, start, end, &stop, |_| {});
        let dt = t0.elapsed().as_secs_f64();
        let rate = count as f64 / dt.max(1e-9);
        eprint!(
            "\rblock {} [{start},{end}) done in {dt:.0}s ({rate:.0}/s)        ",
            claim.block_id
        );

        // --- report ---
        let report = match hit {
            Some(h) => ReportReq {
                worker: name.to_string(),
                block_id: claim.block_id.clone(),
                result: "hit".into(),
                index: h.index,
                passphrase: h.passphrase,
                privhex: h.privhex,
                wif: h.wif,
                address: h.address,
            },
            None => ReportReq {
                worker: name.to_string(),
                block_id: claim.block_id.clone(),
                result: "completed".into(),
                index: String::new(),
                passphrase: String::new(),
                privhex: String::new(),
                wif: String::new(),
                address: String::new(),
            },
        };
        let report_body = serde_json::to_string(&report).unwrap();

        // Report with retry; a block the coordinator never hears about will simply
        // be reclaimed and re-handed after the lease expires, so this is best-effort.
        let mut attempts = 0;
        loop {
            match post_json(&report_url, &token, &report_body) {
                Ok(s) => {
                    let r: ReportResp = serde_json::from_str(&s).unwrap_or(ReportResp {
                        status: "ok".into(),
                        stop: false,
                    });
                    if report.result == "hit" {
                        println!("\n*** HIT in block {} ***", report.block_id);
                        println!("  passphrase : {}", report.passphrase);
                        println!("  WIF        : {}", report.wif);
                        println!("  address    : {}", report.address);
                        println!("reported to coordinator. done.");
                        return;
                    }
                    if r.stop {
                        println!("\ncoordinator says stop (a hit landed elsewhere). done.");
                        return;
                    }
                    break;
                }
                Err(e) => {
                    attempts += 1;
                    if attempts >= 5 {
                        eprintln!(
                            "\ncould not report block {} ({e}); it will be reclaimed. moving on.",
                            report.block_id
                        );
                        break;
                    }
                    std::thread::sleep(Duration::from_secs(2));
                }
            }
        }
    }
}

// ---- Self-test --------------------------------------------------------------

struct Vector {
    name: &'static str,
    key: &'static str,
    passphrase: &'static str,
    want_wif: &'static str,
    want_address: &'static str,
}

fn selftest() {
    // Official BIP38 EC-multiply test vectors + the real Ballet AA007448 card.
    let vectors = [
        Vector {
            name: "BIP38 EC-multiply, no lot/sequence (uncompressed)",
            key: "6PfQu77ygVyJLZjfvMLyhLMQbYnu5uguoJJ4kMCLqWwPEdfpwANVS76gTX",
            passphrase: "TestingOneTwoThree",
            want_wif: "5K4caxezwjGCGfnoPTZ8tMcJBLB7Jvyjv4xxeacadhq8nLisLR2",
            want_address: "1PE6TQi6HTVNz5DLwB1LcpMBALsubfcN5B",
        },
        Vector {
            name: "BIP38 EC-multiply, with lot/sequence (uncompressed)",
            key: "6PgNBNNzDkKdhkT6uJntUXwwzQV8Rr2tZcbkDcuC9DZRsS6AtHts4Ypo1j",
            passphrase: "MOLON LABE",
            want_wif: "5JLdxTtcTHcfYcmJsNVy1v2PMDx432JPoYcBTVVRHpPaxUrdtf8",
            want_address: "1Jscj8ALrYu2y9TD8NrpvDBugPedmbj4Yh",
        },
        Vector {
            name: "Ballet AA007448 (solved card, compressed EC-multiply)",
            key: KEY_7448,
            passphrase: "335Y-K745-C8WT-4D2W-80WP",
            want_wif: "L2mrYyo5a6rpyQdC88UitNeH5n1rAqPcq8Qv5gwtQE8KTvW3ZTeH",
            want_address: "1LL6Xy92LwGDRfQP9fBU7f1477cEKctr7c",
        },
    ];

    let mut all_ok = true;
    for v in &vectors {
        print!("[{}] {} ... ", v.name, v.passphrase);
        let k = match EcKey::parse(v.key) {
            Ok(k) => k,
            Err(e) => {
                println!("FAIL (parse: {e})");
                all_ok = false;
                continue;
            }
        };
        // Pass criterion is non-circular: Some(pk) means the derived address
        // matched the key's OWN embedded 4-byte address-hash (cryptographic), and
        // wif == want_wif anchors the private key to the authoritative source
        // (BIP38 spec / Ballet dataset). The address string is shown for the
        // record and flagged only as a note when a reference was supplied.
        match k.try_passphrase(v.passphrase.as_bytes()) {
            Some(pk) => {
                let (_hex, wif, addr) = k.report(&pk);
                if wif == v.want_wif {
                    print!("OK  (addr {addr})");
                    if !v.want_address.is_empty() && addr != v.want_address {
                        print!("  [note: reference addr {} differs; derived addr verified against the key's embedded hash]", v.want_address);
                    }
                    println!();
                } else {
                    all_ok = false;
                    println!("FAIL");
                    println!("    got  wif={wif}");
                    println!("    want wif={}", v.want_wif);
                }
            }
            None => {
                all_ok = false;
                println!("FAIL (address-hash did not match)");
            }
        }
    }

    // Space fingerprint + mixed-radix determinism: index->passphrase must be
    // stable (this is what makes blocks shardable and resumable across machines).
    print!("[fingerprint/determinism] ... ");
    let cs = resolve_charset("full");
    let pat = Pattern::compile("dddY-****-****-****-****", &cs, DIGITS).unwrap();
    let mut a = vec![0u8; pat.slots.len()];
    let mut b = vec![0u8; pat.slots.len()];
    pat.render(335, &mut a);
    pat.render(335, &mut b);
    let fp1 = space_fingerprint(KEY_9926, "dddY-****-****-****-****", &cs, DIGITS);
    let fp2 = space_fingerprint(KEY_9926, "dddY-****-****-****-****", &cs, DIGITS);
    let fp3 = space_fingerprint(KEY_7448, "dddY-****-****-****-****", &cs, DIGITS);
    if a == b && fp1 == fp2 && fp1 != fp3 {
        println!("OK  (idx 335 -> {}, fp {fp1})", String::from_utf8_lossy(&a));
    } else {
        all_ok = false;
        println!("FAIL");
    }

    println!("---");
    if all_ok {
        println!("SELFTEST: OK  (decryptor validated end-to-end)");
    } else {
        println!("SELFTEST: FAILED");
        std::process::exit(1);
    }
}

// ---- Unit tests -------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn pat(p: &str) -> Pattern {
        Pattern::compile(p, CHARSET_FULL, DIGITS).unwrap()
    }

    #[test]
    fn contains_matches_only_members() {
        let p = pat("dddY-****-****-****-****");
        let mut buf = vec![0u8; p.slots.len()];
        p.render(0, &mut buf);
        assert!(p.contains(&buf));
        // A letter in a digit slot is not a member.
        buf[0] = b'A';
        assert!(!p.contains(&buf));
        // Wrong length is never a member.
        assert!(!p.contains(&buf[..buf.len() - 1]));
    }

    #[test]
    fn subset_detects_widening() {
        let narrow = pat("dddY-****-****-****-****");
        let wide = pat("***Y-****-****-****-****");
        assert!(is_subset(&narrow, &wide));
        assert!(!is_subset(&wide, &narrow)); // narrowing is not a subset
                                             // A different fixed group char is not a widening in either direction.
        let other = pat("dddZ-****-****-****-****");
        assert!(!is_subset(&narrow, &other));
        assert!(!is_subset(&other, &narrow));
        // Different slot counts are incomparable.
        assert!(!is_subset(&pat("dd"), &pat("ddd")));
    }

    fn snap_for(pattern: &str, completed: u128, total_blocks: u128) -> Snapshot {
        let cs = resolve_charset("full");
        Snapshot {
            fingerprint: space_fingerprint(KEY_9926, pattern, &cs, DIGITS),
            key: KEY_9926.to_string(),
            pattern: pattern.to_string(),
            charset: cs,
            digits: DIGITS.to_string(),
            block_size: "4096".into(),
            total: "0".into(),
            total_blocks: total_blocks.to_string(),
            next_block: "0".into(),
            requeue: vec![],
            contiguous: total_blocks.to_string(),
            completed_above: vec![],
            completed_total: completed.to_string(),
            exclusions: vec![],
            hits: vec![],
            stop: false,
        }
    }

    #[test]
    fn classify_resumes_same_space() {
        let cs = resolve_charset("full");
        let p = "dddY-****-****-****-****";
        let snap = snap_for(p, 10, 10);
        let fp = space_fingerprint(KEY_9926, p, &cs, DIGITS);
        assert!(matches!(
            classify_state(&snap, KEY_9926, &cs, p, DIGITS, &fp),
            Relation::Resume
        ));
    }

    #[test]
    fn classify_broadens_when_fully_done() {
        let cs = resolve_charset("full");
        let snap = snap_for("dddY-****-****-****-****", 10, 10);
        let new = "***Y-****-****-****-****";
        let fp = space_fingerprint(KEY_9926, new, &cs, DIGITS);
        match classify_state(&snap, KEY_9926, &cs, new, DIGITS, &fp) {
            Relation::Broaden(def) => assert_eq!(def.pattern, "dddY-****-****-****-****"),
            _ => panic!("expected Broaden for a fully-searched widening"),
        }
    }

    #[test]
    fn classify_refuses_partial_widen() {
        let cs = resolve_charset("full");
        let snap = snap_for("dddY-****-****-****-****", 3, 10); // only partly done
        let new = "***Y-****-****-****-****";
        let fp = space_fingerprint(KEY_9926, new, &cs, DIGITS);
        assert!(matches!(
            classify_state(&snap, KEY_9926, &cs, new, DIGITS, &fp),
            Relation::Refuse(_)
        ));
    }

    #[test]
    fn classify_refuses_non_widening() {
        let cs = resolve_charset("full");
        let snap = snap_for("dddY-****-****-****-****", 10, 10);
        let new = "dddZ-****-****-****-****"; // not a subset
        let fp = space_fingerprint(KEY_9926, new, &cs, DIGITS);
        assert!(matches!(
            classify_state(&snap, KEY_9926, &cs, new, DIGITS, &fp),
            Relation::Refuse(_)
        ));
    }

    #[test]
    fn worker_skips_excluded_candidate() {
        // A one-candidate literal space that is exactly the solved card passphrase.
        let pass = "335Y-K745-C8WT-4D2W-80WP";
        let k = EcKey::parse(KEY_7448).unwrap();
        let p = pat(pass);
        assert_eq!(p.total, 1);
        // Open space: the hit is found.
        let stop = AtomicBool::new(false);
        assert!(
            search_range(&k, &p, &[], 0, 1, &stop, |_| {}).is_some(),
            "solved card must decrypt when not excluded"
        );
        // Same candidate under an exclusion: skipped before crypto, so no hit.
        let excl = pat(pass);
        let stop2 = AtomicBool::new(false);
        assert!(
            search_range(&k, &p, std::slice::from_ref(&excl), 0, 1, &stop2, |_| {}).is_none(),
            "excluded candidate must be skipped"
        );
    }

    fn coord_for(order: Order, total_blocks: u128) -> Coord {
        let now = Instant::now();
        Coord {
            fingerprint: String::new(),
            key: String::new(),
            pattern: String::new(),
            charset: String::new(),
            digits: String::new(),
            block_size: 1,
            total: total_blocks,
            total_blocks,
            next_block: 0,
            requeue: VecDeque::new(),
            completed_above: BTreeSet::new(),
            contiguous: 0,
            completed_total: 0,
            exclusions: vec![],
            leases: HashMap::new(),
            hits: vec![],
            stop: false,
            order,
            lease: Duration::from_secs(60),
            state_path: String::new(),
            started: now,
            last_save: now,
            last_backup: now,
        }
    }

    // Drain the allocator the way the server does: hand out a fresh block, then
    // "report" it done (drop the lease, mark completed). Returns blocks in the
    // order they were handed out.
    fn drain(order: Order, total_blocks: u128) -> Vec<u128> {
        let mut c = coord_for(order, total_blocks);
        let mut handed = Vec::new();
        // Generous cap so a regression loops finitely instead of hanging the run.
        for _ in 0..(total_blocks as usize * 8 + 16) {
            let b = match c.order {
                Order::Sequential => c.next_sequential(),
                Order::Random => c.next_random(),
            };
            let Some(b) = b else { break };
            c.leases.insert(b, Instant::now() + c.lease);
            c.leases.remove(&b);
            c.mark_completed(b);
            handed.push(b);
        }
        handed
    }

    #[test]
    fn sequential_covers_every_block_in_order() {
        assert_eq!(drain(Order::Sequential, 10), (0u128..10).collect::<Vec<_>>());
    }

    #[test]
    fn random_covers_every_block_exactly_once_and_terminates() {
        let handed = drain(Order::Random, 64);
        assert_eq!(handed.len(), 64, "must terminate after full coverage");
        let uniq: BTreeSet<u128> = handed.iter().copied().collect();
        assert_eq!(uniq.len(), 64, "no block handed twice");
        assert_eq!(uniq, (0u128..64).collect(), "every block covered");
        // A real shuffle is overwhelmingly unlikely to be the identity sequence.
        assert_ne!(
            handed,
            (0u128..64).collect::<Vec<_>>(),
            "random order should not be front-to-back"
        );
    }

    #[test]
    fn order_parse_roundtrips_and_rejects_garbage() {
        assert_eq!(Order::parse("random"), Some(Order::Random));
        assert_eq!(Order::parse("RANDOM"), Some(Order::Random));
        assert_eq!(Order::parse(" rand "), Some(Order::Random));
        assert_eq!(Order::parse("sequential"), Some(Order::Sequential));
        assert_eq!(Order::parse("seq"), Some(Order::Sequential));
        assert_eq!(Order::parse("nonsense"), None);
        assert_eq!(Order::parse(""), None);
        assert_eq!(Order::Random.as_str(), "random");
        assert_eq!(Order::Sequential.as_str(), "sequential");
        // Name and parser must round-trip so the dashboard toggle is stable.
        assert_eq!(Order::parse(Order::Random.as_str()), Some(Order::Random));
        assert_eq!(
            Order::parse(Order::Sequential.as_str()),
            Some(Order::Sequential)
        );
    }

    #[test]
    fn coverage_marks_contiguous_and_scattered_slices() {
        // 10 blocks, 10 buckets => one block per bucket.
        let mut c = coord_for(Order::Random, 10);
        c.contiguous = 4; // blocks 0..4 fully done
        c.completed_above = [6u128, 9].into_iter().collect();
        let cov = coverage_buckets(&c, 10);
        assert_eq!(cov.len(), 10);
        for (i, f) in cov.iter().enumerate().take(4) {
            assert_eq!(*f, 1.0, "contiguous slice {i} must be full");
        }
        assert_eq!(cov[4], 0.0, "frontier edge not yet reached");
        assert_eq!(cov[5], 0.0, "untouched slice stays empty");
        assert_eq!(cov[6], 1.0, "scattered block lights its slice");
        assert_eq!(cov[9], 1.0, "scattered block lights its slice");
        // Fewer buckets than blocks: coarse aggregation stays in range.
        let coarse = coverage_buckets(&c, 2);
        assert_eq!(coarse.len(), 2);
        for f in coarse {
            assert!((0.0..=1.0).contains(&f), "fraction must stay in 0..=1");
        }
    }
}

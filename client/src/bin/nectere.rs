//! `nectere` — a small CLI for a Nexus-protocol gateway (nectere-server or any compatible one).
//!
//! `NEXUS_URL` overrides the gateway (default `https://api.nexus.inc`).

use anyhow::{bail, Context, Result};
use base64::Engine;
use clap::{Parser, Subcommand};
use nectere_client::models::Device;
use nectere_client::Client;
use nectere_crypto::e2e::{self, DeviceKey};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "nectere", about = "Client for a Nexus-protocol gateway such as nectere-server")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Sign in via the OAuth device flow and save the token.
    Login,
    /// Show the signed-in identity.
    Whoami,
    /// Devices for end-to-end encrypted sync: list (default), pair, approve.
    Devices {
        #[command(subcommand)]
        action: Option<DevicesCmd>,
    },
    /// List agent sessions (raw JSON for now).
    Sessions,
}

#[derive(Subcommand)]
enum DevicesCmd {
    /// List devices and the trust mode.
    List,
    /// Make this computer a device: generate its keys and register them.
    Pair {
        /// Name shown in the device list.
        #[arg(long, default_value = "nectere CLI")]
        name: String,
    },
    /// Approve a pending device from this (trusted) one. Compare its code first.
    Approve {
        /// The pending device's id (from `nectere devices`).
        device_id: String,
    },
}

const B64: base64::engine::general_purpose::GeneralPurpose = base64::engine::general_purpose::URL_SAFE_NO_PAD;

fn base() -> String {
    std::env::var("NEXUS_URL").unwrap_or_else(|_| "https://api.nexus.inc".into())
}

fn config_dir() -> Result<PathBuf> {
    let dir = dirs::config_dir().context("no config dir")?.join("nectere");
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

/// Write a file only its owner can read (tokens and the device's private key).
fn write_private(path: &PathBuf, contents: &str) -> Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(contents.as_bytes())?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, contents)?;
        Ok(())
    }
}

fn save_token(token: &str) -> Result<()> {
    write_private(&config_dir()?.join("token.json"), &serde_json::json!({ "access_token": token }).to_string())
}

fn load_token() -> Result<String> {
    let p = config_dir()?.join("token.json");
    let bytes = std::fs::read(&p).with_context(|| format!("not signed in (no {}). Run `nectere login`.", p.display()))?;
    let v: serde_json::Value = serde_json::from_slice(&bytes)?;
    v.get("access_token").and_then(|x| x.as_str()).map(str::to_string).context("token file has no access_token")
}

/// This computer's device: its id on the gateway and its private key.
struct LocalDevice {
    id: String,
    key: DeviceKey,
}

fn save_device(id: &str, key: &DeviceKey) -> Result<()> {
    let body = serde_json::json!({ "device_id": id, "secret": B64.encode(&key.secret_bytes()[..]) });
    write_private(&config_dir()?.join("device.json"), &body.to_string())
}

fn load_device() -> Result<LocalDevice> {
    let p = config_dir()?.join("device.json");
    let bytes = std::fs::read(&p).with_context(|| format!("this computer is not paired (no {}). Run `nectere devices pair`.", p.display()))?;
    let v: serde_json::Value = serde_json::from_slice(&bytes)?;
    let id = v["device_id"].as_str().context("device.json has no device_id")?.to_string();
    let secret = B64.decode(v["secret"].as_str().context("device.json has no secret")?)?;
    let secret: [u8; 64] = secret.try_into().map_err(|_| anyhow::anyhow!("device secret has the wrong length"))?;
    Ok(LocalDevice { id, key: DeviceKey::from_secret_bytes(&secret) })
}

fn key32(text: Option<&str>) -> Result<[u8; 32]> {
    let bytes = B64.decode(text.context("missing key")?)?;
    bytes.try_into().map_err(|_| anyhow::anyhow!("a key is not 32 bytes"))
}

/// The pairing code people compare, grouped as the nexus CLI shows it: `ONVZ T2A4 P7RJ PPDG`.
fn code(fingerprint: &[u8; 32]) -> String {
    let c = e2e::short_code(fingerprint);
    c.as_bytes().chunks(4).map(|g| std::str::from_utf8(g).unwrap_or("")).collect::<Vec<_>>().join(" ")
}

fn device_code(d: &Device) -> String {
    match (key32(Some(&d.encryption_key)), d.signing_key.as_deref().map(|s| key32(Some(s)))) {
        (Ok(enc), Some(Ok(sig))) => code(&e2e::fingerprint(&enc, Some(&sig))),
        (Ok(enc), None) => code(&e2e::fingerprint(&enc, None)),
        _ => "????".into(),
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let base = base();
    match cli.cmd {
        Cmd::Login => {
            let c = Client::new(&base);
            let da = c.start_device_login("nectere").await?;
            let link = da.verification_uri_complete.as_deref().unwrap_or(&da.verification_uri);
            println!("Open this to sign in:\n  {link}");
            println!("and enter code: {}", da.user_code);
            println!("waiting for approval...");
            let tr = c.poll_token(&da.device_code, da.interval, da.expires_in).await?;
            save_token(&tr.access_token)?;
            let who = Client::new(&base).with_token(tr.access_token).whoami().await?;
            println!("signed in: {} (tenant {})", who.email.unwrap_or_else(|| who.user_id.unwrap_or_default()), who.tenant_id);
        }
        Cmd::Whoami => {
            let who = Client::new(&base).with_token(load_token()?).whoami().await?;
            println!("{who:#?}");
        }
        Cmd::Devices { action } => {
            let client = Client::new(&base).with_token(load_token()?);
            match action.unwrap_or(DevicesCmd::List) {
                DevicesCmd::List => {
                    let dl = client.list_devices().await?;
                    let mine = load_device().ok().map(|d| d.id);
                    println!("trust mode: {}", dl.trust);
                    for d in &dl.devices {
                        let here = if mine.as_deref() == Some(d.id.as_str()) { "  (this computer)" } else { "" };
                        println!("  {}  {:7}  {}  {}{here}", d.id, d.state, device_code(d), d.name);
                    }
                }
                DevicesCmd::Pair { name } => {
                    if let Ok(existing) = load_device() {
                        bail!("this computer is already device {}. Delete its device.json to pair again.", existing.id);
                    }
                    let key = DeviceKey::generate();
                    let d = client
                        .register_device(&name, &B64.encode(key.encryption_key()), &B64.encode(key.signing_key()))
                        .await?;
                    save_device(&d.id, &key)?;
                    println!("registered {} ({}) — code {}", d.id, d.state, code(&key.fingerprint()));
                    if d.state != "trusted" {
                        println!("approve it from a trusted device: `nectere devices approve {}`", d.id);
                    }
                }
                DevicesCmd::Approve { device_id } => {
                    let me = load_device()?;
                    let dl = client.list_devices().await?;
                    let target = dl.devices.iter().find(|d| d.id == device_id).context("no such device")?;
                    if target.state != "pending" {
                        bail!("device {device_id} is {}, not pending", target.state);
                    }
                    let enc = key32(Some(&target.encryption_key))?;
                    let sig = key32(target.signing_key.as_deref())?;
                    // What the server verifies: our Ed25519 signature over the device's id and keys.
                    let signature = me.key.sign(&e2e::approval_message(&device_id, &enc, &sig)?);
                    // What the new device opens: the holders we trust, signed by us and sealed to its key.
                    let holders: Vec<_> = dl
                        .devices
                        .iter()
                        .filter(|d| d.state == "trusted")
                        .map(|d| serde_json::json!({ "id": d.id, "encryptionKey": d.encryption_key, "signingKey": d.signing_key }))
                        .collect();
                    let payload = serde_json::to_vec(&serde_json::json!({ "version": 2, "holders": holders, "revoked": [] }))?;
                    let handover = me.key.seal_handover(&device_id, &me.id, &enc, &payload)?;
                    let d = client.approve_device(&device_id, &me.id, &B64.encode(signature), &B64.encode(handover)).await?;
                    println!("approved {} — its code {}", d.id, device_code(&d));
                    println!("on that device, confirm this approver's code: {}", code(&me.key.fingerprint()));
                }
            }
        }
        Cmd::Sessions => {
            let v = Client::new(&base).with_token(load_token()?).list_sessions().await?;
            println!("{}", serde_json::to_string_pretty(&v)?);
        }
    }
    Ok(())
}

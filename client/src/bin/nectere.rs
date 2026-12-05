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
    /// Synced sessions, decrypted on this device: list (default) or show one.
    Sessions {
        #[command(subcommand)]
        action: Option<SessionsCmd>,
    },
}

#[derive(Subcommand)]
enum SessionsCmd {
    /// List synced sessions, newest activity first, with their titles.
    List,
    /// Decrypt a session and print it.
    Show {
        /// The session's id (from `nectere sessions`).
        thread_id: String,
        /// Keep printing new events as the session runs (Ctrl-C stops).
        #[arg(long)]
        follow: bool,
        /// Print each decrypted event as a line of JSON instead of as text.
        #[arg(long)]
        json: bool,
    },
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
        Cmd::Sessions { action } => {
            let client = Client::new(&base).with_token(load_token()?);
            match action.unwrap_or(SessionsCmd::List) {
                SessionsCmd::List => {
                    let threads = client.list_threads().await?;
                    if threads.is_empty() {
                        println!("no synced sessions yet");
                    }
                    // Titles are inside the sealed events: shown when this computer is a trusted device.
                    let mut opener = match load_device() {
                        Ok(me) => Some(Opener::new(me, client.list_devices().await?.devices)),
                        Err(_) => None,
                    };
                    for t in &threads {
                        let id = t["threadId"].as_str().unwrap_or("?");
                        let title = match opener.as_mut() {
                            Some(o) => o.title(&client, id).await.unwrap_or(None),
                            None => None,
                        };
                        let count = t["lastSeq"].as_i64().map_or(0, |s| s + 1);
                        println!(
                            "{id}  {:<8} {:<7} {} events  {}  {}",
                            t["status"].as_str().unwrap_or("-"),
                            t["agent"].as_str().unwrap_or("-"),
                            count,
                            t["updatedAt"].as_str().unwrap_or(""),
                            title.unwrap_or_default()
                        );
                    }
                    if opener.is_none() && !threads.is_empty() {
                        println!("(pair this computer with `nectere devices pair` to see titles and read sessions)");
                    }
                }
                SessionsCmd::Show { thread_id, follow, json } => {
                    let me = load_device().context("pair this computer first: nectere devices pair")?;
                    let mut opener = Opener::new(me, client.list_devices().await?.devices);
                    let mut after = -1;
                    loop {
                        let (events, last) = opener.read(&client, &thread_id, after).await?;
                        after = last;
                        for (seq, opened) in events {
                            match opened {
                                Ok(event) if json => println!("{}", serde_json::json!({ "seq": seq, "event": event })),
                                Ok(event) => {
                                    if let Some(line) = render(&event) {
                                        println!("{line}");
                                    }
                                }
                                Err(why) => eprintln!("event {seq} could not be opened: {why}"),
                            }
                        }
                        if !follow {
                            break;
                        }
                        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                    }
                }
            }
        }
    }
    Ok(())
}

/// Opens a thread's sealed events as this device. Each key copy's signature is checked against its
/// sender's signing key from the trusted device list before it is unlocked, so the server cannot
/// substitute a key; then each event is opened with the key of its version.
struct Opener {
    me: LocalDevice,
    devices: Vec<Device>,
    keys: std::collections::HashMap<(String, i64), Result<e2e::ContentKey, String>>,
}

impl Opener {
    fn new(me: LocalDevice, devices: Vec<Device>) -> Self {
        Opener { me, devices, keys: Default::default() }
    }

    async fn key(&mut self, client: &Client, thread: &str, version: i64) -> Result<&e2e::ContentKey, String> {
        let slot = (thread.to_string(), version);
        if !self.keys.contains_key(&slot) {
            let unlocked = self.unlock(client, thread, version).await;
            self.keys.insert(slot.clone(), unlocked);
        }
        self.keys[&slot].as_ref().map_err(Clone::clone)
    }

    async fn unlock(&self, client: &Client, thread: &str, version: i64) -> Result<e2e::ContentKey, String> {
        let copy = client.thread_key(thread, &self.me.id, version).await.map_err(|e| e.to_string())?;
        let s = |k: &str| copy[k].as_str().ok_or(format!("the key copy has no {k}"));
        let sender_id = s("senderDeviceId")?;
        let sender = self
            .devices
            .iter()
            .find(|d| d.id == sender_id && d.state == "trusted")
            .and_then(|d| d.signing_key.as_deref())
            .ok_or("the key was sent by a device this computer does not trust")?;
        let sender = key32(Some(sender)).map_err(|_| "the sender's signing key is malformed")?;
        let locked = B64.decode(s("lockedKey")?).map_err(|e| e.to_string())?;
        let signature = B64.decode(s("signature")?).map_err(|e| e.to_string())?;
        let epoch = i32::try_from(version).ok().and_then(e2e::epoch_of).ok_or("bad key version")?;
        let message = e2e::thread_key_message(thread, epoch, &self.me.id, &locked).map_err(|e| e.to_string())?;
        if !e2e::verify(&sender, &message, &signature) {
            return Err("the key copy is not signed by its sender".into());
        }
        self.me.key.unlock_content_key(thread, epoch, &self.me.id, &locked).map_err(|e| e.to_string())
    }

    /// Every event after `after`, opened: the session's event, or why it could not be opened.
    /// Returns them with the last sequence number read.
    async fn read(
        &mut self,
        client: &Client,
        thread: &str,
        mut after: i64,
    ) -> Result<(Vec<(i64, Result<serde_json::Value, String>)>, i64)> {
        let mut out = vec![];
        loop {
            let page = client.thread_events(thread, after, 500).await?;
            let events = page["events"].as_array().cloned().unwrap_or_default();
            for e in &events {
                let seq = e["seq"].as_i64().unwrap_or(after + 1);
                out.push((seq, self.open(client, thread, e).await.map(|(_, ev)| ev)));
                after = seq;
            }
            if events.is_empty() || page["more"] != true {
                return Ok((out, after));
            }
        }
    }

    /// One sealed event: its plaintext envelope's `thread` metadata and the event.
    async fn open(
        &mut self,
        client: &Client,
        thread: &str,
        e: &serde_json::Value,
    ) -> Result<(serde_json::Value, serde_json::Value), String> {
        let seq = e["seq"].as_u64().ok_or("no seq")?;
        let version = e["keyVersion"].as_i64().ok_or("not sealed")?;
        let sealed = B64.decode(e["sealed"].as_str().ok_or("not sealed")?).map_err(|e| e.to_string())?;
        let plain = self.key(client, thread, version).await?.open_event(thread, seq, &sealed).map_err(|e| e.to_string())?;
        let envelope: serde_json::Value = serde_json::from_slice(&plain).map_err(|e| e.to_string())?;
        let event = match &envelope["event_json"] {
            serde_json::Value::String(s) => serde_json::from_str(s).map_err(|e| e.to_string())?,
            v => v.clone(),
        };
        Ok((envelope["thread"].clone(), event))
    }

    /// The session's title, from its first event's envelope (else its first message).
    async fn title(&mut self, client: &Client, thread: &str) -> Result<Option<String>> {
        let page = client.thread_events(thread, -1, 20).await?;
        let mut first_message = None;
        for e in page["events"].as_array().into_iter().flatten() {
            let Ok((meta, event)) = self.open(client, thread, e).await else { continue };
            if let Some(t) = meta["title"].as_str().filter(|t| !t.trim().is_empty()) {
                return Ok(Some(t.trim().to_string()));
            }
            if first_message.is_none() && event["kind"] == "user" {
                first_message = event["text"].as_str().and_then(|t| t.lines().next()).map(str::to_string);
            }
        }
        Ok(first_message)
    }
}

/// A session event as a line (or a few) of text; None for bookkeeping.
fn render(e: &serde_json::Value) -> Option<String> {
    let s = |k: &str| e[k].as_str().unwrap_or("");
    let first_line = |t: &str| t.lines().next().unwrap_or("").to_string();
    let summary = |input: &serde_json::Value| -> String {
        for k in ["command", "file_path", "pattern", "url", "description"] {
            if let Some(v) = input[k].as_str() {
                return first_line(v);
            }
        }
        let v = input.to_string();
        if v == "null" || v == "{}" { String::new() } else { v.chars().take(120).collect() }
    };
    Some(match s("kind") {
        "user" => format!("\n> {}", s("text").replace('\n', "\n> ")),
        "text" => format!("\n{}", s("text")),
        "thinking" => format!("  (thinking) {}", first_line(s("text"))),
        "tool" => format!("  ⚙ {} {}", s("name"), summary(&e["input"])),
        "toolResult" => {
            let mark = if e["isError"] == true { "✗" } else { "✓" };
            format!("    {mark} {}", first_line(s("output")))
        }
        "approval" => format!("  ? asks to use {}: {}", s("tool"), if s("description").is_empty() { summary(&e["input"]) } else { s("description").to_string() }),
        "approvalResolved" => format!("  approval {}", s("decision")),
        "session" => format!("— session started · {} · {}", s("model"), s("via")),
        "turnEnd" if s("status") != "completed" => format!("— turn {}", s("status")),
        "notice" => format!("  ({})", s("text")),
        "error" => format!("  error: {} {}", s("text"), s("detail")),
        "turnEnd" | "turnStart" | "usage" | "read" => return None,
        other => format!("  ({other})"),
    })
}

#[cfg(test)]
mod tests {
    use super::render;
    use serde_json::json;

    #[test]
    fn renders_a_conversation() {
        assert_eq!(render(&json!({"kind": "user", "text": "fix it\nplease"})).unwrap(), "\n> fix it\n> please");
        assert_eq!(render(&json!({"kind": "tool", "name": "Bash", "input": {"command": "cargo test"}})).unwrap(), "  ⚙ Bash cargo test");
        assert_eq!(render(&json!({"kind": "toolResult", "output": "ok\nmore", "isError": false})).unwrap(), "    ✓ ok");
        assert_eq!(
            render(&json!({"kind": "approval", "tool": "Bash", "input": {"command": "rm -rf target"}})).unwrap(),
            "  ? asks to use Bash: rm -rf target"
        );
        assert!(render(&json!({"kind": "turnEnd", "status": "completed"})).is_none());
        assert_eq!(render(&json!({"kind": "turnEnd", "status": "interrupted"})).unwrap(), "— turn interrupted");
    }
}

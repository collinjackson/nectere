//! Per-client rate limits, so a server on the public internet cannot be flooded by one address.
//!
//! Each client address has two token buckets: one for every request, and a much smaller one for the
//! requests that work without signing in and create something or try a credential (starting a
//! sign-in, approving one, passkey challenges, redeeming an invite, signing up). Over a limit, the
//! server answers 429 with `Retry-After`.
//!
//! The client's address is the connection's peer, or, behind a reverse proxy (Caddy, Fly.io) with
//! `NECTERE_TRUST_PROXY=1`, the last address in `X-Forwarded-For`, which the proxy adds. Requests
//! from loopback are not limited: that is the person's own machine, and the tests.
//! `NECTERE_RATE_LIMIT=off` turns limiting off.

use axum::{
    extract::{ConnectInfo, Request, State},
    http::{header, HeaderValue, Method, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Instant;

/// A bucket's size and how fast it refills.
#[derive(Clone, Copy)]
struct Rate {
    burst: f64,
    per_sec: f64,
}

/// Every request: a web app tab polls a few times a second at most.
const ALL: Rate = Rate { burst: 600.0, per_sec: 10.0 };
/// Sign-in attempts and other unauthenticated writes: 20 at once, then one every 20 seconds.
const SIGN_IN: Rate = Rate { burst: 20.0, per_sec: 0.05 };
/// Forget an address after this long without a request (when the table is large).
const IDLE_SECS: u64 = 15 * 60;
/// Sweep idle addresses once the table holds this many.
const SWEEP_AT: usize = 10_000;

#[derive(Clone)]
pub struct Limits {
    on: bool,
    trust_proxy: bool,
    table: Arc<Mutex<HashMap<IpAddr, Client>>>,
}

struct Client {
    all: Bucket,
    sign_in: Bucket,
    seen: Instant,
}

struct Bucket {
    tokens: f64,
    at: Instant,
}

impl Bucket {
    fn full(rate: Rate, now: Instant) -> Self {
        Bucket { tokens: rate.burst, at: now }
    }

    /// Takes a token, or says how many seconds until there is one.
    fn take(&mut self, rate: Rate, now: Instant) -> Result<(), u64> {
        let elapsed = now.saturating_duration_since(self.at).as_secs_f64();
        self.tokens = (self.tokens + elapsed * rate.per_sec).min(rate.burst);
        self.at = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            Ok(())
        } else {
            Err(((1.0 - self.tokens) / rate.per_sec).ceil().max(1.0) as u64)
        }
    }
}

impl Limits {
    pub fn from_env() -> Self {
        let on = !std::env::var("NECTERE_RATE_LIMIT").is_ok_and(|v| matches!(v.trim(), "off" | "0" | "false"));
        let trust_proxy = std::env::var("NECTERE_TRUST_PROXY").is_ok_and(|v| matches!(v.trim(), "1" | "true" | "yes"));
        Limits { on, trust_proxy, table: Arc::default() }
    }

    pub fn describe(&self) -> String {
        match (self.on, self.trust_proxy) {
            (false, _) => "rate limits: off".into(),
            (true, false) => "rate limits: on, by connection address".into(),
            (true, true) => "rate limits: on, by X-Forwarded-For (behind a proxy)".into(),
        }
    }

    fn client(&self, req: &Request) -> Option<IpAddr> {
        let peer = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0.ip());
        if self.trust_proxy {
            let forwarded = req
                .headers()
                .get("x-forwarded-for")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.rsplit(',').next())
                .and_then(|v| v.trim().parse::<IpAddr>().ok());
            if forwarded.is_some() {
                return forwarded;
            }
        }
        peer
    }

    fn check(&self, ip: IpAddr, sign_in: bool) -> Result<(), u64> {
        let now = Instant::now();
        let mut table = self.table.lock().unwrap();
        if table.len() >= SWEEP_AT && !table.contains_key(&ip) {
            table.retain(|_, c| now.saturating_duration_since(c.seen).as_secs() < IDLE_SECS);
        }
        let c = table
            .entry(ip)
            .or_insert_with(|| Client { all: Bucket::full(ALL, now), sign_in: Bucket::full(SIGN_IN, now), seen: now });
        c.seen = now;
        c.all.take(ALL, now)?;
        if sign_in {
            c.sign_in.take(SIGN_IN, now)?;
        }
        Ok(())
    }
}

/// The requests that need no sign-in and start, try or create something.
fn is_sign_in(method: &Method, path: &str) -> bool {
    *method == Method::POST
        && (matches!(path, "/v1/auth/device" | "/device/approve" | "/device/passkey/begin" | "/device/passkey/finish" | "/v1/tenants")
            || path.starts_with("/invite/"))
}

pub async fn limit(State(limits): State<Limits>, req: Request, next: Next) -> Response {
    if !limits.on {
        return next.run(req).await;
    }
    let Some(ip) = limits.client(&req) else {
        return next.run(req).await;
    };
    if ip.is_loopback() {
        return next.run(req).await;
    }
    let sign_in = is_sign_in(req.method(), req.uri().path());
    match limits.check(ip, sign_in) {
        Ok(()) => next.run(req).await,
        Err(wait) => {
            let what = if sign_in { "sign-in attempts" } else { "requests" };
            let mut r = crate::api_error(
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                &format!("too many {what} from your address: try again in {wait} s"),
            );
            r.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from(wait));
            r.into_response()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn a_bucket_allows_its_burst_then_refills() {
        let rate = Rate { burst: 3.0, per_sec: 1.0 };
        let t0 = Instant::now();
        let mut b = Bucket::full(rate, t0);
        assert!(b.take(rate, t0).is_ok() && b.take(rate, t0).is_ok() && b.take(rate, t0).is_ok());
        assert_eq!(b.take(rate, t0), Err(1));
        assert!(b.take(rate, t0 + Duration::from_millis(1100)).is_ok());
        assert!(b.take(rate, t0 + Duration::from_millis(1100)).is_err());
        // It never holds more than its burst.
        let later = t0 + Duration::from_secs(3600);
        for _ in 0..3 {
            assert!(b.take(rate, later).is_ok());
        }
        assert!(b.take(rate, later).is_err());
    }

    #[test]
    fn which_requests_count_as_sign_in() {
        assert!(is_sign_in(&Method::POST, "/v1/auth/device"));
        assert!(is_sign_in(&Method::POST, "/device/approve"));
        assert!(is_sign_in(&Method::POST, "/invite/abc"));
        assert!(!is_sign_in(&Method::GET, "/device"));
        assert!(!is_sign_in(&Method::POST, "/v1/auth/token")); // polled by every waiting CLI
        assert!(!is_sign_in(&Method::GET, "/v1/threads"));
    }
}

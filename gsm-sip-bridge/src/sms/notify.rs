//! Pushing a received text to the registered SIP phone as a `MESSAGE`.
//!
//! The embedded registrar (spec 024) already knows the phone's live contact,
//! so delivering the text is a single out-of-dialog `MESSAGE` to that
//! contact. From carries the cellular sender so the handset can show who
//! wrote; anything the client does with it beyond displaying the body is its
//! own business.

use crate::sip::server::BindingStore;
use std::net::UdpSocket;
use std::sync::{Arc, OnceLock};
use std::time::Instant;

/// The registrar that the VoLTE/IMS agent should push inbound texts to.
///
/// The embedded registrar and the IMS agent live in the same process but are
/// wired independently, so the registrar publishes its binding table here once
/// at startup. The IMS SMS path then has the same view the VoWiFi path gets
/// passed explicitly.
static DELIVERY_TARGET: OnceLock<DeliveryTarget> = OnceLock::new();

#[derive(Clone)]
struct DeliveryTarget {
    bindings: Arc<BindingStore>,
    ring_aor: String,
}

/// Called by the registrar once its binding table exists.
pub fn install(bindings: Arc<BindingStore>, ring_aor: &str) {
    let _ = DELIVERY_TARGET.set(DeliveryTarget {
        bindings,
        ring_aor: ring_aor.to_string(),
    });
}

/// Push a text received over IMS to the phone registered as `ring_aor`.
///
/// Returns an error when no registrar is installed (headless diagnostics that
/// never started one) or no phone is currently registered.
pub fn deliver_global(sender: &str, body: &str) -> Result<(), String> {
    let target = DELIVERY_TARGET
        .get()
        .ok_or_else(|| "no registrar installed").map_err(|e| e.to_string())?;
    deliver(&target.bindings, &target.ring_aor, sender, body)
}

/// Sends `body` from `sender` to the live registration for `ring_aor`.
pub fn deliver(
    bindings: &BindingStore,
    ring_aor: &str,
    sender: &str,
    body: &str,
) -> Result<(), String> {
    let binding = bindings
        .get_live(ring_aor, Instant::now())
        .ok_or_else(|| format!("no live registration for AOR {ring_aor:?}"))?;

    // A From user that is a plain cellular number is fine as a SIP user part.
    let from_user = sender.trim_start_matches('+');
    let branch = random_hex(8);
    let call_id = random_hex(12);
    let tag = random_hex(6);
    let request = format!(
        "MESSAGE {to} SIP/2.0\r\n\
         Via: SIP/2.0/UDP {local};branch=z9hG4bK{branch}\r\n\
         Max-Forwards: 70\r\n\
         From: <sip:{from_user}@gsm-sip-bridge>;tag={tag}\r\n\
         To: <{to}>\r\n\
         Call-ID: {call_id}@gsm-sip-bridge\r\n\
         CSeq: 1 MESSAGE\r\n\
         User-Agent: gsm-sip-bridge\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\
         Content-Length: {len}\r\n\
         \r\n\
         {body}",
        to = binding.contact_uri,
        local = binding.source,
        len = body.len(),
    );

    let socket = UdpSocket::bind("0.0.0.0:0").map_err(|e| format!("bind: {e}"))?;
    socket
        .send_to(request.as_bytes(), binding.source)
        .map_err(|e| format!("send MESSAGE to {}: {e}", binding.source))?;
    Ok(())
}

fn random_hex(bytes: usize) -> String {
    let mut out = String::with_capacity(bytes * 2);
    for _ in 0..bytes {
        out.push_str(&format!("{:02x}", rand::random::<u8>()));
    }
    out
}

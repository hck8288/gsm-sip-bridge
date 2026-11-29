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
    match deliver(&target.bindings, &target.ring_aor, sender, body) {
        Ok(()) => Ok(()),
        Err(error)
            if error.starts_with("no live registration")
                || error.starts_with("no 200 MESSAGE response") =>
        {
            // The phone is between REGISTER refreshes (Linphone can be a
            // couple of seconds late after a bridge restart). Keep the text
            // and push it the moment a registration lands.
            queue_pending(sender, body);
            Err(error)
        }
        Err(error) => Err(error),
    }
}

static PENDING: OnceLock<std::sync::Mutex<std::collections::VecDeque<(String, String)>>> =
    OnceLock::new();

fn pending() -> &'static std::sync::Mutex<std::collections::VecDeque<(String, String)>> {
    PENDING.get_or_init(|| std::sync::Mutex::new(std::collections::VecDeque::new()))
}

fn queue_pending(sender: &str, body: &str) {
    let mut queue = pending().lock().unwrap_or_else(|e| e.into_inner());
    if queue.len() >= 50 {
        queue.pop_front();
    }
    queue.push_back((sender.to_string(), body.to_string()));
}

/// Called after a successful REGISTER: deliver texts that arrived while the
/// phone was not registered.
pub fn flush_pending() {
    let Some(target) = DELIVERY_TARGET.get() else {
        return;
    };
    loop {
        let item = {
            let mut queue = pending().lock().unwrap_or_else(|e| e.into_inner());
            queue.pop_front()
        };
        let Some((sender, body)) = item else {
            break;
        };
        if let Err(e) = deliver(&target.bindings, &target.ring_aor, &sender, &body) {
            tracing::warn!(error = %e, "could not flush a queued inbound SMS");
            let mut queue = pending().lock().unwrap_or_else(|e| e.into_inner());
            queue.push_front((sender, body));
            break;
        }
        tracing::info!(sender = %sender, "flushed a queued inbound SMS after registration");
    }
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

    // A From user that is a plain cellular number is fine as a SIP user part;
    // present Chinese mobiles in E.164 so Linphone matches the same contact
    // whether the cellular side delivered `156...` or `+86156...`.
    let digits: String = sender.chars().filter(|c| c.is_ascii_digit()).collect();
    let normalized = if digits.len() == 11 && digits.starts_with('1') {
        format!("+86{digits}")
    } else if digits.len() == 13 && digits.starts_with("86") {
        format!("+{digits}")
    } else if sender.trim_start_matches('+').starts_with('+') {
        sender.trim_start_matches('+').to_string()
    } else if digits.is_empty() {
        sender.trim_start_matches('+').to_string()
    } else {
        format!("+{digits}")
    };
    let from_user = normalized.as_str();
    let branch = random_hex(8);
    let call_id = random_hex(12);
    let tag = random_hex(6);
    // Bind/connect first: the Via must name OUR socket, not the phone's
    // registration address, or the phone's 200 goes back to itself and every
    // push looks undelivered.
    let socket = UdpSocket::bind("0.0.0.0:0").map_err(|e| format!("bind: {e}"))?;
    socket
        .connect(binding.source)
        .map_err(|e| format!("connect {}: {e}", binding.source))?;
    let local = socket.local_addr().map_err(|e| format!("local_addr: {e}"))?;
    // The From domain must be an address the phone can reach back to. Using
    // the registrar realm ("gsm-sip-bridge") put the chat's peer on a name the
    // handset cannot resolve, so replying from that conversation failed; the
    // local address we are sending from is the same host:port the phone sends
    // its own MESSAGEs to.
    let raw_domain = match local.ip() {
        std::net::IpAddr::V4(ip) => ip.to_string(),
        std::net::IpAddr::V6(ip) => format!("[{ip}]"),
    };
    // On a DDNS deployment the handset must be able to resolve what we put in
    // From (it is the address it will reply to). `GSB_SIP_DOMAIN` wins over the
    // local address; set it to the public hostname in the service env.
    let local_domain = std::env::var("GSB_SIP_DOMAIN")
        .ok()
        .map(|domain| domain.trim().to_string())
        .filter(|domain| !domain.is_empty())
        .unwrap_or(raw_domain);
    let request = format!(
        "MESSAGE {to} SIP/2.0\r\n\
         Via: SIP/2.0/UDP {local};branch=z9hG4bK{branch}\r\n\
         Max-Forwards: 70\r\n\
         From: <sip:{from_user}@{local_domain}>;tag={tag}\r\n\
         P-Asserted-Identity: <tel:{from_user}>\r\n\
         To: <{to}>\r\n\
         Call-ID: {call_id}@gsm-sip-bridge\r\n\
         CSeq: 1 MESSAGE\r\n\
         User-Agent: gsm-sip-bridge\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\
         Content-Length: {len}\r\n\
         \r\n\
         {body}",
        to = binding.contact_uri,
        local = local,
        local_domain = local_domain,
        len = body.len(),
    );
    socket
        .send(request.as_bytes())
        .map_err(|e| format!("send MESSAGE to {}: {e}", binding.source))?;
    // Linphone rotates its registration socket every couple of minutes and
    // briefly stops reading the old one while doing so; a fire-and-forget
    // datagram silently disappears in that window. Wait for the SIP 200 and
    // let `deliver_global` queue the text for the next registration when it
    // does not arrive.
    socket
        .set_read_timeout(Some(std::time::Duration::from_secs(2)))
        .map_err(|e| format!("set read timeout: {e}"))?;
    let mut reply = [0u8; 2048];
    match socket.recv_from(&mut reply) {
        Ok((n, _)) => {
            let text = String::from_utf8_lossy(&reply[..n]);
            if text.contains("SIP/2.0 200") && text.contains(&call_id) {
                tracing::info!(
                    sender = %sender,
                    to = %binding.contact_uri,
                    peer = %binding.source,
                    "pushed the inbound SMS to the registered SIP phone"
                );
                Ok(())
            } else {
                Err(format!(
                    "no 200 MESSAGE response from the SIP phone: {}",
                    text.lines().next().unwrap_or_default()
                ))
            }
        }
        Err(e) => Err(format!("no 200 MESSAGE response from the SIP phone: {e}")),
    }
}

fn random_hex(bytes: usize) -> String {
    let mut out = String::with_capacity(bytes * 2);
    for _ in 0..bytes {
        out.push_str(&format!("{:02x}", rand::random::<u8>()));
    }
    out
}

/// Mirrors an IMS-received text into SimAdmin's inbox (it cannot see IMS SMS:
/// ModemManager only reads the modem's own storage). No-op when the URL is
/// unset, so standalone bridge deployments are unaffected.
pub fn report_ingest(sender: &str, body: &str) {
    report_message("incoming", sender, body);
}

/// Mirrors a text the SIP phone sent (and the bridge turned into a real SMS)
/// into SimAdmin's inbox, so the web UI and the softphone share one history.
pub fn report_outbound(number: &str, body: &str) {
    report_message("outgoing", number, body);
}

fn report_message(direction: &str, number: &str, body: &str) {
    let Ok(url) = std::env::var("GSB_SIMADMIN_INGEST_URL") else {
        return;
    };
    let Some((host, port, path)) = parse_http_url(&url) else {
        tracing::warn!(url, "GSB_SIMADMIN_INGEST_URL is not http://host:port/path");
        return;
    };
    let payload = format!(
        "{{\"phone_number\":\"{}\",\"content\":\"{}\",\"timestamp\":\"{}\",\"direction\":\"{}\"}}",
        json_escape(number),
        json_escape(body),
        chrono::Utc::now().to_rfc3339(),
        direction,
    );
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    );
    let addr = format!("{host}:{port}");
    let Ok(mut stream) = std::net::TcpStream::connect_timeout(
        &addr.parse().unwrap_or_else(|_| "127.0.0.1:8081".parse().unwrap()),
        std::time::Duration::from_secs(2),
    ) else {
        tracing::warn!(addr, "could not reach SimAdmin to mirror the inbound SMS");
        return;
    };
    use std::io::{Read, Write};
    if let Err(e) = stream.write_all(request.as_bytes()) {
        tracing::warn!(error = %e, "failed to POST the inbound SMS to SimAdmin");
        return;
    }
    let mut reply = String::new();
    let _ = stream.read_to_string(&mut reply);
    if !reply.starts_with("HTTP/1.1 200") && !reply.starts_with("HTTP/1.0 200") {
        tracing::warn!(reply = %reply.lines().next().unwrap_or(""), "SimAdmin rejected the mirrored SMS");
    }
}

fn parse_http_url(url: &str) -> Option<(String, u16, String)> {
    let rest = url.strip_prefix("http://")?;
    let (hostport, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), p.parse().ok()?),
        None => (hostport.to_string(), 80),
    };
    Some((host, port, path.to_string()))
}

fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

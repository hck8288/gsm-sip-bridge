//! Sending a text through the modem's own AT interface (`AT+CMGS`).
//!
//! SMS received over IMS arrives through the SIP MESSAGE path, but the EC20
//! data-only firmware exposes no MO SMS over IMS primitive this bridge can
//! drive. The modem still has a normal AT SMS interface, and on the GL-MiFi
//! that lives on a *second* serial port (`/dev/ttyUSB2`) while the bridge's
//! IMS AT traffic uses `/dev/ttyUSB3` — so a phone-originated SIP MESSAGE can
//! be turned into a real text without disturbing the registered IMS line.
//!
//! Kept deliberately text-mode and ASCII/GSM-7 only: that is what the
//! handsets in this deployment send, and PDU/UCS2 encoding is a much larger
//! feature than "make the link work first".

use serialport::SerialPort;
use std::io::{Read, Write};
use std::time::{Duration, Instant};

const BAUD: u32 = 115_200;
const CMD_TIMEOUT: Duration = Duration::from_secs(3);
const PROMPT_TIMEOUT: Duration = Duration::from_secs(5);
const SEND_TIMEOUT: Duration = Duration::from_secs(30);

/// Sends `body` as an SMS to `number` through `at_port`, returning the modem's
/// `+CMGS: <n>` reference on success.
pub fn send(at_port: &str, number: &str, body: &str) -> Result<String, String> {
    // When ModemManager owns the modem's AT port (OpenWrt GL-MiFi deployment),
    // a second process cannot open /dev/ttyUSB2. The bridge then sends through
    // the manager's D-Bus Messaging interface via its `mmcli` CLI, which also
    // keeps SIM/SMS state consistent with the SimAdmin UI.
    if at_port.eq_ignore_ascii_case("mmcli") || at_port.starts_with("mmcli:") {
        return send_via_mmcli(number, body);
    }

    let mut port = serialport::new(at_port, BAUD)
        .timeout(Duration::from_millis(200))
        .open()
        .map_err(|e| format!("open {at_port}: {e}"))?;

    // Drain whatever the modem left in the buffer (URCs, an old response).
    let mut junk = [0u8; 256];
    while port.read(&mut junk).is_ok() {}

    write_cmd(&mut port, "AT")?;
    read_until(&mut port, "OK", CMD_TIMEOUT)?;
    write_cmd(&mut port, "AT+CMGF=1")?;
    read_until(&mut port, "OK", CMD_TIMEOUT)?;
    // GSM alphabet keeps GSM-7 for ASCII bodies; harmless for plain text.
    let _ = write_cmd(&mut port, "AT+CSCS=\"GSM\"");
    let _ = read_until(&mut port, "OK", CMD_TIMEOUT);

    write_cmd(&mut port, &format!("AT+CMGS=\"{number}\""))?;
    read_until(&mut port, ">", PROMPT_TIMEOUT)?;

    port.write_all(body.as_bytes())
        .map_err(|e| format!("write body: {e}"))?;
    port.write_all(&[0x1a])
        .map_err(|e| format!("write Ctrl-Z: {e}"))?;

    let response = read_until(&mut port, "OK", SEND_TIMEOUT)
        .or_else(|_| read_until(&mut port, "ERROR", Duration::from_millis(200)))?;
    if response.contains("ERROR") {
        return Err(format!("modem rejected the SMS: {response}"));
    }
    if !response.contains("+CMGS:") {
        return Err(format!("no +CMGS reference in modem response: {response}"));
    }
    Ok(response)
}

fn write_cmd(port: &mut Box<dyn SerialPort>, cmd: &str) -> Result<(), String> {
    port.write_all(cmd.as_bytes())
        .and_then(|()| port.write_all(b"\r"))
        .map_err(|e| format!("write {cmd:?}: {e}"))
}

/// Reads until `needle` appears or `timeout` elapses, returning everything read.
fn read_until(
    port: &mut Box<dyn SerialPort>,
    needle: &str,
    timeout: Duration,
) -> Result<String, String> {
    let deadline = Instant::now() + timeout;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 256];
    while Instant::now() < deadline {
        match port.read(&mut chunk) {
            Ok(0) => {}
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                let text = String::from_utf8_lossy(&buf);
                if text.contains(needle) {
                    return Ok(text.into_owned());
                }
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::TimedOut => {}
            Err(e) => return Err(format!("read: {e}")),
        }
    }
    Err(format!(
        "timed out waiting for {needle:?}, got {:?}",
        String::from_utf8_lossy(&buf)
    ))
}

/// Sends through ModemManager's Messaging interface (`mmcli`), for deployments
/// where the manager owns the modem's AT port.
fn send_via_mmcli(number: &str, body: &str) -> Result<String, String> {
    use std::process::Command;

    // mmcli splits `key=value` pairs on commas; quote the text so an ordinary
    // sentence stays one value. Single quotes inside the body are the caller's
    // problem (the handsets in this deployment send plain ASCII).
    let text = body.replace('\'', "''");
    let create_arg = format!("number={number},text='{text}'");
    let created = Command::new("mmcli")
        .args(["-m", "any", "--messaging-create-sms", &create_arg])
        .output()
        .map_err(|e| format!("run mmcli create: {e}"))?;
    if !created.status.success() {
        return Err(format!(
            "mmcli create failed: {}",
            String::from_utf8_lossy(&created.stderr).trim()
        ));
    }
    let stdout = String::from_utf8_lossy(&created.stdout);
    let path = stdout
        .lines()
        .find_map(|line| line.split_whitespace().find(|w| w.starts_with("/org/")))
        .map(str::to_string)
        .ok_or_else(|| format!("no SMS object path in mmcli output: {stdout}"))?;

    let sent = Command::new("mmcli")
        .args(["-s", &path, "--send"])
        .output()
        .map_err(|e| format!("run mmcli send: {e}"))?;
    if !sent.status.success() {
        return Err(format!(
            "mmcli send failed: {}",
            String::from_utf8_lossy(&sent.stderr).trim()
        ));
    }
    Ok(format!("mmcli: {path}"))
}

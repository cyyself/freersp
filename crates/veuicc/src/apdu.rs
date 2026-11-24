//! APDU layer of the virtual eUICC: STORE DATA chaining (ES10x over
//! `80 E2 P1 P2`), GET RESPONSE, and lpac's `stdio` APDU driver protocol.

use crate::card::{Card, ISD_R_AID};
use serde_json::{json, Value};

/// Callback deciding whether to continue before an ES10 command (by its tag).
pub type CommandHook<'a> = Box<dyn FnMut(u32) -> bool + 'a>;

pub struct ApduHandler<'a> {
    pub card: &'a mut Card,
    inbuf: Vec<u8>,
    outbuf: Vec<u8>,
    hook: Option<CommandHook<'a>>,
    /// Set when the hook asked to abort.
    pub aborted: bool,
    /// Log of ES10 command/response pairs (hex), for traffic captures.
    pub trace: Vec<(String, String)>,
    pub keep_trace: bool,
}

const SW_OK: [u8; 2] = [0x90, 0x00];

impl<'a> ApduHandler<'a> {
    pub fn new(card: &'a mut Card) -> Self {
        ApduHandler { card, inbuf: Vec::new(), outbuf: Vec::new(), hook: None, aborted: false, trace: Vec::new(), keep_trace: false }
    }

    pub fn with_hook(mut self, hook: CommandHook<'a>) -> Self {
        self.hook = Some(hook);
        self
    }

    fn reply_chunk(&mut self, le: usize) -> Vec<u8> {
        let n = self.outbuf.len().min(if le == 0 { 256 } else { le });
        let mut r: Vec<u8> = self.outbuf.drain(..n).collect();
        if self.outbuf.is_empty() {
            r.extend_from_slice(&SW_OK);
        } else {
            let rem = self.outbuf.len();
            r.push(0x61);
            r.push(if rem >= 256 { 0 } else { rem as u8 });
        }
        r
    }

    /// Process one command APDU, returning the response APDU (data + SW).
    pub fn transmit(&mut self, apdu: &[u8]) -> Vec<u8> {
        if apdu.len() < 4 {
            return vec![0x67, 0x00];
        }
        let (cla, ins, p1) = (apdu[0], apdu[1], apdu[2]);
        if cla & 0x80 == 0 {
            return vec![0x6E, 0x00];
        }
        match ins {
            0xE2 => {
                let lc = *apdu.get(4).unwrap_or(&0) as usize;
                let Some(data) = apdu.get(5..5 + lc) else { return vec![0x67, 0x00] };
                if self.inbuf.is_empty() {
                    self.outbuf.clear();
                }
                self.inbuf.extend_from_slice(data);
                if p1 & 0x80 == 0 {
                    return SW_OK.to_vec(); // more blocks follow
                }
                let cmd = std::mem::take(&mut self.inbuf);
                let tag = crate::card::peek_tag(&cmd).unwrap_or(0);
                if let Some(h) = self.hook.as_mut() {
                    if !h(tag) {
                        self.aborted = true;
                        return vec![0x6F, 0x00];
                    }
                }
                match self.card.es10(&cmd) {
                    Ok(resp) => {
                        if self.keep_trace {
                            self.trace.push((hex::encode_upper(&cmd), hex::encode_upper(&resp)));
                        }
                        self.outbuf = resp;
                        let _ = self.card.save();
                        self.reply_chunk(256)
                    }
                    Err(e) => {
                        eprintln!("veuicc: ES10 command {tag:#X} failed: {e:#}");
                        vec![0x6A, 0x80]
                    }
                }
            }
            0xC0 => {
                if self.outbuf.is_empty() {
                    return vec![0x6A, 0x88];
                }
                let le = *apdu.get(4).unwrap_or(&0) as usize;
                self.reply_chunk(le)
            }
            _ => vec![0x6D, 0x00],
        }
    }

    /// Handle one request of lpac's stdio APDU driver; returns the reply object.
    pub fn handle_lpac_request(&mut self, payload: &Value) -> Value {
        let func = payload["func"].as_str().unwrap_or("");
        let param = payload["param"].as_str().and_then(|p| hex::decode(p).ok()).unwrap_or_default();
        let reply = match func {
            "connect" | "disconnect" | "logic_channel_close" => json!({"ecode": 0}),
            "logic_channel_open" => {
                if hex::encode_upper(&param) == ISD_R_AID {
                    json!({"ecode": 1})
                } else {
                    json!({"ecode": -1})
                }
            }
            "transmit" => {
                let r = self.transmit(&param);
                json!({"ecode": 0, "data": hex::encode_upper(r)})
            }
            _ => json!({"ecode": -1}),
        };
        json!({"type": "apdu", "payload": reply})
    }
}

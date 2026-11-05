//! A session's stream to the UI: one Tauri channel per session, carrying
//! binary frames so output and events stay in order.
//!
//! Frame = 1 tag byte + body:
//! - `0`: raw terminal output (never JSON, so it stays fast and byte-exact)
//! - `1`: a JSON `SessionEvent`
//!
//! Decoded by `Session` in src/api.ts.

use ssh_core::types::SessionEvent;
use ssh_core::EventSink;
use tauri::ipc::{Channel, InvokeResponseBody};

const OUTPUT: u8 = 0;
const EVENT: u8 = 1;

pub struct ChannelSink(pub Channel<InvokeResponseBody>);

impl ChannelSink {
    fn send(&self, frame: Vec<u8>) {
        // Fails only once the UI side is gone; the session ends regardless.
        let _ = self.0.send(InvokeResponseBody::Raw(frame));
    }
}

impl EventSink for ChannelSink {
    fn output(&self, bytes: &[u8]) {
        let mut frame = Vec::with_capacity(bytes.len() + 1);
        frame.push(OUTPUT);
        frame.extend_from_slice(bytes);
        self.send(frame);
    }

    fn event(&self, event: SessionEvent) {
        let mut frame = vec![EVENT];
        match serde_json::to_writer(&mut frame, &event) {
            Ok(()) => self.send(frame),
            Err(e) => log::error!("could not encode session event: {e}"),
        }
    }
}

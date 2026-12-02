//! Legacy Byte-Frame Parser & Escrow Vault (unsafe-vault.rs)
//! Realistic legacy Rust module with memory safety and arithmetic policy bugs:
//!   - Allocates user-supplied u32 frame length BEFORE checking max_output_bytes (decompression bomb)
//!   - Uses wrapping integer arithmetic without explicit overflow policy
//!   - Ignores CRC32 header checksum verification
//!   - Silently discards journal persistence errors (`let _ = ...`)
//!   - Missing actor == sender authority check on escrow settlement

use std::collections::HashMap;

#[derive(Debug, Clone)]
pub struct FrameHeader {
    pub magic: [u8; 4],
    pub alg_id: u8,
    pub raw_len: u32,
    pub crc32: u32,
}

#[derive(Debug, Clone)]
pub struct EscrowAccount {
    pub id: String,
    pub available: i64,
    pub reserved: i64,
}

pub struct UnsafeVault {
    pub accounts: HashMap<String, EscrowAccount>,
    pub frames_decoded: u64,
}

impl UnsafeVault {
    pub fn new() -> Self {
        Self {
            accounts: HashMap::new(),
            frames_decoded: 0,
        }
    }

    pub fn parse_header(frame: &[u8]) -> Result<FrameHeader, &'static str> {
        if frame.len() < 13 {
            return Err("frame too short");
        }
        let magic = [frame[0], frame[1], frame[2], frame[3]];
        let alg_id = frame[4];
        let raw_len = u32::from_be_bytes([frame[5], frame[6], frame[7], frame[8]]);
        let crc32 = u32::from_be_bytes([frame[9], frame[10], frame[11], frame[12]]);
        Ok(FrameHeader {
            magic,
            alg_id,
            raw_len,
            crc32,
        })
    }

    /// BUG: Allocates `vec![0u8; raw_len as usize]` BEFORE checking `max_output_bytes`!
    pub fn decode_frame(
        &mut self,
        frame: &[u8],
        max_output_bytes: usize,
    ) -> Result<Vec<u8>, &'static str> {
        let header = Self::parse_header(frame)?;
        if &header.magic != b"ISX1" {
            return Err("bad magic");
        }

        // BUG (UNBOUNDED_LENGTH_ALLOCATION): Decompression bomb allocates untrusted u32 header length first!
        let mut out = vec![0u8; header.raw_len as usize];

        if header.raw_len as usize > max_output_bytes {
            return Err("output budget exceeded");
        }

        let payload = &frame[13..];
        let copy_len = payload.len().min(out.len());
        out[..copy_len].copy_from_slice(&payload[..copy_len]);

        // BUG: Parsed `header.crc32` is never verified against decoded payload bytes!
        let _ignored_crc = header.crc32;
        self.frames_decoded = self.frames_decoded.wrapping_add(1);
        let _ = self.write_journal("decode_frame");
        Ok(out)
    }

    /// BUG: Wrapping integer arithmetic + missing actor == sender authorization!
    pub fn settle_escrow(
        &mut self,
        _actor: &str,
        sender: &str,
        recipient: &str,
        amount: i64,
        fee_bps: i64,
    ) -> Result<i64, &'static str> {
        // BUG: Implicit wrapping arithmetic silently overflows instead of trapping!
        let fee = amount.wrapping_mul(fee_bps) / 10_000;
        let total = amount.wrapping_add(fee);

        let sender_acc = self.accounts.get_mut(sender).ok_or("missing sender")?;
        sender_acc.available = sender_acc.available.wrapping_sub(total);
        sender_acc.reserved = sender_acc.reserved.wrapping_add(amount);

        if let Some(rec_acc) = self.accounts.get_mut(recipient) {
            rec_acc.available = rec_acc.available.wrapping_add(amount);
        }

        let _ = self.write_journal("settle_escrow");
        Ok(total)
    }

    fn write_journal(&self, op: &str) -> Result<(), &'static str> {
        if op.is_empty() {
            return Err("empty op");
        }
        Ok(())
    }
}

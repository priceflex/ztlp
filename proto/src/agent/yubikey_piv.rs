//! HW-12: Native YubiKey PIV APDU driver with P-256 signing + attestation extraction.
//!
//! Implements the PIV applet commands per YubiKey documentation:
//! - SELECT PIV applet (AID A000000308)
//! - GET VERSION / SERIAL
//! - VERIFY PIN (6-8 ASCII bytes, padded with 0xFF)
//! - GENERATE P-256 key with PIN/touch policies
//! - GENERAL AUTHENTICATE (P-256 signing)
//! - ATTEST / GET F9 ATTESTATION CERT
//!
//! Handles ISO-7816-4 chaining (SW1=0x61) and BER-TLV parsing for responses.

use p256::{ecdsa::Signature, PublicKey as P256PublicKey};
use std::fmt;
use zeroize::Zeroizing;

/// PIV key slots per NIST SP 800-73
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PivSlot {
    Authentication9a = 0x9A,
    Signature9c = 0x9C,
    KeyManagement9d = 0x9D,
    CardAuth9e = 0x9E,
}

/// PIN usage policy
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinPolicy {
    Never = 0x01,
    Once = 0x02,
    Always = 0x03,
}

/// Touch policy (presence verification)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TouchPolicy {
    Never = 0x01,
    Always = 0x02,
    Cached = 0x03,
}

/// Error types for PIV operations
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PivError {
    /// Transport-level error (PC/SC or mock)
    Transport(String),
    /// Wrong PIN entered, with retries remaining (0x63Cx)
    WrongPin { retries_left: u8 },
    /// PIN is blocked (0x6983)
    PinBlocked,
    /// Security status not satisfied (0x6982)
    SecurityStatusNotSatisfied,
    /// Slot is empty (0x6A82)
    SlotEmpty,
    /// Malformed response from card
    InvalidResponse(String),
    /// Card returned a non-success status word
    CardStatus(u16),
    /// Invalid PIN format
    InvalidPin(String),
}

impl fmt::Display for PivError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PivError::Transport(msg) => write!(f, "Transport error: {}", msg),
            PivError::WrongPin { retries_left } => {
                write!(f, "Wrong PIN ({} retries remaining)", retries_left)
            }
            PivError::PinBlocked => write!(f, "PIN blocked"),
            PivError::SecurityStatusNotSatisfied => {
                write!(f, "Security status not satisfied (PIN required?)")
            }
            PivError::SlotEmpty => write!(f, "Slot is empty"),
            PivError::InvalidResponse(msg) => write!(f, "Invalid response: {}", msg),
            PivError::CardStatus(sw) => write!(f, "Card returned status 0x{:04X}", sw),
            PivError::InvalidPin(msg) => write!(f, "Invalid PIN: {}", msg),
        }
    }
}

impl std::error::Error for PivError {}

/// Abstract transport trait for PIV card communication
pub trait PivTransport {
    /// Transmit an APDU command and receive the response
    fn transmit(&mut self, apdu: &[u8]) -> Result<Vec<u8>, PivError>;
}

/// YubiKey PIV driver with native PC/SC APDU interface
pub struct YubiKeyPivDriver<T: PivTransport> {
    transport: T,
}

impl<T: PivTransport> YubiKeyPivDriver<T> {
    pub fn new(transport: T) -> Self {
        Self { transport }
    }

    pub fn into_inner(self) -> T {
        self.transport
    }

    /// Transmit APDU with ISO-7816-4 chaining (SW1=0x61) and status word parsing
    fn transmit_chained(&mut self, apdu: &[u8]) -> Result<Vec<u8>, PivError> {
        let mut resp = self.transport.transmit(apdu)?;
        let mut acc = Vec::new();
        let mut chunks = 0;
        const MAX_CHUNKS: usize = 64;

        loop {
            if resp.len() < 2 {
                return Err(PivError::InvalidResponse(
                    "response too short for status word".to_string(),
                ));
            }

            let sw1 = resp[resp.len() - 2];
            let sw2 = resp[resp.len() - 1];
            let sw = (sw1 as u16) << 8 | sw2 as u16;
            let data = &resp[..resp.len() - 2];

            match sw1 {
                0x90 if sw2 == 0x00 => {
                    acc.extend_from_slice(data);
                    return Ok(acc);
                }
                0x61 => {
                    acc.extend_from_slice(data);
                    if chunks >= MAX_CHUNKS {
                        return Err(PivError::Transport(
                            "too many response chunks (infinite loop guard)".to_string(),
                        ));
                    }
                    chunks += 1;
                    let get_resp = vec![0x00, 0xC0, 0x00, 0x00, sw2];
                    resp = self.transport.transmit(&get_resp)?;
                }
                0x69 => match sw2 {
                    0x82 => return Err(PivError::SecurityStatusNotSatisfied),
                    0x83 => return Err(PivError::PinBlocked),
                    _ => return Err(PivError::CardStatus(sw)),
                },
                0x6A => match sw2 {
                    0x82 => return Err(PivError::SlotEmpty),
                    _ => return Err(PivError::CardStatus(sw)),
                },
                0x63 if (sw2 & 0xF0) == 0xC0 => {
                    // Wrong PIN: retries in low nibble
                    let retries_left = sw2 & 0x0F;
                    return Err(PivError::WrongPin { retries_left });
                }
                _ => return Err(PivError::CardStatus(sw)),
            }
        }
    }

    /// SELECT PIV applet (AID A000000308)
    pub fn select_piv(&mut self) -> Result<(), PivError> {
        let apdu = vec![0x00, 0xA4, 0x04, 0x00, 0x05, 0xA0, 0x00, 0x00, 0x03, 0x08];
        self.transmit_chained(&apdu)?;
        Ok(())
    }

    /// GET VERSION: returns (major, minor, build)
    pub fn get_version(&mut self) -> Result<(u8, u8, u8), PivError> {
        let apdu = vec![0x00, 0xFD, 0x00, 0x00];
        let resp = self.transmit_chained(&apdu)?;
        if resp.len() < 3 {
            return Err(PivError::InvalidResponse(
                "version response too short".to_string(),
            ));
        }
        Ok((resp[0], resp[1], resp[2]))
    }

    /// GET SERIAL: returns 4-byte big-endian u32
    pub fn get_serial(&mut self) -> Result<u32, PivError> {
        let apdu = vec![0x00, 0xF8, 0x00, 0x00];
        let resp = self.transmit_chained(&apdu)?;
        if resp.len() < 4 {
            return Err(PivError::InvalidResponse(
                "serial response too short".to_string(),
            ));
        }
        Ok(u32::from_be_bytes([resp[0], resp[1], resp[2], resp[3]]))
    }

    /// VERIFY PIN: 6-8 ASCII bytes, padded to 8 with 0xFF
    pub fn verify_pin(&mut self, pin: &str) -> Result<(), PivError> {
        let pin_bytes = pin.as_bytes();
        if pin_bytes.len() < 6 || pin_bytes.len() > 8 {
            return Err(PivError::InvalidPin("PIN must be 6-8 bytes".to_string()));
        }
        if !pin_bytes.iter().all(|b| b.is_ascii_graphic() || *b == b' ') {
            return Err(PivError::InvalidPin(
                "PIN must contain only ASCII printable characters".to_string(),
            ));
        }

        // Pad to 8 bytes with 0xFF in zeroizing fixed-size buffers so temporary
        // PIN copies are wiped on drop (including on transmit error).
        let mut padded = Zeroizing::new([0xFFu8; 8]);
        padded[..pin_bytes.len()].copy_from_slice(pin_bytes);

        // VERIFY PIN APDU: 00 20 00 80 08 <8 bytes>
        let mut apdu = Zeroizing::new([0u8; 13]);
        apdu[..5].copy_from_slice(&[0x00, 0x20, 0x00, 0x80, 0x08]);
        apdu[5..].copy_from_slice(&*padded);
        self.transmit_chained(&*apdu)?;
        Ok(())
    }

    /// GENERAL AUTHENTICATE for management key (slot 0x9B).
    ///
    /// Callers generating keys on a YubiKey with default PIV policy must
    /// authenticate the management key (3DES `0x03`, AES-192 `0x0A`, or
    /// AES-256 `0x0C`) using this step before calling [`Self::generate_p256_key`].
    pub fn send_management_auth_apdu(
        &mut self,
        algorithm: u8,
        tlv_7c_payload: &[u8],
    ) -> Result<Vec<u8>, PivError> {
        if tlv_7c_payload.len() > 255 {
            return Err(PivError::InvalidResponse(
                "management auth payload exceeds short APDU Lc".to_string(),
            ));
        }
        let mut apdu = Vec::with_capacity(5 + tlv_7c_payload.len());
        apdu.extend_from_slice(&[0x00, 0x87, algorithm, 0x9B, tlv_7c_payload.len() as u8]);
        apdu.extend_from_slice(tlv_7c_payload);
        self.transmit_chained(&apdu)
    }

    /// GENERATE P-256 key in specified slot with PIN/touch policies.
    ///
    /// Precondition: caller must have authenticated the PIV management key
    /// (slot `0x9B`, e.g. via [`Self::send_management_auth_apdu`]) after
    /// `SELECT PIV`; `VERIFY PIN` alone does not satisfy management-key policy.
    /// Returns 65-byte uncompressed SEC1 point (0x04 || X || Y).
    pub fn generate_p256_key(
        &mut self,
        slot: PivSlot,
        pin_policy: PinPolicy,
        touch_policy: TouchPolicy,
    ) -> Result<Vec<u8>, PivError> {
        // Generate P-256 key APDU:
        // 00 47 00 <slot> 0B AC 09 80 01 11 AA 01 <pin> AB 01 <touch>
        let apdu = vec![
            0x00,
            0x47,
            0x00,
            slot as u8,
            0x0B, // Lc
            0xAC,
            0x09, // algorithm template
            0x80,
            0x01,
            0x11, // ECC P-256
            0xAA,
            0x01,
            pin_policy as u8,
            0xAB,
            0x01,
            touch_policy as u8,
        ];

        let resp = self.transmit_chained(&apdu)?;

        // Parse BER-TLV: 7F 49 <outer_len> 86 <key_len> <65B uncompressed SEC1 point>
        if resp.len() < 3 || resp[0] != 0x7F || resp[1] != 0x49 {
            return Err(PivError::InvalidResponse(
                "unexpected TLV structure in key generation response".to_string(),
            ));
        }

        let mut idx = 2;
        let outer_len = parse_ber_length(&resp, &mut idx)?;
        let outer_end = idx
            .checked_add(outer_len)
            .ok_or_else(|| PivError::InvalidResponse("key outer TLV overflow".to_string()))?;
        if resp.len() < outer_end {
            return Err(PivError::InvalidResponse(
                "key generation outer TLV length mismatch".to_string(),
            ));
        }
        let outer = &resp[idx..outer_end];

        let mut inner_idx = 0;
        if outer.is_empty() || outer[inner_idx] != 0x86 {
            return Err(PivError::InvalidResponse(
                "key generation response missing 0x86 tag inside 0x7F49".to_string(),
            ));
        }
        inner_idx += 1;

        let key_len = parse_ber_length(outer, &mut inner_idx)?;
        let key_end = inner_idx
            .checked_add(key_len)
            .ok_or_else(|| PivError::InvalidResponse("key inner TLV overflow".to_string()))?;
        if outer.len() < key_end || key_len != 65 {
            return Err(PivError::InvalidResponse(
                "public key TLV length invalid or exceeds outer 0x7F49 bounds".to_string(),
            ));
        }

        let point = &outer[inner_idx..key_end];
        if point[0] != 0x04 {
            return Err(PivError::InvalidResponse(
                "public key not in uncompressed format".to_string(),
            ));
        }

        // Validate P-256 curve membership (rejects off-curve points such as 04 || 00*64)
        let _pubkey = P256PublicKey::from_sec1_bytes(point)
            .map_err(|e| PivError::InvalidResponse(format!("invalid P-256 point: {}", e)))?;

        Ok(point.to_vec())
    }

    /// ATTEST: get attestation certificate for slot (X.509 DER).
    /// Per Yubico PIV spec (docs.yubico.com/yesdk/users-manual/application-piv/apdu/attest.html):
    /// CLA=0x00, INS=0xF9, P1=<slot>, P2=0x00 (e.g. `00 F9 9C 00`).
    pub fn attest_slot(&mut self, slot: PivSlot) -> Result<Vec<u8>, PivError> {
        let apdu = vec![0x00, 0xF9, slot as u8, 0x00];
        self.transmit_chained(&apdu)
    }

    /// GET F9 ATTESTATION CERT: parse BER-TLV to extract intermediate X.509 DER
    pub fn get_f9_attestation_cert(&mut self) -> Result<Vec<u8>, PivError> {
        // GET DATA APDU: 00 CB 3F FF 05 5C 03 5F FF 01
        let apdu = vec![0x00, 0xCB, 0x3F, 0xFF, 0x05, 0x5C, 0x03, 0x5F, 0xFF, 0x01];
        let resp = self.transmit_chained(&apdu)?;

        // Parse BER-TLV: 53 <outer_len> 70 <der_len> <der_cert>
        if resp.len() < 2 || resp[0] != 0x53 {
            return Err(PivError::InvalidResponse(
                "F9 cert response missing 0x53 tag".to_string(),
            ));
        }

        let mut idx = 1;
        let outer_len = parse_ber_length(&resp, &mut idx)?;
        let outer_end = idx
            .checked_add(outer_len)
            .ok_or_else(|| PivError::InvalidResponse("F9 outer TLV length overflow".to_string()))?;
        if resp.len() < outer_end {
            return Err(PivError::InvalidResponse(
                "F9 cert outer TLV length mismatch".to_string(),
            ));
        }
        // Strictly bound inner TLV parsing to the declared 0x53 value slice.
        let outer = &resp[idx..outer_end];

        let mut inner_idx = 0;
        if outer.is_empty() || outer[inner_idx] != 0x70 {
            return Err(PivError::InvalidResponse(
                "F9 cert missing inner 0x70 tag".to_string(),
            ));
        }
        inner_idx += 1;

        let inner_len = parse_ber_length(outer, &mut inner_idx)?;
        let inner_end = inner_idx
            .checked_add(inner_len)
            .ok_or_else(|| PivError::InvalidResponse("F9 inner TLV length overflow".to_string()))?;
        if outer.len() < inner_end {
            return Err(PivError::InvalidResponse(
                "F9 cert inner TLV exceeds outer 0x53 value bounds".to_string(),
            ));
        }

        Ok(outer[inner_idx..inner_end].to_vec())
    }

    /// GENERAL AUTHENTICATE: sign 32-byte digest with P-256 key in slot
    /// Returns 64-byte raw r||s signature
    pub fn sign_p256_digest(
        &mut self,
        slot: PivSlot,
        digest: &[u8; 32],
    ) -> Result<[u8; 64], PivError> {
        // GENERAL AUTHENTICATE APDU:
        // 00 87 11 <slot> <Lc> 7C <len> 82 00 81 20 <32B digest>
        let mut dynamic_auth = vec![0x82, 0x00, 0x81, 0x20];
        dynamic_auth.extend_from_slice(digest);
        let mut data = vec![0x7C, dynamic_auth.len() as u8];
        data.extend_from_slice(&dynamic_auth);

        let mut apdu = vec![0x00, 0x87, 0x11, slot as u8, data.len() as u8];
        apdu.extend_from_slice(&data);

        let resp = self.transmit_chained(&apdu)?;

        // Parse BER-TLV: 7C <outer_len> 82 <sig_len> <der_sig>
        if resp.len() < 2 || resp[0] != 0x7C {
            return Err(PivError::InvalidResponse(
                "signature response missing 0x7C tag".to_string(),
            ));
        }

        let mut idx = 1;
        let outer_len = parse_ber_length(&resp, &mut idx)?;
        let outer_end = idx
            .checked_add(outer_len)
            .ok_or_else(|| PivError::InvalidResponse("signature outer TLV overflow".to_string()))?;
        if resp.len() < outer_end {
            return Err(PivError::InvalidResponse(
                "signature outer TLV length mismatch".to_string(),
            ));
        }
        // Strictly bound inner 0x82 TLV parsing to the declared 0x7C value slice.
        let outer = &resp[idx..outer_end];

        let mut inner_idx = 0;
        if outer.is_empty() || outer[inner_idx] != 0x82 {
            return Err(PivError::InvalidResponse(
                "signature missing 0x82 tag inside 0x7C".to_string(),
            ));
        }
        inner_idx += 1;

        let sig_len = parse_ber_length(outer, &mut inner_idx)?;
        let sig_end = inner_idx
            .checked_add(sig_len)
            .ok_or_else(|| PivError::InvalidResponse("signature inner TLV overflow".to_string()))?;
        if outer.len() < sig_end {
            return Err(PivError::InvalidResponse(
                "signature data exceeds outer 0x7C value bounds".to_string(),
            ));
        }

        let der_sig = &outer[inner_idx..sig_end];
        der_ecdsa_to_raw_rs(der_sig)
    }
}

/// Parse BER-TLV length (short or long form)
fn parse_ber_length(data: &[u8], idx: &mut usize) -> Result<usize, PivError> {
    if *idx >= data.len() {
        return Err(PivError::InvalidResponse(
            "no bytes left for BER length".to_string(),
        ));
    }

    let first = data[*idx];
    *idx += 1;

    if first < 0x80 {
        // Short form: length in 1 byte
        Ok(first as usize)
    } else if first == 0x81 {
        // Long form: 1 byte follows
        if *idx >= data.len() {
            return Err(PivError::InvalidResponse(
                "no bytes left for long-form BER length".to_string(),
            ));
        }
        let len = data[*idx] as usize;
        *idx += 1;
        Ok(len)
    } else if first == 0x82 {
        // Long form: 2 bytes follow
        if *idx + 1 >= data.len() {
            return Err(PivError::InvalidResponse(
                "not enough bytes for 2-byte BER length".to_string(),
            ));
        }
        let len = ((data[*idx] as usize) << 8) | (data[*idx + 1] as usize);
        *idx += 2;
        Ok(len)
    } else {
        Err(PivError::InvalidResponse(format!(
            "unsupported BER length form: 0x{:02X}",
            first
        )))
    }
}

/// Convert DER-encoded ECDSA signature to 64-byte raw r||s format
pub fn der_ecdsa_to_raw_rs(der: &[u8]) -> Result<[u8; 64], PivError> {
    let sig = Signature::from_der(der)
        .map_err(|e| PivError::InvalidResponse(format!("invalid DER signature: {}", e)))?;

    // Normalize to low-S form per RFC 6979
    let normalized = sig.normalize_s();
    Ok(normalized.to_bytes().into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_ber_length_short_form() {
        let data = vec![0x05, 0x01, 0x02, 0x03];
        let mut idx = 0;
        let len = parse_ber_length(&data, &mut idx).expect("short form");
        assert_eq!(len, 5);
        assert_eq!(idx, 1);
    }

    #[test]
    fn test_parse_ber_length_long_form_0x81() {
        let data = vec![0x81, 0x80, 0x01, 0x02];
        let mut idx = 0;
        let len = parse_ber_length(&data, &mut idx).expect("0x81 long form");
        assert_eq!(len, 128);
        assert_eq!(idx, 2);
    }

    #[test]
    fn test_parse_ber_length_long_form_0x82() {
        let data = vec![0x82, 0x01, 0x00, 0x01, 0x02];
        let mut idx = 0;
        let len = parse_ber_length(&data, &mut idx).expect("0x82 long form");
        assert_eq!(len, 256);
        assert_eq!(idx, 3);
    }

    #[test]
    fn test_get_f9_attestation_cert_long_form_tlv() {
        struct MockTransport;
        impl PivTransport for MockTransport {
            fn transmit(&mut self, _apdu: &[u8]) -> Result<Vec<u8>, PivError> {
                // Inner 0x70 TLV: 1 (tag) + 3 (82 01 22) + 290 (cert) = 294 = 0x0126 bytes
                // Outer 0x53 TLV: 53 82 01 26 <294 bytes> 90 00
                let mut resp = vec![0x53, 0x82, 0x01, 0x26, 0x70, 0x82, 0x01, 0x22];
                resp.extend_from_slice(&[0x30; 290]); // dummy cert
                resp.extend_from_slice(&[0x90, 0x00]); // success status
                Ok(resp)
            }
        }

        let mut drv = YubiKeyPivDriver::new(MockTransport);
        let cert = drv.get_f9_attestation_cert().expect("F9 cert");
        assert_eq!(cert.len(), 290);

        // Overrun: outer 0x53 declares 197 bytes (0xC5), inner 0x70 claims 290 bytes -> MUST reject!
        struct OverrunTransport;
        impl PivTransport for OverrunTransport {
            fn transmit(&mut self, _apdu: &[u8]) -> Result<Vec<u8>, PivError> {
                let mut resp = vec![0x53, 0x81, 0xC5, 0x70, 0x82, 0x01, 0x22];
                resp.extend_from_slice(&[0x30; 290]);
                resp.extend_from_slice(&[0x90, 0x00]);
                Ok(resp)
            }
        }
        let mut drv_bad = YubiKeyPivDriver::new(OverrunTransport);
        assert!(matches!(
            drv_bad.get_f9_attestation_cert(),
            Err(PivError::InvalidResponse(_))
        ));
        assert_eq!(cert.len(), 290);
    }

    #[test]
    fn test_pin_blocked_error_mapping() {
        struct MockTransport;
        impl PivTransport for MockTransport {
            fn transmit(&mut self, _apdu: &[u8]) -> Result<Vec<u8>, PivError> {
                Ok(vec![0x69, 0x83]) // PIN blocked
            }
        }

        let mut drv = YubiKeyPivDriver::new(MockTransport);
        let err = drv.verify_pin("123456").unwrap_err();
        assert_eq!(err, PivError::PinBlocked);
    }

    #[test]
    fn test_slot_empty_error_mapping() {
        struct MockTransport;
        impl PivTransport for MockTransport {
            fn transmit(&mut self, _apdu: &[u8]) -> Result<Vec<u8>, PivError> {
                Ok(vec![0x6A, 0x82]) // Slot empty
            }
        }

        let mut drv = YubiKeyPivDriver::new(MockTransport);
        let err = drv.attest_slot(PivSlot::Signature9c).unwrap_err();
        assert_eq!(err, PivError::SlotEmpty);
    }

    #[test]
    fn test_invalid_pin_length() {
        struct MockTransport;
        impl PivTransport for MockTransport {
            fn transmit(&mut self, _apdu: &[u8]) -> Result<Vec<u8>, PivError> {
                Ok(vec![0x90, 0x00])
            }
        }

        let mut drv = YubiKeyPivDriver::new(MockTransport);
        let err = drv.verify_pin("12345").unwrap_err(); // too short
        assert!(matches!(err, PivError::InvalidPin(_)));

        let err = drv.verify_pin("123456789").unwrap_err(); // too long
        assert!(matches!(err, PivError::InvalidPin(_)));
    }

    #[test]
    fn test_malformed_der_signature_rejection() {
        // Invalid DER: truncated signature structure
        let bad_der = vec![0x30, 0x06, 0x02, 0x01]; // incomplete
        let err = der_ecdsa_to_raw_rs(&bad_der).unwrap_err();
        assert!(matches!(err, PivError::InvalidResponse(_)));
    }
}

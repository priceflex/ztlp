use crate::error::{CryptoError, Result};
use crate::suite::SuiteId;

pub const TLV_TYPE_OFFER: u8 = 0xA1;
pub const TLV_TYPE_ACK: u8 = 0xA2;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Offer {
    pub version: u8,
    pub suites: Vec<SuiteId>,
    pub flags: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ack {
    pub version: u8,
    pub chosen: SuiteId,
    pub suites: Vec<SuiteId>,
    pub policy_min: SuiteId,
    pub flags: u16,
}

impl Offer {
    pub fn new(suites: Vec<SuiteId>) -> Self {
        Self {
            version: 1,
            suites,
            flags: 0,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        self.try_encode()
            .expect("suite list must have <= 255 entries")
    }

    pub fn try_encode(&self) -> Result<Vec<u8>> {
        if self.suites.len() > u8::MAX as usize {
            return Err(CryptoError::TlvError(
                "suite list exceeds 255 entries".to_string(),
            ));
        }

        let mut result = Vec::new();

        // TLV header: type u8, length u16 (big endian)
        result.push(TLV_TYPE_OFFER);
        let len_pos = result.len();
        result.extend_from_slice(&[0u8; 2]); // Placeholder for length

        // Value: version u8, count u8, u16 × count (preference order), flags u16
        result.push(self.version);
        result.push(self.suites.len() as u8);

        for suite in &self.suites {
            result.extend_from_slice(&suite.0.to_be_bytes());
        }

        result.extend_from_slice(&self.flags.to_be_bytes());

        // Fill in length
        let value_len = result.len() - len_pos - 2;
        result[len_pos..len_pos + 2].copy_from_slice(&(value_len as u16).to_be_bytes());

        Ok(result)
    }

    pub fn decode(data: &[u8]) -> Result<(Self, usize)> {
        if data.len() < 4 {
            return Err(CryptoError::TlvError("TLV too short".to_string()));
        }

        if data[0] != TLV_TYPE_OFFER {
            return Err(CryptoError::TlvError("Not an Offer TLV".to_string()));
        }

        let value_len = u16::from_be_bytes([data[1], data[2]]) as usize;
        if data.len() < 3 + value_len {
            return Err(CryptoError::TlvError("TLV truncated".to_string()));
        }

        // Slice to the declared body — all parsing must stay within bounds
        let body = &data[3..3 + value_len];
        let mut offset = 0;

        if value_len < 4 {
            return Err(CryptoError::TlvError("Offer value too short".to_string()));
        }

        let version = body[offset];
        offset += 1;

        let count = body[offset] as usize;
        offset += 1;

        if value_len < 4 + count * 2 {
            return Err(CryptoError::TlvError("Offer value truncated".to_string()));
        }

        let mut suites = Vec::new();
        for _ in 0..count {
            if offset + 2 > body.len() {
                return Err(CryptoError::TlvError("Suite list truncated".to_string()));
            }
            let suite_id = u16::from_be_bytes([body[offset], body[offset + 1]]);
            suites.push(SuiteId(suite_id));
            offset += 2;
        }

        if offset + 2 > body.len() {
            return Err(CryptoError::TlvError("Flags truncated".to_string()));
        }
        let flags = u16::from_be_bytes([body[offset], body[offset + 1]]);

        Ok((
            Self {
                version,
                suites,
                flags,
            },
            3 + value_len, // Return consumed bytes
        ))
    }

    pub fn compute_transcript_hash(&self) -> Vec<u8> {
        // Hash the encoded Offer for transcript binding
        use blake2::{Blake2s256, Digest};
        let mut hasher = Blake2s256::new();
        // Safe to unwrap: transcript hashing is only called internally after validation
        let encoded = self
            .try_encode()
            .expect("suite list must have <= 255 entries");
        hasher.update(&encoded);
        hasher.finalize().to_vec()
    }
}

impl Ack {
    pub fn new(chosen: SuiteId, suites: Vec<SuiteId>, policy_min: SuiteId) -> Self {
        Self {
            version: 1,
            chosen,
            suites,
            policy_min,
            flags: 0,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        self.try_encode()
            .expect("suite list must have <= 255 entries")
    }

    pub fn try_encode(&self) -> Result<Vec<u8>> {
        if self.suites.len() > u8::MAX as usize {
            return Err(CryptoError::TlvError(
                "suite list exceeds 255 entries".to_string(),
            ));
        }

        let mut result = Vec::new();

        // TLV header: type u8, length u16 (big endian)
        result.push(TLV_TYPE_ACK);
        let len_pos = result.len();
        result.extend_from_slice(&[0u8; 2]); // Placeholder for length

        // Value: version u8, chosen u16, count u8, u16 × count, policy_min u16, flags u16
        result.push(self.version);
        result.extend_from_slice(&self.chosen.0.to_be_bytes());
        result.push(self.suites.len() as u8);

        for suite in &self.suites {
            result.extend_from_slice(&suite.0.to_be_bytes());
        }

        result.extend_from_slice(&self.policy_min.0.to_be_bytes());
        result.extend_from_slice(&self.flags.to_be_bytes());

        // Fill in length
        let value_len = result.len() - len_pos - 2;
        result[len_pos..len_pos + 2].copy_from_slice(&(value_len as u16).to_be_bytes());

        Ok(result)
    }

    pub fn decode(data: &[u8]) -> Result<(Self, usize)> {
        if data.len() < 4 {
            return Err(CryptoError::TlvError("TLV too short".to_string()));
        }

        if data[0] != TLV_TYPE_ACK {
            return Err(CryptoError::TlvError("Not an Ack TLV".to_string()));
        }

        let value_len = u16::from_be_bytes([data[1], data[2]]) as usize;
        if data.len() < 3 + value_len {
            return Err(CryptoError::TlvError("TLV truncated".to_string()));
        }

        // Slice to the declared body — all parsing must stay within bounds
        let body = &data[3..3 + value_len];
        let mut offset = 0;

        if value_len < 8 {
            return Err(CryptoError::TlvError("Ack value too short".to_string()));
        }

        let version = body[offset];
        offset += 1;

        let chosen = u16::from_be_bytes([body[offset], body[offset + 1]]);
        offset += 2;

        let count = body[offset] as usize;
        offset += 1;

        if value_len < 8 + count * 2 {
            return Err(CryptoError::TlvError("Ack value truncated".to_string()));
        }

        let mut suites = Vec::new();
        for _ in 0..count {
            if offset + 2 > body.len() {
                return Err(CryptoError::TlvError("Suite list truncated".to_string()));
            }
            let suite_id = u16::from_be_bytes([body[offset], body[offset + 1]]);
            suites.push(SuiteId(suite_id));
            offset += 2;
        }

        if offset + 2 > body.len() {
            return Err(CryptoError::TlvError("Policy min truncated".to_string()));
        }
        let policy_min = u16::from_be_bytes([body[offset], body[offset + 1]]);
        offset += 2;

        if offset + 2 > body.len() {
            return Err(CryptoError::TlvError("Flags truncated".to_string()));
        }
        let flags = u16::from_be_bytes([body[offset], body[offset + 1]]);

        Ok((
            Self {
                version,
                chosen: SuiteId(chosen),
                suites,
                policy_min: SuiteId(policy_min),
                flags,
            },
            3 + value_len, // Return consumed bytes
        ))
    }
}

/// Extract TLVs from a payload after NodeID
pub fn extract_tlvs(payload: &[u8]) -> Result<(Option<Offer>, Option<Ack>, Vec<u8>)> {
    let mut offset = 0;
    let mut offer = None;
    let mut ack = None;

    while offset < payload.len() {
        if payload[offset] == TLV_TYPE_OFFER {
            let (offer_tlv, consumed) = Offer::decode(&payload[offset..])?;
            offer = Some(offer_tlv);
            offset += consumed;
        } else if payload[offset] == TLV_TYPE_ACK {
            let (ack_tlv, consumed) = Ack::decode(&payload[offset..])?;
            ack = Some(ack_tlv);
            offset += consumed;
        } else {
            // Unknown TLV, skip (in real implementation would need to parse TLV length)
            break;
        }
    }

    // Remaining bytes are the application payload
    let remaining = payload[offset..].to_vec();

    Ok((offer, ack, remaining))
}

/// Embed Offer TLV into a payload after NodeID
pub fn embed_offer(node_id: &[u8; 16], offer: &Offer, app_payload: &[u8]) -> Vec<u8> {
    let mut result = Vec::new();
    result.extend_from_slice(node_id);
    result.extend_from_slice(&offer.encode());
    result.extend_from_slice(app_payload);
    result
}

/// Embed Ack TLV into a payload after NodeID
pub fn embed_ack(node_id: &[u8; 16], ack: &Ack, app_payload: &[u8]) -> Vec<u8> {
    let mut result = Vec::new();
    result.extend_from_slice(node_id);
    result.extend_from_slice(&ack.encode());
    result.extend_from_slice(app_payload);
    result
}

use std::io::{self, Read, Write};

use super::crypto;
use super::header::Header;

pub const ID_REQUEST: u16 = 0;
pub const ID_RESPONSE: u16 = 1;
pub const ID_MESSAGE: u16 = 2;

const MAX_UDP_PACKET: usize = 65_535;

#[derive(Debug, Clone, PartialEq)]
pub enum Packet {
    Request,
    Response { application_data: Vec<u8> },
    Message { recipient_id: u64, data: String },
}

impl Packet {
    fn id(&self) -> u16 {
        match self {
            Packet::Request => ID_REQUEST,
            Packet::Response { .. } => ID_RESPONSE,
            Packet::Message { .. } => ID_MESSAGE,
        }
    }

    fn write_body(&self, w: &mut impl Write) -> io::Result<()> {
        match self {
            Packet::Request => Ok(()),
            Packet::Response { application_data } => {
                let mut hex = vec![0u8; application_data.len() * 2];
                hex_encode(application_data, &mut hex);
                w.write_all(&(hex.len() as u32).to_le_bytes())?;
                w.write_all(&hex)
            }
            Packet::Message { recipient_id, data } => {
                w.write_all(&recipient_id.to_le_bytes())?;
                // length field caps at 1140 but the full string still follows it
                let declared = data.len().min(1140) as u32;
                w.write_all(&declared.to_le_bytes())?;
                w.write_all(data.as_bytes())
            }
        }
    }
}

/// Wire layout: hmac(32) || aes_ecb(len_prefix || header || body)
pub fn marshal(pk: &Packet, sender_id: u64) -> Vec<u8> {
    let mut body = Vec::new();
    Header {
        packet_id: pk.id(),
        sender_id,
    }
    .write(&mut body)
    .expect("writing to a Vec never fails");
    pk.write_body(&mut body).expect("writing to a Vec never fails");

    // length prefix counts itself, so +2
    let mut plaintext = ((body.len() + 2) as u16).to_le_bytes().to_vec();
    plaintext.extend_from_slice(&body);

    let ciphertext = crypto::encrypt(&plaintext);
    let mut out = crypto::checksum(&plaintext).to_vec();
    out.extend_from_slice(&ciphertext);
    out
}

#[derive(Debug, thiserror::Error)]
pub enum UnmarshalError {
    #[error("packet too short to contain a checksum")]
    TooShort,
    #[error("checksum mismatch — wrong key, or the packet was tampered with")]
    BadChecksum,
    #[error("decrypt: {0}")]
    Decrypt(&'static str),
    #[error("declared length {declared} exceeds the {actual} bytes actually present")]
    TruncatedPayload { declared: u16, actual: usize },
    #[error("read: {0}")]
    Io(#[from] io::Error),
    #[error("unknown packet ID: {0}")]
    UnknownPacketId(u16),
}

pub fn unmarshal(raw: &[u8]) -> Result<(Packet, u64), UnmarshalError> {
    if raw.len() < 32 || raw.len() > MAX_UDP_PACKET {
        return Err(UnmarshalError::TooShort);
    }
    let (checksum, ciphertext) = raw.split_at(32);
    let plaintext = crypto::decrypt(ciphertext).map_err(UnmarshalError::Decrypt)?;

    if checksum != crypto::checksum(&plaintext) {
        return Err(UnmarshalError::BadChecksum);
    }
    if plaintext.len() < 4 {
        return Err(UnmarshalError::TooShort);
    }

    let declared = u16::from_le_bytes([plaintext[0], plaintext[1]]);
    if plaintext.len() < declared as usize {
        return Err(UnmarshalError::TruncatedPayload {
            declared,
            actual: plaintext.len(),
        });
    }

    let mut body = &plaintext[2..];
    let header = Header::read(&mut body)?;

    let pk = match header.packet_id {
        ID_REQUEST => Packet::Request,
        ID_RESPONSE => read_response(&mut body)?,
        ID_MESSAGE => read_message(&mut body)?,
        other => return Err(UnmarshalError::UnknownPacketId(other)),
    };
    Ok((pk, header.sender_id))
}

fn read_response(r: &mut impl Read) -> Result<Packet, UnmarshalError> {
    // length field isn't enforced, just skipped to reach the data
    let _declared_len = {
        let mut buf = [0u8; 4];
        r.read_exact(&mut buf)?;
        u32::from_le_bytes(buf)
    };
    let mut hex_bytes = Vec::new();
    r.read_to_end(&mut hex_bytes)?;

    let application_data = hex_decode(&hex_bytes)
        .map_err(|_| UnmarshalError::Decrypt("application data is not valid hex"))?;
    Ok(Packet::Response { application_data })
}

fn read_message(r: &mut impl Read) -> Result<Packet, UnmarshalError> {
    let mut recipient_id = [0u8; 8];
    r.read_exact(&mut recipient_id)?;
    let recipient_id = u64::from_le_bytes(recipient_id);

    let _declared_len = {
        let mut buf = [0u8; 4];
        r.read_exact(&mut buf)?;
        u32::from_le_bytes(buf)
    };
    let mut data = Vec::new();
    r.read_to_end(&mut data)?;
    let data = String::from_utf8(data)
        .map_err(|_| UnmarshalError::Decrypt("message data is not valid UTF-8"))?;

    Ok(Packet::Message { recipient_id, data })
}

fn hex_encode(src: &[u8], dst: &mut [u8]) {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    for (i, byte) in src.iter().enumerate() {
        dst[i * 2] = DIGITS[(byte >> 4) as usize];
        dst[i * 2 + 1] = DIGITS[(byte & 0x0f) as usize];
    }
}

fn hex_decode(src: &[u8]) -> Result<Vec<u8>, ()> {
    if src.len() % 2 != 0 {
        return Err(());
    }
    fn nibble(b: u8) -> Result<u8, ()> {
        match b {
            b'0'..=b'9' => Ok(b - b'0'),
            b'a'..=b'f' => Ok(b - b'a' + 10),
            b'A'..=b'F' => Ok(b - b'A' + 10),
            _ => Err(()),
        }
    }
    src.chunks_exact(2)
        .map(|pair| Ok(nibble(pair[0])? << 4 | nibble(pair[1])?))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_roundtrip() {
        let raw = marshal(&Packet::Request, 1234);
        let (pk, sender) = unmarshal(&raw).unwrap();
        assert_eq!(pk, Packet::Request);
        assert_eq!(sender, 1234);
    }

    #[test]
    fn response_roundtrip() {
        let pk = Packet::Response {
            application_data: b"hello world".to_vec(),
        };
        let raw = marshal(&pk, 42);
        let (decoded, sender) = unmarshal(&raw).unwrap();
        assert_eq!(decoded, pk);
        assert_eq!(sender, 42);
    }

    #[test]
    fn message_roundtrip() {
        let pk = Packet::Message {
            recipient_id: 999,
            data: "CONNECTREQUEST 1 some-sdp-offer".to_string(),
        };
        let raw = marshal(&pk, 1);
        let (decoded, sender) = unmarshal(&raw).unwrap();
        assert_eq!(decoded, pk);
        assert_eq!(sender, 1);
    }

    #[test]
    fn tampered_packet_fails_checksum() {
        let mut raw = marshal(&Packet::Request, 1);
        let last = raw.len() - 1;
        raw[last] ^= 0xff;
        assert!(matches!(
            unmarshal(&raw),
            Err(UnmarshalError::Decrypt(_)) | Err(UnmarshalError::BadChecksum)
        ));
    }
}

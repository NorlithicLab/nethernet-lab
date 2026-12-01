use std::io::{self, Read, Write};

/// Leads every discovery packet, after decryption. The 8 trailing bytes
/// are unused padding but must stay on the wire or everything after
/// shifts out of place.
pub struct Header {
    pub packet_id: u16,
    pub sender_id: u64,
}

impl Header {
    pub fn write(&self, w: &mut impl Write) -> io::Result<()> {
        w.write_all(&self.packet_id.to_le_bytes())?;
        w.write_all(&self.sender_id.to_le_bytes())?;
        w.write_all(&[0u8; 8])
    }

    pub fn read(r: &mut impl Read) -> io::Result<Self> {
        let mut packet_id = [0u8; 2];
        r.read_exact(&mut packet_id)?;
        let mut sender_id = [0u8; 8];
        r.read_exact(&mut sender_id)?;
        let mut padding = [0u8; 8];
        r.read_exact(&mut padding)?;

        Ok(Self {
            packet_id: u16::from_le_bytes(packet_id),
            sender_id: u64::from_le_bytes(sender_id),
        })
    }
}

//! LEB128 varints, with zigzag mapping for the signed variant
//! (-1 -> 1, 1 -> 2, -2 -> 3, 2 -> 4, ...) so small negatives stay small.

use std::io::{self, Read, Write};

pub fn write_varuint32(w: &mut impl Write, mut v: u32) -> io::Result<()> {
    loop {
        let byte = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            w.write_all(&[byte])?;
            return Ok(());
        }
        w.write_all(&[byte | 0x80])?;
    }
}

pub fn read_varuint32(r: &mut impl Read) -> io::Result<u32> {
    let mut value: u32 = 0;
    let mut byte = [0u8; 1];
    for shift in (0..35).step_by(7) {
        r.read_exact(&mut byte)?;
        value |= ((byte[0] & 0x7f) as u32) << shift;
        if byte[0] & 0x80 == 0 {
            return Ok(value);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "varuint32 did not terminate within 5 bytes",
    ))
}

pub fn write_varint32(w: &mut impl Write, v: i32) -> io::Result<()> {
    let zigzagged = ((v << 1) ^ (v >> 31)) as u32;
    write_varuint32(w, zigzagged)
}

pub fn read_varint32(r: &mut impl Read) -> io::Result<i32> {
    let u = read_varuint32(r)?;
    Ok(((u >> 1) as i32) ^ -((u & 1) as i32))
}

pub fn write_string(w: &mut impl Write, s: &str) -> io::Result<()> {
    write_varuint32(w, s.len() as u32)?;
    w.write_all(s.as_bytes())
}

pub fn read_string(r: &mut impl Read) -> io::Result<String> {
    let len = read_varuint32(r)? as usize;
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    String::from_utf8(buf).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varuint32_roundtrip() {
        for v in [0u32, 1, 127, 128, 16384, u32::MAX] {
            let mut buf = Vec::new();
            write_varuint32(&mut buf, v).unwrap();
            let mut cursor = &buf[..];
            assert_eq!(read_varuint32(&mut cursor).unwrap(), v);
        }
    }

    #[test]
    fn varint32_roundtrip_including_negatives() {
        for v in [0i32, 1, -1, 2, -2, i32::MIN, i32::MAX] {
            let mut buf = Vec::new();
            write_varint32(&mut buf, v).unwrap();
            let mut cursor = &buf[..];
            assert_eq!(read_varint32(&mut cursor).unwrap(), v);
        }
    }

    #[test]
    fn string_roundtrip() {
        let mut buf = Vec::new();
        write_string(&mut buf, "hello nether").unwrap();
        let mut cursor = &buf[..];
        assert_eq!(read_string(&mut cursor).unwrap(), "hello nether");
    }
}

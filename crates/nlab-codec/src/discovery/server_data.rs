use std::io::{self, Read, Write};

use crate::varint::{read_string, read_varint32, write_string, write_varint32};

const VERSION: u8 = 7;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum GameType {
    Survival = 0,
    Creative = 1,
    Adventure = 2,
}

impl GameType {
    fn from_i32(v: i32) -> Option<Self> {
        match v {
            0 => Some(Self::Survival),
            1 => Some(Self::Creative),
            2 => Some(Self::Adventure),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ServerData {
    pub server_name: String,
    pub protocol: i32,
    pub version: String,
    pub level_name: String,
    pub game_type: i32,
    pub player_count: i32,
    pub max_player_count: i32,
    pub editor_world: bool,
    pub hardcore: bool,
    pub accepts_online_auth: bool,
    pub accepts_self_signed_auth: bool,
    pub nonce: String,
    pub connection_type: i32,
}

impl ServerData {
    pub fn write(&self, w: &mut impl Write) -> io::Result<()> {
        w.write_all(&[VERSION])?;
        write_string(w, &self.server_name)?;
        write_varint32(w, self.protocol)?;
        write_string(w, &self.version)?;
        write_string(w, &self.level_name)?;
        write_varint32(w, self.player_count)?;
        write_varint32(w, self.max_player_count)?;
        write_varint32(w, self.game_type)?;
        write_bool(w, self.editor_world)?;
        write_bool(w, self.hardcore)?;
        write_bool(w, self.accepts_online_auth)?;
        write_bool(w, self.accepts_self_signed_auth)?;
        write_string(w, &self.nonce)?;
        write_varint32(w, self.connection_type)
    }

    pub fn read(r: &mut impl Read) -> io::Result<Self> {
        let mut version = [0u8; 1];
        r.read_exact(&mut version)?;
        if version[0] != VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("ServerData version mismatch: got {}, want {VERSION}", version[0]),
            ));
        }

        let server_name = read_string(r)?;
        let protocol = read_varint32(r)?;
        let version_str = read_string(r)?;
        let level_name = read_string(r)?;
        // player_count/max_player_count come before game_type on the wire
        let player_count = read_varint32(r)?;
        let max_player_count = read_varint32(r)?;
        let game_type = read_varint32(r)?;
        let editor_world = read_bool(r)?;
        let hardcore = read_bool(r)?;
        let accepts_online_auth = read_bool(r)?;
        let accepts_self_signed_auth = read_bool(r)?;
        let nonce = read_string(r)?;
        let connection_type = read_varint32(r)?;

        Ok(Self {
            server_name,
            protocol,
            version: version_str,
            level_name,
            game_type,
            player_count,
            max_player_count,
            editor_world,
            hardcore,
            accepts_online_auth,
            accepts_self_signed_auth,
            nonce,
            connection_type,
        })
    }

    pub fn game_type_enum(&self) -> Option<GameType> {
        GameType::from_i32(self.game_type)
    }
}

fn write_bool(w: &mut impl Write, v: bool) -> io::Result<()> {
    w.write_all(&[v as u8])
}

fn read_bool(r: &mut impl Read) -> io::Result<bool> {
    let mut b = [0u8; 1];
    r.read_exact(&mut b)?;
    Ok(b[0] != 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> ServerData {
        ServerData {
            server_name: "Steve's World".to_string(),
            protocol: 827,
            version: "1.21.80".to_string(),
            level_name: "Bedrock level".to_string(),
            game_type: GameType::Survival as i32,
            player_count: 1,
            max_player_count: 8,
            editor_world: false,
            hardcore: false,
            accepts_online_auth: true,
            accepts_self_signed_auth: true,
            nonce: "deadbeefcafe".to_string(),
            connection_type: 4,
        }
    }

    #[test]
    fn roundtrip() {
        let data = sample();
        let mut buf = Vec::new();
        data.write(&mut buf).unwrap();

        let mut cursor = &buf[..];
        let decoded = ServerData::read(&mut cursor).unwrap();
        assert_eq!(decoded, data);
        assert!(cursor.is_empty(), "read should consume the entire buffer");
    }

    #[test]
    fn rejects_wrong_version() {
        let mut buf = Vec::new();
        sample().write(&mut buf).unwrap();
        buf[0] = VERSION + 1;
        let mut cursor = &buf[..];
        assert!(ServerData::read(&mut cursor).is_err());
    }
}

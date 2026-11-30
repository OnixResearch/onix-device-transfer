// SPDX-License-Identifier: GPL-3.0-or-later
//! Zero-dependency deterministic `ZIP_STORED` Zip64 writer.
//!
//! Used to emit `messages/messages-sms-ie-v2.zip` directly during extraction
//! with fixed DOS timestamps (`1980-01-01 00:00:00`), UTF-8 entry names, and
//! full Zip64 support for archives exceeding 4 GiB or 65,535 entries.

use anyhow::{Result, bail};
use std::fs::File;
use std::io::{self, BufReader, Read, Write};
use std::path::Path;

const LFH_SIG: u32 = 0x0403_4b50;
const CDH_SIG: u32 = 0x0201_4b50;
const ZIP64_EOCD_SIG: u32 = 0x0606_4b50;
const ZIP64_LOCATOR_SIG: u32 = 0x0706_4b50;
const EOCD_SIG: u32 = 0x0605_4b50;

const FLAG_UTF8: u16 = 0x0800;
const METHOD_STORED: u16 = 0;
const FIXED_DOS_TIME: u16 = 0x0000; // 00:00:00
const FIXED_DOS_DATE: u16 = 0x0021; // 1980-01-01
const UNIX_FILE_ATTRS: u32 = 0o100644 << 16;

struct CentralDirEntry {
    name: Vec<u8>,
    crc32: u32,
    size: u64,
    local_header_offset: u64,
}

pub struct DeterministicZipWriter<W: Write> {
    writer: W,
    written: u64,
    entries: Vec<CentralDirEntry>,
    finished: bool,
}

impl<W: Write> DeterministicZipWriter<W> {
    pub fn new(writer: W) -> Self {
        Self {
            writer,
            written: 0,
            entries: Vec::new(),
            finished: false,
        }
    }

    fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        self.writer.write_all(buf)?;
        self.written += buf.len() as u64;
        Ok(())
    }

    /// Write an in-memory entry with `ZIP_STORED` and fixed DOS epoch timestamp.
    pub fn add_bytes(&mut self, name: &str, data: &[u8]) -> Result<()> {
        let crc = crc32_bytes(data);
        let size = data.len() as u64;
        self.write_local_header(name, crc, size)?;
        self.write_all(data)?;
        Ok(())
    }

    /// Stream an on-disk file into the ZIP in constant memory (two sequential passes:
    /// pass 1 computes CRC-32 and exact length so Java's `ZipInputStream` receives
    /// upfront sizes without data descriptors; pass 2 streams bytes).
    pub fn add_file(&mut self, name: &str, path: &Path) -> Result<()> {
        let (crc, size) = crc32_file(path)?;
        self.write_local_header(name, crc, size)?;
        let mut reader = BufReader::with_capacity(256 * 1024, File::open(path)?);
        let mut buf = vec![0u8; 256 * 1024];
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            self.write_all(&buf[..n])?;
        }
        Ok(())
    }

    fn write_local_header(&mut self, name: &str, crc: u32, size: u64) -> Result<()> {
        if self.finished {
            bail!("cannot add entry to finished DeterministicZipWriter");
        }
        let name_bytes = name.as_bytes();
        if name_bytes.len() > u16::MAX as usize {
            bail!("ZIP entry name exceeds 65535 bytes: {name}");
        }
        let local_header_offset = self.written;
        let need_zip64 = size >= u32::MAX as u64;
        let ver_needed: u16 = if need_zip64 { 45 } else { 20 };
        let size32: u32 = if need_zip64 { u32::MAX } else { size as u32 };
        let mut extra = Vec::new();
        if need_zip64 {
            extra.extend_from_slice(&0x0001u16.to_le_bytes());
            extra.extend_from_slice(&16u16.to_le_bytes());
            extra.extend_from_slice(&size.to_le_bytes());
            extra.extend_from_slice(&size.to_le_bytes());
        }

        let mut hdr = Vec::with_capacity(30 + name_bytes.len() + extra.len());
        hdr.extend_from_slice(&LFH_SIG.to_le_bytes());
        hdr.extend_from_slice(&ver_needed.to_le_bytes());
        hdr.extend_from_slice(&FLAG_UTF8.to_le_bytes());
        hdr.extend_from_slice(&METHOD_STORED.to_le_bytes());
        hdr.extend_from_slice(&FIXED_DOS_TIME.to_le_bytes());
        hdr.extend_from_slice(&FIXED_DOS_DATE.to_le_bytes());
        hdr.extend_from_slice(&crc.to_le_bytes());
        hdr.extend_from_slice(&size32.to_le_bytes());
        hdr.extend_from_slice(&size32.to_le_bytes());
        hdr.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        hdr.extend_from_slice(&(extra.len() as u16).to_le_bytes());
        hdr.extend_from_slice(name_bytes);
        hdr.extend_from_slice(&extra);
        self.write_all(&hdr)?;

        self.entries.push(CentralDirEntry {
            name: name_bytes.to_vec(),
            crc32: crc,
            size,
            local_header_offset,
        });
        Ok(())
    }

    pub fn finish(mut self) -> Result<W> {
        if self.finished {
            return Ok(self.writer);
        }
        self.finished = true;

        let cd_offset = self.written;
        let entries = std::mem::take(&mut self.entries);
        let entry_count = entries.len() as u64;

        for e in &entries {
            let need_size64 = e.size >= u32::MAX as u64;
            let need_off64 = e.local_header_offset >= u32::MAX as u64;
            let need_z64 = need_size64 || need_off64;
            let ver_needed: u16 = if need_z64 { 45 } else { 20 };
            let ver_made: u16 = (3u16 << 8) | ver_needed;
            let size32 = if need_size64 { u32::MAX } else { e.size as u32 };
            let off32 = if need_off64 {
                u32::MAX
            } else {
                e.local_header_offset as u32
            };

            let mut z64_payload = Vec::new();
            if need_size64 {
                z64_payload.extend_from_slice(&e.size.to_le_bytes());
                z64_payload.extend_from_slice(&e.size.to_le_bytes());
            }
            if need_off64 {
                z64_payload.extend_from_slice(&e.local_header_offset.to_le_bytes());
            }
            let mut extra = Vec::new();
            if !z64_payload.is_empty() {
                extra.extend_from_slice(&0x0001u16.to_le_bytes());
                extra.extend_from_slice(&(z64_payload.len() as u16).to_le_bytes());
                extra.extend_from_slice(&z64_payload);
            }

            let mut cd = Vec::with_capacity(46 + e.name.len() + extra.len());
            cd.extend_from_slice(&CDH_SIG.to_le_bytes());
            cd.extend_from_slice(&ver_made.to_le_bytes());
            cd.extend_from_slice(&ver_needed.to_le_bytes());
            cd.extend_from_slice(&FLAG_UTF8.to_le_bytes());
            cd.extend_from_slice(&METHOD_STORED.to_le_bytes());
            cd.extend_from_slice(&FIXED_DOS_TIME.to_le_bytes());
            cd.extend_from_slice(&FIXED_DOS_DATE.to_le_bytes());
            cd.extend_from_slice(&e.crc32.to_le_bytes());
            cd.extend_from_slice(&size32.to_le_bytes());
            cd.extend_from_slice(&size32.to_le_bytes());
            cd.extend_from_slice(&(e.name.len() as u16).to_le_bytes());
            cd.extend_from_slice(&(extra.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes()); // comment len
            cd.extend_from_slice(&0u16.to_le_bytes()); // disk number start
            cd.extend_from_slice(&0u16.to_le_bytes()); // internal file attrs
            cd.extend_from_slice(&UNIX_FILE_ATTRS.to_le_bytes());
            cd.extend_from_slice(&off32.to_le_bytes());
            cd.extend_from_slice(&e.name);
            cd.extend_from_slice(&extra);
            self.write_all(&cd)?;
        }

        let cd_size = self.written - cd_offset;
        let need_z64_eocd = entry_count >= u16::MAX as u64
            || cd_size >= u32::MAX as u64
            || cd_offset >= u32::MAX as u64;

        if need_z64_eocd {
            let z64_eocd_offset = self.written;
            let mut z64 = Vec::with_capacity(56);
            z64.extend_from_slice(&ZIP64_EOCD_SIG.to_le_bytes());
            z64.extend_from_slice(&44u64.to_le_bytes()); // remaining size
            z64.extend_from_slice(&((3u16 << 8) | 45u16).to_le_bytes());
            z64.extend_from_slice(&45u16.to_le_bytes());
            z64.extend_from_slice(&0u32.to_le_bytes()); // disk number
            z64.extend_from_slice(&0u32.to_le_bytes()); // cd start disk
            z64.extend_from_slice(&entry_count.to_le_bytes());
            z64.extend_from_slice(&entry_count.to_le_bytes());
            z64.extend_from_slice(&cd_size.to_le_bytes());
            z64.extend_from_slice(&cd_offset.to_le_bytes());
            self.write_all(&z64)?;

            let mut loc = Vec::with_capacity(20);
            loc.extend_from_slice(&ZIP64_LOCATOR_SIG.to_le_bytes());
            loc.extend_from_slice(&0u32.to_le_bytes()); // disk with z64 eocd
            loc.extend_from_slice(&z64_eocd_offset.to_le_bytes());
            loc.extend_from_slice(&1u32.to_le_bytes()); // total disks
            self.write_all(&loc)?;
        }

        let count16 = if entry_count >= u16::MAX as u64 {
            u16::MAX
        } else {
            entry_count as u16
        };
        let cd_size32 = if cd_size >= u32::MAX as u64 {
            u32::MAX
        } else {
            cd_size as u32
        };
        let cd_off32 = if cd_offset >= u32::MAX as u64 {
            u32::MAX
        } else {
            cd_offset as u32
        };

        let mut eocd = Vec::with_capacity(22);
        eocd.extend_from_slice(&EOCD_SIG.to_le_bytes());
        eocd.extend_from_slice(&0u16.to_le_bytes()); // disk number
        eocd.extend_from_slice(&0u16.to_le_bytes()); // cd start disk
        eocd.extend_from_slice(&count16.to_le_bytes());
        eocd.extend_from_slice(&count16.to_le_bytes());
        eocd.extend_from_slice(&cd_size32.to_le_bytes());
        eocd.extend_from_slice(&cd_off32.to_le_bytes());
        eocd.extend_from_slice(&0u16.to_le_bytes()); // comment len
        self.write_all(&eocd)?;
        self.writer.flush()?;
        Ok(self.writer)
    }
}

/// Standard IEEE 802.3 CRC-32 lookup table (polynomial 0xEDB88320).
const fn make_crc32_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut j = 0;
        while j < 8 {
            if c & 1 != 0 {
                c = 0xEDB8_8320 ^ (c >> 1);
            } else {
                c >>= 1;
            }
            j += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}

const CRC32_TABLE: [u32; 256] = make_crc32_table();

pub fn crc32_update(mut crc: u32, bytes: &[u8]) -> u32 {
    crc = !crc;
    for &b in bytes {
        crc = CRC32_TABLE[((crc ^ b as u32) & 0xFF) as usize] ^ (crc >> 8);
    }
    !crc
}

pub fn crc32_bytes(bytes: &[u8]) -> u32 {
    crc32_update(0, bytes)
}

fn crc32_file(path: &Path) -> io::Result<(u32, u64)> {
    let mut reader = BufReader::with_capacity(256 * 1024, File::open(path)?);
    let mut buf = vec![0u8; 256 * 1024];
    let mut crc = 0u32;
    let mut total = 0u64;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        crc = crc32_update(crc, &buf[..n]);
        total += n as u64;
    }
    Ok((crc, total))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_matches_standard_check_vector() {
        assert_eq!(crc32_bytes(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn deterministic_zip_is_byte_identical_and_valid() {
        let mut buf1 = Vec::new();
        {
            let mut z = DeterministicZipWriter::new(&mut buf1);
            z.add_bytes("messages.ndjson", b"{\"a\":1}\n").unwrap();
            z.add_bytes("data/p000001_img.jpg", b"\xff\xd8\xff\xe0test")
                .unwrap();
            z.finish().unwrap();
        }
        let mut buf2 = Vec::new();
        {
            let mut z = DeterministicZipWriter::new(&mut buf2);
            z.add_bytes("messages.ndjson", b"{\"a\":1}\n").unwrap();
            z.add_bytes("data/p000001_img.jpg", b"\xff\xd8\xff\xe0test")
                .unwrap();
            z.finish().unwrap();
        }
        assert_eq!(buf1, buf2);
        assert!(buf1.starts_with(b"PK\x03\x04"));
        // Verify EOCD signature at end of archive.
        assert_eq!(&buf1[buf1.len() - 22..buf1.len() - 18], b"PK\x05\x06");
    }
}

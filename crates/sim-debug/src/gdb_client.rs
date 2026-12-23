use std::io::{self, Read, Write};

/// Snapshot of TriCore registers returned by QEMU's GDB `g` packet
/// (matching `target/tricore/gdbstub.c` register order: D0..15, A0..15, LCX, FCX, PCXI, PSW, PC, ICR, ISP, BTV, BIV, SYSCON).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TriCoreRegSnapshot {
    pub d: [u32; 16],
    pub a: [u32; 16],
    pub lcx: u32,
    pub fcx: u32,
    pub pcxi: u32,
    pub psw: u32,
    pub pc: u32,
    pub icr: u32,
    pub isp: u32,
    pub btv: u32,
    pub biv: u32,
    pub syscon: u32,
}

/// Minimal GDB Remote Serial Protocol (RSP) client over any `Read` + `Write` transport
/// (such as QEMU `-gdb stdio` pipes).
pub struct GdbClient<R: Read, W: Write> {
    reader: R,
    writer: W,
}

impl<R: Read, W: Write> GdbClient<R, W> {
    pub fn new(reader: R, writer: W) -> Self {
        Self { reader, writer }
    }

    pub fn send_packet(&mut self, payload: &str) -> io::Result<String> {
        let csum: u8 = payload
            .as_bytes()
            .iter()
            .fold(0u8, |acc, &b| acc.wrapping_add(b));
        let wire = format!("${payload}#{csum:02x}");
        self.writer.write_all(wire.as_bytes())?;
        self.writer.flush()?;

        // Wait for '+' ACK
        loop {
            let b = self.read_byte()?;
            match b {
                b'+' => break,
                b'-' => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("GDB target NACKed packet: {payload}"),
                    ));
                }
                _ => {}
            }
        }

        // Read response packet `$data#cc`
        loop {
            let b = self.read_byte()?;
            if b == b'$' {
                break;
            }
        }
        let mut data = Vec::new();
        loop {
            let b = self.read_byte()?;
            if b == b'#' {
                break;
            }
            data.push(b);
        }
        // Consume 2 checksum hex bytes
        let _c1 = self.read_byte()?;
        let _c2 = self.read_byte()?;
        // Send ACK
        self.writer.write_all(b"+")?;
        self.writer.flush()?;

        String::from_utf8(data).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }

    pub fn read_regs(&mut self) -> io::Result<TriCoreRegSnapshot> {
        let hex = self.send_packet("g")?;
        if hex.len() < 42 * 8 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected GDB `g` reply length {}: {hex}", hex.len()),
            ));
        }
        let mut regs = [0u32; 42];
        for (i, slot) in regs.iter_mut().enumerate() {
            let chunk = &hex[i * 8..(i + 1) * 8];
            let mut bytes = [0u8; 4];
            for (j, b) in bytes.iter_mut().enumerate() {
                *b = u8::from_str_radix(&chunk[j * 2..j * 2 + 2], 16)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            }
            *slot = u32::from_le_bytes(bytes);
        }

        let mut d = [0u32; 16];
        d.copy_from_slice(&regs[0..16]);
        let mut a = [0u32; 16];
        a.copy_from_slice(&regs[16..32]);

        Ok(TriCoreRegSnapshot {
            d,
            a,
            lcx: regs[32],
            fcx: regs[33],
            pcxi: regs[34],
            psw: regs[35],
            pc: regs[36],
            icr: regs[37],
            isp: regs[38],
            btv: regs[39],
            biv: regs[40],
            syscon: regs[41],
        })
    }

    pub fn read_mem(&mut self, addr: u32, len: usize) -> io::Result<Vec<u8>> {
        let mut out = Vec::with_capacity(len);
        let mut offset = 0usize;
        while offset < len {
            let chunk_len = (len - offset).min(256);
            let cmd = format!("m{:x},{:x}", addr.wrapping_add(offset as u32), chunk_len);
            let hex = self.send_packet(&cmd)?;
            if hex.starts_with('E') || hex.len() != chunk_len * 2 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "GDB memory read failed at 0x{:08X} len {}: reply={hex}",
                        addr.wrapping_add(offset as u32),
                        chunk_len
                    ),
                ));
            }
            for i in 0..chunk_len {
                let b = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                out.push(b);
            }
            offset += chunk_len;
        }
        Ok(out)
    }

    pub fn write_reg(&mut self, regnum: u8, val: u32) -> io::Result<()> {
        let bytes = val.to_le_bytes();
        let cmd = format!(
            "P{:x}={:02x}{:02x}{:02x}{:02x}",
            regnum, bytes[0], bytes[1], bytes[2], bytes[3]
        );
        let reply = self.send_packet(&cmd)?;
        if reply != "OK" {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("GDB write_reg({regnum}) failed: reply={reply}"),
            ));
        }
        Ok(())
    }

    pub fn step(&mut self) -> io::Result<String> {
        self.send_packet("s")
    }

    pub fn kill(&mut self) {
        let _ = self.writer.write_all(b"$k#6b");
        let _ = self.writer.flush();
    }

    fn read_byte(&mut self) -> io::Result<u8> {
        let mut buf = [0u8; 1];
        self.reader.read_exact(&mut buf)?;
        Ok(buf[0])
    }
}

use object::elf::{
    ELFCLASS32, ELFDATA2LSB, EM_TRICORE, ET_EXEC, EV_CURRENT, SHN_UNDEF, SHT_NULL, SHT_PROGBITS,
    SHT_STRTAB, SHT_SYMTAB, STB_GLOBAL, STT_FUNC,
};

/// Segment descriptor for constructing offline synthetic ELF32 test fixtures.
#[derive(Debug, Clone)]
pub struct SyntheticSegment {
    pub p_type: u32,
    pub p_paddr: u32,
    pub p_vaddr: u32,
    pub p_memsz: u32,
    pub p_flags: u32,
    pub data: Vec<u8>,
}

/// Symbol descriptor for constructing offline synthetic ELF32 test fixtures.
#[derive(Debug, Clone)]
pub struct SyntheticSymbol {
    pub name: String,
    pub value: u32,
    pub size: u32,
    pub shndx: u16,
}

impl SyntheticSymbol {
    #[must_use]
    pub fn defined(name: impl Into<String>, value: u32) -> Self {
        Self {
            name: name.into(),
            value,
            size: 2,
            shndx: 1,
        }
    }

    #[must_use]
    pub fn undefined(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            value: 0,
            size: 0,
            shndx: SHN_UNDEF.0,
        }
    }
}

/// Minimal deterministic ELF32 little-endian builder for offline tests.
#[derive(Debug, Clone)]
pub struct SyntheticElfBuilder {
    elf_class: u8,
    endianness: u8,
    e_type: u16,
    e_machine: u16,
    e_flags: u32,
    e_entry: u32,
    segments: Vec<SyntheticSegment>,
    symbols: Vec<SyntheticSymbol>,
}

impl SyntheticElfBuilder {
    #[must_use]
    pub fn new(e_entry: u32) -> Self {
        Self {
            elf_class: ELFCLASS32.0,
            endianness: ELFDATA2LSB.0,
            e_type: ET_EXEC.0,
            e_machine: EM_TRICORE.0,
            e_flags: 0,
            e_entry,
            segments: Vec::new(),
            symbols: Vec::new(),
        }
    }

    #[must_use]
    pub fn with_class(mut self, elf_class: u8) -> Self {
        self.elf_class = elf_class;
        self
    }

    #[must_use]
    pub fn with_endianness(mut self, endianness: u8) -> Self {
        self.endianness = endianness;
        self
    }

    #[must_use]
    pub fn with_type(mut self, e_type: u16) -> Self {
        self.e_type = e_type;
        self
    }

    #[must_use]
    pub fn with_machine(mut self, e_machine: u16) -> Self {
        self.e_machine = e_machine;
        self
    }

    #[must_use]
    pub fn with_flags(mut self, e_flags: u32) -> Self {
        self.e_flags = e_flags;
        self
    }

    #[must_use]
    pub fn add_segment(mut self, seg: SyntheticSegment) -> Self {
        self.segments.push(seg);
        self
    }

    #[must_use]
    pub fn add_symbol(mut self, sym: SyntheticSymbol) -> Self {
        self.symbols.push(sym);
        self
    }

    #[must_use]
    pub fn build(&self) -> Vec<u8> {
        let ehdr_size: usize = 52;
        let phdr_size: usize = 32;
        let shdr_size: usize = 40;

        let phoff = if self.segments.is_empty() {
            0u32
        } else {
            ehdr_size as u32
        };
        let mut cursor = ehdr_size + self.segments.len() * phdr_size;

        let mut seg_offsets = Vec::with_capacity(self.segments.len());
        let mut payload_buf = Vec::new();
        for seg in &self.segments {
            seg_offsets.push(cursor as u32);
            payload_buf.extend_from_slice(&seg.data);
            cursor += seg.data.len();
        }

        let has_symbols = !self.symbols.is_empty();
        let mut strtab = Vec::new();
        let mut symtab = Vec::new();
        let mut strtab_off = 0u32;
        let mut symtab_off = 0u32;
        let mut shoff = 0u32;
        let mut shnum = 0u16;

        if has_symbols {
            strtab.push(0);
            symtab.extend_from_slice(&[0u8; 16]);
            for sym in &self.symbols {
                let name_off = strtab.len() as u32;
                strtab.extend_from_slice(sym.name.as_bytes());
                strtab.push(0);

                symtab.extend_from_slice(&name_off.to_le_bytes());
                symtab.extend_from_slice(&sym.value.to_le_bytes());
                symtab.extend_from_slice(&sym.size.to_le_bytes());
                symtab.push((STB_GLOBAL.0 << 4) | STT_FUNC.0);
                symtab.push(0);
                symtab.extend_from_slice(&sym.shndx.to_le_bytes());
            }

            while !cursor.is_multiple_of(4) {
                payload_buf.push(0);
                cursor += 1;
            }
            strtab_off = cursor as u32;
            payload_buf.extend_from_slice(&strtab);
            cursor += strtab.len();

            while !cursor.is_multiple_of(4) {
                payload_buf.push(0);
                cursor += 1;
            }
            symtab_off = cursor as u32;
            payload_buf.extend_from_slice(&symtab);
            cursor += symtab.len();

            while !cursor.is_multiple_of(4) {
                payload_buf.push(0);
                cursor += 1;
            }
            shoff = cursor as u32;
            shnum = 4;
        }

        let mut out = Vec::with_capacity(cursor + usize::from(shnum) * shdr_size);

        // ELF32 Header (52 bytes)
        out.extend_from_slice(&[
            0x7F,
            b'E',
            b'L',
            b'F',
            self.elf_class,
            self.endianness,
            EV_CURRENT.0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        ]);
        out.extend_from_slice(&self.e_type.to_le_bytes());
        out.extend_from_slice(&self.e_machine.to_le_bytes());
        out.extend_from_slice(&u32::from(EV_CURRENT.0).to_le_bytes());
        out.extend_from_slice(&self.e_entry.to_le_bytes());
        out.extend_from_slice(&phoff.to_le_bytes());
        out.extend_from_slice(&shoff.to_le_bytes());
        out.extend_from_slice(&self.e_flags.to_le_bytes());
        out.extend_from_slice(&(ehdr_size as u16).to_le_bytes());
        out.extend_from_slice(&(phdr_size as u16).to_le_bytes());
        out.extend_from_slice(&(self.segments.len() as u16).to_le_bytes());
        out.extend_from_slice(&(shdr_size as u16).to_le_bytes());
        out.extend_from_slice(&shnum.to_le_bytes());
        let shstrndx: u16 = if has_symbols { 2 } else { 0 };
        out.extend_from_slice(&shstrndx.to_le_bytes());

        // Program Headers (32 bytes each)
        for (seg, &offset) in self.segments.iter().zip(seg_offsets.iter()) {
            out.extend_from_slice(&seg.p_type.to_le_bytes());
            out.extend_from_slice(&offset.to_le_bytes());
            out.extend_from_slice(&seg.p_vaddr.to_le_bytes());
            out.extend_from_slice(&seg.p_paddr.to_le_bytes());
            out.extend_from_slice(&(seg.data.len() as u32).to_le_bytes());
            out.extend_from_slice(&seg.p_memsz.to_le_bytes());
            out.extend_from_slice(&seg.p_flags.to_le_bytes());
            out.extend_from_slice(&4u32.to_le_bytes());
        }

        out.extend_from_slice(&payload_buf);

        if has_symbols {
            push_shdr(&mut out, 0, SHT_NULL.0, 0, 0, 0, 0, 0, 0, 0, 0);
            push_shdr(&mut out, 0, SHT_PROGBITS.0, 0, 0, 0, 0, 0, 0, 4, 0);
            push_shdr(
                &mut out,
                0,
                SHT_STRTAB.0,
                0,
                0,
                strtab_off,
                strtab.len() as u32,
                0,
                0,
                1,
                0,
            );
            push_shdr(
                &mut out,
                0,
                SHT_SYMTAB.0,
                0,
                0,
                symtab_off,
                symtab.len() as u32,
                2,
                1,
                4,
                16,
            );
        }

        out
    }
}

#[allow(clippy::too_many_arguments)]
fn push_shdr(
    out: &mut Vec<u8>,
    sh_name: u32,
    sh_type: u32,
    sh_flags: u32,
    sh_addr: u32,
    sh_offset: u32,
    sh_size: u32,
    sh_link: u32,
    sh_info: u32,
    sh_addralign: u32,
    sh_entsize: u32,
) {
    out.extend_from_slice(&sh_name.to_le_bytes());
    out.extend_from_slice(&sh_type.to_le_bytes());
    out.extend_from_slice(&sh_flags.to_le_bytes());
    out.extend_from_slice(&sh_addr.to_le_bytes());
    out.extend_from_slice(&sh_offset.to_le_bytes());
    out.extend_from_slice(&sh_size.to_le_bytes());
    out.extend_from_slice(&sh_link.to_le_bytes());
    out.extend_from_slice(&sh_info.to_le_bytes());
    out.extend_from_slice(&sh_addralign.to_le_bytes());
    out.extend_from_slice(&sh_entsize.to_le_bytes());
}

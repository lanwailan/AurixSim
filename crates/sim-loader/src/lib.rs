pub mod synthetic;

use std::fmt;

use object::LittleEndian;
use object::elf::{
    ELFCLASS32, ELFDATA2LSB, ELFMAG, EM_TRICORE, ET_EXEC, FileHeader32, PF_R, PF_W, PF_X,
    PT_DYNAMIC, PT_INTERP, PT_LOAD, ProgramHeader32, SHN_UNDEF, SHT_SYMTAB, SectionHeader32,
};
use object::read::elf::{FileHeader, ProgramHeader, SectionHeader, Sym};

/// Upper bound (exclusive) for 32-bit guest addresses.
const ADDR_SPACE_LIMIT: u64 = 1_u64 << 32;

/// Structured classification of ELF parsing and validation errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ElfErrorKind {
    InvalidMagic,
    Truncated,
    UnsupportedClass,
    UnsupportedEndianness,
    UnsupportedType,
    UnsupportedMachine,
    DynamicLoadingUnsupported,
    InvalidHeaderTable,
    InvalidSegmentSize,
    FileRangeOutOfBounds,
    AddressRangeOverflow,
    MalformedSymbolTable,
}

impl fmt::Display for ElfErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic => write!(f, "invalid_magic"),
            Self::Truncated => write!(f, "truncated"),
            Self::UnsupportedClass => write!(f, "unsupported_class"),
            Self::UnsupportedEndianness => write!(f, "unsupported_endianness"),
            Self::UnsupportedType => write!(f, "unsupported_type"),
            Self::UnsupportedMachine => write!(f, "unsupported_machine"),
            Self::DynamicLoadingUnsupported => write!(f, "dynamic_loading_unsupported"),
            Self::InvalidHeaderTable => write!(f, "invalid_header_table"),
            Self::InvalidSegmentSize => write!(f, "invalid_segment_size"),
            Self::FileRangeOutOfBounds => write!(f, "file_range_out_of_bounds"),
            Self::AddressRangeOverflow => write!(f, "address_range_overflow"),
            Self::MalformedSymbolTable => write!(f, "malformed_symbol_table"),
        }
    }
}

/// Detailed error returned by [`ElfImage::parse`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElfError {
    pub kind: ElfErrorKind,
    pub segment_index: Option<usize>,
    pub addr: Option<u32>,
    pub size: Option<u64>,
    pub detail: String,
}

impl ElfError {
    fn new(kind: ElfErrorKind, detail: impl Into<String>) -> Self {
        Self {
            kind,
            segment_index: None,
            addr: None,
            size: None,
            detail: detail.into(),
        }
    }

    fn with_segment(
        kind: ElfErrorKind,
        segment_index: usize,
        addr: Option<u32>,
        size: Option<u64>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            kind,
            segment_index: Some(segment_index),
            addr,
            size,
            detail: detail.into(),
        }
    }
}

impl fmt::Display for ElfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "elf error ({})", self.kind)?;
        if let Some(idx) = self.segment_index {
            write!(f, " segment={idx}")?;
        }
        if let Some(addr) = self.addr {
            write!(f, " addr=0x{addr:08X}")?;
        }
        if let Some(size) = self.size {
            write!(f, " size=0x{size:X}")?;
        }
        write!(f, ": {}", self.detail)
    }
}

impl std::error::Error for ElfError {}

/// Validated `PT_LOAD` program header metadata and file bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadSegment {
    pub ph_index: usize,
    pub p_offset: u32,
    pub p_paddr: u32,
    pub p_vaddr: u32,
    pub p_filesz: u32,
    pub p_memsz: u32,
    pub p_flags: u32,
    pub data: Vec<u8>,
}

impl LoadSegment {
    #[must_use]
    pub const fn is_readable(&self) -> bool {
        (self.p_flags & PF_R.0) != 0
    }

    #[must_use]
    pub const fn is_writable(&self) -> bool {
        (self.p_flags & PF_W.0) != 0
    }

    #[must_use]
    pub const fn is_executable(&self) -> bool {
        (self.p_flags & PF_X.0) != 0
    }

    #[must_use]
    pub fn flags_string(&self) -> String {
        let r = if self.is_readable() { 'R' } else { '-' };
        let w = if self.is_writable() { 'W' } else { '-' };
        let x = if self.is_executable() { 'X' } else { '-' };
        format!("{r}{w}{x}")
    }
}

/// Defined symbol metadata extracted from `.symtab`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SymbolInfo {
    pub name: String,
    pub value: u32,
    pub size: u32,
    pub shndx: u16,
    pub info: u8,
}

/// Result of looking up a defined symbol by exact name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SymbolLookup {
    NotFound,
    Unique(SymbolInfo),
    Ambiguous(Vec<SymbolInfo>),
}

/// Validated ELF32 little-endian `ET_EXEC` `EM_TRICORE` image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElfImage {
    pub elf_class: u8,
    pub endianness: u8,
    pub e_type: u16,
    pub e_machine: u16,
    pub e_flags: u32,
    pub e_entry: u32,
    pub segments: Vec<LoadSegment>,
    symbols: Vec<SymbolInfo>,
}

impl ElfImage {
    /// Parses and validates an ELF32 little-endian `ET_EXEC` `EM_TRICORE` binary.
    pub fn parse(bytes: &[u8]) -> Result<Self, ElfError> {
        let file_len = bytes.len() as u64;
        if bytes.len() < 16 {
            return Err(ElfError::new(
                ElfErrorKind::Truncated,
                format!("file too small for ELF ident ({} bytes)", bytes.len()),
            ));
        }

        if bytes[0..4] != ELFMAG {
            return Err(ElfError::new(
                ElfErrorKind::InvalidMagic,
                "missing ELF magic header",
            ));
        }

        let elf_class = bytes[4];
        if elf_class != ELFCLASS32.0 {
            return Err(ElfError::new(
                ElfErrorKind::UnsupportedClass,
                format!("expected ELFCLASS32 ({}), got {elf_class}", ELFCLASS32.0),
            ));
        }

        let endianness = bytes[5];
        if endianness != ELFDATA2LSB.0 {
            return Err(ElfError::new(
                ElfErrorKind::UnsupportedEndianness,
                format!("expected ELFDATA2LSB ({}), got {endianness}", ELFDATA2LSB.0),
            ));
        }

        if bytes.len() < std::mem::size_of::<FileHeader32<LittleEndian>>() {
            return Err(ElfError::new(
                ElfErrorKind::Truncated,
                format!("file too small for ELF32 header ({} bytes)", bytes.len()),
            ));
        }

        let header = FileHeader32::<LittleEndian>::parse(bytes).map_err(|e| {
            ElfError::new(
                ElfErrorKind::Truncated,
                format!("failed to parse ELF32 header: {e}"),
            )
        })?;
        let endian = LittleEndian;

        let e_type = header.e_type(endian).0;
        if e_type != ET_EXEC.0 {
            return Err(ElfError::new(
                ElfErrorKind::UnsupportedType,
                format!("expected ET_EXEC ({}), got {e_type}", ET_EXEC.0),
            ));
        }

        let e_machine = header.e_machine(endian).0;
        if e_machine != EM_TRICORE.0 {
            return Err(ElfError::new(
                ElfErrorKind::UnsupportedMachine,
                format!("expected EM_TRICORE ({}), got {e_machine}", EM_TRICORE.0),
            ));
        }

        let e_flags = header.e_flags(endian).0;
        let e_entry = header.e_entry(endian);

        // Validate program header table bounds with checked wide arithmetic.
        let phoff = u64::from(header.e_phoff(endian));
        let phentsize = u64::from(header.e_phentsize(endian));
        let phnum = u64::from(header.e_phnum(endian));
        if phnum > 0 {
            let expected = std::mem::size_of::<ProgramHeader32<LittleEndian>>() as u64;
            if phentsize != expected {
                return Err(ElfError::new(
                    ElfErrorKind::InvalidHeaderTable,
                    format!("unexpected e_phentsize={phentsize}, expected {expected}"),
                ));
            }
            let table_size = phentsize.checked_mul(phnum).ok_or_else(|| {
                ElfError::new(
                    ElfErrorKind::InvalidHeaderTable,
                    "program header table size overflow",
                )
            })?;
            let table_end = phoff.checked_add(table_size).ok_or_else(|| {
                ElfError::new(
                    ElfErrorKind::InvalidHeaderTable,
                    "program header table offset overflow",
                )
            })?;
            if table_end > file_len {
                return Err(ElfError::new(
                    ElfErrorKind::Truncated,
                    format!(
                        "program header table [0x{phoff:X}, 0x{table_end:X}) exceeds file size 0x{file_len:X}"
                    ),
                ));
            }
        }

        // Validate section header table bounds with checked wide arithmetic.
        let shoff = u64::from(header.e_shoff(endian));
        let shentsize = u64::from(header.e_shentsize(endian));
        let shnum = u64::from(header.e_shnum(endian));
        if shnum > 0 {
            let expected = std::mem::size_of::<SectionHeader32<LittleEndian>>() as u64;
            if shentsize != expected {
                return Err(ElfError::new(
                    ElfErrorKind::InvalidHeaderTable,
                    format!("unexpected e_shentsize={shentsize}, expected {expected}"),
                ));
            }
            let table_size = shentsize.checked_mul(shnum).ok_or_else(|| {
                ElfError::new(
                    ElfErrorKind::InvalidHeaderTable,
                    "section header table size overflow",
                )
            })?;
            let table_end = shoff.checked_add(table_size).ok_or_else(|| {
                ElfError::new(
                    ElfErrorKind::InvalidHeaderTable,
                    "section header table offset overflow",
                )
            })?;
            if table_end > file_len {
                return Err(ElfError::new(
                    ElfErrorKind::Truncated,
                    format!(
                        "section header table [0x{shoff:X}, 0x{table_end:X}) exceeds file size 0x{file_len:X}"
                    ),
                ));
            }
        }

        let program_headers = header.program_headers(endian, bytes).map_err(|e| {
            ElfError::new(
                ElfErrorKind::InvalidHeaderTable,
                format!("failed to read program headers: {e}"),
            )
        })?;

        let mut segments = Vec::new();
        for (idx, ph) in program_headers.iter().enumerate() {
            let p_type = ph.p_type(endian);
            if p_type == PT_DYNAMIC || p_type == PT_INTERP {
                return Err(ElfError::with_segment(
                    ElfErrorKind::DynamicLoadingUnsupported,
                    idx,
                    None,
                    None,
                    format!(
                        "dynamic loading program header (p_type=0x{:X}) is not supported",
                        p_type.0
                    ),
                ));
            }
            if p_type != PT_LOAD {
                continue;
            }

            let p_offset = ph.p_offset(endian);
            let p_paddr = ph.p_paddr(endian);
            let p_vaddr = ph.p_vaddr(endian);
            let p_filesz = ph.p_filesz(endian);
            let p_memsz = ph.p_memsz(endian);
            let p_flags = ph.p_flags(endian).0;

            if p_filesz > p_memsz {
                return Err(ElfError::with_segment(
                    ElfErrorKind::InvalidSegmentSize,
                    idx,
                    Some(p_paddr),
                    Some(u64::from(p_filesz)),
                    format!("p_filesz (0x{p_filesz:X}) exceeds p_memsz (0x{p_memsz:X})"),
                ));
            }

            let file_start = u64::from(p_offset);
            let file_size = u64::from(p_filesz);
            let file_end = file_start.checked_add(file_size).ok_or_else(|| {
                ElfError::with_segment(
                    ElfErrorKind::FileRangeOutOfBounds,
                    idx,
                    Some(p_paddr),
                    Some(file_size),
                    "p_offset + p_filesz overflow",
                )
            })?;
            if file_end > file_len {
                return Err(ElfError::with_segment(
                    ElfErrorKind::FileRangeOutOfBounds,
                    idx,
                    Some(p_paddr),
                    Some(file_size),
                    format!(
                        "segment file range [0x{file_start:X}, 0x{file_end:X}) exceeds file size 0x{file_len:X}"
                    ),
                ));
            }

            let vma_end = u64::from(p_vaddr)
                .checked_add(u64::from(p_memsz))
                .ok_or_else(|| {
                    ElfError::with_segment(
                        ElfErrorKind::AddressRangeOverflow,
                        idx,
                        Some(p_vaddr),
                        Some(u64::from(p_memsz)),
                        "VMA range overflow",
                    )
                })?;
            if vma_end > ADDR_SPACE_LIMIT {
                return Err(ElfError::with_segment(
                    ElfErrorKind::AddressRangeOverflow,
                    idx,
                    Some(p_vaddr),
                    Some(u64::from(p_memsz)),
                    format!(
                        "VMA range [0x{p_vaddr:08X}, 0x{vma_end:X}) exceeds 32-bit address space"
                    ),
                ));
            }

            let lma_end = u64::from(p_paddr).checked_add(file_size).ok_or_else(|| {
                ElfError::with_segment(
                    ElfErrorKind::AddressRangeOverflow,
                    idx,
                    Some(p_paddr),
                    Some(file_size),
                    "LMA range overflow",
                )
            })?;
            if lma_end > ADDR_SPACE_LIMIT {
                return Err(ElfError::with_segment(
                    ElfErrorKind::AddressRangeOverflow,
                    idx,
                    Some(p_paddr),
                    Some(file_size),
                    format!(
                        "LMA range [0x{p_paddr:08X}, 0x{lma_end:X}) exceeds 32-bit address space"
                    ),
                ));
            }

            let start_usize = usize::try_from(file_start).map_err(|_| {
                ElfError::with_segment(
                    ElfErrorKind::FileRangeOutOfBounds,
                    idx,
                    Some(p_paddr),
                    Some(file_size),
                    "segment file offset does not fit usize",
                )
            })?;
            let end_usize = usize::try_from(file_end).map_err(|_| {
                ElfError::with_segment(
                    ElfErrorKind::FileRangeOutOfBounds,
                    idx,
                    Some(p_paddr),
                    Some(file_size),
                    "segment file end does not fit usize",
                )
            })?;

            segments.push(LoadSegment {
                ph_index: idx,
                p_offset,
                p_paddr,
                p_vaddr,
                p_filesz,
                p_memsz,
                p_flags,
                data: bytes[start_usize..end_usize].to_vec(),
            });
        }

        let symbols = parse_symtab(header, bytes)?;

        Ok(Self {
            elf_class,
            endianness,
            e_type,
            e_machine,
            e_flags,
            e_entry,
            segments,
            symbols,
        })
    }

    /// Looks up a defined symbol (`st_shndx != SHN_UNDEF`) by exact name in `.symtab`.
    #[must_use]
    pub fn find_defined_symbol(&self, name: &str) -> SymbolLookup {
        let mut matches = Vec::new();
        for sym in &self.symbols {
            if sym.name == name {
                matches.push(sym.clone());
            }
        }
        match matches.len() {
            0 => SymbolLookup::NotFound,
            1 => SymbolLookup::Unique(matches.remove(0)),
            _ => SymbolLookup::Ambiguous(matches),
        }
    }

    /// Convenience lookup for `_START`.
    #[must_use]
    pub fn find_start_symbol(&self) -> SymbolLookup {
        self.find_defined_symbol("_START")
    }
}

fn parse_symtab(
    header: &FileHeader32<LittleEndian>,
    bytes: &[u8],
) -> Result<Vec<SymbolInfo>, ElfError> {
    let endian = LittleEndian;
    if header.e_shnum(endian) == 0 {
        return Ok(Vec::new());
    }

    let sections = header.sections(endian, bytes).map_err(|e| {
        ElfError::new(
            ElfErrorKind::InvalidHeaderTable,
            format!("failed to read section headers: {e}"),
        )
    })?;

    let mut symbols = Vec::new();
    for (idx, sh) in sections.iter().enumerate() {
        if sh.sh_type(endian) != SHT_SYMTAB {
            continue;
        }
        let table = sh
            .symbols(endian, bytes, &sections, object::SectionIndex(idx))
            .map_err(|e| {
                ElfError::new(
                    ElfErrorKind::MalformedSymbolTable,
                    format!("failed to parse .symtab section {idx}: {e}"),
                )
            })?
            .ok_or_else(|| {
                ElfError::new(
                    ElfErrorKind::MalformedSymbolTable,
                    format!("section {idx} has SHT_SYMTAB but no symbol table"),
                )
            })?;

        let strings = table.strings();
        for sym in table.symbols() {
            let shndx = sym.st_shndx(endian).0;
            if shndx == SHN_UNDEF.0 {
                continue;
            }
            let raw_name = sym.name(endian, strings).map_err(|e| {
                ElfError::new(
                    ElfErrorKind::MalformedSymbolTable,
                    format!("invalid symbol name offset in .symtab: {e}"),
                )
            })?;
            let Ok(name) = std::str::from_utf8(raw_name) else {
                continue;
            };
            if name.is_empty() {
                continue;
            }
            symbols.push(SymbolInfo {
                name: name.to_string(),
                value: sym.st_value(endian),
                size: sym.st_size(endian),
                shndx,
                info: sym.st_info().0,
            });
        }
    }

    Ok(symbols)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::synthetic::{SyntheticElfBuilder, SyntheticSegment, SyntheticSymbol};
    use object::elf::{ELFCLASS64, ELFDATA2MSB, EM_ARM, ET_DYN, PF_R, PF_W, PF_X, PT_DYNAMIC};

    #[test]
    fn parses_valid_synthetic_tricore_elf() {
        let bytes = SyntheticElfBuilder::new(0xA000_0000)
            .with_flags(0x0000_0004)
            .add_segment(SyntheticSegment {
                p_type: PT_LOAD.0,
                p_paddr: 0x8000_0000,
                p_vaddr: 0xA000_0000,
                p_memsz: 4,
                p_flags: PF_R.0 | PF_X.0,
                data: vec![0x00, 0x90, 0x00, 0x00],
            })
            .add_symbol(SyntheticSymbol::defined("_START", 0xA000_0000))
            .build();

        let elf = ElfImage::parse(&bytes).expect("valid ELF should parse");
        assert_eq!(elf.elf_class, ELFCLASS32.0);
        assert_eq!(elf.endianness, ELFDATA2LSB.0);
        assert_eq!(elf.e_type, ET_EXEC.0);
        assert_eq!(elf.e_machine, EM_TRICORE.0);
        assert_eq!(elf.e_flags, 0x0000_0004);
        assert_eq!(elf.e_entry, 0xA000_0000);
        assert_eq!(elf.segments.len(), 1);
        assert_eq!(elf.segments[0].flags_string(), "R-X");
        assert_eq!(elf.segments[0].data, vec![0x00, 0x90, 0x00, 0x00]);
        assert!(matches!(
            elf.find_start_symbol(),
            SymbolLookup::Unique(sym) if sym.value == 0xA000_0000
        ));
    }

    #[test]
    fn rejects_wrong_magic_and_truncated_files() {
        assert_eq!(
            ElfImage::parse(b"short").unwrap_err().kind,
            ElfErrorKind::Truncated
        );
        let mut bad = vec![0u8; 64];
        bad[0..4].copy_from_slice(b"NOPE");
        assert_eq!(
            ElfImage::parse(&bad).unwrap_err().kind,
            ElfErrorKind::InvalidMagic
        );
    }

    #[test]
    fn rejects_wrong_class_endian_type_and_machine() {
        let bytes = SyntheticElfBuilder::new(0x8000_0000)
            .with_class(ELFCLASS64.0)
            .build();
        assert_eq!(
            ElfImage::parse(&bytes).unwrap_err().kind,
            ElfErrorKind::UnsupportedClass
        );

        let bytes = SyntheticElfBuilder::new(0x8000_0000)
            .with_endianness(ELFDATA2MSB.0)
            .build();
        assert_eq!(
            ElfImage::parse(&bytes).unwrap_err().kind,
            ElfErrorKind::UnsupportedEndianness
        );

        let bytes = SyntheticElfBuilder::new(0x8000_0000)
            .with_type(ET_DYN.0)
            .build();
        assert_eq!(
            ElfImage::parse(&bytes).unwrap_err().kind,
            ElfErrorKind::UnsupportedType
        );

        let bytes = SyntheticElfBuilder::new(0x8000_0000)
            .with_machine(EM_ARM.0)
            .build();
        assert_eq!(
            ElfImage::parse(&bytes).unwrap_err().kind,
            ElfErrorKind::UnsupportedMachine
        );
    }

    #[test]
    fn rejects_dynamic_loading_segments() {
        let bytes = SyntheticElfBuilder::new(0x8000_0000)
            .add_segment(SyntheticSegment {
                p_type: PT_DYNAMIC.0,
                p_paddr: 0x8000_0000,
                p_vaddr: 0x8000_0000,
                p_memsz: 4,
                p_flags: PF_R.0 | PF_W.0,
                data: vec![0; 4],
            })
            .build();
        assert_eq!(
            ElfImage::parse(&bytes).unwrap_err().kind,
            ElfErrorKind::DynamicLoadingUnsupported
        );
    }

    #[test]
    fn rejects_filesz_gt_memsz_and_truncated_segment_payload() {
        let mut bytes = SyntheticElfBuilder::new(0x8000_0000)
            .add_segment(SyntheticSegment {
                p_type: PT_LOAD.0,
                p_paddr: 0x8000_0000,
                p_vaddr: 0x8000_0000,
                p_memsz: 4,
                p_flags: PF_R.0 | PF_X.0,
                data: vec![1, 2, 3, 4],
            })
            .build();
        // Patch p_memsz (offset 52 + 20 = 72) to 2 (< p_filesz = 4).
        bytes[72..76].copy_from_slice(&2u32.to_le_bytes());
        assert_eq!(
            ElfImage::parse(&bytes).unwrap_err().kind,
            ElfErrorKind::InvalidSegmentSize
        );

        let mut trunc = SyntheticElfBuilder::new(0x8000_0000)
            .add_segment(SyntheticSegment {
                p_type: PT_LOAD.0,
                p_paddr: 0x8000_0000,
                p_vaddr: 0x8000_0000,
                p_memsz: 16,
                p_flags: PF_R.0 | PF_X.0,
                data: vec![0xAA; 16],
            })
            .build();
        // Patch p_filesz to exceed actual file length.
        trunc[68..72].copy_from_slice(&0x1000u32.to_le_bytes());
        trunc[72..76].copy_from_slice(&0x1000u32.to_le_bytes());
        assert_eq!(
            ElfImage::parse(&trunc).unwrap_err().kind,
            ElfErrorKind::FileRangeOutOfBounds
        );
    }

    #[test]
    fn rejects_32bit_vma_and_lma_overflow() {
        let bytes = SyntheticElfBuilder::new(0x8000_0000)
            .add_segment(SyntheticSegment {
                p_type: PT_LOAD.0,
                p_paddr: 0x8000_0000,
                p_vaddr: 0xFFFF_FFF8,
                p_memsz: 16,
                p_flags: PF_R.0,
                data: vec![0; 4],
            })
            .build();
        assert_eq!(
            ElfImage::parse(&bytes).unwrap_err().kind,
            ElfErrorKind::AddressRangeOverflow
        );

        let bytes = SyntheticElfBuilder::new(0x8000_0000)
            .add_segment(SyntheticSegment {
                p_type: PT_LOAD.0,
                p_paddr: 0xFFFF_FFFC,
                p_vaddr: 0x8000_0000,
                p_memsz: 8,
                p_flags: PF_R.0,
                data: vec![0; 8],
            })
            .build();
        assert_eq!(
            ElfImage::parse(&bytes).unwrap_err().kind,
            ElfErrorKind::AddressRangeOverflow
        );
    }

    #[test]
    fn distinguishes_undefined_missing_unique_and_ambiguous_start_symbol() {
        let undef_only = SyntheticElfBuilder::new(0x8000_0000)
            .add_symbol(SyntheticSymbol::undefined("_START"))
            .build();
        let elf = ElfImage::parse(&undef_only).unwrap();
        assert_eq!(elf.find_start_symbol(), SymbolLookup::NotFound);

        let dup = SyntheticElfBuilder::new(0x8000_0000)
            .add_symbol(SyntheticSymbol::defined("_START", 0x8000_0000))
            .add_symbol(SyntheticSymbol::defined("_START", 0x8000_0100))
            .build();
        let elf = ElfImage::parse(&dup).unwrap();
        assert!(matches!(
            elf.find_start_symbol(),
            SymbolLookup::Ambiguous(v) if v.len() == 2
        ));
    }
}

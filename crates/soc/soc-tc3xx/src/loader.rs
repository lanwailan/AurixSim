use std::fmt;

use sim_core::{AccessCtx, AccessKind, Bus, BusError, MasterId};
use sim_loader::{ElfImage, LoadSegment, SymbolLookup};

use crate::memory::{
    PFLASH_SIZE, RangeResolveError, RegionId, Tc375Memory, pflash_offset, resolve_range,
};

/// How the entry PC was selected for `prepare`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntrySource {
    ElfEntry,
    CliOverride,
}

impl fmt::Display for EntrySource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ElfEntry => write!(f, "e_entry"),
            Self::CliOverride => write!(f, "cli_override"),
        }
    }
}

/// Structured classification of Stage 0 load/prepare failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrepareErrorKind {
    UnmappedLma,
    LmaOutOfBounds,
    LmaAddressOverflow,
    LmaInvalidLocalView,
    SegmentOverlapConflict,
    MissingStartSymbol,
    AmbiguousStartSymbol,
    StartSymbolNotInPFlash,
    EntryNotInPFlash,
    EntryStartMismatch,
    MisalignedEntry,
    EntryNotBackedByExecutableSegment,
    EntryFetchBusError,
}

impl fmt::Display for PrepareErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnmappedLma => write!(f, "unmapped_lma"),
            Self::LmaOutOfBounds => write!(f, "lma_out_of_bounds"),
            Self::LmaAddressOverflow => write!(f, "lma_address_overflow"),
            Self::LmaInvalidLocalView => write!(f, "lma_invalid_local_view"),
            Self::SegmentOverlapConflict => write!(f, "segment_overlap_conflict"),
            Self::MissingStartSymbol => write!(f, "missing_start_symbol"),
            Self::AmbiguousStartSymbol => write!(f, "ambiguous_start_symbol"),
            Self::StartSymbolNotInPFlash => write!(f, "start_symbol_not_in_pflash"),
            Self::EntryNotInPFlash => write!(f, "entry_not_in_pflash"),
            Self::EntryStartMismatch => write!(f, "entry_start_mismatch"),
            Self::MisalignedEntry => write!(f, "misaligned_entry"),
            Self::EntryNotBackedByExecutableSegment => {
                write!(f, "entry_not_backed_by_executable_segment")
            }
            Self::EntryFetchBusError => write!(f, "entry_fetch_bus_error"),
        }
    }
}

/// Detailed error from load planning, image loading, or entry checkpoint validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrepareError {
    pub stage: &'static str,
    pub kind: PrepareErrorKind,
    pub segment_index: Option<usize>,
    pub raw_addr: Option<u32>,
    pub normalized_addr: Option<u32>,
    pub size: Option<u64>,
    pub detail: String,
}

impl PrepareError {
    #[must_use]
    pub fn new(
        stage: &'static str,
        kind: PrepareErrorKind,
        segment_index: Option<usize>,
        raw_addr: Option<u32>,
        normalized_addr: Option<u32>,
        size: Option<u64>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            stage,
            kind,
            segment_index,
            raw_addr,
            normalized_addr,
            size,
            detail: detail.into(),
        }
    }

    fn from_bus(err: BusError) -> Self {
        Self {
            stage: "entry_fetch",
            kind: PrepareErrorKind::EntryFetchBusError,
            segment_index: None,
            raw_addr: Some(err.addr),
            normalized_addr: err.normalized_addr,
            size: Some(u64::from(err.width.bytes())),
            detail: err.to_string(),
        }
    }
}

impl fmt::Display for PrepareError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "stage={} error_kind={}", self.stage, self.kind)?;
        if let Some(seg) = self.segment_index {
            write!(f, " segment={seg}")?;
        }
        if let Some(raw) = self.raw_addr {
            write!(f, " raw_addr=0x{raw:08X}")?;
        }
        if let Some(norm) = self.normalized_addr {
            write!(f, " normalized_addr=0x{norm:08X}")?;
        }
        if let Some(size) = self.size {
            write!(f, " size=0x{size:X}")?;
        }
        write!(f, " reason={}", self.detail)
    }
}

impl std::error::Error for PrepareError {}

/// Per-segment action recorded in a validated [`LoadPlan`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlannedSegmentAction {
    Write {
        region: RegionId,
        offset: usize,
        normalized_addr: u32,
        data: Vec<u8>,
    },
    LayoutOnly,
}

/// One validated `PT_LOAD` entry inside a [`LoadPlan`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedSegment {
    pub ph_index: usize,
    pub p_offset: u32,
    pub p_paddr: u32,
    pub p_vaddr: u32,
    pub p_filesz: u32,
    pub p_memsz: u32,
    pub flags: String,
    pub action: PlannedSegmentAction,
}

/// Validated, conflict-free load plan ready for atomic application to [`Tc375Memory`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadPlan {
    pub segments: Vec<PlannedSegment>,
}

impl LoadPlan {
    /// Phase 1: validates every `PT_LOAD` segment LMA and detects normalized physical overlaps.
    pub fn build(elf: &ElfImage) -> Result<Self, PrepareError> {
        let mut planned = Vec::with_capacity(elf.segments.len());

        for seg in &elf.segments {
            if seg.p_filesz == 0 {
                planned.push(PlannedSegment {
                    ph_index: seg.ph_index,
                    p_offset: seg.p_offset,
                    p_paddr: seg.p_paddr,
                    p_vaddr: seg.p_vaddr,
                    p_filesz: 0,
                    p_memsz: seg.p_memsz,
                    flags: seg.flags_string(),
                    action: PlannedSegmentAction::LayoutOnly,
                });
                continue;
            }

            let resolved = resolve_range(MasterId::Cpu(0), seg.p_paddr, u64::from(seg.p_filesz))
                .map_err(|err| map_resolve_error(seg, err))?;

            planned.push(PlannedSegment {
                ph_index: seg.ph_index,
                p_offset: seg.p_offset,
                p_paddr: seg.p_paddr,
                p_vaddr: seg.p_vaddr,
                p_filesz: seg.p_filesz,
                p_memsz: seg.p_memsz,
                flags: seg.flags_string(),
                action: PlannedSegmentAction::Write {
                    region: resolved.region,
                    offset: resolved.offset,
                    normalized_addr: resolved.normalized_addr,
                    data: seg.data.clone(),
                },
            });
        }

        // Check normalized physical overlaps across all planned writes.
        for i in 0..planned.len() {
            let PlannedSegmentAction::Write {
                region: reg_a,
                offset: off_a,
                data: data_a,
                ..
            } = &planned[i].action
            else {
                continue;
            };
            let end_a = off_a + data_a.len();

            for j in (i + 1)..planned.len() {
                let PlannedSegmentAction::Write {
                    region: reg_b,
                    offset: off_b,
                    data: data_b,
                    ..
                } = &planned[j].action
                else {
                    continue;
                };
                if reg_a != reg_b {
                    continue;
                }
                let end_b = off_b + data_b.len();
                let overlap_start = (*off_a).max(*off_b);
                let overlap_end = end_a.min(end_b);
                if overlap_start >= overlap_end {
                    continue;
                }

                for pos in overlap_start..overlap_end {
                    let byte_a = data_a[pos - off_a];
                    let byte_b = data_b[pos - off_b];
                    if byte_a != byte_b {
                        let norm_addr = reg_a.global_base() + (pos as u32);
                        return Err(PrepareError::new(
                            "load_plan",
                            PrepareErrorKind::SegmentOverlapConflict,
                            Some(planned[j].ph_index),
                            Some(planned[j].p_paddr + (pos - off_b) as u32),
                            Some(norm_addr),
                            Some(1),
                            format!(
                                "conflicting overlap in {} at 0x{norm_addr:08X} between segment {} (0x{byte_a:02X}) and segment {} (0x{byte_b:02X})",
                                reg_a.name(),
                                planned[i].ph_index,
                                planned[j].ph_index
                            ),
                        ));
                    }
                }
            }
        }

        Ok(Self { segments: planned })
    }

    /// Phase 2: infallibly applies all validated segment writes to `memory`.
    pub fn apply(&self, memory: &mut Tc375Memory) {
        for seg in &self.segments {
            if let PlannedSegmentAction::Write {
                region,
                offset,
                data,
                ..
            } = &seg.action
            {
                memory.host_write_region(*region, *offset, data);
            }
        }
    }
}

fn map_resolve_error(seg: &LoadSegment, err: RangeResolveError) -> PrepareError {
    match err {
        RangeResolveError::AddressOverflow { addr, len } => PrepareError::new(
            "load_plan",
            PrepareErrorKind::LmaAddressOverflow,
            Some(seg.ph_index),
            Some(addr),
            None,
            Some(len),
            "segment LMA range overflows 32-bit address space",
        ),
        RangeResolveError::InvalidLocalView {
            master_id,
            addr,
            len,
        } => PrepareError::new(
            "load_plan",
            PrepareErrorKind::LmaInvalidLocalView,
            Some(seg.ph_index),
            Some(addr),
            None,
            Some(len),
            format!("invalid local view for {master_id} at LMA 0x{addr:08X}"),
        ),
        RangeResolveError::Unmapped { addr, len } => PrepareError::new(
            "load_plan",
            PrepareErrorKind::UnmappedLma,
            Some(seg.ph_index),
            Some(addr),
            None,
            Some(len),
            format!(
                "segment LMA 0x{addr:08X} (filesz=0x{len:X}) is not mapped to any TC375 Stage 0 backend"
            ),
        ),
        RangeResolveError::OutOfBounds {
            addr,
            len,
            region,
            window_base,
            window_size,
        } => PrepareError::new(
            "load_plan",
            PrepareErrorKind::LmaOutOfBounds,
            Some(seg.ph_index),
            Some(addr),
            Some(region.global_base() + (addr - window_base)),
            Some(len),
            format!(
                "segment LMA range exceeds {} window [0x{window_base:08X}, 0x{:08X})",
                region.name(),
                u64::from(window_base) + window_size as u64
            ),
        ),
    }
}

/// Verified Stage 0 checkpoint output (`READY_AT_START`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedCheckpoint {
    pub status: &'static str,
    pub soc: &'static str,
    pub entry_source: EntrySource,
    pub e_entry: u32,
    pub start_symbol: u32,
    pub pc: u32,
    pub normalized_pc: u32,
    pub entry_segment_index: usize,
    pub entry_file_offset: u64,
    pub entry_halfword: u16,
    pub now_ns: u64,
    pub executed_instructions: u64,
    pub plan: LoadPlan,
}

/// Validates and loads `elf` into `memory`, verifies `_START`, and fetches the first halfword
/// through Core 0's bus without executing any instruction.
///
/// If any validation fails, `memory` is left unmodified.
pub fn prepare_tc375(
    memory: &mut Tc375Memory,
    elf: &ElfImage,
    entry_override: Option<u32>,
) -> Result<PreparedCheckpoint, PrepareError> {
    // 1. Validate and build the complete two-phase load plan before mutating memory.
    let plan = LoadPlan::build(elf)?;

    // 2. Resolve unique defined `_START` symbol.
    let start_sym = match elf.find_start_symbol() {
        SymbolLookup::Unique(sym) => sym,
        SymbolLookup::NotFound => {
            return Err(PrepareError::new(
                "entry_check",
                PrepareErrorKind::MissingStartSymbol,
                None,
                Some(elf.e_entry),
                None,
                None,
                "defined symbol `_START` not found in ELF .symtab",
            ));
        }
        SymbolLookup::Ambiguous(matches) => {
            return Err(PrepareError::new(
                "entry_check",
                PrepareErrorKind::AmbiguousStartSymbol,
                None,
                Some(elf.e_entry),
                None,
                None,
                format!(
                    "expected unique defined `_START` symbol, found {} definitions",
                    matches.len()
                ),
            ));
        }
    };

    let start_pflash_off = pflash_offset(start_sym.value).ok_or_else(|| {
        PrepareError::new(
            "entry_check",
            PrepareErrorKind::StartSymbolNotInPFlash,
            None,
            Some(start_sym.value),
            None,
            None,
            format!("`_START` (0x{:08X}) is outside PFlash", start_sym.value),
        )
    })?;

    // 3. Select entry PC and enforce PFlash alias equivalence with `_START`.
    let (pc, entry_source) = match entry_override {
        Some(addr) => (addr, EntrySource::CliOverride),
        None => (elf.e_entry, EntrySource::ElfEntry),
    };

    let pc_pflash_off = pflash_offset(pc).ok_or_else(|| {
        PrepareError::new(
            "entry_check",
            PrepareErrorKind::EntryNotInPFlash,
            None,
            Some(pc),
            None,
            Some(2),
            format!("selected entry ({entry_source}) 0x{pc:08X} is outside PFlash"),
        )
    })?;

    let normalized_pc = RegionId::PFlash.global_base() + pc_pflash_off;

    if pc_pflash_off != start_pflash_off {
        return Err(PrepareError::new(
            "entry_check",
            PrepareErrorKind::EntryStartMismatch,
            None,
            Some(pc),
            Some(normalized_pc),
            Some(2),
            format!(
                "selected entry ({entry_source}) 0x{pc:08X} does not match `_START` 0x{:08X} (even across PFlash aliases)",
                start_sym.value
            ),
        ));
    }

    if !pc.is_multiple_of(2) {
        return Err(PrepareError::new(
            "entry_check",
            PrepareErrorKind::MisalignedEntry,
            None,
            Some(pc),
            Some(normalized_pc),
            Some(2),
            format!("entry PC 0x{pc:08X} is not halfword-aligned"),
        ));
    }

    if u64::from(pc_pflash_off) + 2 > PFLASH_SIZE as u64 {
        return Err(PrepareError::new(
            "entry_check",
            PrepareErrorKind::EntryNotInPFlash,
            None,
            Some(pc),
            Some(normalized_pc),
            Some(2),
            format!("entry halfword at 0x{pc:08X} crosses end of PFlash"),
        ));
    }

    // 4. Verify the entry halfword is backed by a single `PF_X` PT_LOAD segment's file bytes,
    //    and that the same segment's `p_paddr + delta` writes those exact two physical PFlash bytes.
    let (entry_seg_idx, entry_file_offset, expected_halfword) =
        find_backing_executable_segment(elf, pc_pflash_off).ok_or_else(|| {
            PrepareError::new(
                "entry_check",
                PrepareErrorKind::EntryNotBackedByExecutableSegment,
                None,
                Some(pc),
                Some(normalized_pc),
                Some(2),
                format!(
                    "entry halfword at 0x{pc:08X} (normalized 0x{normalized_pc:08X}) is not backed by a single PF_X PT_LOAD segment's file bytes in PFlash"
                ),
            )
        })?;

    // 5. Commit the validated load plan atomically.
    plan.apply(memory);

    // 6. Fetch the first halfword through Core 0's bus at now_ns = 0 (stop before executing).
    let fetch_ctx = AccessCtx::new(MasterId::Cpu(0), AccessKind::Fetch, 0);
    let entry_halfword = memory
        .read_u16(&fetch_ctx, pc)
        .map_err(PrepareError::from_bus)?;

    debug_assert_eq!(
        entry_halfword, expected_halfword,
        "fetched halfword must match verified PF_X segment file bytes"
    );

    Ok(PreparedCheckpoint {
        status: "READY_AT_START",
        soc: "tc375",
        entry_source,
        e_entry: elf.e_entry,
        start_symbol: start_sym.value,
        pc,
        normalized_pc,
        entry_segment_index: entry_seg_idx,
        entry_file_offset,
        entry_halfword,
        now_ns: 0,
        executed_instructions: 0,
        plan,
    })
}

fn find_backing_executable_segment(
    elf: &ElfImage,
    pc_pflash_off: u32,
) -> Option<(usize, u64, u16)> {
    for seg in &elf.segments {
        if !seg.is_executable() || seg.p_filesz < 2 {
            continue;
        }
        let Some(vma_off) = pflash_offset(seg.p_vaddr) else {
            continue;
        };
        if pc_pflash_off < vma_off {
            continue;
        }
        let delta = u64::from(pc_pflash_off - vma_off);
        if delta + 2 > u64::from(seg.p_filesz) {
            continue;
        }

        // Verify that this segment's LMA (`p_paddr + delta`) maps to the exact same two
        // physical PFlash bytes as `pc_pflash_off`.
        let Some(lma_base_off) = pflash_offset(seg.p_paddr) else {
            continue;
        };
        let Some(lma_end_off) = u64::from(lma_base_off).checked_add(delta + 2) else {
            continue;
        };
        if lma_end_off > PFLASH_SIZE as u64 {
            continue;
        }
        if u64::from(lma_base_off) + delta != u64::from(pc_pflash_off) {
            continue;
        }

        let idx = delta as usize;
        let halfword = u16::from_le_bytes([seg.data[idx], seg.data[idx + 1]]);
        let file_offset = u64::from(seg.p_offset) + delta;
        return Some((seg.ph_index, file_offset, halfword));
    }
    None
}

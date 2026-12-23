use std::fmt;

use sim_core::{AccessCtx, AccessKind, AccessWidth, Bus, BusError, BusErrorKind, MasterId};

pub const PFLASH_CACHED_BASE: u32 = 0x8000_0000;
pub const PFLASH_UNCACHED_BASE: u32 = 0xA000_0000;
pub const PFLASH_SIZE: usize = 6 * 1024 * 1024; // 6 MiB

pub const UCB_BASE: u32 = 0xAF40_0000;
pub const UCB_SIZE: usize = 24 * 1024; // 24 KiB

pub const DSPR0_GLOBAL_BASE: u32 = 0x7000_0000;
pub const DSPR0_SIZE: usize = 240 * 1024; // 240 KiB
pub const DSPR1_GLOBAL_BASE: u32 = 0x6000_0000;
pub const DSPR1_SIZE: usize = 240 * 1024; // 240 KiB
pub const DSPR2_GLOBAL_BASE: u32 = 0x5000_0000;
pub const DSPR2_SIZE: usize = 96 * 1024; // 96 KiB
pub const DSPR_LOCAL_BASE: u32 = 0xD000_0000;

pub const PSPR0_GLOBAL_BASE: u32 = 0x7010_0000;
pub const PSPR1_GLOBAL_BASE: u32 = 0x6010_0000;
pub const PSPR2_GLOBAL_BASE: u32 = 0x5010_0000;
pub const PSPR_SIZE: usize = 64 * 1024; // 64 KiB each
pub const PSPR_LOCAL_BASE: u32 = 0xC000_0000;

pub const DLMU0_CACHED_BASE: u32 = 0x9000_0000;
pub const DLMU1_CACHED_BASE: u32 = 0x9001_0000;
pub const DLMU2_CACHED_BASE: u32 = 0x9002_0000;
pub const DLMU0_UNCACHED_BASE: u32 = 0xB000_0000;
pub const DLMU1_UNCACHED_BASE: u32 = 0xB001_0000;
pub const DLMU2_UNCACHED_BASE: u32 = 0xB002_0000;
pub const DLMU_SIZE: usize = 64 * 1024; // 64 KiB each

const ADDR_SPACE_LIMIT: u64 = 1_u64 << 32;

/// Physical backing memory regions implemented for TC375 Stage 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RegionId {
    PFlash,
    Ucb,
    Dspr0,
    Dspr1,
    Dspr2,
    Pspr0,
    Pspr1,
    Pspr2,
    Dlmu0,
    Dlmu1,
    Dlmu2,
}

impl RegionId {
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PFlash => "PFlash",
            Self::Ucb => "UCB",
            Self::Dspr0 => "DSPR0",
            Self::Dspr1 => "DSPR1",
            Self::Dspr2 => "DSPR2",
            Self::Pspr0 => "PSPR0",
            Self::Pspr1 => "PSPR1",
            Self::Pspr2 => "PSPR2",
            Self::Dlmu0 => "DLMU0",
            Self::Dlmu1 => "DLMU1",
            Self::Dlmu2 => "DLMU2",
        }
    }

    #[must_use]
    pub const fn global_base(self) -> u32 {
        match self {
            Self::PFlash => PFLASH_CACHED_BASE,
            Self::Ucb => UCB_BASE,
            Self::Dspr0 => DSPR0_GLOBAL_BASE,
            Self::Dspr1 => DSPR1_GLOBAL_BASE,
            Self::Dspr2 => DSPR2_GLOBAL_BASE,
            Self::Pspr0 => PSPR0_GLOBAL_BASE,
            Self::Pspr1 => PSPR1_GLOBAL_BASE,
            Self::Pspr2 => PSPR2_GLOBAL_BASE,
            Self::Dlmu0 => DLMU0_CACHED_BASE,
            Self::Dlmu1 => DLMU1_CACHED_BASE,
            Self::Dlmu2 => DLMU2_CACHED_BASE,
        }
    }

    #[must_use]
    pub const fn size(self) -> usize {
        match self {
            Self::PFlash => PFLASH_SIZE,
            Self::Ucb => UCB_SIZE,
            Self::Dspr0 => DSPR0_SIZE,
            Self::Dspr1 => DSPR1_SIZE,
            Self::Dspr2 => DSPR2_SIZE,
            Self::Pspr0 | Self::Pspr1 | Self::Pspr2 => PSPR_SIZE,
            Self::Dlmu0 | Self::Dlmu1 | Self::Dlmu2 => DLMU_SIZE,
        }
    }

    #[must_use]
    pub const fn guest_writable(self) -> bool {
        !matches!(self, Self::PFlash | Self::Ucb)
    }

    /// Stage 0 restricts guest instruction fetch explicitly to PFlash.
    #[must_use]
    pub const fn guest_executable(self) -> bool {
        matches!(self, Self::PFlash)
    }
}

impl fmt::Display for RegionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Resolved physical location within a single backing region.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedRange {
    pub region: RegionId,
    pub offset: usize,
    pub len: usize,
    pub normalized_addr: u32,
}

/// Errors produced when resolving a host-loadable range against TC375 windows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RangeResolveError {
    AddressOverflow {
        addr: u32,
        len: u64,
    },
    InvalidLocalView {
        master_id: MasterId,
        addr: u32,
        len: u64,
    },
    Unmapped {
        addr: u32,
        len: u64,
    },
    OutOfBounds {
        addr: u32,
        len: u64,
        region: RegionId,
        window_base: u32,
        window_size: usize,
    },
}

/// Returns the byte offset inside PFlash if `addr` falls within either PFlash alias window.
#[must_use]
pub const fn pflash_offset(addr: u32) -> Option<u32> {
    let size = PFLASH_SIZE as u32;
    if addr >= PFLASH_CACHED_BASE && addr < PFLASH_CACHED_BASE + size {
        Some(addr - PFLASH_CACHED_BASE)
    } else if addr >= PFLASH_UNCACHED_BASE && addr < PFLASH_UNCACHED_BASE + size {
        Some(addr - PFLASH_UNCACHED_BASE)
    } else {
        None
    }
}

/// Resolves `[addr, addr + len)` for `master_id` against the exact TC375 Stage 0 windows.
pub fn resolve_range(
    master_id: MasterId,
    addr: u32,
    len: u64,
) -> Result<ResolvedRange, RangeResolveError> {
    let start = u64::from(addr);
    let end = start
        .checked_add(len)
        .filter(|&e| e <= ADDR_SPACE_LIMIT)
        .ok_or(RangeResolveError::AddressOverflow { addr, len })?;

    // Handle local scratchpad segments (0xC and 0xD) explicitly by master_id.
    let segment = addr >> 28;
    if segment == 0xD || segment == 0xC {
        let (region, local_base) = match (master_id, segment) {
            (MasterId::Cpu(0), 0xD) => (RegionId::Dspr0, DSPR_LOCAL_BASE),
            (MasterId::Cpu(1), 0xD) => (RegionId::Dspr1, DSPR_LOCAL_BASE),
            (MasterId::Cpu(2), 0xD) => (RegionId::Dspr2, DSPR_LOCAL_BASE),
            (MasterId::Cpu(0), 0xC) => (RegionId::Pspr0, PSPR_LOCAL_BASE),
            (MasterId::Cpu(1), 0xC) => (RegionId::Pspr1, PSPR_LOCAL_BASE),
            (MasterId::Cpu(2), 0xC) => (RegionId::Pspr2, PSPR_LOCAL_BASE),
            _ => {
                return Err(RangeResolveError::InvalidLocalView {
                    master_id,
                    addr,
                    len,
                });
            }
        };
        return check_window(addr, end, len, region, local_base);
    }

    // Exact global and cached/uncached alias windows (never mask whole 0xA/0xB segments).
    const STATIC_WINDOWS: &[(u32, RegionId)] = &[
        (PFLASH_CACHED_BASE, RegionId::PFlash),
        (PFLASH_UNCACHED_BASE, RegionId::PFlash),
        (UCB_BASE, RegionId::Ucb),
        (DSPR0_GLOBAL_BASE, RegionId::Dspr0),
        (DSPR1_GLOBAL_BASE, RegionId::Dspr1),
        (DSPR2_GLOBAL_BASE, RegionId::Dspr2),
        (PSPR0_GLOBAL_BASE, RegionId::Pspr0),
        (PSPR1_GLOBAL_BASE, RegionId::Pspr1),
        (PSPR2_GLOBAL_BASE, RegionId::Pspr2),
        (DLMU0_CACHED_BASE, RegionId::Dlmu0),
        (DLMU1_CACHED_BASE, RegionId::Dlmu1),
        (DLMU2_CACHED_BASE, RegionId::Dlmu2),
        (DLMU0_UNCACHED_BASE, RegionId::Dlmu0),
        (DLMU1_UNCACHED_BASE, RegionId::Dlmu1),
        (DLMU2_UNCACHED_BASE, RegionId::Dlmu2),
    ];

    for &(base, region) in STATIC_WINDOWS {
        let win_start = u64::from(base);
        let win_end = win_start + region.size() as u64;
        if start >= win_start && start < win_end {
            return check_window(addr, end, len, region, base);
        }
    }

    Err(RangeResolveError::Unmapped { addr, len })
}

fn check_window(
    addr: u32,
    end: u64,
    len: u64,
    region: RegionId,
    window_base: u32,
) -> Result<ResolvedRange, RangeResolveError> {
    let win_start = u64::from(window_base);
    let win_size = region.size();
    let win_end = win_start + win_size as u64;
    let start = u64::from(addr);

    if start < win_start || start >= win_end {
        return Err(RangeResolveError::Unmapped { addr, len });
    }
    if end > win_end {
        return Err(RangeResolveError::OutOfBounds {
            addr,
            len,
            region,
            window_base,
            window_size: win_size,
        });
    }

    let offset = (start - win_start) as usize;
    let normalized_addr = region.global_base() + (offset as u32);
    Ok(ResolvedRange {
        region,
        offset,
        len: len as usize,
        normalized_addr,
    })
}

/// TC375 Stage 0 static backing memory and bus implementation.
#[derive(Debug, Clone)]
pub struct Tc375Memory {
    pflash: Vec<u8>,
    ucb: Vec<u8>,
    dspr0: Vec<u8>,
    dspr1: Vec<u8>,
    dspr2: Vec<u8>,
    pspr0: Vec<u8>,
    pspr1: Vec<u8>,
    pspr2: Vec<u8>,
    dlmu0: Vec<u8>,
    dlmu1: Vec<u8>,
    dlmu2: Vec<u8>,
}

impl Default for Tc375Memory {
    fn default() -> Self {
        Self::new()
    }
}

impl Tc375Memory {
    #[must_use]
    pub fn new() -> Self {
        Self {
            pflash: vec![0; PFLASH_SIZE],
            ucb: vec![0; UCB_SIZE],
            dspr0: vec![0; DSPR0_SIZE],
            dspr1: vec![0; DSPR1_SIZE],
            dspr2: vec![0; DSPR2_SIZE],
            pspr0: vec![0; PSPR_SIZE],
            pspr1: vec![0; PSPR_SIZE],
            pspr2: vec![0; PSPR_SIZE],
            dlmu0: vec![0; DLMU_SIZE],
            dlmu1: vec![0; DLMU_SIZE],
            dlmu2: vec![0; DLMU_SIZE],
        }
    }

    /// Fills all RAM regions (DSPR0..2, PSPR0..2, DLMU0..2) with a sentinel byte.
    /// Useful in tests to prove host ELF loading never clears `.bss` or copies `.data`.
    pub fn fill_ram_with_sentinel(&mut self, byte: u8) {
        self.dspr0.fill(byte);
        self.dspr1.fill(byte);
        self.dspr2.fill(byte);
        self.pspr0.fill(byte);
        self.pspr1.fill(byte);
        self.pspr2.fill(byte);
        self.dlmu0.fill(byte);
        self.dlmu1.fill(byte);
        self.dlmu2.fill(byte);
    }

    /// Read-only view of a backing region for host diagnostics and verification.
    #[must_use]
    pub fn region_bytes(&self, region: RegionId) -> &[u8] {
        match region {
            RegionId::PFlash => &self.pflash,
            RegionId::Ucb => &self.ucb,
            RegionId::Dspr0 => &self.dspr0,
            RegionId::Dspr1 => &self.dspr1,
            RegionId::Dspr2 => &self.dspr2,
            RegionId::Pspr0 => &self.pspr0,
            RegionId::Pspr1 => &self.pspr1,
            RegionId::Pspr2 => &self.pspr2,
            RegionId::Dlmu0 => &self.dlmu0,
            RegionId::Dlmu1 => &self.dlmu1,
            RegionId::Dlmu2 => &self.dlmu2,
        }
    }

    pub(crate) fn region_bytes_mut(&mut self, region: RegionId) -> &mut [u8] {
        match region {
            RegionId::PFlash => &mut self.pflash,
            RegionId::Ucb => &mut self.ucb,
            RegionId::Dspr0 => &mut self.dspr0,
            RegionId::Dspr1 => &mut self.dspr1,
            RegionId::Dspr2 => &mut self.dspr2,
            RegionId::Pspr0 => &mut self.pspr0,
            RegionId::Pspr1 => &mut self.pspr1,
            RegionId::Pspr2 => &mut self.pspr2,
            RegionId::Dlmu0 => &mut self.dlmu0,
            RegionId::Dlmu1 => &mut self.dlmu1,
            RegionId::Dlmu2 => &mut self.dlmu2,
        }
    }

    /// Host-only write path used exclusively by validated load plans (may initialize ROM).
    pub(crate) fn host_write_region(&mut self, region: RegionId, offset: usize, bytes: &[u8]) {
        let dest = self.region_bytes_mut(region);
        dest[offset..offset + bytes.len()].copy_from_slice(bytes);
    }

    fn resolve_guest(
        &self,
        ctx: &AccessCtx,
        addr: u32,
        width: AccessWidth,
    ) -> Result<ResolvedRange, BusError> {
        let len = u64::from(width.bytes());
        let resolved = resolve_range(ctx.master_id, addr, len).map_err(|err| match err {
            RangeResolveError::AddressOverflow { .. } => BusError::new(
                BusErrorKind::AddressOverflow,
                ctx,
                addr,
                None,
                width,
                None,
                "access range overflows 32-bit address space",
            ),
            RangeResolveError::InvalidLocalView { .. } => BusError::new(
                BusErrorKind::InvalidLocalView,
                ctx,
                addr,
                None,
                width,
                None,
                format!(
                    "master {} has no local scratchpad view at 0x{addr:08X}",
                    ctx.master_id
                ),
            ),
            RangeResolveError::Unmapped { .. } => BusError::new(
                BusErrorKind::Unmapped,
                ctx,
                addr,
                None,
                width,
                None,
                "address is not mapped in TC375 Stage 0 memory map",
            ),
            RangeResolveError::OutOfBounds {
                region,
                window_base,
                window_size,
                ..
            } => BusError::new(
                BusErrorKind::OutOfBounds,
                ctx,
                addr,
                Some(region.global_base() + (addr - window_base)),
                width,
                Some(region.name()),
                format!(
                    "access crosses end of {} window [0x{window_base:08X}, 0x{:08X})",
                    region.name(),
                    u64::from(window_base) + window_size as u64
                ),
            ),
        })?;

        if ctx.kind == AccessKind::Fetch && !resolved.region.guest_executable() {
            return Err(BusError::new(
                BusErrorKind::ExecuteDenied,
                ctx,
                addr,
                Some(resolved.normalized_addr),
                width,
                Some(resolved.region.name()),
                format!(
                    "Stage 0 restricts guest instruction fetch to PFlash (denied in {})",
                    resolved.region.name()
                ),
            ));
        }

        Ok(resolved)
    }
}

impl Bus for Tc375Memory {
    fn read(&mut self, ctx: &AccessCtx, addr: u32, width: AccessWidth) -> Result<u64, BusError> {
        let resolved = self.resolve_guest(ctx, addr, width)?;
        let slice =
            &self.region_bytes(resolved.region)[resolved.offset..resolved.offset + resolved.len];
        let mut buf = [0u8; 8];
        buf[..resolved.len].copy_from_slice(slice);
        Ok(u64::from_le_bytes(buf))
    }

    fn write(
        &mut self,
        ctx: &AccessCtx,
        addr: u32,
        width: AccessWidth,
        value: u64,
    ) -> Result<(), BusError> {
        let resolved = self.resolve_guest(ctx, addr, width)?;
        if !resolved.region.guest_writable() {
            return Err(BusError::new(
                BusErrorKind::ReadOnly,
                ctx,
                addr,
                Some(resolved.normalized_addr),
                width,
                Some(resolved.region.name()),
                format!(
                    "guest write rejected on read-only region {}",
                    resolved.region.name()
                ),
            ));
        }
        let bytes = value.to_le_bytes();
        let slice = &mut self.region_bytes_mut(resolved.region)
            [resolved.offset..resolved.offset + resolved.len];
        slice.copy_from_slice(&bytes[..resolved.len]);
        Ok(())
    }

    fn atomic_ldmst(
        &mut self,
        ctx: &AccessCtx,
        addr: u32,
        value: u32,
        mask: u32,
    ) -> Result<(), BusError> {
        let resolved = self.resolve_guest(ctx, addr, AccessWidth::U32)?;
        if !resolved.region.guest_writable() {
            return Err(BusError::new(
                BusErrorKind::ReadOnly,
                ctx,
                addr,
                Some(resolved.normalized_addr),
                AccessWidth::U32,
                Some(resolved.region.name()),
                format!(
                    "atomic LDMST rejected on read-only region {}",
                    resolved.region.name()
                ),
            ));
        }
        let slice = &mut self.region_bytes_mut(resolved.region)
            [resolved.offset..resolved.offset + resolved.len];
        let mut buf = [0u8; 4];
        buf.copy_from_slice(slice);
        let old = u32::from_le_bytes(buf);
        let new_val = (old & !mask) | (value & mask);
        slice.copy_from_slice(&new_val.to_le_bytes());
        Ok(())
    }
}

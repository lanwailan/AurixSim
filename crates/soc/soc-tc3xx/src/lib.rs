pub mod loader;
pub mod machine;
pub mod memory;
pub mod periph;

pub use loader::{
    EntrySource, LoadPlan, PlannedSegment, PlannedSegmentAction, PrepareError, PrepareErrorKind,
    PreparedCheckpoint, prepare_tc375,
};
pub use machine::{RunReport, StopReason, TC375_CPU_FREQ_HZ, Tc375Machine};
pub use memory::{
    DLMU_SIZE, DLMU0_CACHED_BASE, DLMU0_UNCACHED_BASE, DLMU1_CACHED_BASE, DLMU1_UNCACHED_BASE,
    DLMU2_CACHED_BASE, DLMU2_UNCACHED_BASE, DSPR_LOCAL_BASE, DSPR0_GLOBAL_BASE, DSPR0_SIZE,
    DSPR1_GLOBAL_BASE, DSPR1_SIZE, DSPR2_GLOBAL_BASE, DSPR2_SIZE, PFLASH_CACHED_BASE, PFLASH_SIZE,
    PFLASH_UNCACHED_BASE, PSPR_LOCAL_BASE, PSPR_SIZE, PSPR0_GLOBAL_BASE, PSPR1_GLOBAL_BASE,
    PSPR2_GLOBAL_BASE, RangeResolveError, RegionId, ResolvedRange, Tc375Memory, UCB_BASE, UCB_SIZE,
    pflash_offset, resolve_range,
};
pub use periph::{Tc375BusView, Tc375Peripherals};

#[cfg(test)]
mod tests {
    use object::elf::{PF_R, PF_W, PF_X, PT_LOAD};
    use sim_core::{AccessCtx, AccessKind, AccessWidth, Bus, BusErrorKind, MasterId};
    use sim_loader::ElfImage;
    use sim_loader::synthetic::{SyntheticElfBuilder, SyntheticSegment, SyntheticSymbol};

    use super::*;

    #[test]
    fn acceptance_b_per_master_aliases_permissions_and_bounds() {
        let mut mem = Tc375Memory::new();
        let cpu0 = AccessCtx::new(MasterId::Cpu(0), AccessKind::Data, 0);
        let cpu1 = AccessCtx::new(MasterId::Cpu(1), AccessKind::Data, 0);
        let cpu2 = AccessCtx::new(MasterId::Cpu(2), AccessKind::Data, 0);
        let dma0 = AccessCtx::new(MasterId::Dma(0), AccessKind::Data, 0);

        // Core 0 local DSPR/PSPR match their respective global windows.
        mem.write_u32(&cpu0, DSPR_LOCAL_BASE + 0x10, 0x1122_3344)
            .unwrap();
        assert_eq!(
            mem.read_u32(&cpu0, DSPR0_GLOBAL_BASE + 0x10).unwrap(),
            0x1122_3344
        );

        mem.write_u32(&cpu0, PSPR_LOCAL_BASE + 0x20, 0xAABB_CCDD)
            .unwrap();
        assert_eq!(
            mem.read_u32(&cpu0, PSPR0_GLOBAL_BASE + 0x20).unwrap(),
            0xAABB_CCDD
        );

        // Same local address maps to distinct backing RAM for Cpu(0) vs Cpu(1) vs Cpu(2).
        mem.write_u32(&cpu1, DSPR_LOCAL_BASE + 0x10, 0x5566_7788)
            .unwrap();
        mem.write_u32(&cpu2, DSPR_LOCAL_BASE + 0x10, 0x99AA_BBCC)
            .unwrap();
        assert_eq!(
            mem.read_u32(&cpu0, DSPR_LOCAL_BASE + 0x10).unwrap(),
            0x1122_3344
        );
        assert_eq!(
            mem.read_u32(&cpu1, DSPR_LOCAL_BASE + 0x10).unwrap(),
            0x5566_7788
        );
        assert_eq!(
            mem.read_u32(&cpu2, DSPR_LOCAL_BASE + 0x10).unwrap(),
            0x99AA_BBCC
        );
        assert_eq!(
            mem.read_u32(&dma0, DSPR1_GLOBAL_BASE + 0x10).unwrap(),
            0x5566_7788
        );

        // DMA and invalid CPU local views fail explicitly.
        assert_eq!(
            mem.read_u32(&dma0, DSPR_LOCAL_BASE).unwrap_err().kind,
            BusErrorKind::InvalidLocalView
        );
        assert_eq!(
            mem.read_u32(&dma0, PSPR_LOCAL_BASE).unwrap_err().kind,
            BusErrorKind::InvalidLocalView
        );
        let cpu3 = AccessCtx::new(MasterId::Cpu(3), AccessKind::Data, 0);
        assert_eq!(
            mem.read_u32(&cpu3, DSPR_LOCAL_BASE).unwrap_err().kind,
            BusErrorKind::InvalidLocalView
        );

        // DLMU cached/uncached aliases share backing storage, and crossing DLMU0 -> DLMU1 fails.
        mem.write_u64(&cpu0, DLMU0_CACHED_BASE + 0x40, 0x0102_0304_0506_0708)
            .unwrap();
        assert_eq!(
            mem.read_u64(&cpu0, DLMU0_UNCACHED_BASE + 0x40).unwrap(),
            0x0102_0304_0506_0708
        );
        assert_eq!(
            mem.write_u32(&cpu0, DLMU0_CACHED_BASE + DLMU_SIZE as u32 - 2, 0xDEAD_BEEF)
                .unwrap_err()
                .kind,
            BusErrorKind::OutOfBounds
        );
        // Failed cross-window write must not mutate the trailing bytes of DLMU0.
        assert_eq!(
            mem.read_u16(&cpu0, DLMU0_CACHED_BASE + DLMU_SIZE as u32 - 2)
                .unwrap(),
            0
        );

        // PFlash aliases share backing storage; UCB is independent; guest writes to ROM fail.
        mem.host_write_region(RegionId::PFlash, 0, &[0x34, 0x12, 0x78, 0x56]);
        mem.host_write_region(RegionId::Ucb, 0, &[0xEF, 0xBE, 0xAD, 0xDE]);
        assert_eq!(
            mem.read_u32(&cpu0, PFLASH_CACHED_BASE).unwrap(),
            0x5678_1234
        );
        assert_eq!(
            mem.read_u32(&cpu0, PFLASH_UNCACHED_BASE).unwrap(),
            0x5678_1234
        );
        assert_eq!(mem.read_u32(&cpu0, UCB_BASE).unwrap(), 0xDEAD_BEEF);
        assert_eq!(
            mem.write_u32(&cpu0, PFLASH_CACHED_BASE, 0)
                .unwrap_err()
                .kind,
            BusErrorKind::ReadOnly
        );
        assert_eq!(
            mem.write_u32(&cpu0, UCB_BASE, 0).unwrap_err().kind,
            BusErrorKind::ReadOnly
        );

        // Unmapped addresses (including SFR and DFlash0 by default) fail rather than returning 0.
        assert_eq!(
            mem.read_u32(&cpu0, 0xF003_6000).unwrap_err().kind,
            BusErrorKind::Unmapped
        );
        assert_eq!(
            mem.read_u32(&cpu0, 0xAF00_0000).unwrap_err().kind,
            BusErrorKind::Unmapped
        );

        // Fetch is restricted to PFlash in Stage 0.
        let fetch0 = AccessCtx::new(MasterId::Cpu(0), AccessKind::Fetch, 0);
        assert_eq!(mem.read_u16(&fetch0, PFLASH_UNCACHED_BASE).unwrap(), 0x1234);
        assert_eq!(
            mem.read_u16(&fetch0, PSPR_LOCAL_BASE).unwrap_err().kind,
            BusErrorKind::ExecuteDenied
        );
        assert_eq!(
            mem.read_u16(&fetch0, UCB_BASE).unwrap_err().kind,
            BusErrorKind::ExecuteDenied
        );

        // 32-bit overflow fails cleanly.
        assert_eq!(
            mem.read(&cpu0, 0xFFFF_FFFE, AccessWidth::U32)
                .unwrap_err()
                .kind,
            BusErrorKind::AddressOverflow
        );
    }

    #[test]
    fn acceptance_c_load_safety_lma_vs_vma_bss_sentinel_and_atomicity() {
        let mut mem = Tc375Memory::new();
        mem.fill_ram_with_sentinel(0xA5);

        // Segment 0: executable PFlash at 0x8000_0000
        // Segment 1: .data with LMA in PFlash (0x8000_0100) != VMA in DSPR0 (0x7000_0000), p_memsz > p_filesz
        // Segment 2: .bss with p_filesz == 0, VMA in DSPR0 (0x7000_0200), unmapped LMA
        // Segment 3: identical alias overlap in PFlash uncached (0xA000_0000) -> allowed
        let bytes = SyntheticElfBuilder::new(0xA000_0000)
            .add_segment(SyntheticSegment {
                p_type: PT_LOAD.0,
                p_paddr: 0x8000_0000,
                p_vaddr: 0xA000_0000,
                p_memsz: 4,
                p_flags: PF_R.0 | PF_X.0,
                data: vec![0x00, 0x90, 0x00, 0x00],
            })
            .add_segment(SyntheticSegment {
                p_type: PT_LOAD.0,
                p_paddr: 0x8000_0100,
                p_vaddr: 0x7000_0000,
                p_memsz: 16,
                p_flags: PF_R.0 | PF_W.0,
                data: vec![0x11, 0x22, 0x33, 0x44],
            })
            .add_segment(SyntheticSegment {
                p_type: PT_LOAD.0,
                p_paddr: 0xF000_0000, // unmapped, but p_filesz == 0 so layout-only!
                p_vaddr: 0x7000_0200,
                p_memsz: 64,
                p_flags: PF_R.0 | PF_W.0,
                data: vec![],
            })
            .add_segment(SyntheticSegment {
                p_type: PT_LOAD.0,
                p_paddr: 0xA000_0000,
                p_vaddr: 0xA000_0000,
                p_memsz: 2,
                p_flags: PF_R.0 | PF_X.0,
                data: vec![0x00, 0x90],
            })
            .add_symbol(SyntheticSymbol::defined("_START", 0x8000_0000))
            .build();

        let elf = ElfImage::parse(&bytes).unwrap();
        let ckpt = prepare_tc375(&mut mem, &elf, None).unwrap();
        assert_eq!(ckpt.status, "READY_AT_START");
        assert_eq!(ckpt.entry_halfword, 0x9000);

        // .data bytes written to LMA (PFlash), NOT to VMA (DSPR0).
        let cpu0 = AccessCtx::new(MasterId::Cpu(0), AccessKind::Data, 0);
        assert_eq!(mem.read_u32(&cpu0, 0x8000_0100).unwrap(), 0x4433_2211);
        // DSPR0 sentinel must remain completely untouched (neither .data copied nor .bss cleared).
        assert_eq!(mem.read_u32(&cpu0, 0x7000_0000).unwrap(), 0xA5A5_A5A5);
        assert_eq!(mem.read_u32(&cpu0, 0x7000_0200).unwrap(), 0xA5A5_A5A5);

        // Conflicting alias overlap must fail without partially modifying target memory.
        let mut fresh = Tc375Memory::new();
        let conflict_bytes = SyntheticElfBuilder::new(0x8000_0000)
            .add_segment(SyntheticSegment {
                p_type: PT_LOAD.0,
                p_paddr: 0x8000_0000,
                p_vaddr: 0x8000_0000,
                p_memsz: 4,
                p_flags: PF_R.0 | PF_X.0,
                data: vec![0x01, 0x02, 0x03, 0x04],
            })
            .add_segment(SyntheticSegment {
                p_type: PT_LOAD.0,
                p_paddr: 0xA000_0002,
                p_vaddr: 0xA000_0002,
                p_memsz: 2,
                p_flags: PF_R.0 | PF_X.0,
                data: vec![0xFF, 0x04],
            })
            .add_symbol(SyntheticSymbol::defined("_START", 0x8000_0000))
            .build();
        let conflict_elf = ElfImage::parse(&conflict_bytes).unwrap();
        let err = prepare_tc375(&mut fresh, &conflict_elf, None).unwrap_err();
        assert_eq!(err.kind, PrepareErrorKind::SegmentOverlapConflict);
        assert_eq!(fresh.read_u32(&cpu0, 0x8000_0000).unwrap(), 0);

        // Later segment out-of-bounds LMA must fail without leaving earlier segment written.
        let oob_bytes = SyntheticElfBuilder::new(0x8000_0000)
            .add_segment(SyntheticSegment {
                p_type: PT_LOAD.0,
                p_paddr: 0x8000_0000,
                p_vaddr: 0x8000_0000,
                p_memsz: 4,
                p_flags: PF_R.0 | PF_X.0,
                data: vec![0x11, 0x22, 0x33, 0x44],
            })
            .add_segment(SyntheticSegment {
                p_type: PT_LOAD.0,
                p_paddr: 0xF000_0000, // unmapped SFR
                p_vaddr: 0x7000_0000, // valid VMA -> must NOT fall back to VMA!
                p_memsz: 4,
                p_flags: PF_R.0 | PF_W.0,
                data: vec![1, 2, 3, 4],
            })
            .add_symbol(SyntheticSymbol::defined("_START", 0x8000_0000))
            .build();
        let oob_elf = ElfImage::parse(&oob_bytes).unwrap();
        let err = prepare_tc375(&mut fresh, &oob_elf, None).unwrap_err();
        assert_eq!(err.kind, PrepareErrorKind::UnmappedLma);
        assert_eq!(fresh.read_u32(&cpu0, 0x8000_0000).unwrap(), 0);
    }

    #[test]
    fn acceptance_d_entry_validation_positive_and_negative_cases() {
        // Positive: cached e_entry with uncached _START (alias equivalent).
        let bytes = SyntheticElfBuilder::new(0x8000_0020)
            .add_segment(SyntheticSegment {
                p_type: PT_LOAD.0,
                p_paddr: 0xA000_0000,
                p_vaddr: 0xA000_0000,
                p_memsz: 0x40,
                p_flags: PF_R.0 | PF_X.0,
                data: {
                    let mut d = vec![0u8; 0x30];
                    d[0x20] = 0x34;
                    d[0x21] = 0x12;
                    d
                },
            })
            .add_symbol(SyntheticSymbol::defined("_START", 0xA000_0020))
            .build();
        let elf = ElfImage::parse(&bytes).unwrap();
        let mut mem = Tc375Memory::new();
        let ckpt = prepare_tc375(&mut mem, &elf, None).unwrap();
        assert_eq!(ckpt.pc, 0x8000_0020);
        assert_eq!(ckpt.entry_halfword, 0x1234);
        assert_eq!(ckpt.now_ns, 0);
        assert_eq!(ckpt.executed_instructions, 0);

        // Positive: explicit --entry override using uncached alias passes same checks.
        let mut mem2 = Tc375Memory::new();
        let ckpt2 = prepare_tc375(&mut mem2, &elf, Some(0xA000_0020)).unwrap();
        assert_eq!(ckpt2.entry_source, EntrySource::CliOverride);
        assert_eq!(ckpt2.pc, 0xA000_0020);
        assert_eq!(ckpt2.entry_halfword, 0x1234);

        // Negative: odd entry address fails.
        let odd_bytes = SyntheticElfBuilder::new(0x8000_0001)
            .add_segment(SyntheticSegment {
                p_type: PT_LOAD.0,
                p_paddr: 0x8000_0000,
                p_vaddr: 0x8000_0000,
                p_memsz: 8,
                p_flags: PF_R.0 | PF_X.0,
                data: vec![0xAA; 8],
            })
            .add_symbol(SyntheticSymbol::defined("_START", 0x8000_0001))
            .build();
        let odd_elf = ElfImage::parse(&odd_bytes).unwrap();
        assert_eq!(
            prepare_tc375(&mut Tc375Memory::new(), &odd_elf, None)
                .unwrap_err()
                .kind,
            PrepareErrorKind::MisalignedEntry
        );

        // Negative: e_entry / _START mismatch fails (and bad --entry override also fails).
        let mismatch_bytes = SyntheticElfBuilder::new(0x8000_0000)
            .add_segment(SyntheticSegment {
                p_type: PT_LOAD.0,
                p_paddr: 0x8000_0000,
                p_vaddr: 0x8000_0000,
                p_memsz: 0x20,
                p_flags: PF_R.0 | PF_X.0,
                data: vec![0x11; 0x20],
            })
            .add_symbol(SyntheticSymbol::defined("_START", 0x8000_0010))
            .build();
        let mismatch_elf = ElfImage::parse(&mismatch_bytes).unwrap();
        assert_eq!(
            prepare_tc375(&mut Tc375Memory::new(), &mismatch_elf, None)
                .unwrap_err()
                .kind,
            PrepareErrorKind::EntryStartMismatch
        );
        assert_eq!(
            prepare_tc375(&mut Tc375Memory::new(), &mismatch_elf, Some(0x8000_0004))
                .unwrap_err()
                .kind,
            PrepareErrorKind::EntryStartMismatch
        );

        // Negative: entry falls in zero-fill tail (p_memsz > p_filesz).
        let tail_bytes = SyntheticElfBuilder::new(0x8000_0004)
            .add_segment(SyntheticSegment {
                p_type: PT_LOAD.0,
                p_paddr: 0x8000_0000,
                p_vaddr: 0x8000_0000,
                p_memsz: 16,
                p_flags: PF_R.0 | PF_X.0,
                data: vec![0xAA; 4],
            })
            .add_symbol(SyntheticSymbol::defined("_START", 0x8000_0004))
            .build();
        let tail_elf = ElfImage::parse(&tail_bytes).unwrap();
        assert_eq!(
            prepare_tc375(&mut Tc375Memory::new(), &tail_elf, None)
                .unwrap_err()
                .kind,
            PrepareErrorKind::EntryNotBackedByExecutableSegment
        );

        // Negative: entry halfword straddles the end of p_filesz (only 1 byte backed).
        let straddle_bytes = SyntheticElfBuilder::new(0x8000_0002)
            .add_segment(SyntheticSegment {
                p_type: PT_LOAD.0,
                p_paddr: 0x8000_0000,
                p_vaddr: 0x8000_0000,
                p_memsz: 8,
                p_flags: PF_R.0 | PF_X.0,
                data: vec![0xAA; 3],
            })
            .add_symbol(SyntheticSymbol::defined("_START", 0x8000_0002))
            .build();
        let straddle_elf = ElfImage::parse(&straddle_bytes).unwrap();
        assert_eq!(
            prepare_tc375(&mut Tc375Memory::new(), &straddle_elf, None)
                .unwrap_err()
                .kind,
            PrepareErrorKind::EntryNotBackedByExecutableSegment
        );

        // Negative: PF_X segment's VMA covers entry, but its LMA writes elsewhere while another
        // non-executable segment wrote bytes at entry -> must be rejected!
        let split_lma_bytes = SyntheticElfBuilder::new(0x8000_0000)
            .add_segment(SyntheticSegment {
                p_type: PT_LOAD.0,
                p_paddr: 0x8000_1000,
                p_vaddr: 0x8000_0000,
                p_memsz: 4,
                p_flags: PF_R.0 | PF_X.0,
                data: vec![0x34, 0x12, 0x00, 0x00],
            })
            .add_segment(SyntheticSegment {
                p_type: PT_LOAD.0,
                p_paddr: 0x8000_0000,
                p_vaddr: 0x8000_0000,
                p_memsz: 4,
                p_flags: PF_R.0,
                data: vec![0x34, 0x12, 0x00, 0x00],
            })
            .add_symbol(SyntheticSymbol::defined("_START", 0x8000_0000))
            .build();
        let split_lma_elf = ElfImage::parse(&split_lma_bytes).unwrap();
        assert_eq!(
            prepare_tc375(&mut Tc375Memory::new(), &split_lma_elf, None)
                .unwrap_err()
                .kind,
            PrepareErrorKind::EntryNotBackedByExecutableSegment
        );
    }
}

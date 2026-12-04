// Copyright 2025 Google LLC.
//
// SPDX-License-Identifier: Apache-2.0
//

//! Cloud Hypervisor implementation of QEMU's fw_cfg spec
//! https://www.qemu.org/docs/master/specs/fw_cfg.html
//! Linux kernel fw_cfg driver header
//! https://github.com/torvalds/linux/blob/master/include/uapi/linux/qemu_fw_cfg.h
//! Uploading files to the guest via fw_cfg is supported for all kernels 4.6+ w/ CONFIG_FW_CFG_SYSFS enabled
//! https://cateee.net/lkddb/web-lkddb/FW_CFG_SYSFS.html
//! No kernel requirement if above functionality is not required,
//! only firmware must implement mechanism to interact with this fw_cfg device
use std::ffi::CString;
use std::fs::File;
#[cfg(target_arch = "x86_64")]
use std::io::Error;
use std::io::{ErrorKind, Result};
use std::mem::offset_of;
use std::os::unix::fs::FileExt;
use std::sync::{Arc, Barrier};
use std::{cmp, result};

use acpi_tables::rsdp::Rsdp;
use acpi_tables::{Aml, AmlSink, aml};
#[cfg(target_arch = "x86_64")]
use arch::x86_64::generate_e820_memory_map;
use bitfield_struct::bitfield;
#[cfg(target_arch = "x86_64")]
use linux_loader::bootparam::{LOADED_HIGH, boot_params};
use log::{debug, error};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use vm_allocator::GuestMemory;
use vm_device::BusDevice;
#[cfg(target_arch = "x86_64")]
use vm_memory::ByteValued;
use vm_memory::{Bytes, GuestAddress, GuestAddressSpace, GuestMemoryAtomic};
use vm_migration::{Migratable, MigratableError, Pausable, Snapshot, Snapshottable, Transportable};
use vmm_sys_util::sock_ctrl_msg::IntoIovec;
use zerocopy::{FromBytes, FromZeros, Immutable, IntoBytes};

#[cfg(target_arch = "x86_64")]
// https://github.com/project-oak/oak/tree/main/stage0_bin#memory-layout
const STAGE0_START_ADDRESS: GuestAddress = GuestAddress(0xfffe_0000);
#[cfg(target_arch = "x86_64")]
const STAGE0_SIZE: usize = 0x2_0000;
#[cfg(target_arch = "x86_64")]
const E820_RESERVED: u32 = 2;

#[cfg(target_arch = "x86_64")]
const FW_CFG_SELECTOR_OFFSET: u64 = 0;
#[cfg(target_arch = "x86_64")]
const FW_CFG_DATA_OFFSET: u64 = 1;
#[cfg(target_arch = "x86_64")]
const FW_CFG_DMA_HI_OFFSET: u64 = 4;
#[cfg(target_arch = "x86_64")]
const FW_CFG_DMA_LO_OFFSET: u64 = 8;
#[cfg(target_arch = "x86_64")]
pub const FW_CFG_ADDRESS_BASE: u64 = 0x510;
#[cfg(target_arch = "x86_64")]
pub const FW_CFG_ADDRESS_WIDTH: u64 = 0xc;
#[cfg(target_arch = "aarch64")]
const FW_CFG_SELECTOR_OFFSET: u64 = 8;
#[cfg(target_arch = "aarch64")]
const FW_CFG_DATA_OFFSET: u64 = 0;
#[cfg(target_arch = "aarch64")]
const FW_CFG_DMA_HI_OFFSET: u64 = 0x10;
#[cfg(target_arch = "aarch64")]
const FW_CFG_DMA_LO_OFFSET: u64 = 0x14;
#[cfg(target_arch = "aarch64")]
pub const FW_CFG_ADDRESS_BASE: u64 = 0x9030000;
#[cfg(target_arch = "aarch64")]
pub const FW_CFG_ADDRESS_WIDTH: u64 = 0x18;

const FW_CFG_SIGNATURE: u16 = 0x00;
const FW_CFG_ID: u16 = 0x01;
const FW_CFG_UUID: u16 = 0x02;
const FW_CFG_RAM_SIZE: u16 = 0x03;
const FW_CFG_NOGRAPHIC: u16 = 0x04;
const FW_CFG_NB_CPUS: u16 = 0x05;
// FW_CFG_MACHINE_ID = 0x06 is intentionally left out as it's only used in QEMU for Sparc and
// PowerPC architectures, both not supported by CHV.
const FW_CFG_KERNEL_ADDR: u16 = 0x07;
const FW_CFG_KERNEL_SIZE: u16 = 0x08;
// FW_CFG_KERNEL_CMDLINE = 0x09 is intentionally left out as it's only used in QEMU for Sparc and
// PowerPC architectures, both not supported by CHV.
// FW_CFG_INITRD_ADDR = 0x0a is intentionally left out because CHV's EDK2 fw_cfg kernel loader
// ignores it and allocates the initrd at its own address.
const FW_CFG_INITRD_SIZE: u16 = 0x0b;
// FW_CFG_BOOT_DEVICE = 0x0C is intentionally left out as it's not used on CHV-supported
// architectures in QEMU.
const FW_CFG_BOOT_MENU: u16 = 0x0e;
// FW_CFG_NUMA = 0x0D is intentionally left out as it's for SeaBIOS’s built-in ACPI-generation
// fallback. SeaBIOS prioritizes fw_cfg's etc/table-loader path, which we export. CHV exports ACPI
// through etc/table-loader and does not support SeaBIOS.
#[cfg(target_arch = "x86_64")]
const FW_CFG_MAX_CPUS: u16 = 0x0f;
// FW_CFG_KERNEL_ENTRY = 0x10 is intentionally left out as CHV doesn't support loading
// ELF PVH/Multiboot images through fw_cfg.
const FW_CFG_KERNEL_DATA: u16 = 0x11;
const FW_CFG_INITRD_DATA: u16 = 0x12;
// FW_CFG_CMDLINE_ADDR = 0x13 is intentionally left out because it's ignored by CHV’s EDK2
// fw_cfg kernel-loader path and is meaningful only to QEMU’s legacy Linux option-ROM boot path.
const FW_CFG_CMDLINE_SIZE: u16 = 0x14;
const FW_CFG_CMDLINE_DATA: u16 = 0x15;
// FW_CFG_SETUP_ADDR = 0x16 is intentionally left out as it's the real-mode setup-image
// destination consumed by QEMU’s legacy Linux option ROM. We do not expose an option ROM.
#[cfg(target_arch = "x86_64")]
const FW_CFG_SETUP_SIZE: u16 = 0x17;
#[cfg(target_arch = "x86_64")]
const FW_CFG_SETUP_DATA: u16 = 0x18;
const FW_CFG_FILE_DIR: u16 = 0x19;
const FW_CFG_KNOWN_ITEMS: usize = 0x20;
/// Linux PE/COFF Magic signature (see
/// https://www.kernel.org/doc/html/latest/arch/x86/boot.html#the-real-mode-kernel-header)
const HDRS_MAGIC: u32 = 0x5372_6448;
const MIN_VERSION_WITH_BZIMAGE_SUPPORT: u16 = 0x200;

pub const FW_CFG_FILE_FIRST: u16 = 0x20;
pub const FW_CFG_DMA_SIGNATURE_CONTENT: [u8; 8] = *b"QEMU CFG";
pub const FW_CFG_SIGNATURE_CONTENT: [u8; 4] = *b"QEMU";
// https://github.com/torvalds/linux/blob/master/include/uapi/linux/qemu_fw_cfg.h
pub const FW_CFG_ACPI_ID: &str = "QEMU0002";
// Reserved (must be enabled)
const FW_CFG_F_RESERVED: u8 = 1 << 0;
const FW_CFG_F_DMA: u8 = 1 << 1;
// We disable the broken DMA interface while the rework is in progress.
// See https://github.com/cobaltcore-dev/cobaltcore/issues/647.
pub const FW_CFG_FEATURE: [u8; 4] = [FW_CFG_F_RESERVED, 0, 0, 0];

const COMMAND_ALLOCATE: u32 = 0x1;
const COMMAND_ADD_POINTER: u32 = 0x2;
const COMMAND_ADD_CHECKSUM: u32 = 0x3;

const ALLOC_ZONE_HIGH: u8 = 0x1;
const ALLOC_ZONE_FSEG: u8 = 0x2;

const FW_CFG_FILENAME_TABLE_LOADER: &str = "etc/table-loader";
const FW_CFG_FILENAME_RSDP: &str = "acpi/rsdp";
const FW_CFG_FILENAME_ACPI_TABLES: &str = "acpi/tables";

#[cfg(target_arch = "x86_64")]
/// https://www.kernel.org/doc/html/latest/arch/x86/boot.html#the-real-mode-kernel-header
const PE_COFF_SECTOR_SIZE: u32 = 512;

#[derive(Debug)]
pub enum FwCfgContent {
    Bytes(Vec<u8>),
    Slice(&'static [u8]),
    File(u64, File),
    U64(u64),
    U32(u32),
    U16(u16),
}

impl Default for FwCfgContent {
    fn default() -> Self {
        FwCfgContent::Slice(&[])
    }
}

impl FwCfgContent {
    fn size(&self) -> Result<u32> {
        let ret = match self {
            FwCfgContent::Bytes(v) => v.len(),
            FwCfgContent::File(offset, f) => {
                f.metadata()?
                    .len()
                    .checked_sub(*offset)
                    .ok_or(ErrorKind::InvalidData)? as usize
            }
            FwCfgContent::Slice(s) => s.len(),
            FwCfgContent::U64(n) => size_of_val(n),
            FwCfgContent::U32(n) => size_of_val(n),
            FwCfgContent::U16(n) => size_of_val(n),
        };
        u32::try_from(ret).map_err(|_| ErrorKind::InvalidInput.into())
    }
}

#[derive(Debug, Default)]
pub struct FwCfgItem {
    pub name: String,
    pub content: FwCfgContent,
}

pub const FW_CFG_SNAPSHOT_ID: &str = "__fw_cfg";

#[derive(Default, Serialize, Deserialize)]
pub struct FwCfgState {
    selector: u16,
    data_offset: u32,
    dma_address: u64,
}

/// Helper struct for initialization of FwCfg.
#[derive(Debug, Default)]
pub struct FwCfgInitParams {
    /// File containing the bzImage of the kernel. Used to populate FW_CFG_KERNEL_DATA,
    /// FW_CFG_KERNEL_SIZE, FW_CFG_SETUP_DATA, FW_CFG_SETUP_SIZE and FW_CFG_KERNEL_ADDR.
    pub kernel: Option<File>,
    /// File containing the init RAM disk. Used for populating FW_CFG_INITRD_DATA and
    /// FW_CFG_INITRD_SIZE.
    pub initramfs: Option<File>,
    /// Command line for the kernel. Used to populate FW_CFG_CMDLINE_SIZE and FW_CFG_CMDLINE_DATA.
    pub cmdline: Option<CString>,
    /// List of additional items used to populate the fw_cfg file directory.
    pub item_list: Option<Vec<FwCfgItem>>,
    /// UUID used for populating FW_CFG_UUID.
    pub uuid: Uuid,
    /// RAM size used to populate FW_CFG_RAM_SIZE.
    pub ram_size: u64,
    /// True if the VMM doesn't emulate a VGA interface. Used to populate FW_CFG_NOGRAPHIC.
    pub no_graphics: bool,
    /// Number of boot vCPUs. Used to populate FW_CFG_NB_CPUS.
    pub nb_cpus: u16,
    #[cfg(target_arch = "x86_64")]
    /// Used to populate the FW_CFG_MAX_CPUS selector of fw_cfg. x86 only.
    pub max_cpus: u16,
    /// True if the VMM wants to hint the firmware to show its boot menu. Used to populate the
    /// FW_CFG_BOOT_MENU selector of fw_cfg.
    pub boot_menu: bool,
}

// ARM MMIO transport needs a rework.
// Find more details here: https://github.com/cobaltcore-dev/cobaltcore/issues/650
#[cfg(all(feature = "fw_cfg", target_arch = "aarch64"))]
compile_error!(
    "fw_cfg is not supported on aarch64: the MMIO transport is incomplete and defective."
);
/// https://www.qemu.org/docs/master/specs/fw_cfg.html
#[derive(Debug)]
pub struct FwCfg {
    selector: u16,
    data_offset: u32,
    dma_address: u64,
    items: Vec<FwCfgItem>,                           // 0x20 and above
    known_items: [FwCfgContent; FW_CFG_KNOWN_ITEMS], // 0x0 to 0x19
    memory: GuestMemoryAtomic<GuestMemory>,
}

#[repr(C)]
#[derive(Debug, IntoBytes, FromBytes)]
struct FwCfgDmaAccess {
    control_be: u32,
    length_be: u32,
    address_be: u64,
}

// https://github.com/torvalds/linux/blob/master/include/uapi/linux/qemu_fw_cfg.h#L67
#[bitfield(u32)]
struct AccessControl {
    // FW_CFG_DMA_CTL_ERROR = 0x01
    error: bool,
    // FW_CFG_DMA_CTL_READ = 0x02
    read: bool,
    // FW_CFG_DMA_CTL_SKIP = 0x04
    skip: bool,
    // FW_CFG_DMA_CTL_SELECT = 0x08
    select: bool,
    // FW_CFG_DMA_CTL_WRITE = 0x10
    write: bool,
    #[bits(11)]
    _unused: u16,
    #[bits(16)]
    selector: u16,
}

#[repr(C)]
#[derive(Debug, IntoBytes, FromBytes)]
struct FwCfgFilesHeader {
    count_be: u32,
}

pub const FILE_NAME_SIZE: usize = 56;

pub fn create_file_name(name: &str) -> [u8; FILE_NAME_SIZE] {
    let mut c_name = [0u8; FILE_NAME_SIZE];
    let c_len = cmp::min(FILE_NAME_SIZE - 1, name.len());
    c_name[0..c_len].copy_from_slice(&name.as_bytes()[0..c_len]);
    c_name
}

#[cfg(target_arch = "x86_64")]
#[repr(C, packed)]
#[derive(Debug, IntoBytes, FromBytes, Clone, Copy)]
struct BootE820Entry {
    addr: u64,
    size: u64,
    type_: u32,
}

#[repr(C)]
#[derive(Debug, IntoBytes, FromBytes)]
struct FwCfgFile {
    size_be: u32,
    select_be: u16,
    _reserved: u16,
    name: [u8; FILE_NAME_SIZE],
}

#[repr(C, align(4))]
#[derive(Debug, IntoBytes, Immutable)]
struct Allocate {
    command: u32,
    file: [u8; FILE_NAME_SIZE],
    align: u32,
    zone: u8,
    _pad: [u8; 63],
}

#[repr(C, align(4))]
#[derive(Debug, IntoBytes, Immutable)]
struct AddPointer {
    command: u32,
    dst: [u8; FILE_NAME_SIZE],
    src: [u8; FILE_NAME_SIZE],
    offset: u32,
    size: u8,
    _pad: [u8; 7],
}

#[repr(C, align(4))]
#[derive(Debug, IntoBytes, Immutable)]
struct AddChecksum {
    command: u32,
    file: [u8; FILE_NAME_SIZE],
    offset: u32,
    start: u32,
    len: u32,
    _pad: [u8; 56],
}

fn create_intra_pointer(name: &str, offset: usize, size: u8) -> AddPointer {
    AddPointer {
        command: COMMAND_ADD_POINTER,
        dst: create_file_name(name),
        src: create_file_name(name),
        offset: offset as u32,
        size,
        _pad: [0; 7],
    }
}

fn create_acpi_table_checksum(offset: usize, len: usize) -> AddChecksum {
    AddChecksum {
        command: COMMAND_ADD_CHECKSUM,
        file: create_file_name(FW_CFG_FILENAME_ACPI_TABLES),
        offset: (offset + offset_of!(AcpiTableHeader, checksum)) as u32,
        start: offset as u32,
        len: len as u32,
        _pad: [0; 56],
    }
}

#[repr(C, align(4))]
#[derive(Debug, Clone, Default, FromBytes, IntoBytes)]
struct AcpiTableHeader {
    signature: [u8; 4],
    length: u32,
    revision: u8,
    checksum: u8,
    oem_id: [u8; 6],
    oem_table_id: [u8; 8],
    oem_revision: u32,
    asl_compiler_id: [u8; 4],
    asl_compiler_revision: u32,
}

struct AcpiTable {
    rsdp: Rsdp,
    tables: Vec<u8>,
    table_pointers: Vec<usize>,
    table_checksums: Vec<(usize, usize)>,
}

impl AcpiTable {
    fn pointers(&self) -> &[usize] {
        &self.table_pointers
    }

    fn checksums(&self) -> &[(usize, usize)] {
        &self.table_checksums
    }

    fn take(self) -> (Rsdp, Vec<u8>) {
        (self.rsdp, self.tables)
    }
}

// Creates fw_cfg items used by firmware to load and verify Acpi tables
// https://github.com/qemu/qemu/blob/master/hw/acpi/bios-linker-loader.c
fn create_acpi_loader(acpi_table: AcpiTable) -> [FwCfgItem; 3] {
    let mut table_loader_bytes: Vec<u8> = Vec::new();
    let allocate_rsdp = Allocate {
        command: COMMAND_ALLOCATE,
        file: create_file_name(FW_CFG_FILENAME_RSDP),
        align: 4,
        zone: ALLOC_ZONE_FSEG,
        _pad: [0; 63],
    };
    table_loader_bytes.extend(allocate_rsdp.as_bytes());

    let allocate_tables = Allocate {
        command: COMMAND_ALLOCATE,
        file: create_file_name(FW_CFG_FILENAME_ACPI_TABLES),
        align: 4,
        zone: ALLOC_ZONE_HIGH,
        _pad: [0; 63],
    };
    table_loader_bytes.extend(allocate_tables.as_bytes());

    for pointer_offset in acpi_table.pointers().iter() {
        let pointer = create_intra_pointer(FW_CFG_FILENAME_ACPI_TABLES, *pointer_offset, 8);
        table_loader_bytes.extend(pointer.as_bytes());
    }
    for (offset, len) in acpi_table.checksums().iter() {
        let checksum = create_acpi_table_checksum(*offset, *len);
        table_loader_bytes.extend(checksum.as_bytes());
    }
    let pointer_rsdp_to_xsdt = AddPointer {
        command: COMMAND_ADD_POINTER,
        dst: create_file_name(FW_CFG_FILENAME_RSDP),
        src: create_file_name(FW_CFG_FILENAME_ACPI_TABLES),
        offset: offset_of!(Rsdp, xsdt_addr) as u32,
        size: 8,
        _pad: [0; 7],
    };
    table_loader_bytes.extend(pointer_rsdp_to_xsdt.as_bytes());
    let checksum_rsdp = AddChecksum {
        command: COMMAND_ADD_CHECKSUM,
        file: create_file_name(FW_CFG_FILENAME_RSDP),
        offset: offset_of!(Rsdp, checksum) as u32,
        start: 0,
        len: offset_of!(Rsdp, length) as u32,
        _pad: [0; 56],
    };
    let checksum_rsdp_ext = AddChecksum {
        command: COMMAND_ADD_CHECKSUM,
        file: create_file_name(FW_CFG_FILENAME_RSDP),
        offset: offset_of!(Rsdp, extended_checksum) as u32,
        start: 0,
        len: size_of::<Rsdp>() as u32,
        _pad: [0; 56],
    };
    table_loader_bytes.extend(checksum_rsdp.as_bytes());
    table_loader_bytes.extend(checksum_rsdp_ext.as_bytes());

    let table_loader = FwCfgItem {
        name: FW_CFG_FILENAME_TABLE_LOADER.to_owned(),
        content: FwCfgContent::Bytes(table_loader_bytes),
    };
    let (rsdp, tables) = acpi_table.take();
    let acpi_rsdp = FwCfgItem {
        name: FW_CFG_FILENAME_RSDP.to_owned(),
        content: FwCfgContent::Bytes(rsdp.as_bytes().to_owned()),
    };
    let apci_tables = FwCfgItem {
        name: FW_CFG_FILENAME_ACPI_TABLES.to_owned(),
        content: FwCfgContent::Bytes(tables),
    };
    [table_loader, acpi_rsdp, apci_tables]
}

impl FwCfg {
    pub fn new(memory: GuestMemoryAtomic<GuestMemory>, state: Option<FwCfgState>) -> FwCfg {
        let state = state.unwrap_or_default();
        const DEFAULT_ITEM: FwCfgContent = FwCfgContent::Slice(&[]);
        let mut known_items = [DEFAULT_ITEM; FW_CFG_KNOWN_ITEMS];
        known_items[FW_CFG_SIGNATURE as usize] = FwCfgContent::Slice(&FW_CFG_SIGNATURE_CONTENT);
        known_items[FW_CFG_ID as usize] = FwCfgContent::Slice(&FW_CFG_FEATURE);
        let file_buf = Vec::from(FwCfgFilesHeader { count_be: 0 }.as_mut_bytes());
        known_items[FW_CFG_FILE_DIR as usize] = FwCfgContent::Bytes(file_buf);

        FwCfg {
            selector: state.selector,
            data_offset: state.data_offset,
            dma_address: state.dma_address,
            items: vec![],
            known_items,
            memory,
        }
    }

    pub fn populate_fw_cfg(
        &mut self,
        fw_cfg_init: FwCfgInitParams,
        #[cfg(target_arch = "x86_64")] kvm_sev_snp_enabled: bool,
    ) -> Result<()> {
        if let Some(kernel) = &fw_cfg_init.kernel {
            self.add_kernel_data(
                kernel,
                #[cfg(target_arch = "x86_64")]
                kvm_sev_snp_enabled,
            )?;
        }
        if let Some(cmdline) = fw_cfg_init.cmdline {
            self.add_kernel_cmdline(cmdline);
        }
        if let Some(initramfs) = &fw_cfg_init.initramfs {
            self.add_initramfs_data(initramfs)?;
        }
        if let Some(fw_cfg_item_list) = fw_cfg_init.item_list {
            for item in fw_cfg_item_list {
                self.add_item(item)?;
            }
        }

        self.known_items[FW_CFG_UUID as usize] =
            FwCfgContent::Bytes(Vec::from(fw_cfg_init.uuid.as_bytes()));
        self.known_items[FW_CFG_RAM_SIZE as usize] = FwCfgContent::U64(fw_cfg_init.ram_size);
        self.known_items[FW_CFG_NOGRAPHIC as usize] =
            FwCfgContent::U16(u16::from(fw_cfg_init.no_graphics));
        self.known_items[FW_CFG_NB_CPUS as usize] = FwCfgContent::U16(fw_cfg_init.nb_cpus);
        #[cfg(target_arch = "x86_64")]
        {
            self.known_items[FW_CFG_MAX_CPUS as usize] = FwCfgContent::U16(fw_cfg_init.max_cpus);
        }
        self.known_items[FW_CFG_BOOT_MENU as usize] =
            FwCfgContent::U16(u16::from(fw_cfg_init.boot_menu));

        Ok(())
    }

    #[cfg(target_arch = "x86_64")]
    pub fn add_e820(&mut self, boot_memory: &GuestMemory, kvm_sev_snp_enabled: bool) -> Result<()> {
        let mut entries = generate_e820_memory_map(boot_memory).map_err(Error::other)?;
        if kvm_sev_snp_enabled {
            entries.push((STAGE0_START_ADDRESS.0, STAGE0_SIZE as u64, E820_RESERVED));
            entries.sort_unstable_by_key(|entry| entry.0);
        }
        let mut bytes = vec![];
        for (addr, size, type_) in entries {
            let mut entry = BootE820Entry { addr, size, type_ };
            bytes.extend_from_slice(entry.as_mut_bytes());
        }
        let item = FwCfgItem {
            name: "etc/e820".to_owned(),
            content: FwCfgContent::Bytes(bytes),
        };
        self.add_item(item)
    }

    fn file_dir_mut(&mut self) -> &mut Vec<u8> {
        let FwCfgContent::Bytes(file_buf) = &mut self.known_items[FW_CFG_FILE_DIR as usize] else {
            unreachable!("fw_cfg: selector {FW_CFG_FILE_DIR:#x} should be FwCfgContent::Byte!")
        };
        file_buf
    }

    fn update_count(&mut self) {
        let mut header = FwCfgFilesHeader {
            count_be: (self.items.len() as u32).to_be(),
        };
        self.file_dir_mut()[0..4].copy_from_slice(header.as_mut_bytes());
    }

    pub fn add_item(&mut self, item: FwCfgItem) -> Result<()> {
        let index = self.items.len();
        let c_name = create_file_name(&item.name);
        let size = item.content.size()?;
        let mut cfg_file = FwCfgFile {
            size_be: size.to_be(),
            select_be: (FW_CFG_FILE_FIRST + index as u16).to_be(),
            _reserved: 0,
            name: c_name,
        };
        self.file_dir_mut()
            .extend_from_slice(cfg_file.as_mut_bytes());
        self.items.push(item);
        self.update_count();
        Ok(())
    }

    fn dma_read_content(&self, content: &FwCfgContent, len: u32, address: u64) -> Result<u32> {
        let content_size = content.size()?.saturating_sub(self.data_offset);
        let op_size = cmp::min(content_size, len);
        let mut buf = vec![0u8; op_size as usize];
        Self::read_content(content, self.data_offset, buf.as_mut_bytes())?;
        let r = self
            .memory
            .memory()
            .write(buf.as_bytes(), GuestAddress(address));
        match r {
            Err(e) => {
                error!("fw_cfg: dma read error: {e:x?}");
                Err(ErrorKind::InvalidInput.into())
            }
            Ok(size) => Ok(size as u32),
        }
    }

    fn item_size(&self, selector: u16) -> Option<u32> {
        let content = if let Some(content) = self.known_items.get(selector as usize) {
            content
        } else {
            &self
                .items
                .get((selector - FW_CFG_FILE_FIRST) as usize)?
                .content
        };
        content.size().ok()
    }

    /// Retrieves the [`FwCfgContent`] corresponding to the selector currently set in the internal
    /// selector buffer.
    fn get_selected_content(&self) -> Result<&FwCfgContent> {
        if let Some(known_item) = self.known_items.get(usize::from(self.selector)) {
            Ok(known_item)
        } else if let Some(item) = self
            .items
            .get(usize::from(self.selector - FW_CFG_FILE_FIRST))
        {
            Ok(&item.content)
        } else {
            error!("fw_cfg: selector {:#x} does not exist.", self.selector);
            Err(ErrorKind::NotFound.into())
        }
    }

    fn dma_read(&mut self, len: u32, address: u64) -> Result<()> {
        let content = self.get_selected_content()?;
        let op_size = self.dma_read_content(content, len, address)?;
        self.data_offset += op_size;
        Ok(())
    }

    fn do_dma(&mut self) {
        // If the DMA bit is not set, then DMA is a no-op like Write from the traditional interface.
        if (FW_CFG_FEATURE[0] & FW_CFG_F_DMA) == 0 {
            return;
        }

        let dma_address = self.dma_address;
        let mut access = FwCfgDmaAccess::new_zeroed();
        // TODO although the name indicates, there is no retry internally: https://github.com/rust-vmm/rust-vmm/issues/43
        // For now, we prefer to fail loudly at least.
        let dma_access = match self
            .memory
            .memory()
            .read_slice(access.as_mut_bytes(), GuestAddress(dma_address))
        {
            Ok(()) => access,
            Err(e) => {
                error!("fw_cfg: invalid address of dma access {dma_address:#x}: {e:?}");
                return;
            }
        };
        let control = AccessControl(u32::from_be(dma_access.control_be));
        if control.select() {
            self.selector = control.selector();
            self.data_offset = 0;
        }
        let len = u32::from_be(dma_access.length_be);
        let addr = u64::from_be(dma_access.address_be);
        let ret = if control.read() {
            self.dma_read(len, addr)
        } else if control.write() {
            Err(ErrorKind::InvalidInput.into())
        } else if control.skip() {
            let size = self.item_size(self.selector).unwrap_or(0);
            self.data_offset += len.min(size.saturating_sub(self.data_offset));
            Ok(())
        } else if control.select() {
            Ok(())
        } else {
            Err(ErrorKind::InvalidData.into())
        };
        let mut access_resp = AccessControl(0);
        if let Err(e) = ret {
            error!("fw_cfg: dma operation {dma_access:x?}: {e:x?}");
            access_resp.set_error(true);
        }
        if let Err(e) = self.memory.memory().write_slice(
            &access_resp.0.to_be_bytes(),
            GuestAddress(dma_address + core::mem::offset_of!(FwCfgDmaAccess, control_be) as u64),
        ) {
            error!("fw_cfg: finishing dma: {e:?}");
        }
    }

    #[cfg(target_arch = "x86_64")]
    pub fn add_kernel_data(&mut self, file: &File, kvm_sev_snp_enabled: bool) -> Result<()> {
        #[cfg(target_arch = "aarch64")]
        self.add_aarch_kernel_data(file)?;
        #[cfg(target_arch = "x86_64")]
        self.add_x86_kernel_data(file, kvm_sev_snp_enabled)?;
        Ok(())
    }

    #[cfg(target_arch = "aarch64")]
    fn add_aarch_kernel_data(&mut self, file: &File) -> Result<()> {
        let mut buffer = vec![0u8; size_of::<boot_params>()];
        file.read_exact_at(&mut buffer, 0)?;
        let bp = boot_params::from_mut_slice(&mut buffer).unwrap();

        let kernel_start = bp.text_offset;

        self.known_items[FW_CFG_KERNEL_SIZE as usize] =
            FwCfgContent::U32(file.metadata()?.len() as u32 - kernel_start as u32);
        self.known_items[FW_CFG_KERNEL_DATA as usize] =
            FwCfgContent::File(kernel_start as u64, file.try_clone()?);
        compile_error!(
            "`boot_params` is not implemented for AArch64, so this will never compile. This function needs an entire rewrite."
        );
        Ok(())
    }

    #[cfg(target_arch = "x86_64")]
    fn add_x86_kernel_data(&mut self, file: &File, kvm_sev_snp_enabled: bool) -> Result<()> {
        let mut buffer = vec![0u8; size_of::<boot_params>()];
        file.read_exact_at(&mut buffer, 0)?;
        let bp = boot_params::from_mut_slice(&mut buffer).unwrap();

        // We currently only support high-loaded bzImage images with Linux boot protocol version
        // 2.00 or later.
        if bp.hdr.header != HDRS_MAGIC
            || bp.hdr.version < MIN_VERSION_WITH_BZIMAGE_SUPPORT
            || bp.hdr.loadflags & LOADED_HIGH == 0
        {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "CHV's fw_cfg currently only supports high-loaded, bzImage formatted kernels",
            ));
        }
        // For SEV-SNP guests on KVM, don't modify the kernel header so the
        // bytes sent via fw_cfg match what the VMM hashes for the launch digest.
        // The guest firmware handles these fields itself.
        if !kvm_sev_snp_enabled {
            if bp.hdr.setup_sects == 0 {
                bp.hdr.setup_sects = 4;
            }
            bp.hdr.type_of_loader = 0xff;
        }
        let kernel_start = {
            let sects = if bp.hdr.setup_sects == 0 {
                4
            } else {
                bp.hdr.setup_sects
            };
            (sects as u32 + 1) * PE_COFF_SECTOR_SIZE
        };

        // The chance that the conversion to u32 fails is quite low, because this would mean that
        // the boot params header is larger than 4 GiB. Better be on the safe side.
        let buffer_len_u32 = u32::try_from(buffer.len()).map_err(|_| {
            Error::new(
                ErrorKind::FileTooLarge,
                "The Linux boot protocol header is larger than 4 GiB",
            )
        })?;
        if kernel_start <= buffer_len_u32 {
            buffer.truncate(kernel_start as usize);
        } else {
            buffer.resize(kernel_start as usize, 0);
            file.read_exact_at(
                &mut buffer[size_of::<boot_params>()..],
                size_of::<boot_params>() as u64,
            )?;
        }

        self.known_items[FW_CFG_SETUP_SIZE as usize] = FwCfgContent::U32(buffer.len() as u32);
        self.known_items[FW_CFG_SETUP_DATA as usize] = FwCfgContent::Bytes(buffer);
        // High-loaded bzImage images with Linux boot protocol version 2.00 or later use 0x10_0000
        // as kernel address. See the Linux boot protocol documentation.
        self.known_items[FW_CFG_KERNEL_ADDR as usize] = FwCfgContent::U32(0x10_0000);
        let kernel_size = u32::try_from(
            file.metadata()?
                .len()
                .checked_sub(kernel_start as u64)
                .ok_or(Error::new(
                    ErrorKind::InvalidInput,
                    "Kernel start is located beyond EOF",
                ))?,
        )
        .map_err(|_| Error::new(ErrorKind::FileTooLarge, "Kernel size exceeds 4 GiB"))?;
        self.known_items[FW_CFG_KERNEL_SIZE as usize] = FwCfgContent::U32(kernel_size);
        self.known_items[FW_CFG_KERNEL_DATA as usize] =
            FwCfgContent::File(kernel_start as u64, file.try_clone()?);
        Ok(())
    }

    #[cfg(target_arch = "aarch64")]
    pub fn add_kernel_data(&mut self, file: &File) -> Result<()> {
        let kernel_size =
            u32::try_from(file.metadata()?.len()).map_err(|_| ErrorKind::InvalidInput)?;

        // AArch64 firmware expects the complete Image in FW_CFG_KERNEL_DATA,
        // matching QEMU's firmware boot path.
        self.known_items[FW_CFG_KERNEL_SIZE as usize] = FwCfgContent::U32(kernel_size);
        self.known_items[FW_CFG_KERNEL_DATA as usize] = FwCfgContent::File(0, file.try_clone()?);
        Ok(())
    }

    pub fn add_kernel_cmdline(&mut self, s: CString) {
        let bytes = s.into_bytes_with_nul();
        self.known_items[FW_CFG_CMDLINE_SIZE as usize] = FwCfgContent::U32(bytes.len() as u32);
        self.known_items[FW_CFG_CMDLINE_DATA as usize] = FwCfgContent::Bytes(bytes);
    }

    pub fn add_acpi(
        &mut self,
        rsdp: Rsdp,
        tables: Vec<u8>,
        table_checksums: Vec<(usize, usize)>,
        table_pointers: Vec<usize>,
    ) -> Result<()> {
        let acpi_table = AcpiTable {
            rsdp,
            tables,
            table_checksums,
            table_pointers,
        };
        let [table_loader, acpi_rsdp, apci_tables] = create_acpi_loader(acpi_table);
        self.add_item(table_loader)?;
        self.add_item(acpi_rsdp)?;
        self.add_item(apci_tables)
    }

    pub fn add_initramfs_data(&mut self, file: &File) -> Result<()> {
        let initramfs_size = file.metadata()?.len();
        self.known_items[FW_CFG_INITRD_SIZE as usize] = FwCfgContent::U32(initramfs_size as _);
        self.known_items[FW_CFG_INITRD_DATA as usize] = FwCfgContent::File(0, file.try_clone()?);
        Ok(())
    }

    /// Copies the content at `offset` into `data` and fills the rest of `data` with zeros.
    ///
    /// Returns the number of content bytes copied, which is less than `data.len()` if the read
    /// crosses the end of the content.
    fn read_content(content: &FwCfgContent, offset: u32, data: &mut [u8]) -> Result<u32> {
        // A file can shrink after the last access, so the offset may be past the end.
        let len = cmp::min(content.size()?.saturating_sub(offset), data.len() as u32) as usize;
        let (data, rest) = data.split_at_mut(len);
        // Zero fill rather than the usual 0xff fill for QEMU compatibility
        rest.fill(0);
        if len == 0 {
            return Ok(0);
        }
        let start = offset as usize;
        let end = start + len;
        match content {
            FwCfgContent::Bytes(b) => data.copy_from_slice(&b[start..end]),
            FwCfgContent::Slice(s) => data.copy_from_slice(&s[start..end]),
            FwCfgContent::File(o, f) => f.read_exact_at(data, o + offset as u64)?,
            FwCfgContent::U64(n) => data.copy_from_slice(&n.to_le_bytes()[start..end]),
            FwCfgContent::U32(n) => data.copy_from_slice(&n.to_le_bytes()[start..end]),
            FwCfgContent::U16(n) => data.copy_from_slice(&n.to_le_bytes()[start..end]),
        }
        Ok(len as u32)
    }

    /// Reads the selected item at the internal cursor into `data`.
    ///
    /// Bytes past the end of the item and reads with an invalid selector yield zeros, like QEMU.
    fn read_data(&mut self, data: &mut [u8]) {
        match self
            .get_selected_content()
            .and_then(|content| Self::read_content(content, self.data_offset, data))
        {
            Ok(len) => self.data_offset += len,
            Err(_) => data.fill(0),
        }
    }
}

impl Snapshottable for FwCfg {
    fn id(&self) -> String {
        FW_CFG_SNAPSHOT_ID.to_string()
    }

    fn snapshot(&mut self) -> result::Result<Snapshot, MigratableError> {
        Snapshot::new_from_state(&FwCfgState {
            selector: self.selector,
            data_offset: self.data_offset,
            dma_address: self.dma_address,
        })
    }
}

impl Pausable for FwCfg {}
impl Transportable for FwCfg {}
impl Migratable for FwCfg {}

impl Aml for FwCfg {
    fn to_aml_bytes(&self, sink: &mut dyn AmlSink) {
        aml::Device::new(
            "_SB_.FWCF".into(),
            vec![
                &aml::Name::new("_HID".into(), &FW_CFG_ACPI_ID.to_string()),
                &aml::Name::new("_STA".into(), &0xB_usize),
                #[cfg(target_arch = "aarch64")]
                &aml::Name::new("_CCA".into(), &aml::ONE),
                &aml::Name::new(
                    "_CRS".into(),
                    &aml::ResourceTemplate::new(vec![
                        #[cfg(target_arch = "x86_64")]
                        &aml::IO::new(
                            FW_CFG_ADDRESS_BASE as u16,
                            FW_CFG_ADDRESS_BASE as u16,
                            0x01,
                            FW_CFG_ADDRESS_WIDTH as u8,
                        ),
                        #[cfg(target_arch = "aarch64")]
                        &aml::Memory32Fixed::new(
                            true,
                            FW_CFG_ADDRESS_BASE as u32,
                            FW_CFG_ADDRESS_WIDTH as u32,
                        ),
                    ]),
                ),
            ],
        )
        .to_aml_bytes(sink);
    }
}

impl BusDevice for FwCfg {
    fn read(&mut self, _base: u64, offset: u64, data: &mut [u8]) {
        let mut qemu_mapped_offsets = (FW_CFG_SELECTOR_OFFSET..FW_CFG_DATA_OFFSET + 1)
            .chain(FW_CFG_DMA_HI_OFFSET..FW_CFG_DMA_LO_OFFSET + 4);
        match (offset, data.len()) {
            (FW_CFG_SELECTOR_OFFSET, 1) => {
                // Selector register is actually defined write-only. QEMU’s combined PIO region
                // treats a 1-byte read at this offset as a data read. Bypass to mimic QEMU quirk.
                self.read_data(data);
            }
            // TODO(fw_cfg): For now we need to allow arbitrary length reads from DATA because we
            // cannot distinguish between on one multi byte long read and multiple single-byte
            // reads. There is an open issue in kvm-ioctls:
            // https://github.com/rust-vmm/kvm/issues/371 Once this is solved, we should only
            // support one-byte-length reads.
            (FW_CFG_DATA_OFFSET, _) => self.read_data(data),
            (FW_CFG_DMA_HI_OFFSET, 4) => {
                let addr = self.dma_address;
                let addr_hi = (addr >> 32) as u32;
                data.copy_from_slice(&addr_hi.to_be_bytes());
            }
            (FW_CFG_DMA_LO_OFFSET, 4) => {
                let addr = self.dma_address;
                let addr_lo = (addr & 0xffff_ffff) as u32;
                data.copy_from_slice(&addr_lo.to_be_bytes());
            }
            (offset, _) if qemu_mapped_offsets.any(|mapped_offset| mapped_offset == offset) => {
                // We read from a port that should actually be mapped to fw_cfg. Note that QEMU
                // doesn't map the entire range but leaves a hole at 0x512 and 0x513. We mimic this
                // by doing a no-op below for this range.
                debug!(
                    "fw_cfg: Unsupported {:#x}-byte read from address: base={:#x} + offset={:#x}.",
                    data.len(),
                    FW_CFG_ADDRESS_BASE,
                    offset
                );

                data.fill(0x0);
            }
            (offset, _) => {
                // We read from a port that shouldn't be mapped to fw_cfg and do nothing but warn.
                debug!(
                    "fw_cfg: read to unmapped address: base={FW_CFG_ADDRESS_BASE:#x} + offset={offset:#x}. Read length: {}. This is a wrong mapping and a bug!",
                    data.len()
                );
            }
        }
    }

    fn write(&mut self, _base: u64, offset: u64, data: &[u8]) -> Option<Arc<Barrier>> {
        let size = data.size();
        match (offset, size) {
            (FW_CFG_SELECTOR_OFFSET, 2) => {
                let mut buf = [0u8; 2];
                buf[..size].copy_from_slice(&data[..size]);
                #[cfg(target_arch = "x86_64")]
                let val = u16::from_le_bytes(buf);
                #[cfg(target_arch = "aarch64")]
                let val = u16::from_be_bytes(buf);
                self.selector = val;
                self.data_offset = 0;
            }
            (FW_CFG_DATA_OFFSET, 1) => error!("fw_cfg: data register is read-only."),
            #[cfg(target_arch = "aarch64")]
            (FW_CFG_DMA_HI_OFFSET, 8) => {
                let mut buf = [0u8; 8];
                buf.copy_from_slice(data);
                self.dma_address = u64::from_be_bytes(buf);
                self.do_dma();
            }
            (FW_CFG_DMA_HI_OFFSET, 4) => {
                let mut buf = [0u8; 4];
                buf[..size].copy_from_slice(&data[..size]);
                let val = u32::from_be_bytes(buf);
                self.dma_address &= 0xffff_ffff;
                self.dma_address |= (val as u64) << 32;
            }
            (FW_CFG_DMA_LO_OFFSET, 4) => {
                let mut buf = [0u8; 4];
                buf[..size].copy_from_slice(&data[..size]);
                let val = u32::from_be_bytes(buf);
                self.dma_address &= !0xffff_ffff;
                self.dma_address |= val as u64;
                self.do_dma();
            }
            _ => debug!("fw_cfg: write to unknown offset {offset:#x}: {size:#x} bytes."),
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::CString;
    use std::io::Write;

    use vmm_sys_util::tempfile::TempFile;

    use super::*;

    /// Selects `key` with the correct byte order
    fn select(fw_cfg: &mut FwCfg, key: u16) {
        #[cfg(target_arch = "x86_64")] // port IO -> little endian
        let key = key.to_le_bytes();
        #[cfg(target_arch = "aarch64")] // MMIO -> big endian
        let key = key.to_be_bytes();
        fw_cfg.write(0, FW_CFG_SELECTOR_OFFSET, &key);
    }

    /// Asserts that fw_cfg is in the correct state after a read and that the bytes read from fw_cfg
    /// match the expected result.
    #[track_caller]
    fn assert_legacy_selector_read(fw_cfg: &mut FwCfg, selector: u16, expected_bytes: &[u8]) {
        let bytes_to_read = expected_bytes.len() + 1;
        let mut result_bytes = vec![0xCD_u8; bytes_to_read];
        select(fw_cfg, selector);
        assert_eq!(
            fw_cfg.selector, selector,
            "fw_cfg internal selector mismatch!"
        );
        assert_eq!(
            fw_cfg.data_offset, 0,
            "fw_cfg internal offset should be zero after reset!"
        );

        for byte in result_bytes.as_mut_slice() {
            fw_cfg.read(0, FW_CFG_DATA_OFFSET, byte.as_mut_bytes());
        }
        assert_eq!(
            fw_cfg.data_offset,
            (bytes_to_read - 1) as u32,
            "fw_cfg internal offset mismatch!"
        );
        assert_eq!(
            expected_bytes,
            &result_bytes[0..expected_bytes.len()],
            "Bytes read from fw_cfg didn't match the expected bytes."
        );
        assert_eq!(
            0x0,
            result_bytes[expected_bytes.len()],
            "fw_cfg read beyond EOF didn't return 0x0"
        );
    }

    /// Creates a new FwCfg from the given FwCfgInitParams with no guest memory access.
    #[track_caller]
    fn fw_cfg_from_init_params(init_params: FwCfgInitParams) -> FwCfg {
        let mut fw_cfg = FwCfg::new(GuestMemoryAtomic::new(GuestMemory::default()), None);
        fw_cfg
            .populate_fw_cfg(
                init_params,
                #[cfg(target_arch = "x86_64")]
                false,
            )
            .unwrap();
        fw_cfg
    }

    #[test]
    fn restore_continues_selected_file_and_partial_dma_address() {
        let memory =
            GuestMemoryAtomic::new(GuestMemory::from_ranges(&[(GuestAddress(0), 0x1000)]).unwrap());
        let file = TempFile::new().unwrap();
        file.as_file().write_all(b"abcdef").unwrap();
        let mut fw_cfg = FwCfg::new(memory.clone(), None);
        fw_cfg
            .add_item(FwCfgItem {
                name: "test".into(),
                content: FwCfgContent::File(1, file.as_file().try_clone().unwrap()),
            })
            .unwrap();
        select(&mut fw_cfg, FW_CFG_FILE_FIRST);
        let mut data = [0; 2];
        fw_cfg.read(0, FW_CFG_DATA_OFFSET, &mut data);
        assert_eq!(&data, b"bc");
        fw_cfg.write(0, FW_CFG_DMA_HI_OFFSET, &0x1234u32.to_be_bytes());

        let state = fw_cfg.snapshot().unwrap().to_state().unwrap();
        let mut restored = FwCfg::new(memory, Some(state));
        restored
            .add_item(FwCfgItem {
                name: "test".into(),
                content: FwCfgContent::File(1, file.as_file().try_clone().unwrap()),
            })
            .unwrap();
        restored.read(0, FW_CFG_DATA_OFFSET, &mut data);
        assert_eq!(&data, b"de");
        let mut address = [0; 4];
        restored.read(0, FW_CFG_DMA_HI_OFFSET, &mut address);
        assert_eq!(u32::from_be_bytes(address), 0x1234);
        select(&mut restored, FW_CFG_SIGNATURE);
        let mut signature = [0; 4];
        restored.read(0, FW_CFG_DATA_OFFSET, &mut signature);
        assert_eq!(&signature, b"QEMU");
    }

    #[test]
    #[cfg(target_arch = "x86_64")]
    fn test_stage0_reserved_only_for_sev_snp() {
        for sev_snp in [false, true] {
            let gm = GuestMemory::from_ranges(&[(GuestAddress(0), 2 << 20)]).unwrap();
            let mut fw_cfg = FwCfg::new(GuestMemoryAtomic::new(gm.clone()), None);
            fw_cfg.add_e820(&gm, sev_snp).unwrap();

            let FwCfgContent::Bytes(bytes) = &fw_cfg.items[0].content else {
                panic!("Expected an E820 file");
            };
            let has_stage0 = bytes
                .as_chunks::<{ size_of::<BootE820Entry>() }>()
                .0
                .iter()
                .any(|entry| {
                    u64::from_le_bytes(entry[0..8].try_into().unwrap()) == STAGE0_START_ADDRESS.0
                        && u64::from_le_bytes(entry[8..16].try_into().unwrap())
                            == STAGE0_SIZE as u64
                });
            assert_eq!(has_stage0, sev_snp);
        }
    }

    #[test]
    #[cfg(target_arch = "x86_64")]
    fn test_e820_matches_boot_map_and_reserves_stage0_only_for_sev_snp() {
        let gm = GuestMemory::from_ranges(&[
            (GuestAddress(0), 2 << 20),
            (GuestAddress(1 << 32), 2 << 20),
        ])
        .unwrap();
        let boot_entries = arch::x86_64::generate_e820_memory_map(&gm).unwrap();

        for sev_snp in [false, true] {
            let mut fw_cfg = FwCfg::new(GuestMemoryAtomic::new(gm.clone()), None);
            // Noncontiguous boot RAM must be represented without inferring
            // its layout from the configured total memory size.
            fw_cfg.add_e820(&gm, sev_snp).unwrap();

            let FwCfgContent::Bytes(bytes) = &fw_cfg
                .items
                .iter()
                .find(|item| item.name == "etc/e820")
                .unwrap()
                .content
            else {
                panic!("Expected an e820 file");
            };
            let entries: Vec<_> = bytes
                .as_chunks::<{ size_of::<BootE820Entry>() }>()
                .0
                .iter()
                .map(|entry| {
                    (
                        u64::from_le_bytes(entry[0..8].try_into().unwrap()),
                        u64::from_le_bytes(entry[8..16].try_into().unwrap()),
                        u32::from_le_bytes(entry[16..20].try_into().unwrap()),
                    )
                })
                .collect();

            let mut expected = boot_entries.clone();
            if sev_snp {
                expected.push((STAGE0_START_ADDRESS.0, STAGE0_SIZE as u64, E820_RESERVED));
                expected.sort_unstable_by_key(|entry| entry.0);
            }
            assert_eq!(entries, expected);
        }
    }

    #[test]
    fn test_signature() {
        let mut fw_cfg = FwCfg::new(GuestMemoryAtomic::new(GuestMemory::default()), None);
        assert_legacy_selector_read(
            &mut fw_cfg,
            FW_CFG_SIGNATURE,
            FW_CFG_SIGNATURE_CONTENT.as_bytes(),
        );
    }

    #[test]
    fn test_kernel_cmdline() {
        let mut fw_cfg = FwCfg::new(GuestMemoryAtomic::new(GuestMemory::default()), None);

        let cmdline = *b"cmdline\0";

        fw_cfg.add_kernel_cmdline(CString::from_vec_with_nul(cmdline.to_vec()).unwrap());

        assert_legacy_selector_read(&mut fw_cfg, FW_CFG_CMDLINE_DATA, cmdline.as_bytes());
    }

    #[test]
    #[cfg(target_arch = "aarch64")]
    fn test_kernel_data() {
        let gm = GuestMemoryAtomic::new(
            GuestMemory::from_ranges(&[(GuestAddress(0), 2 << 20)]).unwrap(),
        );
        let mut fw_cfg = FwCfg::new(gm, None);
        let kernel = b"test kernel image";
        let temp = TempFile::new().unwrap();
        temp.as_file().write_all(kernel).unwrap();

        fw_cfg.add_kernel_data(temp.as_file()).unwrap();

        let mut size = [0u8; size_of::<u32>()];
        select(&mut fw_cfg, FW_CFG_KERNEL_SIZE);
        fw_cfg.read(0, FW_CFG_DATA_OFFSET, &mut size);
        assert_eq!(u32::from_le_bytes(size), kernel.len() as u32);

        let mut data = vec![0u8; kernel.len()];
        fw_cfg.write(0, FW_CFG_SELECTOR_OFFSET, &FW_CFG_KERNEL_DATA.to_be_bytes());
        fw_cfg.read(0, FW_CFG_DATA_OFFSET, &mut data);
        assert_eq!(data, kernel);
    }

    #[test]
    fn test_cfg_uuid() {
        let expected_uuid = Uuid::from_bytes([
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xFF,
            0xBC, 0xFE,
        ]);

        let mut fw_cfg = fw_cfg_from_init_params(FwCfgInitParams {
            uuid: expected_uuid,
            ..Default::default()
        });

        assert_legacy_selector_read(&mut fw_cfg, FW_CFG_UUID, expected_uuid.as_bytes());
    }

    #[test]
    fn test_cfg_ram_size() {
        let expected_ram_size = 0x1122_3344_5566_7788_u64;

        let mut fw_cfg = fw_cfg_from_init_params(FwCfgInitParams {
            ram_size: expected_ram_size,
            ..Default::default()
        });

        assert_legacy_selector_read(
            &mut fw_cfg,
            FW_CFG_RAM_SIZE,
            &expected_ram_size.to_le_bytes(),
        );
    }

    #[test]
    fn test_cfg_nographic() {
        let expected_nographic_value = 0x1_u16;

        let mut fw_cfg = fw_cfg_from_init_params(FwCfgInitParams {
            no_graphics: expected_nographic_value != 0,
            ..Default::default()
        });

        assert_legacy_selector_read(
            &mut fw_cfg,
            FW_CFG_NOGRAPHIC,
            &expected_nographic_value.to_le_bytes(),
        );
    }

    #[test]
    fn test_cfg_nb_cpus() {
        let expected_num_boot_cpus = 0xABCD_u16;

        let mut fw_cfg = fw_cfg_from_init_params(FwCfgInitParams {
            nb_cpus: expected_num_boot_cpus,
            ..Default::default()
        });

        assert_legacy_selector_read(
            &mut fw_cfg,
            FW_CFG_NB_CPUS,
            &expected_num_boot_cpus.to_le_bytes(),
        );
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn test_cfg_max_cpus() {
        let expected_num_max_cpus = 0xABCD_u16;

        let mut fw_cfg = fw_cfg_from_init_params(FwCfgInitParams {
            max_cpus: expected_num_max_cpus,
            ..Default::default()
        });

        assert_legacy_selector_read(
            &mut fw_cfg,
            FW_CFG_MAX_CPUS,
            &expected_num_max_cpus.to_le_bytes(),
        );
    }

    #[test]
    fn test_cfg_boot_menu() {
        let expected_boot_menu_value = 0x1_u16;

        let mut fw_cfg = fw_cfg_from_init_params(FwCfgInitParams {
            boot_menu: expected_boot_menu_value != 0,
            ..Default::default()
        });

        assert_legacy_selector_read(
            &mut fw_cfg,
            FW_CFG_BOOT_MENU,
            &expected_boot_menu_value.to_le_bytes(),
        );
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn test_x86_cfg_kernel_data() {
        const BUFFER_SIZE: usize = 2 * 4096;
        const INIT_VALUE: u8 = 0xFE;
        const EXPECTED_KERNEL_START: usize = 5 * PE_COFF_SECTOR_SIZE as usize;
        const EXPECTED_KERNEL_SIZE: usize = BUFFER_SIZE - EXPECTED_KERNEL_START;

        // We create a buffer that follows the same rules as expected by load_kernel + canary bytes.
        let mut bp = boot_params::default();
        bp.hdr.header = HDRS_MAGIC;
        bp.hdr.version = MIN_VERSION_WITH_BZIMAGE_SUPPORT;
        bp.hdr.loadflags |= LOADED_HIGH;
        let mut kernel_image = [INIT_VALUE; BUFFER_SIZE];
        kernel_image[0..size_of::<boot_params>()].copy_from_slice(bp.as_slice());

        // Write test data to the file.
        let temp = TempFile::new().unwrap();
        let mut temp_file = temp.as_file();
        temp_file.write_all(&kernel_image).unwrap();
        // When adding the file to fw_cfg the header will be patched. Do the same for the expected
        // data.
        bp.hdr.setup_sects = 4;
        bp.hdr.type_of_loader = 0xff;
        kernel_image[0..size_of::<boot_params>()].copy_from_slice(bp.as_slice());

        // Create fw_cfg and register the kernel data.
        let mut fw_cfg = fw_cfg_from_init_params(FwCfgInitParams {
            ..Default::default()
        });
        fw_cfg.add_kernel_data(temp_file, false).unwrap();

        // Check that FW_CFG_SETUP_SIZE is set correctly. x86 only
        assert_legacy_selector_read(
            &mut fw_cfg,
            FW_CFG_SETUP_SIZE,
            &u32::try_from(EXPECTED_KERNEL_START).unwrap().to_le_bytes(),
        );

        // Check that FW_CFG_SETUP_DATA is set correctly. x86 only.
        assert_legacy_selector_read(
            &mut fw_cfg,
            FW_CFG_SETUP_DATA,
            &kernel_image[0..EXPECTED_KERNEL_START],
        );

        // Check that FW_CFG_KERNEL_SIZE is set correctly.
        assert_legacy_selector_read(
            &mut fw_cfg,
            FW_CFG_KERNEL_SIZE,
            &u32::try_from(EXPECTED_KERNEL_SIZE).unwrap().to_le_bytes(),
        );

        // Check that FW_CFG_KERNEL_DATA is set correctly.
        assert_legacy_selector_read(
            &mut fw_cfg,
            FW_CFG_KERNEL_DATA,
            &kernel_image[BUFFER_SIZE - EXPECTED_KERNEL_SIZE..],
        );

        // Check that FW_CFG_KERNEL_ADDR is set correctly.
        assert_legacy_selector_read(
            &mut fw_cfg,
            FW_CFG_KERNEL_ADDR,
            &0x10_0000_u32.to_le_bytes(),
        );
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn test_x86_add_kernel_data_rejects_invalid_header() {
        let mut fw_cfg = FwCfg::new(GuestMemoryAtomic::new(GuestMemory::default()), None);
        // Create a compatible header for the non-SNP path.
        let mut bp = boot_params::default();
        bp.hdr.header = HDRS_MAGIC;
        bp.hdr.version = MIN_VERSION_WITH_BZIMAGE_SUPPORT;
        bp.hdr.loadflags |= LOADED_HIGH;

        let mut illegal_header = bp;
        illegal_header.hdr.header = 0;
        let temp = TempFile::new().unwrap();
        let mut temp_file = temp.as_file();
        temp_file.write_all(illegal_header.as_slice()).unwrap();
        let _ = fw_cfg.add_kernel_data(temp_file, false).unwrap_err();

        let mut illegal_header = bp;
        illegal_header.hdr.version = 0;
        let temp = TempFile::new().unwrap();
        let mut temp_file = temp.as_file();
        temp_file.write_all(illegal_header.as_slice()).unwrap();
        let _ = fw_cfg.add_kernel_data(temp_file, false).unwrap_err();

        let mut illegal_header = bp;
        illegal_header.hdr.loadflags = 0;
        let temp = TempFile::new().unwrap();
        let mut temp_file = temp.as_file();
        temp_file.write_all(illegal_header.as_slice()).unwrap();
        let _ = fw_cfg.add_kernel_data(temp_file, false).unwrap_err();
    }

    #[test]
    fn test_initram_fs() {
        let mut fw_cfg = FwCfg::new(GuestMemoryAtomic::new(GuestMemory::default()), None);

        let temp = TempFile::new().unwrap();
        let mut temp_file = temp.as_file();

        let initram_content = b"this is the initramfs";
        temp_file.write_all(initram_content).unwrap();
        let _ = fw_cfg.add_initramfs_data(temp_file);

        assert_legacy_selector_read(&mut fw_cfg, FW_CFG_INITRD_DATA, initram_content.as_bytes());
    }

    #[test]
    fn test_string_item() {
        let mut fw_cfg = FwCfg::new(GuestMemoryAtomic::new(GuestMemory::default()), None);

        let expected_bytes = b"262144";
        // Simulate OVMF X-PciMmio64Mb string item for GPU CC passthrough
        let item = FwCfgItem {
            name: "opt/ovmf/X-PciMmio64Mb".to_owned(),
            content: FwCfgContent::Bytes(expected_bytes.to_vec()),
        };
        fw_cfg.add_item(item).unwrap();

        assert_legacy_selector_read(&mut fw_cfg, FW_CFG_FILE_FIRST, expected_bytes.as_bytes());
    }

    #[test]
    fn test_dma() {
        let code = [
            0xba, 0xf8, 0x03, 0x00, 0xd8, 0x04, b'0', 0xee, 0xb0, b'\n', 0xee, 0xf4,
        ];

        let content = FwCfgContent::Bytes(code.to_vec());

        let mem_size = 0x1000;
        let load_addr = GuestAddress(0x1000);
        let mem: GuestMemory = GuestMemory::from_ranges(&[(load_addr, mem_size)]).unwrap();

        // Note: In firmware we would just allocate FwCfgDmaAccess struct
        // and use address of struct (&) as dma address
        let mut access_control = AccessControl(0);
        // bit 1 = read access
        access_control.set_read(true);
        // length of data to access
        let length_be = (code.len() as u32).to_be();
        // guest address for data
        let code_address = 0x1900_u64;
        let address_be = code_address.to_be();
        let mut access = FwCfgDmaAccess {
            control_be: access_control.0.to_be(), // bit(1) = read bit
            length_be,
            address_be,
        };
        // access address is where to put the code
        let access_address = GuestAddress(load_addr.0);
        let address_bytes = access_address.0.to_be_bytes();
        #[cfg(target_arch = "x86_64")]
        // Note: address is big endian.
        let dma_hi: [u8; 4] = address_bytes[0..4].try_into().unwrap();
        #[cfg(target_arch = "x86_64")]
        let dma_lo: [u8; 4] = address_bytes[4..8].try_into().unwrap();

        // writing the FwCfgDmaAccess to mem (this would just be self.dma_access.as_ref() in guest)
        let _ = mem.write(access.as_mut_bytes(), access_address);
        let mem_m = GuestMemoryAtomic::new(mem.clone());
        let mut fw_cfg = FwCfg::new(mem_m, None);
        let cfg_item = FwCfgItem {
            name: "code".to_string(),
            content,
        };
        let _ = fw_cfg.add_item(cfg_item);

        let mut data = [0u8; 12];

        let _ = mem.read(&mut data, GuestAddress(code_address));
        assert_ne!(data, code);

        #[cfg(target_arch = "aarch64")]
        fw_cfg.write(0, FW_CFG_SELECTOR_OFFSET, &FW_CFG_FILE_FIRST.to_be_bytes());
        #[cfg(target_arch = "x86_64")]
        fw_cfg.write(0, FW_CFG_SELECTOR_OFFSET, &[FW_CFG_FILE_FIRST as u8, 0]);
        #[cfg(target_arch = "aarch64")]
        fw_cfg.write(0, FW_CFG_DMA_HI_OFFSET, &address_bytes);
        #[cfg(target_arch = "x86_64")]
        {
            fw_cfg.write(0, FW_CFG_DMA_HI_OFFSET, &dma_hi);
            fw_cfg.write(0, FW_CFG_DMA_LO_OFFSET, &dma_lo);
        }
        let _ = mem.read(&mut data, GuestAddress(code_address));

        // Assert that the DMA path is currently deactivated.
        assert_eq!(data, [0u8; 12]);
        assert_eq!(fw_cfg.data_offset, 0);
    }

    #[test]
    fn test_dma_control_bits() {
        assert_eq!(AccessControl::new().with_error(true).0, 0x01);
        assert_eq!(AccessControl::new().with_read(true).0, 0x02);
        assert_eq!(AccessControl::new().with_skip(true).0, 0x04);
        assert_eq!(AccessControl::new().with_select(true).0, 0x08);
        assert_eq!(AccessControl::new().with_write(true).0, 0x10);
        assert_eq!(AccessControl::new().with_selector(0xabcd).0, 0xabcd_0000);
    }

    const DMA_DESCRIPTOR: GuestAddress = GuestAddress(0x1000);
    const DMA_BUFFER: GuestAddress = GuestAddress(0x1800);

    fn run_dma(fw_cfg: &mut FwCfg, mem: &GuestMemory, control: AccessControl, len: u32) -> u32 {
        let mut access = FwCfgDmaAccess {
            control_be: control.0.to_be(),
            length_be: len.to_be(),
            address_be: DMA_BUFFER.0.to_be(),
        };
        mem.write(access.as_mut_bytes(), DMA_DESCRIPTOR).unwrap();
        let address = DMA_DESCRIPTOR.0.to_be_bytes();
        #[cfg(target_arch = "aarch64")]
        fw_cfg.write(0, FW_CFG_DMA_HI_OFFSET, &address);
        #[cfg(target_arch = "x86_64")]
        {
            fw_cfg.write(0, FW_CFG_DMA_HI_OFFSET, &address[0..4]);
            fw_cfg.write(0, FW_CFG_DMA_LO_OFFSET, &address[4..8]);
        }
        let mut status = [0u8; 4];
        mem.read(&mut status, DMA_DESCRIPTOR).unwrap();
        u32::from_be_bytes(status)
    }

    fn dma_buffer(mem: &GuestMemory, len: usize) -> Vec<u8> {
        let mut data = vec![0u8; len];
        mem.read(&mut data, DMA_BUFFER).unwrap();
        data
    }

    #[test]
    fn test_dma_select_and_skip() {
        let mem: GuestMemory = GuestMemory::from_ranges(&[(DMA_DESCRIPTOR, 0x1000)]).unwrap();
        let mut fw_cfg = FwCfg::new(GuestMemoryAtomic::new(mem.clone()), None);
        let item_a = FW_CFG_FILE_FIRST;
        let item_b = FW_CFG_FILE_FIRST + 1;
        for (name, data) in [
            ("a", [1, 2, 3, 4, 5, 6, 7, 8]),
            ("b", [11, 12, 13, 14, 15, 16, 17, 18]),
        ] {
            let content = FwCfgContent::Bytes(data.to_vec());
            fw_cfg
                .add_item(FwCfgItem {
                    name: name.to_string(),
                    content,
                })
                .unwrap();
        }
        let select = |item| AccessControl::new().with_select(true).with_selector(item);
        let read = AccessControl::new().with_read(true);
        let skip = AccessControl::new().with_skip(true);
        let write = AccessControl::new().with_write(true);

        #[cfg(target_arch = "aarch64")]
        fw_cfg.write(0, FW_CFG_SELECTOR_OFFSET, &item_a.to_be_bytes());
        #[cfg(target_arch = "x86_64")]
        fw_cfg.write(0, FW_CFG_SELECTOR_OFFSET, &item_a.to_le_bytes());

        // Assert that the DMA path is currently deactivated.
        for (control, len) in [
            (select(item_b).with_read(true), 4),
            (skip, 2),
            (read, 2),
            (select(item_b).with_read(true), 2),
            (skip, u32::MAX),
            (select(item_b), 0),
            (read, 3),
            (write, 1),
        ] {
            assert_eq!(run_dma(&mut fw_cfg, &mem, control, len), control.0);
            assert_eq!(fw_cfg.selector, item_a);
            assert_eq!(fw_cfg.data_offset, 0);
            assert_eq!(dma_buffer(&mem, 8), [0; 8]);
        }
    }

    #[test]
    fn test_dma_truncated_file() {
        let mem: GuestMemory = GuestMemory::from_ranges(&[(DMA_DESCRIPTOR, 0x1000)]).unwrap();
        let mut fw_cfg = FwCfg::new(GuestMemoryAtomic::new(mem.clone()), None);
        let temp = TempFile::new().unwrap();
        let file = temp.as_file();
        file.set_len(16).unwrap();
        let content = FwCfgContent::File(8, file.try_clone().unwrap());
        fw_cfg
            .add_item(FwCfgItem {
                name: "file".to_string(),
                content,
            })
            .unwrap();
        file.set_len(4).unwrap();

        let select = AccessControl::new()
            .with_select(true)
            .with_selector(FW_CFG_FILE_FIRST);
        let skip = select.with_skip(true);
        let read = select.with_read(true);
        // Assert that the DMA path is currently deactivated.
        assert_eq!(run_dma(&mut fw_cfg, &mem, skip, 4), skip.0);
        assert_eq!(run_dma(&mut fw_cfg, &mem, read, 4), read.0);
        assert_eq!(fw_cfg.data_offset, 0);
        assert_eq!(dma_buffer(&mem, 4), [0; 4]);
    }

    #[test]
    fn test_dma_skip_after_truncation_keeps_offset() {
        let mem: GuestMemory = GuestMemory::from_ranges(&[(DMA_DESCRIPTOR, 0x1000)]).unwrap();
        let mut fw_cfg = FwCfg::new(GuestMemoryAtomic::new(mem.clone()), None);
        let temp = TempFile::new().unwrap();
        let file = temp.as_file();
        file.set_len(8).unwrap();
        let content = FwCfgContent::File(0, file.try_clone().unwrap());
        fw_cfg
            .add_item(FwCfgItem {
                name: "file".to_string(),
                content,
            })
            .unwrap();

        let select = AccessControl::new()
            .with_select(true)
            .with_selector(FW_CFG_FILE_FIRST);
        // Assert that the DMA path is currently deactivated.
        let read = select.with_read(true);
        assert_eq!(run_dma(&mut fw_cfg, &mem, read, 6), read.0);
        file.set_len(4).unwrap();
        let skip = AccessControl::new().with_skip(true);
        assert_eq!(run_dma(&mut fw_cfg, &mem, skip, 0), skip.0);
        assert_eq!(run_dma(&mut fw_cfg, &mem, skip, 2), skip.0);
        assert_eq!(fw_cfg.data_offset, 0);
        assert_eq!(dma_buffer(&mem, 6), [0; 6]);
    }

    #[test]
    fn test_register_allow_arbitrary_length_reads_from_data() {
        let mut fw_cfg = FwCfg::new(GuestMemoryAtomic::new(GuestMemory::default()), None);
        fw_cfg.write(0, FW_CFG_SELECTOR_OFFSET, &[FW_CFG_SIGNATURE as u8, 0]);

        // Two-byte reads are served.
        let mut buff = [0xEF; 2];
        fw_cfg.read(0, FW_CFG_DATA_OFFSET, &mut buff);
        assert_eq!(buff, *b"QE");
        assert_eq!(fw_cfg.data_offset, 2);
        // Four-byte reads are served.
        let mut buff = [0xEF; 4];
        fw_cfg.write(0, FW_CFG_SELECTOR_OFFSET, &[FW_CFG_SIGNATURE as u8, 0]);
        fw_cfg.read(0, FW_CFG_DATA_OFFSET, &mut buff);
        assert_eq!(buff, *b"QEMU");
        assert_eq!(fw_cfg.data_offset, 4);
        // Eight-byte reads are served.
        let mut buff = [0xEF; 8];
        fw_cfg.write(0, FW_CFG_SELECTOR_OFFSET, &[FW_CFG_SIGNATURE as u8, 0]);
        fw_cfg.read(0, FW_CFG_DATA_OFFSET, &mut buff);
        assert_eq!(buff, *b"QEMU\0\0\0\0");
        assert_eq!(fw_cfg.data_offset, 4);
    }

    #[test]
    fn test_register_invalid_ports_leaves_buffer_untouched() {
        // We should not answer reads from unknown ports.
        let mut fw_cfg = FwCfg::new(GuestMemoryAtomic::new(GuestMemory::default()), None);
        fw_cfg.write(0, FW_CFG_SELECTOR_OFFSET, &[FW_CFG_SIGNATURE as u8, 0]);
        // Single-byte reads from forbidden ports should be a no-op. Test the address succeeding the
        // mapped range of 0xC addresses.
        let mut buff = [0xCD; 1];
        fw_cfg.read(0, FW_CFG_DMA_LO_OFFSET + 4, &mut buff);
        assert_eq!(fw_cfg.data_offset, 0);
        assert_eq!(buff, [0xCD; 1]);
        // Test that reads to addresses in the hole of the mapping are no-ops too.
        let mut buff = [0xCD; 1];
        fw_cfg.read(0, FW_CFG_DATA_OFFSET + 1, &mut buff);
        assert_eq!(fw_cfg.data_offset, 0);
        assert_eq!(buff, [0xCD; 1]);
        let mut buff = [0xCD; 1];
        fw_cfg.read(0, FW_CFG_DATA_OFFSET + 2, &mut buff);
        assert_eq!(fw_cfg.data_offset, 0);
        assert_eq!(buff, [0xCD; 1]);
    }

    #[test]
    fn test_register_qemu_selector_read_quirk() {
        // While defined as write-only, QEMU uses a port-mapping that leaves the select register
        // readable. For full compatibility we also allow reading from the selector register as a
        // quirk.
        let mut fw_cfg = FwCfg::new(GuestMemoryAtomic::new(GuestMemory::default()), None);
        fw_cfg.write(0, FW_CFG_SELECTOR_OFFSET, &[FW_CFG_SIGNATURE as u8, 0]);
        // One-byte read returns actual data.
        let mut buff = [0xEF; 1];
        fw_cfg.read(0, FW_CFG_SELECTOR_OFFSET, &mut buff);
        assert_eq!(fw_cfg.data_offset, 1);
        assert_eq!(buff, [b'Q']);
        // Forbidden access zeros buffer similar to data register access. Offset isn't moved.
        let mut buff = [0xEF; 2];
        fw_cfg.read(0, FW_CFG_SELECTOR_OFFSET, &mut buff);
        assert_eq!(fw_cfg.data_offset, 1);
        assert_eq!(buff, [0x0; 2]);
    }

    #[test]
    fn test_register_reads_past_eof_return_zero() {
        let mut fw_cfg = FwCfg::new(GuestMemoryAtomic::new(GuestMemory::default()), None);
        fw_cfg.write(0, FW_CFG_SELECTOR_OFFSET, &[FW_CFG_SIGNATURE as u8, 0]);
        let mut buff = [0xEF; 8];
        let max_offset = FW_CFG_SIGNATURE_CONTENT.len() as u32;
        for (offset, byte) in buff.iter_mut().enumerate() {
            fw_cfg.read(0, FW_CFG_DATA_OFFSET, byte.as_mut_bytes());
            let expected_offset = if (offset as u32 + 1) < max_offset {
                offset as u32 + 1
            } else {
                max_offset
            };
            assert_eq!(fw_cfg.data_offset, expected_offset);
        }
        assert_eq!(buff[..4], FW_CFG_SIGNATURE_CONTENT);
        assert_eq!(buff[4..], [0; 4]);
    }

    #[test]
    fn test_register_reads_with_invalid_selector() {
        const SELECTOR_INITIALIZED_WITH_DEFAULT: u16 = 0x08;
        let mut fw_cfg = FwCfg::new(GuestMemoryAtomic::new(GuestMemory::default()), None);
        fw_cfg.known_items[SELECTOR_INITIALIZED_WITH_DEFAULT as usize] = FwCfgContent::Slice(&[]);
        fw_cfg.write(0, FW_CFG_SELECTOR_OFFSET, &[0xFF, 0]);
        let mut buff = [0xEF_u8; 8];
        for byte in buff.iter_mut() {
            fw_cfg.read(0, FW_CFG_DATA_OFFSET, byte.as_mut_bytes());
            assert_eq!(fw_cfg.data_offset, 0);
        }
        assert_eq!(buff, [0; 8]);

        fw_cfg.write(
            0,
            FW_CFG_SELECTOR_OFFSET,
            &SELECTOR_INITIALIZED_WITH_DEFAULT.to_le_bytes(),
        );
        let mut buff = [0xEF_u8; 8];
        for byte in buff.iter_mut() {
            fw_cfg.read(0, FW_CFG_DATA_OFFSET, byte.as_mut_bytes());
            assert_eq!(fw_cfg.data_offset, 0);
        }
        assert_eq!(buff, [0; 8]);
    }

    #[test]
    fn test_register_writing_select_resets_internal_cursor() {
        let mut fw_cfg = FwCfg::new(GuestMemoryAtomic::new(GuestMemory::default()), None);
        let payload_bytes = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66];
        let content = FwCfgContent::Bytes(payload_bytes.to_vec());
        let cfg_item = FwCfgItem {
            name: "payload".to_string(),
            content,
        };
        fw_cfg.add_item(cfg_item).unwrap();

        // Read the same bytes twice, demonstrating that we can reset the cursor by selecting a new item.
        for _ in 0..2 {
            assert_legacy_selector_read(&mut fw_cfg, FW_CFG_FILE_FIRST, payload_bytes.as_bytes());
        }
    }
}

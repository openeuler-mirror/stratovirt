// Copyright (c) 2020 Huawei Technologies Co.,Ltd. All rights reserved.
//
// StratoVirt is licensed under Mulan PSL v2.
// You can use this software according to the terms and conditions of the Mulan
// PSL v2.
// You may obtain a copy of Mulan PSL v2 at:
//         http://license.coscl.org.cn/MulanPSL2
// THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY
// KIND, EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO
// NON-INFRINGEMENT, MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
// See the Mulan PSL v2 for more details.

pub mod syscall;

pub use crate::error::MachineError;

use std::mem::size_of;
use std::os::unix::io::RawFd;
use std::os::unix::prelude::AsRawFd;
use std::rc::Rc;
use std::string::String;
use std::sync::{Arc, Mutex};
use std::thread;

use anyhow::{bail, Context, Result};
#[cfg(target_arch = "x86_64")]
use boot_loader::{load_acpi_to_memory, ARCH_RSDP_BEGIN};
#[cfg(feature = "tpm")]
use devices::misc::tpm::{TpmInterfaceType, TpmTis};
use log::{error, warn};
use util::{any_typecast_mut, set_termi_canon_mode};
use vmm_sys_util::epoll::EventSet;
use vmm_sys_util::eventfd::EventFd;

#[cfg(target_arch = "aarch64")]
use crate::aarch64::standard::{LayoutEntryType, MEM_LAYOUT};
#[cfg(target_arch = "x86_64")]
use crate::x86_64::ich9_lpc::{
    PM_CTRL_OFFSET, PM_EVENT_OFFSET, RST_CTRL_OFFSET, SLEEP_CTRL_OFFSET,
};
#[cfg(target_arch = "x86_64")]
use crate::x86_64::standard::{LayoutEntryType, MEM_LAYOUT};
use crate::{MachineBase, MachineOps};
#[cfg(target_arch = "x86_64")]
use acpi::AcpiGenericAddress;
use acpi::{
    AcpiRsdp, AcpiTable, AmlBuilder, TableLoader, ACPI_RSDP_FILE, ACPI_TABLE_FILE,
    ACPI_TABLE_LOADER_FILE, TABLE_CHECKSUM_OFFSET,
};
use address_space::{
    AddressAttr, AddressRange, FileBackend, GuestAddress, HostMemMapping, Region, RegionIoEventFd,
    RegionOps,
};
#[cfg(any(feature = "scream", feature = "virtio_snd"))]
use audio::auth::set_record_authority;
use block_backend::{qcow2::QCOW2_LIST, BlockStatus};
#[cfg(target_arch = "x86_64")]
use devices::acpi::cpu_controller::CpuController;
use devices::legacy::FwCfgOps;
use devices::pci::hotplug::{handle_plug, handle_unplug_pci_request};
use devices::pci::{PciBus, PciHost};
use devices::Device;
#[cfg(feature = "tpm")]
use devices::{
    sysbus::{to_sysbusdevops, SysBusDevType},
    SYS_BUS_DEVICE,
};
#[cfg(feature = "usb_camera")]
use machine_manager::config::get_cameradev_config;
#[cfg(target_arch = "aarch64")]
use machine_manager::config::ShutdownAction;
use machine_manager::config::{
    get_chardev_config, get_netdev_config, memory_unit_conversion, parse_migrate_uri, parse_size,
    BootIndexInfo, ConfigCheck, DiskFormat, DriveConfig, ExBool, MigrateMode, NumaNode, NumaNodes,
    M,
};
use machine_manager::event;
use machine_manager::event_loop::EventLoop;
use machine_manager::machine::{
    DeviceInterface, MachineAddressInterface, MachineExternalInterface, MachineInterface,
    MachineLifecycle, MachineTestInterface, MigrateInterface, VmState, VM_LIFECYCLE_RETRY_INTERVAL,
};
#[cfg(all(target_env = "ohos", feature = "ohui_srv"))]
use machine_manager::qmp::qmp_schema::OhuiStatus;
use machine_manager::qmp::qmp_schema::{
    BlockDevAddArgument, NetDevReplaceArgument, NetLinkSetArgument, UpdateRegionArgument,
};
use machine_manager::qmp::{qmp_channel::QmpChannel, qmp_response::Response, qmp_schema};
#[cfg(feature = "gtk")]
use ui::gtk::qmp_query_display_image;
use ui::input::{input_button, input_move_abs, input_point_sync, key_event, Axis};
#[cfg(all(target_env = "ohos", feature = "ohui_srv"))]
use ui::ohui_srv::OhUiServer;
#[cfg(feature = "vnc")]
use ui::vnc::qmp_query_vnc;
use util::aio::{AioEngine, WriteZeroesState};
use util::byte_code::ByteCode;
use util::loop_context::{
    create_new_eventfd, read_fd, EventLoopManager, EventNotifier, NotifierCallback,
    NotifierOperation,
};
use virtio::{qmp_balloon, qmp_query_balloon, Net};

const MAX_REGION_SIZE: u64 = 65536;

/// Standard machine structure.
pub struct StdMachine {
    /// Machine base members.
    pub(crate) base: MachineBase,
    /// PCI/PCIe host bridge.
    pub(crate) pci_host: Arc<Mutex<PciHost>>,
    /// Reset request, handle VM `Reset` event.
    pub(crate) reset_req: Arc<EventFd>,
    /// Shutdown request, handle VM `shutdown` event.
    pub(crate) shutdown_req: Arc<EventFd>,
    /// VM power button, handle VM `Shutdown` event.
    pub(crate) power_button: Arc<EventFd>,
    /// List contains the boot order of boot devices.
    pub(crate) boot_order_list: Arc<Mutex<Vec<BootIndexInfo>>>,
    /// CPU Resize request, handle vm cpu hot(un)plug event.
    #[cfg(target_arch = "x86_64")]
    pub(crate) cpu_resize_req: Arc<EventFd>,
    /// Cpu Controller.
    #[cfg(target_arch = "x86_64")]
    pub(crate) cpu_controller: Option<Arc<Mutex<CpuController>>>,
    /// Pause request, handle VM `Pause` event.
    #[cfg(target_arch = "aarch64")]
    pub(crate) pause_req: Arc<EventFd>,
    /// Resume request, handle VM `Resume` event.
    #[cfg(target_arch = "aarch64")]
    pub(crate) resume_req: Arc<EventFd>,
    /// Device Tree Blob.
    #[cfg(target_arch = "aarch64")]
    pub(crate) dtb_vec: Vec<u8>,
    /// OHUI server
    #[cfg(all(target_arch = "aarch64", target_env = "ohos", feature = "ohui_srv"))]
    pub(crate) ohui_server: Option<Arc<OhUiServer>>,
}

pub(crate) trait StdMachineOps: AcpiBuilder + MachineOps {
    fn init_pci_host(&self) -> Result<()>;

    /// Build all ACPI tables and RSDP, link to fwcfg or write to memory.
    ///
    /// # Arguments
    ///
    /// `fw_cfg` - Optional fwcfg device.
    fn build_acpi_tables(
        &self,
        fw_cfg: Option<&Arc<Mutex<dyn FwCfgOps>>>,
        #[cfg(feature = "tpm")] tpm_enabled: Option<TpmInterfaceType>,
    ) -> Result<()>
    where
        Self: Sized,
    {
        // aarch64 does not support ACPI without fwcfg.
        #[cfg(target_arch = "aarch64")]
        if fw_cfg.is_none() {
            return Ok(());
        }

        let mut loader = TableLoader::new(fw_cfg.is_some());
        let acpi_tables = Arc::new(Mutex::new(Vec::new()));
        loader.add_alloc_entry(ACPI_TABLE_FILE, acpi_tables.clone(), 64_u32, false)?;

        let mut xsdt_entries = Vec::new();

        let facs_addr = self
            .build_facs_table(&acpi_tables)
            .with_context(|| "Failed to build ACPI FACS table")?;

        let dsdt_addr = self
            .build_dsdt_table(&acpi_tables, &mut loader)
            .with_context(|| "Failed to build ACPI DSDT table")?;
        let fadt_addr = Self::build_fadt_table(&acpi_tables, &mut loader, facs_addr, dsdt_addr)
            .with_context(|| "Failed to build ACPI FADT table")?;
        xsdt_entries.push(fadt_addr);

        let madt_addr = self
            .build_madt_table(&acpi_tables, &mut loader)
            .with_context(|| "Failed to build ACPI MADT table")?;
        xsdt_entries.push(madt_addr);

        #[cfg(target_arch = "aarch64")]
        {
            let gtdt_addr = self
                .build_gtdt_table(&acpi_tables, &mut loader)
                .with_context(|| "Failed to build ACPI GTDT table")?;
            xsdt_entries.push(gtdt_addr);

            let dbg2_addr = self
                .build_dbg2_table(&acpi_tables, &mut loader)
                .with_context(|| "Failed to build ACPI DBG2 table")?;
            xsdt_entries.push(dbg2_addr);

            let iort_addr = self
                .build_iort_table(&acpi_tables, &mut loader)
                .with_context(|| "Failed to build ACPI IORT table")?;
            xsdt_entries.push(iort_addr);

            let spcr_addr = self
                .build_spcr_table(&acpi_tables, &mut loader)
                .with_context(|| "Failed to build ACPI SPCR table")?;
            xsdt_entries.push(spcr_addr);
        }

        let mcfg_addr = Self::build_mcfg_table(&acpi_tables, &mut loader)
            .with_context(|| "Failed to build ACPI MCFG table")?;
        xsdt_entries.push(mcfg_addr);

        if let Some(numa_nodes) = self.get_numa_nodes() {
            let srat_addr = self
                .build_srat_table(&acpi_tables, &mut loader)
                .with_context(|| "Failed to build ACPI SRAT table")?;
            xsdt_entries.push(srat_addr);

            let slit_addr = Self::build_slit_table(numa_nodes, &acpi_tables, &mut loader)
                .with_context(|| "Failed to build ACPI SLIT table")?;
            xsdt_entries.push(slit_addr);
        }

        #[cfg(target_arch = "aarch64")]
        {
            let pptt_addr = self
                .build_pptt_table(&acpi_tables, &mut loader)
                .with_context(|| "Failed to build ACPI PPTT table")?;
            xsdt_entries.push(pptt_addr);
        }

        #[cfg(feature = "tpm")]
        if let Some(interface_type) = tpm_enabled.as_ref() {
            let tpm2_addr = self
                .build_tpm2_table(&acpi_tables, &mut loader, interface_type)
                .with_context(|| "Failed to build ACPI TPM2 table")?;
            xsdt_entries.push(tpm2_addr);
        }

        let xsdt_addr = Self::build_xsdt_table(&acpi_tables, &mut loader, xsdt_entries)?;

        let rsdp_data = Self::build_rsdp_data(&mut loader, xsdt_addr)
            .with_context(|| "Failed to build ACPI RSDP")?;

        let acpi_tables = acpi_tables.lock().unwrap().to_vec();

        if let Some(fw_cfg) = fw_cfg {
            let mut locked_fw_cfg = fw_cfg.lock().unwrap();
            locked_fw_cfg
                .add_file_entry(ACPI_RSDP_FILE, rsdp_data)
                .with_context(|| "Failed to add RSDP file entry")?;
            locked_fw_cfg
                .add_file_entry(ACPI_TABLE_LOADER_FILE, loader.cmd_entries())
                .with_context(|| "Failed to add ACPI table loader file entry")?;
            locked_fw_cfg
                .add_file_entry(ACPI_TABLE_FILE, acpi_tables)
                .with_context(|| "Failed to add ACPI-tables file entry")?;
        } else if !self.is_migrating() {
            #[cfg(target_arch = "x86_64")]
            load_acpi_to_memory(&self.machine_base().sys_mem, rsdp_data, acpi_tables)
                .with_context(|| "Failed to load ACPI to guest memory")?;
        }

        Ok(())
    }

    fn add_fwcfg_device(
        &mut self,
        _nr_cpus: u8,
        #[cfg(target_arch = "x86_64")] _max_cpus: u8,
    ) -> Result<Option<Arc<Mutex<dyn FwCfgOps>>>> {
        bail!("Not implemented");
    }

    /// Get cpu controller.
    #[cfg(target_arch = "x86_64")]
    fn get_cpu_controller(&self) -> &Arc<Mutex<CpuController>>;

    /// Add new vcpu device.
    ///
    /// # Arguments
    ///
    /// * `clone_vm` - Reference of the StdMachine.
    #[cfg(target_arch = "x86_64")]
    fn add_vcpu_device(&mut self, clone_vm: Arc<Mutex<StdMachine>>) -> Result<()>;

    /// Register event notifier for hotplug vcpu event.
    ///
    /// # Arguments
    ///
    /// * `resize_req` - Eventfd of the cpu hotplug request.
    /// * `clone_vm`  - Reference of the StdMachine.
    #[cfg(target_arch = "x86_64")]
    fn register_hotplug_vcpu_event(
        &self,
        hotplug_req: Arc<EventFd>,
        clone_vm: Arc<Mutex<StdMachine>>,
    ) -> Result<()> {
        let hotplug_req_fd = hotplug_req.as_raw_fd();
        let hotplug_req_handler: Rc<NotifierCallback> = Rc::new(move |_, _| {
            read_fd(hotplug_req_fd);
            if let Err(e) = StdMachine::handle_hotplug_vcpu_request(&clone_vm) {
                error!("Fail to hotplug vcpu, {}", e);
            }
            None
        });
        let notifier = EventNotifier::new(
            NotifierOperation::AddShared,
            hotplug_req_fd,
            None,
            EventSet::IN,
            vec![hotplug_req_handler],
        );
        EventLoop::update_event(vec![notifier], None)
            .with_context(|| "Failed to register event notifier.")
    }

    /// Remove vcpu device.
    ///
    /// # Arguments
    ///
    /// * `vcpu_id` - The id number of vcpu.
    #[cfg(target_arch = "x86_64")]
    fn remove_vcpu_device(&mut self, vcpu_id: u8) -> Result<()>;

    /// Find cpu id by device id.
    ///
    /// # Arguments
    ///
    /// * `device_id` - The name of vcpu device.
    #[cfg(target_arch = "x86_64")]
    fn find_cpu_id_by_device_id(&mut self, device_id: &str) -> Option<u8>;

    /// Register event notifier for reset of standard machine.
    ///
    /// # Arguments
    ///
    /// * `reset_req` - Eventfd of the reset request.
    /// * `clone_vm` - Reference of the StdMachine.
    fn register_reset_event(
        &self,
        reset_req: Arc<EventFd>,
        clone_vm: Arc<Mutex<StdMachine>>,
    ) -> Result<()> {
        let reset_req_fd = reset_req.as_raw_fd();
        let reset_req_handler: Rc<NotifierCallback> = Rc::new(move |_, _| {
            read_fd(reset_req_fd);
            if let Err(e) = StdMachine::handle_reset_request(&clone_vm) {
                warn!("Fail to reboot standard VM, {:?}, try again", e);
                thread::sleep(VM_LIFECYCLE_RETRY_INTERVAL);
                if reset_req.write(1).is_err() {
                    error!("Failed to send VM reset request");
                }
            }

            None
        });
        let notifier = EventNotifier::new(
            NotifierOperation::AddShared,
            reset_req_fd,
            None,
            EventSet::IN,
            vec![reset_req_handler],
        );
        EventLoop::update_event(vec![notifier], None)
            .with_context(|| "Failed to register event notifier.")
    }

    #[cfg(target_arch = "aarch64")]
    fn register_pause_event(
        &self,
        pause_req: Arc<EventFd>,
        clone_vm: Arc<Mutex<StdMachine>>,
    ) -> Result<()> {
        let pause_req_fd = pause_req.as_raw_fd();
        let pause_req_handler: Rc<NotifierCallback> = Rc::new(move |_, _| {
            let _ret = pause_req.read();
            if !clone_vm.lock().unwrap().pause() {
                warn!("VM pause failed, try again");
                thread::sleep(VM_LIFECYCLE_RETRY_INTERVAL);
                if pause_req.write(1).is_err() {
                    error!("Failed to send VM pause request");
                }
            }
            None
        });

        let notifier = EventNotifier::new(
            NotifierOperation::AddShared,
            pause_req_fd,
            None,
            EventSet::IN,
            vec![pause_req_handler],
        );
        EventLoop::update_event(vec![notifier], None)
            .with_context(|| "Failed to register event notifier.")
    }

    #[cfg(target_arch = "aarch64")]
    fn register_resume_event(
        &self,
        resume_req: Arc<EventFd>,
        clone_vm: Arc<Mutex<StdMachine>>,
    ) -> Result<()> {
        let resume_req_fd = resume_req.as_raw_fd();
        let resume_req_handler: Rc<NotifierCallback> = Rc::new(move |_, _| {
            let _ret = resume_req.read();
            if !clone_vm.lock().unwrap().resume() {
                error!("VM resume failed!");
            }
            None
        });

        let notifier = EventNotifier::new(
            NotifierOperation::AddShared,
            resume_req_fd,
            None,
            EventSet::IN,
            vec![resume_req_handler],
        );
        EventLoop::update_event(vec![notifier], None)
            .with_context(|| "Failed to register event notifier.")
    }
}

/// Trait that helps to build ACPI tables.
/// Standard machine struct should at least implement `build_dsdt_table`, `build_madt_table`
/// and `build_mcfg_table` function.
pub(crate) trait AcpiBuilder {
    /// Add ACPI table to the end of table loader, returns the offset of ACPI table in `acpi_data`.
    ///
    /// # Arguments
    ///
    /// `acpi_data` - Bytes streams that ACPI tables converts to.
    /// `loader` - ACPI table loader.
    /// `table` - ACPI table.
    fn add_table_to_loader(
        acpi_data: &Arc<Mutex<Vec<u8>>>,
        loader: &mut TableLoader,
        table: &mut AcpiTable,
    ) -> Result<u64> {
        #[cfg(target_arch = "x86_64")]
        if !loader.works() {
            table.update_checksum();
        }

        let mut locked_acpi_data = acpi_data.lock().unwrap();
        let table_begin = locked_acpi_data.len() as u32;
        locked_acpi_data.extend(table.aml_bytes());
        let table_end = locked_acpi_data.len() as u32;
        // Drop the lock of acpi_data to avoid dead-lock when adding entry to
        // TableLoader, because TableLoader also needs to acquire this lock.
        drop(locked_acpi_data);

        loader.add_cksum_entry(
            ACPI_TABLE_FILE,
            // table_begin is much less than u32::MAX, will not overflow.
            table_begin + TABLE_CHECKSUM_OFFSET,
            table_begin,
            table_end - table_begin,
        )?;

        Ok(u64::from(table_begin))
    }

    /// Build ACPI DSDT table, returns the offset of ACPI DSDT table in `acpi_data`.
    ///
    /// # Arguments
    ///
    /// `acpi_data` - Bytes streams that ACPI tables converts to.
    /// `loader` - ACPI table loader.
    fn build_dsdt_table(
        &self,
        _acpi_data: &Arc<Mutex<Vec<u8>>>,
        _loader: &mut TableLoader,
    ) -> Result<u64> {
        bail!("Not implemented");
    }

    /// Build ACPI MADT table, returns the offset of ACPI MADT table in `acpi_data`.
    ///
    /// # Arguments
    ///
    /// `acpi_data` - Bytes streams that ACPI tables converts to.
    /// `loader` - ACPI table loader.
    fn build_madt_table(
        &self,
        _acpi_data: &Arc<Mutex<Vec<u8>>>,
        _loader: &mut TableLoader,
    ) -> Result<u64> {
        bail!("Not implemented");
    }

    /// Build ACPI GTDT table, returns the offset of ACPI GTDT table in `acpi_data`.
    ///
    /// # Arguments
    ///
    /// `acpi_data` - Bytes streams that ACPI tables converts to.
    /// `loader` - ACPI table loader.
    #[cfg(target_arch = "aarch64")]
    fn build_gtdt_table(
        &self,
        _acpi_data: &Arc<Mutex<Vec<u8>>>,
        _loader: &mut TableLoader,
    ) -> Result<u64>
    where
        Self: Sized,
    {
        Ok(0)
    }

    /// Build ACPI DBG2 table, returns the offset of ACPI DBG2 table in `acpi_data`.
    ///
    /// # Arguments
    ///
    /// `acpi_data` - Bytes streams that ACPI tables converts to.
    /// `loader` - ACPI table loader.
    #[cfg(target_arch = "aarch64")]
    fn build_dbg2_table(
        &self,
        _acpi_data: &Arc<Mutex<Vec<u8>>>,
        _loader: &mut TableLoader,
    ) -> Result<u64>
    where
        Self: Sized,
    {
        bail!("Not implemented");
    }

    /// Build ACPI IORT table, returns the offset of ACPI IORT table in `acpi_data`.
    ///
    /// # Arguments
    ///
    /// `acpi_data` - Bytes streams that ACPI tables converts to.
    /// `loader` - ACPI table loader.
    #[cfg(target_arch = "aarch64")]
    fn build_iort_table(
        &self,
        _acpi_data: &Arc<Mutex<Vec<u8>>>,
        _loader: &mut TableLoader,
    ) -> Result<u64>
    where
        Self: Sized,
    {
        Ok(0)
    }

    /// Build ACPI SPCR table, returns the offset of ACPI SPCR table in `acpi_data`.
    ///
    /// # Arguments
    ///
    /// `acpi_data` - Bytes streams that ACPI tables converts to.
    /// `loader` - ACPI table loader.
    #[cfg(target_arch = "aarch64")]
    fn build_spcr_table(
        &self,
        _acpi_data: &Arc<Mutex<Vec<u8>>>,
        _loader: &mut TableLoader,
    ) -> Result<u64>
    where
        Self: Sized,
    {
        Ok(0)
    }

    /// Build ACPI PPTT table, returns the offset of ACPI PPTT table in `acpi_data`.
    ///
    /// # Arguments
    ///
    /// `acpi_data` - Bytes streams that ACPI tables converts to.
    /// `Loader` - ACPI table loader.
    #[cfg(target_arch = "aarch64")]
    fn build_pptt_table(
        &self,
        _acpi_data: &Arc<Mutex<Vec<u8>>>,
        _loader: &mut TableLoader,
    ) -> Result<u64>
    where
        Self: Sized,
    {
        Ok(0)
    }

    /// Build ACPI MCFG table, returns the offset of ACPI MCFG table in `acpi_data`.
    ///
    /// # Arguments
    ///
    /// `acpi_data` - Bytes streams that ACPI tables converts to.
    /// `loader` - ACPI table loader.
    fn build_mcfg_table(acpi_data: &Arc<Mutex<Vec<u8>>>, loader: &mut TableLoader) -> Result<u64>
    where
        Self: Sized,
    {
        let mut mcfg = AcpiTable::new(*b"MCFG", 1, *b"STRATO", *b"VIRTMCFG", 1);
        // Bits 20~28 (totally 9 bits) in PCIE ECAM represents bus number.
        let bus_number_mask = (1u64 << 9) - 1;
        let ecam_addr: u64;
        let max_nr_bus: u64;
        #[cfg(target_arch = "x86_64")]
        {
            ecam_addr = MEM_LAYOUT[LayoutEntryType::PcieEcam as usize].0;
            max_nr_bus = (MEM_LAYOUT[LayoutEntryType::PcieEcam as usize].1 >> 20) & bus_number_mask;
        }
        #[cfg(target_arch = "aarch64")]
        {
            ecam_addr = MEM_LAYOUT[LayoutEntryType::HighPcieEcam as usize].0;
            max_nr_bus =
                (MEM_LAYOUT[LayoutEntryType::HighPcieEcam as usize].1 >> 20) & bus_number_mask;
        }

        // Reserved
        mcfg.append_child(&[0_u8; 8]);
        // Base address of PCIE ECAM
        mcfg.append_child(ecam_addr.as_bytes());
        // PCI Segment Group Number
        mcfg.append_child(0_u16.as_bytes());
        // Start Bus Number and End Bus Number. max_nr_bus is no less than 1.
        mcfg.append_child(&[0_u8, u8::try_from(max_nr_bus - 1)?]);
        // Reserved
        mcfg.append_child(&[0_u8; 4]);

        let mcfg_begin = StdMachine::add_table_to_loader(acpi_data, loader, &mut mcfg)
            .with_context(|| "Fail to add MCFG table to loader")?;
        Ok(mcfg_begin)
    }

    /// Build ACPI FADT table, returns the offset of ACPI FADT table in `acpi_data`.
    ///
    /// # Arguments
    ///
    /// `acpi_data` - Bytes streams that ACPI tables converts to.
    /// `loader` - ACPI table loader.
    /// `facs_addr` - Offset of ACPI FACS table in `acpi_data`.
    /// `dsdt_addr` - Offset of ACPI DSDT table in `acpi_data`.
    fn build_fadt_table(
        acpi_data: &Arc<Mutex<Vec<u8>>>,
        loader: &mut TableLoader,
        facs_addr: u64,
        dsdt_addr: u64,
    ) -> Result<u64>
    where
        Self: Sized,
    {
        let mut fadt = AcpiTable::new(*b"FACP", 6, *b"STRATO", *b"VIRTFACP", 1);

        fadt.set_table_len(208_usize);
        // PM1A_EVENT bit, offset is 56.
        #[cfg(target_arch = "x86_64")]
        fadt.set_field(56, 0x600_u32);
        // PM1A_CONTROL bit, offset is 64.
        #[cfg(target_arch = "x86_64")]
        fadt.set_field(64, 0x604_u32);
        // PM_TMR_BLK bit, offset is 76.
        #[cfg(target_arch = "x86_64")]
        fadt.set_field(76, 0x608_u32);
        // PM1_EVT_LEN, offset is 88.
        #[cfg(target_arch = "x86_64")]
        fadt.set_field(88, 4_u8);
        // PM1_CNT_LEN, offset is 89.
        #[cfg(target_arch = "x86_64")]
        fadt.set_field(89, 2_u8);
        // PM_TMR_LEN, offset is 91.
        #[cfg(target_arch = "x86_64")]
        fadt.set_field(91, 4_u8);
        #[cfg(target_arch = "aarch64")]
        {
            // FADT flag: enable HW_REDUCED_ACPI bit on aarch64 plantform.
            fadt.set_field(112, 1_u32 << 20 | 1_u32 << 10 | 1_u32 << 8);
            // ARM Boot Architecture Flags
            fadt.set_field(129, 0x3_u16);
        }
        // FADT minor revision
        fadt.set_field(131, 3_u8);
        // X_PM_TMR_BLK bit, offset is 208.
        #[cfg(target_arch = "x86_64")]
        fadt.append_child(&AcpiGenericAddress::new_io_address(0x608_u32).aml_bytes());
        // FADT table size is fixed.
        fadt.set_table_len(276_usize);

        #[cfg(target_arch = "x86_64")]
        {
            // FADT flag: disable HW_REDUCED_ACPI bit on x86 plantform.
            fadt.set_field(112, (1_u32 << 10) | (1_u32 << 8));
            // Reset Register bit, offset is 116.
            fadt.set_field(116, 0x01_u8);
            fadt.set_field(117, 0x08_u8);
            fadt.set_field(120, u64::from(RST_CTRL_OFFSET));
            fadt.set_field(128, 0x0F_u8);
            // PM1a event register bit, offset is 148.
            fadt.set_field(148, 0x01_u8);
            fadt.set_field(149, 0x20_u8);
            fadt.set_field(152, u64::from(PM_EVENT_OFFSET));
            // PM1a control register bit, offset is 172.
            fadt.set_field(172, 0x01_u8);
            fadt.set_field(173, 0x10_u8);
            fadt.set_field(176, u64::from(PM_CTRL_OFFSET));
            // Sleep control register, offset is 244.
            fadt.set_field(244, 0x01_u8);
            fadt.set_field(245, 0x08_u8);
            fadt.set_field(248, u64::from(SLEEP_CTRL_OFFSET));
            // Sleep status register, offset is 256.
            fadt.set_field(256, 0x01_u8);
            fadt.set_field(257, 0x08_u8);
            fadt.set_field(260, u64::from(SLEEP_CTRL_OFFSET));
        }

        #[cfg(target_arch = "x86_64")]
        if !loader.works() {
            // FACS address field's offset in FADT.
            let facs_offset = 36_u32;
            // xDSDT address field's offset in FADT.
            let xdsdt_offset = 140_u32;
            let acpi_begin = ARCH_RSDP_BEGIN
                .checked_add(size_of::<AcpiRsdp>() as u64)
                .unwrap();
            fadt.set_field(
                facs_offset as usize,
                u32::try_from(facs_addr.checked_add(acpi_begin).unwrap())?,
            );
            fadt.set_field(
                xdsdt_offset as usize,
                dsdt_addr.checked_add(acpi_begin).unwrap(),
            );
            fadt.update_checksum();
        }

        let mut locked_acpi_data = acpi_data.lock().unwrap();
        let fadt_begin = locked_acpi_data.len() as u32;
        locked_acpi_data.extend(fadt.aml_bytes());
        let fadt_end = locked_acpi_data.len() as u32;
        drop(locked_acpi_data);

        // FACS address field's offset in FADT.
        let facs_offset = 36_u32;
        // Size of FACS address.
        let facs_size = 4_u8;
        loader.add_pointer_entry(
            ACPI_TABLE_FILE,
            // fadt_begin is much less than u32::MAX, will not overflow.
            fadt_begin + facs_offset,
            facs_size,
            ACPI_TABLE_FILE,
            u32::try_from(facs_addr)?,
        )?;

        // xDSDT address field's offset in FADT.
        let xdsdt_offset = 140_u32;
        // Size of xDSDT address.
        let xdsdt_size = 8_u8;
        loader.add_pointer_entry(
            ACPI_TABLE_FILE,
            // fadt_begin is much less than u32::MAX, will not overflow.
            fadt_begin + xdsdt_offset,
            xdsdt_size,
            ACPI_TABLE_FILE,
            u32::try_from(dsdt_addr)?,
        )?;

        loader.add_cksum_entry(
            ACPI_TABLE_FILE,
            // fadt_begin is much less than u32::MAX, will not overflow.
            fadt_begin + TABLE_CHECKSUM_OFFSET,
            fadt_begin,
            fadt_end - fadt_begin,
        )?;

        Ok(u64::from(fadt_begin))
    }

    /// Get the Hardware Signature used to build FACS table.
    fn get_hardware_signature(&self) -> Option<u32>;

    /// Build ACPI FACS table, returns the offset of ACPI FACS table in `acpi_data`.
    ///
    /// # Arguments
    ///
    /// `acpi_data` - Bytes streams that ACPI tables converts to.
    fn build_facs_table(&self, acpi_data: &Arc<Mutex<Vec<u8>>>) -> Result<u64>
    where
        Self: Sized,
    {
        let mut facs_data = vec![0_u8; 0x40];
        // FACS table signature.
        facs_data[0] = b'F';
        facs_data[1] = b'A';
        facs_data[2] = b'C';
        facs_data[3] = b'S';
        // FACS table length.
        facs_data[4] = 0x40;

        // FACS table Hardware Signature.
        if let Some(signature) = self.get_hardware_signature() {
            let signature = signature.as_bytes();
            facs_data[8] = signature[0];
            facs_data[9] = signature[1];
            facs_data[10] = signature[2];
            facs_data[11] = signature[3];
        }

        let mut locked_acpi_data = acpi_data.lock().unwrap();
        let facs_begin = locked_acpi_data.len() as u32;
        locked_acpi_data.extend(facs_data);
        drop(locked_acpi_data);

        Ok(u64::from(facs_begin))
    }

    /// Build ACPI SRAT CPU table.
    ///  # Arguments
    ///
    /// `proximity_domain` - The proximity domain.
    /// `node` - The NUMA node.
    /// `srat` - The SRAT table.
    fn build_srat_cpu(&self, proximity_domain: u32, node: &NumaNode, srat: &mut AcpiTable);

    /// Build ACPI SRAT memory table.
    ///  # Arguments
    ///
    /// `base_addr` - The base address of the memory range.
    /// `proximity_domain` - The proximity domain.
    /// `node` - The NUMA node.
    /// `srat` - The SRAT table.
    fn build_srat_mem(
        &self,
        base_addr: u64,
        proximity_domain: u32,
        node: &NumaNode,
        srat: &mut AcpiTable,
    ) -> u64;

    /// Build ACPI SRAT table, returns the offset of ACPI SRAT table in `acpi_data`.
    ///
    /// # Arguments
    ///
    /// `acpi_data` - Bytes streams that ACPI tables converts to.
    /// `loader` - ACPI table loader.
    fn build_srat_table(
        &self,
        acpi_data: &Arc<Mutex<Vec<u8>>>,
        loader: &mut TableLoader,
    ) -> Result<u64>;

    /// Build ACPI SLIT table, returns the offset of ACPI SLIT table in `acpi_data`.
    ///
    /// # Arguments
    ///
    /// `numa_nodes` - The information of NUMA nodes.
    /// `acpi_data` - Bytes streams that ACPI tables converts to.
    /// `loader` - ACPI table loader.
    fn build_slit_table(
        numa_nodes: &NumaNodes,
        acpi_data: &Arc<Mutex<Vec<u8>>>,
        loader: &mut TableLoader,
    ) -> Result<u64> {
        let mut slit = AcpiTable::new(*b"SLIT", 1, *b"STRATO", *b"VIRTSLIT", 1);
        slit.append_child((numa_nodes.len() as u64).as_bytes());

        let existing_nodes: Vec<u32> = numa_nodes.keys().cloned().collect();
        for (id, node) in numa_nodes.iter().enumerate() {
            let distances = &node.1.distances;
            for i in existing_nodes.iter() {
                let dist: u8 = if id as u32 == *i {
                    10
                } else if let Some(distance) = distances.get(i) {
                    *distance
                } else {
                    20
                };
                slit.append_child(dist.as_bytes());
            }
        }

        let slit_begin = StdMachine::add_table_to_loader(acpi_data, loader, &mut slit)
            .with_context(|| "Fail to add SLIT table to loader")?;
        Ok(slit_begin)
    }

    /// Build ACPI XSDT table, returns the offset of ACPI XSDT table in `acpi_data`.
    ///
    /// # Arguments
    ///
    /// `acpi_data` - Bytes streams that ACPI tables converts to.
    /// `loader` - ACPI table loader.
    /// `xsdt_entries` - Offset of table entries in `acpi_data`, such as FADT, MADT, MCFG table.
    fn build_xsdt_table(
        acpi_data: &Arc<Mutex<Vec<u8>>>,
        loader: &mut TableLoader,
        xsdt_entries: Vec<u64>,
    ) -> Result<u64>
    where
        Self: Sized,
    {
        let mut xsdt = AcpiTable::new(*b"XSDT", 1, *b"STRATO", *b"VIRTXSDT", 1);

        // usize is enough for storing table len.
        xsdt.set_table_len(xsdt.table_len() + size_of::<u64>() * xsdt_entries.len());

        #[cfg(target_arch = "x86_64")]
        if !loader.works() {
            // Offset of table entries in XSDT.
            let mut entry_offset = 36_u32;
            // Size of each entry.
            let entry_size = size_of::<u64>() as u8;
            let acpi_begin = ARCH_RSDP_BEGIN
                .checked_add(size_of::<AcpiRsdp>() as u64)
                .unwrap();
            for &entry in &xsdt_entries {
                xsdt.set_field(
                    entry_offset as usize,
                    entry.checked_add(acpi_begin).unwrap(),
                );
                // u32 is enough for storing offset.
                entry_offset += u32::from(entry_size);
            }
            xsdt.update_checksum();
        }

        let mut locked_acpi_data = acpi_data.lock().unwrap();
        let xsdt_begin = locked_acpi_data.len() as u32;
        locked_acpi_data.extend(xsdt.aml_bytes());
        let xsdt_end = locked_acpi_data.len() as u32;
        drop(locked_acpi_data);

        // Offset of table entries in XSDT.
        let mut entry_offset = 36_u32;
        // Size of each entry.
        let entry_size = size_of::<u64>() as u8;
        for entry in xsdt_entries {
            loader.add_pointer_entry(
                ACPI_TABLE_FILE,
                // xsdt_begin is much less than u32::MAX, will not overflow.
                xsdt_begin + entry_offset,
                entry_size,
                ACPI_TABLE_FILE,
                u32::try_from(entry)?,
            )?;
            // u32 is enough for storing offset.
            entry_offset += u32::from(entry_size);
        }

        loader.add_cksum_entry(
            ACPI_TABLE_FILE,
            // xsdt_begin is much less than u32::MAX, will not overflow.
            xsdt_begin + TABLE_CHECKSUM_OFFSET,
            xsdt_begin,
            xsdt_end - xsdt_begin,
        )?;

        Ok(u64::from(xsdt_begin))
    }

    /// Build ACPI RSDP and return the data without writing to FwCfg.
    ///
    /// # Arguments
    ///
    /// `loader` - ACPI table loader.
    /// `xsdt_addr` - Offset of ACPI XSDT table in `acpi_data`.
    ///
    /// # Returns
    ///
    /// RSDP data as Vec<u8>
    fn build_rsdp_data(loader: &mut TableLoader, xsdt_addr: u64) -> Result<Vec<u8>>
    where
        Self: Sized,
    {
        #[cfg(target_arch = "x86_64")]
        let mut rsdp = AcpiRsdp::new(*b"STRATO");
        #[cfg(not(target_arch = "x86_64"))]
        let rsdp = AcpiRsdp::new(*b"STRATO");

        #[cfg(target_arch = "x86_64")]
        {
            let acpi_begin = ARCH_RSDP_BEGIN
                .checked_add(size_of::<AcpiRsdp>() as u64)
                .unwrap();
            rsdp.set_xsdt_addr(xsdt_addr.checked_add(acpi_begin).unwrap());
            rsdp.update_checksum();
        }

        let rsdp_data = Arc::new(Mutex::new(rsdp.aml_bytes().to_vec()));

        loader.add_alloc_entry(ACPI_RSDP_FILE, rsdp_data.clone(), 16, true)?;

        let xsdt_offset = 24_u32;
        let xsdt_size = 8_u8;
        loader.add_pointer_entry(
            ACPI_RSDP_FILE,
            xsdt_offset,
            xsdt_size,
            ACPI_TABLE_FILE,
            u32::try_from(xsdt_addr)?,
        )?;

        let cksum_offset = 8_u32;
        let exd_cksum_offset = 32_u32;
        loader.add_cksum_entry(ACPI_RSDP_FILE, cksum_offset, 0, 20)?;
        loader.add_cksum_entry(ACPI_RSDP_FILE, exd_cksum_offset, 0, 36)?;
        let data = rsdp_data.lock().unwrap().to_vec();
        Ok(data)
    }

    /// Build ACPI TPM2 table, returns the offset of ACPI TPM2 table in `acpi_data`.
    ///
    /// # Arguments
    ///
    /// `acpi_data` - Bytes streams that ACPI tables converts to.
    /// `loader` - ACPI table loader.
    #[cfg(feature = "tpm")]
    fn build_tpm2_table(
        &self,
        _acpi_data: &Arc<Mutex<Vec<u8>>>,
        _loader: &mut TableLoader,
        _interface_type: &TpmInterfaceType,
    ) -> Result<u64> {
        bail!("Not implemented");
    }
}

impl StdMachine {
    fn handle_unplug_usb_request(&mut self, id: String) -> Result<()> {
        let vm_config = self.get_vm_config();
        self.detach_usb_from_xhci_controller(vm_config, id)
    }

    #[cfg(target_arch = "x86_64")]
    fn plug_cpu_device(&mut self, args: &qmp_schema::DeviceAddArgument) -> Result<()> {
        if self.get_numa_nodes().is_some() {
            bail!("Not support to hotplug/hotunplug cpu in numa architecture now.")
        }
        let device_id = args.id.clone();
        if device_id.is_empty() {
            bail!("Device id can't be empty.")
        }

        if let Some(cpu_id) = args.cpu_id {
            let nr_cpus = self.get_cpu_topo().nrcpus;
            let max_cpus = self.get_cpu_topo().max_cpus;

            if nr_cpus == max_cpus {
                bail!("There is no hotpluggable cpu-id for this VM.")
            }
            if cpu_id < nr_cpus {
                bail!("Cpu-id {} already exist.", cpu_id)
            }
            if cpu_id >= max_cpus {
                // max_cpus is no less than 1.
                bail!("Max cpu-id is {}", max_cpus - 1)
            }

            let mut locked_controller = self.get_cpu_controller().lock().unwrap();
            locked_controller.check_id_existed(&device_id, cpu_id)?;
            locked_controller.set_hotplug_cpu_info(device_id, cpu_id)?;
            locked_controller.trigger_hotplug_cpu()
        } else {
            bail!("Argument cpu-id is required.")
        }
    }
}

impl MachineLifecycle for StdMachine {
    fn pause(&self) -> bool {
        if self.notify_lifecycle(VmState::Paused) {
            event!(Stop);
            true
        } else {
            false
        }
    }

    fn resume(&self) -> bool {
        if !self.notify_lifecycle(VmState::Running) {
            return false;
        }
        event!(Resume);
        true
    }

    fn destroy(&self) -> bool {
        if self.shutdown_req.write(1).is_err() {
            error!("Failed to send shutdown request.");
            return false;
        }

        true
    }

    #[cfg(target_arch = "aarch64")]
    fn powerdown(&self) -> bool {
        if self.power_button.write(1).is_err() {
            error!("Standard vm write power button failed");
            return false;
        }
        true
    }

    #[cfg(target_arch = "aarch64")]
    fn get_shutdown_action(&self) -> ShutdownAction {
        self.base
            .vm_config
            .lock()
            .unwrap()
            .machine_config
            .shutdown_action
    }

    fn reset(&mut self) -> bool {
        if self.reset_req.write(1).is_err() {
            error!("Standard vm write reset request failed");
            return false;
        }
        true
    }

    fn notify_lifecycle(&self, new: VmState) -> bool {
        if let Err(e) = self.vm_state_transfer(new) {
            error!("VM state transfer failed: {:?}", e);
            return false;
        }
        true
    }
}

impl MigrateInterface for StdMachine {
    fn migrate(&self, uri: String) -> Response {
        match parse_migrate_uri(&uri) {
            Ok(incoming) => match incoming.mode {
                MigrateMode::File => migration::snapshot(incoming.uri, incoming.memory),
                MigrateMode::Unix => migration::migration_unix_mode(incoming.uri),
                MigrateMode::Tcp => migration::migration_tcp_mode(incoming.uri),
                _ => Response::create_error_response(
                    qmp_schema::QmpErrorClass::GenericError(format!(
                        "Unknown mode: invalid uri: {}",
                        uri
                    )),
                    None,
                ),
            },
            _ => Response::create_error_response(
                qmp_schema::QmpErrorClass::GenericError(format!("Invalid uri: {}", uri)),
                None,
            ),
        }
    }

    fn query_migrate(&self) -> Response {
        migration::query_migrate()
    }

    fn cancel_migrate(&self) -> Response {
        migration::cancel_migrate()
    }
}

impl MachineInterface for StdMachine {}
impl MachineExternalInterface for StdMachine {}
impl MachineTestInterface for StdMachine {}

impl EventLoopManager for StdMachine {
    fn loop_should_exit(&self) -> bool {
        let vmstate = self.get_vm_state().lock().unwrap();
        *vmstate == VmState::Shutdown
    }

    fn loop_cleanup(&self) -> Result<()> {
        set_termi_canon_mode().with_context(|| "Failed to set terminal to canonical mode")?;
        Ok(())
    }
}

impl MachineAddressInterface for StdMachine {
    #[cfg(target_arch = "x86_64")]
    fn pio_in(&self, addr: u64, data: &mut [u8]) -> bool {
        self.machine_base().pio_in(addr, data)
    }

    #[cfg(target_arch = "x86_64")]
    fn pio_out(&self, addr: u64, data: &[u8]) -> bool {
        self.machine_base().pio_out(addr, data)
    }

    fn mmio_read(&self, addr: u64, data: &mut [u8]) -> bool {
        self.machine_base().mmio_read(addr, data)
    }

    fn mmio_write(&self, addr: u64, data: &[u8]) -> bool {
        self.machine_base().mmio_write(addr, data)
    }
}

impl DeviceInterface for StdMachine {
    fn query_status(&self) -> Response {
        let vmstate = self.get_vm_state().lock().unwrap();
        let qmp_state = match *vmstate {
            VmState::Running => qmp_schema::StatusInfo {
                singlestep: false,
                running: true,
                status: qmp_schema::RunState::running,
            },
            VmState::Paused => qmp_schema::StatusInfo {
                singlestep: false,
                running: false,
                status: qmp_schema::RunState::paused,
            },
            _ => Default::default(),
        };

        Response::create_response(serde_json::to_value(qmp_state).unwrap(), None)
    }

    fn query_cpus(&self) -> Response {
        let mut cpu_vec: Vec<serde_json::Value> = Vec::new();
        let cpu_topo = self.get_cpu_topo();
        let cpus = self.get_cpus();
        for cpu_index in 0..cpu_topo.max_cpus {
            if cpu_topo.get_mask(cpu_index as usize) == 1 {
                let thread_id = cpus[cpu_index as usize].tid();
                let cpu_instance = cpu_topo.get_topo_instance_for_qmp(cpu_index);
                let cpu_common = qmp_schema::CpuInfoCommon {
                    current: true,
                    qom_path: String::from("/machine/unattached/device[")
                        + &cpu_index.to_string()
                        + "]",
                    halted: false,
                    props: Some(cpu_instance),
                    CPU: cpu_index as isize,
                    thread_id: thread_id as isize,
                };
                #[cfg(target_arch = "x86_64")]
                {
                    let cpu_info = qmp_schema::CpuInfo::x86 {
                        common: cpu_common,
                        x86: qmp_schema::CpuInfoX86 {},
                    };
                    cpu_vec.push(serde_json::to_value(cpu_info).unwrap());
                }
                #[cfg(target_arch = "aarch64")]
                {
                    let cpu_info = qmp_schema::CpuInfo::Arm {
                        common: cpu_common,
                        arm: qmp_schema::CpuInfoArm {},
                    };
                    cpu_vec.push(serde_json::to_value(cpu_info).unwrap());
                }
            }
        }
        Response::create_response(cpu_vec.into(), None)
    }

    fn query_cpus_fast(&self) -> Response {
        let mut cpu_vec: Vec<serde_json::Value> = Vec::new();
        let cpu_topo = self.get_cpu_topo();
        let cpus = self.get_cpus();
        for cpu_index in 0..cpu_topo.max_cpus {
            if cpu_topo.get_mask(cpu_index as usize) == 1 {
                let thread_id = cpus[cpu_index as usize].tid();
                let cpu_instance = cpu_topo.get_topo_instance_for_qmp(cpu_index);
                #[cfg(target_arch = "x86_64")]
                let target = String::from("x86_64");
                #[cfg(target_arch = "aarch64")]
                let target = String::from("aarch64");
                let cpu_info = qmp_schema::CpuInfoFast {
                    qom_path: String::from("/machine/unattached/device[")
                        + &cpu_index.to_string()
                        + "]",
                    props: Some(cpu_instance),
                    cpu_index: cpu_index as isize,
                    thread_id: thread_id as isize,
                    target,
                };
                cpu_vec.push(serde_json::to_value(cpu_info).unwrap());
            }
        }
        Response::create_response(cpu_vec.into(), None)
    }

    fn query_hotpluggable_cpus(&self) -> Response {
        Response::create_empty_response()
    }

    fn balloon(&self, value: u64) -> Response {
        if qmp_balloon(value) {
            return Response::create_empty_response();
        }
        Response::create_error_response(
            qmp_schema::QmpErrorClass::DeviceNotActive(
                "No balloon device has been activated".to_string(),
            ),
            None,
        )
    }

    fn query_balloon(&self) -> Response {
        if let Some(actual) = qmp_query_balloon() {
            let ret = qmp_schema::BalloonInfo { actual };
            return Response::create_response(serde_json::to_value(ret).unwrap(), None);
        }
        Response::create_error_response(
            qmp_schema::QmpErrorClass::DeviceNotActive(
                "No balloon device has been activated".to_string(),
            ),
            None,
        )
    }

    fn query_mem(&self) -> Response {
        self.mem_show();
        Response::create_empty_response()
    }

    fn query_mem_mappings(&self) -> Response {
        if *self.get_vm_state().lock().unwrap() != VmState::Paused {
            return Response::create_error_response(
                qmp_schema::QmpErrorClass::GenericError("VM must be paused".to_string()),
                None,
            );
        }

        match crate::build_mem_mappings(self.get_vm_ram()) {
            Ok(mappings) => {
                Response::create_response(serde_json::to_value(mappings).unwrap(), None)
            }
            Err(e) => Response::create_error_response(
                qmp_schema::QmpErrorClass::GenericError(e.to_string()),
                None,
            ),
        }
    }

    fn query_mem_page_state(&self) -> Response {
        if *self.get_vm_state().lock().unwrap() != VmState::Paused {
            return Response::create_error_response(
                qmp_schema::QmpErrorClass::GenericError("VM must be paused".to_string()),
                None,
            );
        }

        match crate::build_mem_page_state(self.get_vm_ram()) {
            Ok(state) => Response::create_response(serde_json::to_value(state).unwrap(), None),
            Err(e) => Response::create_error_response(
                qmp_schema::QmpErrorClass::GenericError(e.to_string()),
                None,
            ),
        }
    }

    fn query_mem_dirty_bitmap(&self) -> Response {
        if *self.get_vm_state().lock().unwrap() != VmState::Paused {
            return Response::create_error_response(
                qmp_schema::QmpErrorClass::GenericError("VM must be paused".to_string()),
                None,
            );
        }

        match address_space::uffd::query_and_reset_dirty_bitmap() {
            Ok(bitmap) => Response::create_response(serde_json::to_value(bitmap).unwrap(), None),
            Err(e) => Response::create_error_response(
                qmp_schema::QmpErrorClass::GenericError(e.to_string()),
                None,
            ),
        }
    }

    fn query_vnc(&self) -> Response {
        #[cfg(feature = "vnc")]
        if let Some(vnc_info) = qmp_query_vnc() {
            return Response::create_response(serde_json::to_value(vnc_info).unwrap(), None);
        }
        Response::create_error_response(
            qmp_schema::QmpErrorClass::GenericError(
                "The service of VNC is not supported".to_string(),
            ),
            None,
        )
    }

    fn query_display_image(&self) -> Response {
        let mut _err = String::from("The gtk feature is not supported");
        #[cfg(feature = "gtk")]
        match qmp_query_display_image() {
            Ok(gpu_info) => {
                return Response::create_response(serde_json::to_value(gpu_info).unwrap(), None);
            }
            Err(e) => {
                _err = format!("Failed to query_display_image: {:?}", e);
            }
        };
        Response::create_error_response(qmp_schema::QmpErrorClass::GenericError(_err), None)
    }

    fn device_add(&mut self, args: Box<qmp_schema::DeviceAddArgument>) -> Response {
        if args.id.is_empty() {
            return Response::create_error_response(
                qmp_schema::QmpErrorClass::GenericError("Device id is empty".to_string()),
                None,
            );
        }

        if let Err(e) = self.check_device_id_existed_simple(&args.id) {
            return Response::create_error_response(
                qmp_schema::QmpErrorClass::GenericError(e.to_string()),
                None,
            );
        }

        let driver = args.driver.as_str();
        let vm_config = self.get_vm_config();
        let mut locked_vmconfig = vm_config.lock().unwrap();
        // QMP hotplug does not run the startup memory compatibility checks.
        if driver.starts_with("vhost-user-") {
            if let Err(e) = locked_vmconfig.check_vhost_user_memory() {
                return Response::create_error_response(
                    qmp_schema::QmpErrorClass::GenericError(e.to_string()),
                    None,
                );
            }
        }
        let mut vm_config_clone = locked_vmconfig.clone();
        match driver {
            "virtio-blk-pci" => {
                let cfg_args = locked_vmconfig.add_device_config(args.as_ref());
                if let Err(e) = self.add_virtio_pci_blk(&mut vm_config_clone, &cfg_args, true) {
                    error!("{:?}", e);
                    locked_vmconfig.del_device_by_id(&args.id);
                    let err_str = format!("Failed to add virtio pci blk: {}", e);
                    return Response::create_error_response(
                        qmp_schema::QmpErrorClass::GenericError(err_str),
                        None,
                    );
                }
            }
            #[cfg(feature = "virtio_scsi")]
            "virtio-scsi-pci" => {
                let cfg_args = locked_vmconfig.add_device_config(args.as_ref());
                if let Err(e) = self.add_virtio_pci_scsi(&mut vm_config_clone, &cfg_args, true) {
                    error!("{:?}", e);
                    locked_vmconfig.del_device_by_id(&args.id);
                    let err_str = format!("Failed to add virtio scsi controller: {}", e);
                    return Response::create_error_response(
                        qmp_schema::QmpErrorClass::GenericError(err_str),
                        None,
                    );
                }
            }
            #[cfg(feature = "vhostuser_block")]
            "vhost-user-blk-pci" => {
                let cfg_args = locked_vmconfig.add_device_config(args.as_ref());
                if let Err(e) = self.add_vhost_user_blk_pci(&mut vm_config_clone, &cfg_args, true) {
                    error!("{:?}", e);
                    locked_vmconfig.del_device_by_id(&args.id);
                    let err_str = format!("Failed to add vhost user blk pci: {}", e);
                    return Response::create_error_response(
                        qmp_schema::QmpErrorClass::GenericError(err_str),
                        None,
                    );
                }
            }
            #[cfg(feature = "vhostuser_vsock")]
            "vhost-user-vsock-pci" => {
                let cfg_args = locked_vmconfig.add_device_config(args.as_ref());
                if let Err(e) = self.add_vhost_user_vsock_pci(&mut vm_config_clone, &cfg_args, true)
                {
                    error!("{:?}", e);
                    locked_vmconfig.del_device_by_id(&args.id);
                    let err_str = format!("Failed to add vhost user vsock pci: {}", e);
                    return Response::create_error_response(
                        qmp_schema::QmpErrorClass::GenericError(err_str),
                        None,
                    );
                }
            }
            #[cfg(feature = "vhostuser_input")]
            "vhost-user-input-pci" => {
                let cfg_args = locked_vmconfig.add_device_config(args.as_ref());
                if let Err(e) = self.add_vhost_user_input_pci(&mut vm_config_clone, &cfg_args, true)
                {
                    error!("{:?}", e);
                    locked_vmconfig.del_device_by_id(&args.id);
                    let err_str = format!("Failed to add vhost user input pci: {}", e);
                    return Response::create_error_response(
                        qmp_schema::QmpErrorClass::GenericError(err_str),
                        None,
                    );
                }
            }
            "virtio-net-pci" => {
                let cfg_args = locked_vmconfig.add_device_config(args.as_ref());
                if let Err(e) = self.add_virtio_pci_net(&mut vm_config_clone, &cfg_args, true) {
                    error!("{:?}", e);
                    locked_vmconfig.del_device_by_id(&args.id);
                    let err_str = format!("Failed to add virtio pci net: {}", e);
                    return Response::create_error_response(
                        qmp_schema::QmpErrorClass::GenericError(err_str),
                        None,
                    );
                }
            }
            #[cfg(feature = "vfio_device")]
            "vfio-pci" => {
                let cfg_args = locked_vmconfig.add_device_config(args.as_ref());
                if let Err(e) = self.add_vfio_device(&cfg_args, true) {
                    error!("{:?}", e);
                    locked_vmconfig.del_device_by_id(&args.id);
                    return Response::create_error_response(
                        qmp_schema::QmpErrorClass::GenericError(e.to_string()),
                        None,
                    );
                }
            }
            "usb-kbd" | "usb-tablet" | "usb-consumer" | "usb-camera" | "usb-host"
            | "usb-storage" | "usb-uas" => {
                let cfg_args = locked_vmconfig.add_device_config(args.as_ref());
                if let Err(e) = self.add_usb_device(&mut vm_config_clone, &cfg_args) {
                    error!("{:?}", e);
                    locked_vmconfig.del_device_by_id(&args.id);
                    return Response::create_error_response(
                        qmp_schema::QmpErrorClass::GenericError(e.to_string()),
                        None,
                    );
                }
                return Response::create_empty_response();
            }
            #[cfg(target_arch = "x86_64")]
            "generic-x86-cpu" => {
                if let Err(e) = self.plug_cpu_device(args.as_ref()) {
                    error!("{:?}", e);
                    return Response::create_error_response(
                        qmp_schema::QmpErrorClass::GenericError(e.to_string()),
                        None,
                    );
                }
                return Response::create_empty_response();
            }
            _ => {
                let err_str = format!("Failed to add device: Driver {} is not support", driver);
                return Response::create_error_response(
                    qmp_schema::QmpErrorClass::GenericError(err_str),
                    None,
                );
            }
        }
        drop(locked_vmconfig);

        // It's safe to call get_pci_host().unwrap() because it has been checked before.
        let locked_pci_host = self.get_pci_host().unwrap().lock().unwrap();
        if let Some((bus, dev)) =
            PciBus::find_attached_bus(&locked_pci_host.child_bus().unwrap(), &args.id)
        {
            match handle_plug(&bus, &dev) {
                Ok(()) => Response::create_empty_response(),
                Err(e) => {
                    if let Err(e) = PciBus::detach_device(&bus, &dev) {
                        error!("{:?}", e);
                        error!("Failed to detach device");
                    }
                    let err_str = format!("Failed to plug device: {}", e);
                    Response::create_error_response(
                        qmp_schema::QmpErrorClass::GenericError(err_str),
                        None,
                    )
                }
            }
        } else {
            Response::create_error_response(
                qmp_schema::QmpErrorClass::GenericError(
                    "Failed to add device: Bus not found".to_string(),
                ),
                None,
            )
        }
    }

    fn device_del(&mut self, device_id: String) -> Response {
        if device_id.is_empty() {
            return Response::create_error_response(
                qmp_schema::QmpErrorClass::GenericError("Device id is empty".to_string()),
                None,
            );
        }

        let pci_host = match self.get_pci_host() {
            Ok(host) => host,
            Err(e) => {
                return Response::create_error_response(
                    qmp_schema::QmpErrorClass::GenericError(e.to_string()),
                    None,
                )
            }
        };

        let locked_pci_host = pci_host.lock().unwrap();
        if let Some((bus, dev)) =
            PciBus::find_attached_bus(&locked_pci_host.child_bus().unwrap(), &device_id)
        {
            return match handle_unplug_pci_request(&bus, &dev) {
                Ok(()) => {
                    let locked_dev = dev.lock().unwrap();
                    let dev_id = &locked_dev.name();
                    drop(locked_pci_host);
                    self.del_bootindex_devices(dev_id);
                    if let Some(net_device) = self.base.net_devs.remove(&device_id) {
                        if let Ok(mut d) = net_device.lock() {
                            if let Some(net) = d.as_any_mut().downcast_mut::<Net>() {
                                crate::apply_mmds_to_net_dev(net, None);
                            }
                        }
                    }
                    let vm_config = self.get_vm_config();
                    let mut locked_config = vm_config.lock().unwrap();
                    locked_config.del_device_by_id(&device_id);
                    drop(locked_config);
                    Response::create_empty_response()
                }
                Err(e) => Response::create_error_response(
                    qmp_schema::QmpErrorClass::GenericError(e.to_string()),
                    None,
                ),
            };
        }
        drop(locked_pci_host);

        // Assume it is a cpu device, try to find this device in cpu device.
        #[cfg(target_arch = "x86_64")]
        if let Some(cpu_id) = self.find_cpu_id_by_device_id(&device_id) {
            return match self.remove_vcpu_device(cpu_id) {
                Ok(()) => Response::create_empty_response(),
                Err(e) => Response::create_error_response(
                    qmp_schema::QmpErrorClass::GenericError(e.to_string()),
                    None,
                ),
            };
        }

        // The device is not a pci device and not a cpu device, assume it is a usb device.
        match self.handle_unplug_usb_request(device_id) {
            Ok(()) => Response::create_empty_response(),
            Err(e) => Response::create_error_response(
                qmp_schema::QmpErrorClass::GenericError(e.to_string()),
                None,
            ),
        }
    }

    fn blockdev_add(&self, args: Box<qmp_schema::BlockDevAddArgument>) -> Response {
        let config = match parse_blockdev(&args) {
            Ok(config) => config,
            Err(e) => {
                error!("{:?}", e);
                return Response::create_error_response(
                    qmp_schema::QmpErrorClass::GenericError(e.to_string()),
                    None,
                );
            }
        };

        // Register drive backend file for hotplug drive.
        if let Err(e) = self.register_drive_file(
            &config.id,
            &args.file.filename,
            config.readonly,
            config.direct,
        ) {
            error!("{:?}", e);
            return Response::create_error_response(
                qmp_schema::QmpErrorClass::GenericError(e.to_string()),
                None,
            );
        }
        match self
            .get_vm_config()
            .lock()
            .unwrap()
            .add_drive_with_config(config)
        {
            Ok(()) => Response::create_empty_response(),
            Err(e) => {
                error!("{:?}", e);
                // It's safe to unwrap as the path has been registered.
                self.unregister_drive_file(&args.file.filename).unwrap();
                Response::create_error_response(
                    qmp_schema::QmpErrorClass::GenericError(e.to_string()),
                    None,
                )
            }
        }
    }

    fn blockdev_del(&self, node_name: String) -> Response {
        match self
            .get_vm_config()
            .lock()
            .unwrap()
            .del_drive_by_id(&node_name)
        {
            Ok(path) => {
                // It's safe to unwrap as the path has been registered.
                self.unregister_drive_file(&path).unwrap();
                Response::create_empty_response()
            }
            Err(e) => Response::create_error_response(
                qmp_schema::QmpErrorClass::GenericError(e.to_string()),
                None,
            ),
        }
    }

    fn chardev_add(&mut self, args: qmp_schema::CharDevAddArgument) -> Response {
        let config = match get_chardev_config(args) {
            Ok(conf) => conf,
            Err(e) => {
                return Response::create_error_response(
                    qmp_schema::QmpErrorClass::GenericError(e.to_string()),
                    None,
                );
            }
        };

        if let Err(e) = config.check() {
            return Response::create_error_response(
                qmp_schema::QmpErrorClass::GenericError(e.to_string()),
                None,
            );
        }

        match self
            .get_vm_config()
            .lock()
            .unwrap()
            .add_chardev_with_config(config)
        {
            Ok(()) => Response::create_empty_response(),
            Err(e) => Response::create_error_response(
                qmp_schema::QmpErrorClass::GenericError(e.to_string()),
                None,
            ),
        }
    }

    fn chardev_remove(&mut self, id: String) -> Response {
        match self.get_vm_config().lock().unwrap().del_chardev_by_id(&id) {
            Ok(()) => Response::create_empty_response(),
            Err(e) => Response::create_error_response(
                qmp_schema::QmpErrorClass::GenericError(e.to_string()),
                None,
            ),
        }
    }

    fn netdev_add(&mut self, args: Box<qmp_schema::NetDevAddArgument>) -> Response {
        let config = match get_netdev_config(args) {
            Ok(conf) => conf,
            Err(e) => {
                return Response::create_error_response(
                    qmp_schema::QmpErrorClass::GenericError(e.to_string()),
                    None,
                );
            }
        };

        let vm_config = self.get_vm_config();
        let mut locked_vmconfig = vm_config.lock().unwrap();
        // virtio-net-pci uses a netdev backend, so the driver check cannot cover it.
        if config.netdev_type == "vhost-user" {
            if let Err(e) = locked_vmconfig.check_vhost_user_memory() {
                return Response::create_error_response(
                    qmp_schema::QmpErrorClass::GenericError(e.to_string()),
                    None,
                );
            }
        }

        match locked_vmconfig.add_netdev_with_config(config) {
            Ok(()) => Response::create_empty_response(),
            Err(e) => Response::create_error_response(
                qmp_schema::QmpErrorClass::GenericError(e.to_string()),
                None,
            ),
        }
    }

    fn netdev_del(&mut self, id: String) -> Response {
        match self.get_vm_config().lock().unwrap().del_netdev_by_id(&id) {
            Ok(()) => Response::create_empty_response(),
            Err(e) => Response::create_error_response(
                qmp_schema::QmpErrorClass::GenericError(e.to_string()),
                None,
            ),
        }
    }

    fn netdev_replace(&mut self, args: NetDevReplaceArgument) -> Response {
        let net_dev = self.base.net_devs.get(&args.id);
        if net_dev.is_none() {
            return Response::create_error_response(
                qmp_schema::QmpErrorClass::DeviceNotFound(format!("no net dev {}", args.id)),
                None,
            );
        }

        let mut locked_dev = net_dev.unwrap().lock().unwrap();
        any_typecast_mut(&mut *locked_dev).map_or(
            Response::create_error_response(
                qmp_schema::QmpErrorClass::GenericError(format!(
                    "net device {} not support tap replacement",
                    args.id
                )),
                None,
            ),
            |net: &mut Net| match net.update_netdev_cfg(args.ifname, args.path, args.macnat) {
                Ok(()) => Response::create_empty_response(),
                Err(e) => Response::create_error_response(
                    qmp_schema::QmpErrorClass::GenericError(e.to_string()),
                    None,
                ),
            },
        )
    }

    fn netlink_set(&self, args: NetLinkSetArgument) -> Response {
        let net_dev = self.base.net_devs.get(&args.id);
        if net_dev.is_none() {
            return Response::create_error_response(
                qmp_schema::QmpErrorClass::DeviceNotFound(format!("no net dev {}", args.id)),
                None,
            );
        }

        let mut locked_dev = net_dev.unwrap().lock().unwrap();
        any_typecast_mut(&mut *locked_dev).map_or(
            Response::create_error_response(
                qmp_schema::QmpErrorClass::GenericError(format!(
                    "net device {} not support link status set",
                    args.id
                )),
                None,
            ),
            |net: &mut Net| match net.set_link_status(args.up) {
                Ok(()) => Response::create_empty_response(),
                Err(e) => Response::create_error_response(
                    qmp_schema::QmpErrorClass::GenericError(e.to_string()),
                    None,
                ),
            },
        )
    }

    #[cfg(feature = "usb_camera")]
    fn cameradev_add(&mut self, args: qmp_schema::CameraDevAddArgument) -> Response {
        let config = match get_cameradev_config(args) {
            Ok(conf) => conf,
            Err(e) => {
                return Response::create_error_response(
                    qmp_schema::QmpErrorClass::GenericError(e.to_string()),
                    None,
                );
            }
        };

        match self
            .get_vm_config()
            .lock()
            .unwrap()
            .add_cameradev_with_config(config)
        {
            Ok(()) => Response::create_empty_response(),
            Err(e) => Response::create_error_response(
                qmp_schema::QmpErrorClass::GenericError(e.to_string()),
                None,
            ),
        }
    }

    #[cfg(feature = "usb_camera")]
    fn cameradev_del(&mut self, id: String) -> Response {
        match self
            .get_vm_config()
            .lock()
            .unwrap()
            .del_cameradev_by_id(&id)
        {
            Ok(()) => Response::create_empty_response(),
            Err(e) => Response::create_error_response(
                qmp_schema::QmpErrorClass::GenericError(e.to_string()),
                None,
            ),
        }
    }

    fn set_viomem(&mut self, args: Box<qmp_schema::SetViomemArgument>) -> Response {
        let requested_size = match parse_size(&args.requested_size) {
            Ok(rs) => rs,
            Err(_) => {
                return Response::create_error_response(
                    qmp_schema::QmpErrorClass::GenericError(
                        "Invalid set-viomem arguments".to_string(),
                    ),
                    None,
                )
            }
        };

        match virtio::qmp_set_viomem(&args.id, requested_size) {
            Ok(_) => Response::create_empty_response(),
            Err(e) => {
                error!(
                    "Failed to set viomem@{} requested size to {}, {:?}",
                    args.id, requested_size, e
                );
                Response::create_error_response(
                    qmp_schema::QmpErrorClass::GenericError(e.to_string()),
                    None,
                )
            }
        }
    }

    fn get_viomem(&self, args: Box<qmp_schema::GetViomemArgument>) -> Response {
        match virtio::qmp_get_viomem(&args.id) {
            Ok(value) => Response::create_response(value, None),
            Err(e) => {
                error!("Failed to get viomem@{} information, {:?}", args.id, e);
                Response::create_error_response(
                    qmp_schema::QmpErrorClass::GenericError(e.to_string()),
                    None,
                )
            }
        }
    }

    #[cfg(all(target_env = "ohos", feature = "ohui_srv"))]
    fn query_ohui_status(&self) -> Response {
        if let Some(server) = &self.ohui_server {
            Response::create_response(serde_json::to_value(server.get_status()).unwrap(), None)
        } else {
            Response::create_response(serde_json::to_value(OhuiStatus::undefined).unwrap(), None)
        }
    }

    #[cfg(any(feature = "scream", feature = "virtio_snd"))]
    fn switch_audio_record(&self, authorized: String) -> Response {
        match authorized.as_str() {
            "on" => set_record_authority(true),
            "off" => set_record_authority(false),
            _ => {
                let err_str = format!("Failed to set audio capture authority: {:?}", authorized);
                return Response::create_error_response(
                    qmp_schema::QmpErrorClass::GenericError(err_str),
                    None,
                );
            }
        }
        Response::create_empty_response()
    }

    fn getfd(&self, fd_name: String, if_fd: Option<RawFd>) -> Response {
        if let Some(fd) = if_fd {
            QmpChannel::set_fd(fd_name, fd);
            Response::create_empty_response()
        } else {
            let err_resp =
                qmp_schema::QmpErrorClass::GenericError("Invalid SCM message".to_string());
            Response::create_error_response(err_resp, None)
        }
    }

    fn update_region(&mut self, args: UpdateRegionArgument) -> Response {
        if args.size >= MAX_REGION_SIZE {
            let err_resp = qmp_schema::QmpErrorClass::GenericError(format!(
                "Region size {} is out of range",
                args.size
            ));
            return Response::create_error_response(err_resp, None);
        }
        #[derive(Default)]
        struct DummyDevice {
            head: u64,
        }

        impl DummyDevice {
            fn read(&mut self, data: &mut [u8], _base: GuestAddress, _offset: u64) -> bool {
                if data.len() != std::mem::size_of::<u64>() {
                    return false;
                }

                for (i, data) in data.iter_mut().enumerate().take(std::mem::size_of::<u64>()) {
                    // i is less than 8, multiply will not overflow.
                    *data = (self.head >> (8 * i)) as u8;
                }
                true
            }

            fn write(&mut self, data: &[u8], _addr: GuestAddress, _offset: u64) -> bool {
                if data.len() != std::mem::size_of::<u64>() {
                    return false;
                }

                let val = match u64::from_bytes(data) {
                    None => {
                        error!("DummyDevice: cannot read u64 from data");
                        return false;
                    }
                    Some(v) => v,
                };
                self.head = match val.checked_mul(2) {
                    None => {
                        error!("DummyDevice: val({}) * 2 is overflow", val);
                        return false;
                    }
                    Some(v) => v,
                };
                true
            }
        }

        let dummy_dev = Arc::new(Mutex::new(DummyDevice::default()));
        let dummy_dev_clone = dummy_dev.clone();
        let read_ops = move |data: &mut [u8], addr: GuestAddress, offset: u64| -> bool {
            let mut device_locked = dummy_dev_clone.lock().unwrap();
            device_locked.read(data, addr, offset)
        };
        let dummy_dev_clone = dummy_dev;
        let write_ops = move |data: &[u8], addr: GuestAddress, offset: u64| -> bool {
            let mut device_locked = dummy_dev_clone.lock().unwrap();
            device_locked.write(data, addr, offset)
        };

        let dummy_dev_ops = RegionOps {
            read: Arc::new(read_ops),
            write: Arc::new(write_ops),
        };

        let mut fd = None;
        if args.region_type.eq("rom_device_region") || args.region_type.eq("ram_device_region") {
            if let Some(file_name) = args.device_fd_path {
                fd = Some(Arc::new(
                    std::fs::OpenOptions::new()
                        .read(true)
                        .write(true)
                        .open(file_name)
                        .unwrap(),
                ));
            }
        }

        let region;
        match args.region_type.as_str() {
            "io_region" => {
                region = Region::init_io_region(args.size, dummy_dev_ops, "UpdateRegionTest");
                if args.ioeventfd.is_some() && args.ioeventfd.unwrap() {
                    let ioeventfds = vec![RegionIoEventFd {
                        fd: Arc::new(create_new_eventfd().unwrap()),
                        addr_range: AddressRange::from((
                            0,
                            args.ioeventfd_size.unwrap_or_default(),
                        )),
                        data_match: args.ioeventfd_data.is_some(),
                        data: args.ioeventfd_data.unwrap_or_default(),
                    }];
                    region.set_ioeventfds(&ioeventfds);
                }
            }
            "rom_device_region" => {
                region = Region::init_rom_device_region(
                    Arc::new(
                        HostMemMapping::new(
                            GuestAddress(args.offset),
                            None,
                            args.size,
                            fd.map(FileBackend::new_common),
                            false,
                            true,
                            true,
                        )
                        .unwrap(),
                    ),
                    dummy_dev_ops,
                    "RomDeviceRegionTest",
                );
            }
            "ram_device_region" => {
                region = Region::init_ram_device_region(
                    Arc::new(
                        HostMemMapping::new(
                            GuestAddress(args.offset),
                            None,
                            args.size,
                            fd.map(FileBackend::new_common),
                            false,
                            true,
                            false,
                        )
                        .unwrap(),
                    ),
                    "RamdeviceregionTest",
                );
            }
            _ => {
                return Response::create_error_response(
                    qmp_schema::QmpErrorClass::GenericError("invalid rergion_type".to_string()),
                    None,
                );
            }
        };

        if i32::try_from(args.priority).is_err() {
            return Response::create_error_response(
                qmp_schema::QmpErrorClass::GenericError("priority illegal".to_string()),
                None,
            );
        }
        region.set_priority(args.priority as i32);
        if let Some(read_only) = args.romd {
            if region.set_rom_device_romd(read_only).is_err() {
                return Response::create_error_response(
                    qmp_schema::QmpErrorClass::GenericError(
                        "set_rom_device_romd failed".to_string(),
                    ),
                    None,
                );
            }
        }

        let sys_mem = self.get_sys_mem();
        match args.update_type.as_str() {
            "add" => {
                if sys_mem.root().add_subregion(region, args.offset).is_err() {
                    return Response::create_error_response(
                        qmp_schema::QmpErrorClass::GenericError("add subregion failed".to_string()),
                        None,
                    );
                }
            }
            "delete" => {
                region.set_offset(GuestAddress(args.offset));
                if sys_mem.root().delete_subregion(&region).is_err() {
                    return Response::create_error_response(
                        qmp_schema::QmpErrorClass::GenericError(
                            "delete subregion failed".to_string(),
                        ),
                        None,
                    );
                }
            }
            _ => {
                return Response::create_error_response(
                    qmp_schema::QmpErrorClass::GenericError("invalid update_type".to_string()),
                    None,
                )
            }
        };

        Response::create_empty_response()
    }

    fn input_event(&self, key: String, value: String) -> Response {
        match send_input_event(key, value) {
            Ok(()) => Response::create_empty_response(),
            Err(e) => Response::create_error_response(
                qmp_schema::QmpErrorClass::GenericError(e.to_string()),
                None,
            ),
        }
    }

    fn human_monitor_command(&self, args: qmp_schema::HumanMonitorCmdArgument) -> Response {
        let cmd_args: Vec<&str> = args.command_line.split(' ').collect();
        match cmd_args[0] {
            "drive_add" => {
                // The drive_add command has three arguments split by space:
                // "drive_add dummy file=/path/to/file,format=raw,if=none,id=drive-id..."
                // The 'dummy' here is a placeholder for pci address which is not needed for drive.
                if cmd_args.len() != 3 {
                    return Response::create_error_response(
                        qmp_schema::QmpErrorClass::GenericError(
                            "Invalid number of arguments".to_string(),
                        ),
                        None,
                    );
                }
                let drive_cfg = match self.get_vm_config().lock().unwrap().add_drive(cmd_args[2]) {
                    Ok(cfg) => cfg,
                    Err(ref e) => {
                        return Response::create_error_response(
                            qmp_schema::QmpErrorClass::GenericError(e.to_string()),
                            None,
                        );
                    }
                };
                if let Err(e) = self.register_drive_file(
                    &drive_cfg.id,
                    &drive_cfg.path_on_host,
                    drive_cfg.readonly,
                    drive_cfg.direct,
                ) {
                    error!("{:?}", e);
                    return Response::create_error_response(
                        qmp_schema::QmpErrorClass::GenericError(e.to_string()),
                        None,
                    );
                }
            }
            "drive_del" => {
                // The drive_del command has two arguments split by space:
                // "drive_del drive-id"
                if cmd_args.len() != 2 {
                    return Response::create_error_response(
                        qmp_schema::QmpErrorClass::GenericError(
                            "Invalid number of arguments".to_string(),
                        ),
                        None,
                    );
                }
                return self.blockdev_del(cmd_args[1].to_string());
            }
            "info" => {
                // Only support to query snapshots information by:
                // "info snapshots"
                if cmd_args.len() != 2 {
                    return Response::create_error_response(
                        qmp_schema::QmpErrorClass::GenericError(
                            "Invalid number of arguments".to_string(),
                        ),
                        None,
                    );
                }
                if cmd_args[1] != "snapshots" {
                    return Response::create_error_response(
                        qmp_schema::QmpErrorClass::GenericError(format!(
                            "Unsupported command: {} {}",
                            cmd_args[0], cmd_args[1]
                        )),
                        None,
                    );
                }

                let qcow2_list = QCOW2_LIST.lock().unwrap();
                if qcow2_list.is_empty() {
                    return Response::create_response(
                        serde_json::to_value("There is no snapshot available.\r\n").unwrap(),
                        None,
                    );
                }

                let mut info_str = "List of snapshots present on all disks:\r\n".to_string();
                // Note: VM state is "None" in disk snapshots. It's used for vm snapshots which we
                // don't support.
                let vmstate_str = "None\r\n".to_string();
                info_str += &vmstate_str;

                for (drive_name, qcow2driver) in qcow2_list.iter() {
                    let dev_str = format!(
                        "\r\nList of partial (non-loadable) snapshots on \'{}\':\r\n",
                        drive_name
                    );
                    let snap_infos = qcow2driver.lock().unwrap().list_snapshots();
                    info_str += &(dev_str + &snap_infos);
                }

                return Response::create_response(serde_json::to_value(info_str).unwrap(), None);
            }
            _ => {
                return Response::create_error_response(
                    qmp_schema::QmpErrorClass::GenericError(format!(
                        "Unsupported command: {}",
                        cmd_args[0]
                    )),
                    None,
                );
            }
        }
        Response::create_empty_response()
    }

    fn blockdev_snapshot_internal_sync(
        &self,
        args: qmp_schema::BlockdevSnapshotInternalArgument,
    ) -> Response {
        let qcow2_list = QCOW2_LIST.lock().unwrap();
        let qcow2driver = qcow2_list.get(&args.device);
        if qcow2driver.is_none() {
            return Response::create_error_response(
                qmp_schema::QmpErrorClass::DeviceNotFound(format!(
                    "No device drive named {} while creating snapshot {}",
                    args.device, args.name
                )),
                None,
            );
        }

        // Do not unlock or drop the locked_status in this function.
        let status = qcow2driver.unwrap().lock().unwrap().get_status();
        let mut locked_status = status.lock().unwrap();
        *locked_status = BlockStatus::Snapshot;

        let vm_clock_nsec = EventLoop::get_ctx(None)
            .unwrap()
            .get_virtual_clock()
            .as_nanos() as u64;
        if let Err(e) = qcow2driver
            .unwrap()
            .lock()
            .unwrap()
            .create_snapshot(args.name.clone(), vm_clock_nsec)
        {
            return Response::create_error_response(
                qmp_schema::QmpErrorClass::GenericError(format!(
                    "Device {} Creates snapshot {} error: {}.",
                    args.device, args.name, e
                )),
                None,
            );
        }

        Response::create_empty_response()
    }

    fn blockdev_snapshot_delete_internal_sync(
        &self,
        args: qmp_schema::BlockdevSnapshotInternalArgument,
    ) -> Response {
        let qcow2_list = QCOW2_LIST.lock().unwrap();
        let qcow2driver = qcow2_list.get(&args.device);
        if qcow2driver.is_none() {
            return Response::create_error_response(
                qmp_schema::QmpErrorClass::DeviceNotFound(format!(
                    "No device drive named {} while deleting snapshot {}",
                    args.device, args.name
                )),
                None,
            );
        }

        // Do not unlock or drop the locked_status in this function.
        let status = qcow2driver.unwrap().lock().unwrap().get_status();
        let mut locked_status = status.lock().unwrap();
        *locked_status = BlockStatus::Snapshot;

        let result = qcow2driver
            .unwrap()
            .lock()
            .unwrap()
            .delete_snapshot(args.name.clone());
        match result {
            Ok(snap_info) => {
                Response::create_response(serde_json::to_value(snap_info).unwrap(), None)
            }
            Err(e) => Response::create_error_response(
                qmp_schema::QmpErrorClass::GenericError(format!(
                    "Device {} deletes snapshot {} error! {}",
                    args.device, args.name, e
                )),
                None,
            ),
        }
    }

    fn query_vcpu_reg(&self, args: qmp_schema::QueryVcpuRegArgument) -> Response {
        let vcpu = args.vcpu;
        let addr = match u64::from_str_radix(args.addr.as_str(), 16) {
            Ok(addr) => addr,
            _ => {
                return Response::create_error_response(
                    qmp_schema::QmpErrorClass::GenericError(
                        "address not in hexadecimal".to_string(),
                    ),
                    None,
                );
            }
        };

        if let Some(val) = self.get_vcpu_reg_val(addr, vcpu) {
            return Response::create_response(
                serde_json::to_value(format!("{:X}", val)).unwrap(),
                None,
            );
        }

        Response::create_error_response(
            qmp_schema::QmpErrorClass::GenericError("not supported or arguments error".to_string()),
            None,
        )
    }

    fn query_mem_gpa(&self, args: qmp_schema::QueryMemGpaArgument) -> Response {
        let gpa = match u64::from_str_radix(args.gpa.as_str(), 16) {
            Ok(gpa) => gpa,
            _ => {
                return Response::create_error_response(
                    qmp_schema::QmpErrorClass::GenericError(
                        "address not in hexadecimal".to_string(),
                    ),
                    None,
                );
            }
        };

        match self
            .machine_base()
            .sys_mem
            .read_object::<u32>(GuestAddress(gpa), AddressAttr::Ram)
        {
            Ok(val) => {
                Response::create_response(serde_json::to_value(format!("{:X}", val)).unwrap(), None)
            }
            _ => Response::create_error_response(
                qmp_schema::QmpErrorClass::GenericError(
                    "this gpa does not support query".to_string(),
                ),
                None,
            ),
        }
    }

    #[cfg(feature = "tpm")]
    fn tpm_reconnect(&mut self, args: qmp_schema::TpmReconnectArg) -> Response {
        for dev in self.get_sysbus_devices().values() {
            SYS_BUS_DEVICE!(dev, locked_busdev, sysbusdev);
            if sysbusdev.sysbusdev_base().dev_type == SysBusDevType::Tpm(TpmInterfaceType::Tis) {
                let tpm = locked_busdev.as_any_mut().downcast_mut::<TpmTis>().unwrap();
                match tpm.reconnect(args.path) {
                    Ok(()) => {
                        return Response::create_response(
                            serde_json::to_value("reconnect success".to_string()).unwrap(),
                            None,
                        )
                    }
                    Err(e) => {
                        return Response::create_error_response(
                            qmp_schema::QmpErrorClass::GenericError(format!(
                                "reconnect failed {:?}",
                                e
                            )),
                            None,
                        )
                    }
                }
            }
        }
        Response::create_error_response(
            qmp_schema::QmpErrorClass::GenericError("can not find a tpm device".to_string()),
            None,
        )
    }

    fn mmds_put(&self, args: qmp_schema::MmdsPutArgs) -> Response {
        self.base.mmds_put(args)
    }

    fn mmds_patch(&self, args: qmp_schema::MmdsPatchArgs) -> Response {
        self.base.mmds_patch(args)
    }

    fn mmds_get(&self) -> Response {
        self.base.mmds_get()
    }

    fn mmds_config(&self, args: qmp_schema::MmdsConfigArgs) -> Response {
        let vm_config = self.get_vm_config();
        let locked_vmconfig = vm_config.lock().unwrap();
        let filtered_network_interfaces: Vec<String> = args
            .network_interfaces
            .iter()
            .filter_map(|id| {
                if self.base.net_devs.contains_key(id) {
                    Some(id.clone())
                } else if let Some(netdev_cfg) = locked_vmconfig.netdevs.get(id) {
                    if netdev_cfg.vhost_type().is_some() {
                        warn!(
                            "Interface '{}' is a vhost device and MMDS is not supported on vhost interfaces; ignoring it",
                            id
                        );
                        None
                    } else {
                        Some(id.clone())
                    }
                } else {
                    Some(id.clone())
                }
            })
            .collect();
        drop(locked_vmconfig);

        let mut filtered_args = args.clone();
        filtered_args.network_interfaces = filtered_network_interfaces;

        if let Err(resp) = self.base.parse_and_update_mmds_config(&filtered_args) {
            return resp;
        }

        // Walk every tracked virtio-net-pci device and enable/disable MMDS.
        let store = self.base.mmds_store.clone();
        for (id, dev) in &self.base.net_devs {
            if let Ok(mut dev) = dev.lock() {
                if let Some(net) = dev.as_any_mut().downcast_mut::<Net>() {
                    let s = if filtered_args.network_interfaces.contains(id) {
                        Some(store.clone())
                    } else {
                        None
                    };
                    crate::apply_mmds_to_net_dev(net, s);
                }
            }
        }

        Response::create_empty_response()
    }
}

fn parse_blockdev(args: &BlockDevAddArgument) -> Result<DriveConfig> {
    let mut config = DriveConfig {
        id: args.node_name.clone(),
        drive_type: "none".to_string(),
        unit: None,
        path_on_host: args.file.filename.clone(),
        readonly: args.read_only.unwrap_or(false),
        direct: true,
        iops: args.iops,
        aio: args.file.aio,
        media: "disk".to_string(),
        discard: false,
        write_zeroes: WriteZeroesState::Off,
        format: DiskFormat::Raw,
        l2_cache_size: None,
        refcount_cache_size: None,
    };
    if args.cache.is_some() && !args.cache.as_ref().unwrap().direct.unwrap_or(true) {
        config.direct = false;
        config.aio = AioEngine::Off;
    }
    if let Some(media) = args.media.as_ref() {
        match media.as_str() {
            "disk" | "cdrom" => config.media = media.clone(),
            _ => bail!("Invalid media argument '{}', expect 'disk | cdrom'", media),
        }
    }
    if let Some(discard) = args.discard.as_ref() {
        config.discard = discard
            .as_str()
            .parse::<ExBool>()
            .with_context(|| {
                format!(
                    "Invalid discard argument '{}', expected 'unwrap' or 'ignore'",
                    discard
                )
            })?
            .into();
    }
    if let Some(detect_zeroes) = args.detect_zeroes.as_ref() {
        config.write_zeroes = detect_zeroes
            .as_str()
            .parse::<WriteZeroesState>()
            .with_context(|| {
                format!(
                    "Invalid write-zeroes argument '{}', expected 'on | off | unmap'",
                    detect_zeroes
                )
            })?;
    }
    if let Some(format) = args.driver.as_ref() {
        config.format = format.as_str().parse::<DiskFormat>()?;
    }
    if let Some(l2_cache) = args.l2_cache_size.as_ref() {
        let sz = memory_unit_conversion(l2_cache, M)
            .with_context(|| format!("Invalid l2 cache size: {}", l2_cache))?;
        config.l2_cache_size = Some(sz);
    }
    if let Some(rc_cache) = args.refcount_cache_size.as_ref() {
        let sz = memory_unit_conversion(rc_cache, M)
            .with_context(|| format!("Invalid refcount cache size: {}", rc_cache))?;
        config.refcount_cache_size = Some(sz);
    }
    config.check()?;
    config.check_path()?;
    Ok(config)
}

fn send_input_event(key: String, value: String) -> Result<()> {
    match key.as_str() {
        "keyboard" => {
            let vec: Vec<&str> = value.split(',').collect();
            if vec.len() != 2 {
                bail!("Invalid keyboard format: {}", value);
            }
            let keycode = vec[0].parse::<u16>()?;
            let down = vec[1].parse::<u8>()? == 1;
            key_event(keycode, down)?;
        }
        "pointer" => {
            let vec: Vec<&str> = value.split(',').collect();
            // There are four expected parameters for input_event,
            // includes: x, y, button and down.
            if vec.len() != 4 {
                bail!("Invalid pointer format: {}", value);
            }
            let x = vec[0].parse::<u32>()?;
            let y = vec[1].parse::<u32>()?;
            let btn = vec[2].parse::<u32>()?;
            let down = vec[3].parse::<u32>()?;
            input_move_abs(Axis::X, x)?;
            input_move_abs(Axis::Y, y)?;
            input_button(btn, down != 0)?;
            input_point_sync()?;
        }
        _ => {
            bail!("Invalid input type: {}", key);
        }
    };
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;
    use std::sync::{Arc, Mutex};

    use machine_manager::mmds::{parse_ipv4, MmdsConfig, MmdsData, MmdsStore, MmdsVersion};
    use machine_manager::qmp::qmp_schema;

    // Helper: build a store wired to a specific interface list.
    fn make_store_with_ifaces(ifaces: Vec<String>) -> Arc<Mutex<MmdsStore>> {
        let mut store = MmdsStore::new_default();
        store.config.network_interfaces = ifaces;
        Arc::new(Mutex::new(store))
    }

    // ── mmds_put logic ────────────────────────────────────────────────────────

    #[test]
    fn test_mmds_put_stores_data() {
        let store = Arc::new(Mutex::new(MmdsStore::new_default()));
        let data = MmdsData {
            instance_id: "inst-001".to_string(),
            env_id: "env-abc".to_string(),
            address: "10.0.0.1".to_string(),
            access_token_hash: None,
        };
        store.lock().unwrap().put(data).unwrap();
        let json = store.lock().unwrap().get_json();
        assert_eq!(json["instanceID"], "inst-001");
        assert_eq!(json["envID"], "env-abc");
        assert_eq!(json["address"], "10.0.0.1");
    }

    // ── mmds_patch logic ──────────────────────────────────────────────────────

    #[test]
    fn test_mmds_patch_updates_partial_fields() {
        let store = Arc::new(Mutex::new(MmdsStore::new_default()));
        {
            let mut s = store.lock().unwrap();
            s.put(MmdsData {
                instance_id: "original".to_string(),
                env_id: "env-orig".to_string(),
                address: "1.2.3.4".to_string(),
                access_token_hash: None,
            })
            .unwrap();
        }
        store
            .lock()
            .unwrap()
            .patch(serde_json::json!({"instanceID": "updated"}))
            .unwrap();
        let json = store.lock().unwrap().get_json();
        assert_eq!(json["instanceID"], "updated");
        assert_eq!(json["envID"], "env-orig");
    }

    // ── mmds_get logic ────────────────────────────────────────────────────────

    #[test]
    fn test_mmds_get_returns_json() {
        let store = Arc::new(Mutex::new(MmdsStore::new_default()));
        store
            .lock()
            .unwrap()
            .put(MmdsData {
                instance_id: "inst-get".to_string(),
                env_id: "env-get".to_string(),
                address: "5.6.7.8".to_string(),
                access_token_hash: None,
            })
            .unwrap();
        let json = store.lock().unwrap().get_json();
        assert_eq!(json["instanceID"], "inst-get");
    }

    // ── mmds_config version validation ────────────────────────────────────────

    #[test]
    fn test_mmds_config_version_v1_valid() {
        assert!(MmdsVersion::from_str("V1").is_ok());
    }

    #[test]
    fn test_mmds_config_version_v2_valid() {
        assert!(MmdsVersion::from_str("V2").is_ok());
    }

    #[test]
    fn test_mmds_config_version_invalid() {
        assert!(MmdsVersion::from_str("v1").is_err());
        assert!(MmdsVersion::from_str("V3").is_err());
        assert!(MmdsVersion::from_str("").is_err());
    }

    // ── mmds_config IPv4 validation ───────────────────────────────────────────

    #[test]
    fn test_mmds_config_ipv4_valid() {
        assert_eq!(parse_ipv4("169.254.169.254"), Some([169, 254, 169, 254]));
        assert_eq!(parse_ipv4("192.168.1.1"), Some([192, 168, 1, 1]));
    }

    #[test]
    fn test_mmds_config_ipv4_invalid() {
        assert!(parse_ipv4("not-an-ip").is_none());
        assert!(parse_ipv4("256.0.0.1").is_none());
        assert!(parse_ipv4("192.168.1").is_none());
        assert!(parse_ipv4("").is_none());
    }

    // ── mmds_config propagation logic ────────────────────────────────────────

    #[test]
    fn test_mmds_config_updates_store_config() {
        let store = make_store_with_ifaces(vec![]);
        {
            let mut s = store.lock().unwrap();
            s.config = MmdsConfig {
                version: MmdsVersion::V2,
                network_interfaces: vec!["eth0".to_string()],
                ipv4_address: [169, 254, 169, 254],
            };
        }
        let s = store.lock().unwrap();
        assert_eq!(s.config.version, MmdsVersion::V2);
        assert!(s.is_interface_enabled("eth0"));
        assert!(!s.is_interface_enabled("eth1"));
    }

    #[test]
    fn test_mmds_config_custom_ipv4_address() {
        let store = Arc::new(Mutex::new(MmdsStore::new_default()));
        let custom_ip = parse_ipv4("10.0.0.2").unwrap();
        store.lock().unwrap().config = MmdsConfig {
            version: MmdsVersion::V1,
            network_interfaces: vec![],
            ipv4_address: custom_ip,
        };
        assert_eq!(store.lock().unwrap().get_ipv4_address(), [10, 0, 0, 2]);
    }

    // ── MmdsConfigArgs construction (schema coverage) ────────────────────────

    #[test]
    fn test_mmds_config_args_construction() {
        let args = qmp_schema::MmdsConfigArgs {
            version: "V2".to_string(),
            network_interfaces: vec!["eth0".to_string()],
            ipv4_address: Some("169.254.169.254".to_string()),
        };
        assert_eq!(args.version, "V2");
        assert_eq!(args.network_interfaces, vec!["eth0"]);
    }

    #[test]
    fn test_mmds_put_args_construction() {
        let args = qmp_schema::MmdsPutArgs {
            instance_id: "inst-123".to_string(),
            env_id: "env-456".to_string(),
            address: "192.168.0.1".to_string(),
            access_token_hash: Some("hash-abc".to_string()),
        };
        assert_eq!(args.instance_id, "inst-123");
        assert!(args.access_token_hash.is_some());
    }

    #[test]
    fn test_mmds_patch_args_all_none() {
        let args = qmp_schema::MmdsPatchArgs {
            instance_id: None,
            env_id: None,
            address: None,
            access_token_hash: None,
        };
        // Patching with no fields should be a no-op (empty JSON object).
        let mut obj = serde_json::Map::new();
        if let Some(v) = args.instance_id {
            obj.insert("instanceID".to_string(), serde_json::Value::String(v));
        }
        assert!(obj.is_empty());
    }
}

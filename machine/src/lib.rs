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

#[cfg(target_arch = "aarch64")]
pub mod aarch64;
pub mod error;
pub mod standard_common;
#[cfg(target_arch = "x86_64")]
pub mod x86_64;

mod micro_common;
pub use crate::error::MachineError;
pub use micro_common::LightMachine;
pub use standard_common::StdMachine;

use std::collections::{BTreeMap, HashMap};
use std::fs::{remove_file, File};
use std::net::TcpListener;
use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixListener;
#[cfg(any(feature = "windows_emu_pid", feature = "vfio_device"))]
use std::path::Path;
use std::path::PathBuf;
use std::rc::Rc;
use std::str::FromStr;
use std::sync::{Arc, Barrier, Mutex, RwLock, Weak};
use std::thread;
#[cfg(feature = "windows_emu_pid")]
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use clap::Parser;
use log::{error, info, warn};
use vmm_sys_util::epoll::EventSet;
use vmm_sys_util::eventfd::EventFd;

#[cfg(all(target_env = "ohos", feature = "ohui_srv"))]
use address_space::FileBackend;
use address_space::{
    create_backend_mem, create_default_mem, register_ram_list, AddressAttr, AddressSpace,
    AliasRegionState, GuestAddress, RamRegionState, Region, RegionType, DEFAULT_RAM_REGION_NAME,
};
#[cfg(target_arch = "aarch64")]
use address_space::{register_ram_region, HostMemMapping};
use boot_loader::{load_linux, BootLoaderConfig};
#[cfg(target_arch = "x86_64")]
use boot_loader::{load_smbios_to_memory, ARCH_SMBIOS_BEGIN};
#[cfg(target_arch = "aarch64")]
use cpu::CPUFeatures;
use cpu::{
    ArchCPU, CPUBootConfig, CPUHypervisorOps, CPUInterface, CPUTopology, CpuLifecycleState,
    CpuTopology, CPU,
};
use devices::legacy::FwCfgOps;
#[cfg(feature = "pvpanic")]
use devices::misc::pvpanic::{PvPanicPci, PvpanicDevConfig};
#[cfg(feature = "scream")]
use devices::misc::scream::{Scream, ScreamConfig, ScreamState};
#[cfg(feature = "demo_device")]
use devices::pci::demo_device::{DemoDev, DemoDevConfig};
use devices::pci::{
    devices_register_pcidevops_type, register_pcidevops_type, PciBus, PciDevOps, PciHost, RootPort,
    RootPortConfig,
};
use devices::smbios::smbios_table::{build_smbios_ep30, SmbiosTable};
use devices::smbios::{SMBIOS_ANCHOR_FILE, SMBIOS_TABLE_FILE};
use devices::sysbus::{devices_register_sysbusdevops_type, SysBus};
#[cfg(feature = "virtio_serial")]
use devices::sysbus::{to_sysbusdevops, SysBusDevType};
#[cfg(feature = "usb_camera")]
use devices::usb::camera::{UsbCamera, UsbCameraConfig};
#[cfg(feature = "usb_consumer")]
use devices::usb::consumer::{UsbConsumer, UsbConsumerConfig};
#[cfg(feature = "usb_base")]
use devices::usb::keyboard::{UsbKeyboard, UsbKeyboardConfig};
#[cfg(feature = "usb_storage")]
use devices::usb::storage::{UsbStorage, UsbStorageConfig};
#[cfg(feature = "usb_base")]
use devices::usb::tablet::{UsbTablet, UsbTabletConfig};
#[cfg(feature = "usb_uas")]
use devices::usb::uas::{UsbUas, UsbUasConfig};
#[cfg(feature = "usb_host")]
use devices::usb::usbhost::UsbHostConfig;
#[cfg(any(feature = "usb_base", feature = "usb_host"))]
use devices::usb::xhci::xhci_async::{send_async_xhci_cmd, XhciAsyncCmd};
#[cfg(feature = "usb_base")]
use devices::usb::xhci::xhci_controller::XhciController;
#[cfg(all(feature = "usb_base", target_arch = "aarch64"))]
use devices::usb::xhci::xhci_mmio::{XhciMmioConfig, XhciMmioDevice};
#[cfg(feature = "usb_base")]
use devices::usb::xhci::xhci_pci::{XhciPciConfig, XhciPciDevice};
#[cfg(feature = "usb_base")]
use devices::usb::UsbDevice;
#[cfg(target_arch = "aarch64")]
use devices::InterruptController;
#[cfg(feature = "virtio_serial")]
use devices::SYS_BUS_DEVICE;
use devices::{convert_bus_ref, Bus, Device, PCI_BUS};
#[cfg(feature = "virtio_scsi")]
use devices::{
    ScsiBus::get_scsi_key,
    ScsiDisk::{ScsiDevConfig, ScsiDevice},
};
use hypervisor::{kvm::KvmHypervisor, test::TestHypervisor, HypervisorOps};
use machine_manager::check_arg_exist;
#[cfg(any(
    feature = "vhost_vsock",
    feature = "virtio_balloon",
    feature = "virtio_mem",
    feature = "virtio_pmem",
    feature = "virtio_serial",
    feature = "virtio_input",
    feature = "virtio_multitouch",
    feature = "vhostuser_fs",
    feature = "vhostuser_block",
    feature = "vhostuser_gpu"
))]
use machine_manager::check_arg_nonexist;
#[cfg(feature = "usb_camera")]
use machine_manager::config::get_cameradev_by_id;
#[cfg(feature = "vhostuser_net")]
use machine_manager::config::get_chardev_socket_path;
#[cfg(feature = "usb_base")]
use machine_manager::config::get_class_type;
#[cfg(any(feature = "virtio_gpu", feature = "virtio_serial"))]
use machine_manager::config::ConfigCheck;
use machine_manager::config::{
    complete_numa_node, get_pci_bdf, get_value_of_parameter, parse_numa_distance, parse_numa_mem,
    str_slip_to_clap, BootIndexInfo, BootSource, DriveConfig, DriveFile, IncomingConfig,
    MachineMemConfig, MigrateMode, NetworkInterfaceConfig, NumaNode, NumaNodes, PciBdf,
    SerialConfig, VmConfig, FAST_UNPLUG_ON, MAX_VIRTIO_QUEUE,
};
#[cfg(feature = "virtio_serial")]
use machine_manager::config::{VirtioSerialInfo, VirtioSerialPortCfg};
use machine_manager::event_loop::EventLoop;
use machine_manager::machine::{
    HypervisorType, MachineInterface, MachineLifecycle, VmState, VM_LIFECYCLE_RETRY_INTERVAL,
};
use machine_manager::mmds::{parse_ipv4, MmdsConfig, MmdsData, MmdsStore, MmdsVersion};
use machine_manager::notifier::pause_notify;
use machine_manager::qmp::{qmp_response::Response, qmp_schema};
use migration::protocol::FileFormat;
use migration::snapshot::MEMORY_PATH_SUFFIX;
use migration::{MigrateOps, MigrationManager, MigrationStatus, RestoreMode};
#[cfg(feature = "windows_emu_pid")]
use ui::console::{get_run_stage, VmRunningStage};
use util::arg_parser;
use util::file::{clear_file, lock_file, unlock_file};
use util::loop_context::{
    gen_delete_notifiers, EventNotifier, NotifierCallback, NotifierOperation,
};
use util::seccomp::{BpfRule, SeccompOpt, SyscallFilter};
use util::{
    bitmap::{bitmap_page_size, set_dense_bitmap_bit},
    unix::{host_page_size, PagemapBatchReader},
};
#[cfg(feature = "vfio_device")]
use vfio::{vfio_register_pcidevops_type, VfioConfig, VfioDevice, VfioPciDevice, KVM_DEVICE_FD};
#[cfg(feature = "vhostuser_fs")]
use virtio::vhost;
#[cfg(feature = "virtio_mem")]
use virtio::MemoryConfig;
#[cfg(feature = "virtio_scsi")]
use virtio::ScsiCntlr::{scsi_cntlr_create_scsi_bus, ScsiCntlr, ScsiCntlrConfig};
#[cfg(any(feature = "vhost_vsock", feature = "vhost_net"))]
use virtio::VhostKern;
#[cfg(any(
    feature = "vhostuser_block",
    feature = "vhostuser_net",
    feature = "vhostuser_gpu",
    feature = "vhostuser_vsock",
    feature = "vhostuser_input"
))]
use virtio::VhostUser;
#[cfg(feature = "vhostuser_fs")]
use virtio::VhostUser::FsState;
#[cfg(all(target_env = "ohos", feature = "ohui_srv"))]
use virtio::VirtioDeviceQuirk;
#[cfg(any(
    feature = "vhost_vsock",
    feature = "virtio_pmem",
    feature = "virtio_serial"
))]
use virtio::VirtioMmioState;
use virtio::{
    balloon_allow_list, virtio_register_pcidevops_type, virtio_register_sysbusdevops_type, Block,
    BlockState, VirtioBlkDevConfig, VirtioDevice, VirtioMmioDevice, VirtioNetState,
    VirtioPciDevice,
};
#[cfg(feature = "virtio_serial")]
use virtio::{
    find_port_by_nr, get_max_nr, Serial, SerialPort, VirtioSerialState, VIRTIO_TYPE_CONSOLE,
};
#[cfg(feature = "virtio_balloon")]
use virtio::{Balloon, BalloonConfig, BalloonState};
#[cfg(feature = "virtio_gpu")]
use virtio::{Gpu, GpuDevConfig, GpuState};
#[cfg(feature = "virtio_input")]
use virtio::{Input, InputConfig};
#[cfg(feature = "virtio_multitouch")]
use virtio::{MttState, Multitouch, MultitouchConfig};
#[cfg(feature = "virtio_pmem")]
use virtio::{Pmem, PmemState, VirtioPmemDevConfig};
#[cfg(feature = "virtio_rng")]
use virtio::{Rng, RngConfig, RngState};
#[cfg(feature = "virtio_snd")]
use virtio::{Sound, SoundConfig};

#[cfg(feature = "windows_emu_pid")]
const WINDOWS_EMU_PID_DEFAULT_INTERVAL: u64 = 4000;
#[cfg(feature = "windows_emu_pid")]
const WINDOWS_EMU_PID_SHUTDOWN_INTERVAL: u64 = 1000;
#[cfg(feature = "windows_emu_pid")]
const WINDOWS_EMU_PID_POWERDOWN_INTERVAL: u64 = 30000;

/// Machine structure include base members.
pub struct MachineBase {
    /// `vCPU` topology, support sockets, cores, threads.
    cpu_topo: CpuTopology,
    /// `vCPU` devices.
    cpus: Vec<Arc<CPU>>,
    /// Interrupt controller device.
    #[cfg(target_arch = "aarch64")]
    irq_chip: Option<Arc<InterruptController>>,
    /// Memory address space.
    sys_mem: Arc<AddressSpace>,
    // IO address space.
    #[cfg(target_arch = "x86_64")]
    sys_io: Arc<AddressSpace>,
    /// System bus.
    sysbus: Arc<Mutex<SysBus>>,
    /// VM running state.
    vm_state: Arc<Mutex<VmState>>,
    /// Vm boot_source config.
    boot_source: Arc<Mutex<BootSource>>,
    /// All configuration information of virtual machine.
    vm_config: Arc<Mutex<VmConfig>>,
    /// List of guest NUMA nodes information.
    numa_nodes: Option<NumaNodes>,
    /// Drive backend files.
    drive_files: Arc<Mutex<HashMap<String, DriveFile>>>,
    /// FwCfg device.
    fwcfg_dev: Option<Arc<Mutex<dyn FwCfgOps>>>,
    /// machine all backend memory region tree
    machine_ram: Arc<Region>,
    /// machine hypervisor.
    hypervisor: Arc<Mutex<dyn HypervisorOps>>,
    /// migrate hypervisor.
    migration_hypervisor: Arc<Mutex<dyn MigrateOps>>,
    /// virtio-net-pci devices (non-vhost only), keyed by interface ID.
    pub(crate) net_devs: HashMap<String, Arc<Mutex<dyn VirtioDevice>>>,
    /// MMDS data store shared across both standard VM and microvm.
    pub(crate) mmds_store: Arc<Mutex<MmdsStore>>,
    /// The VM's single xHCI controller, created by the PCI or the MMIO transport.
    #[cfg(feature = "usb_base")]
    xhci: Option<Arc<Mutex<XhciController>>>,
}

impl MachineBase {
    pub fn new(
        vm_config: &VmConfig,
        free_irqs: (i32, i32),
        mmio_region: (u64, u64),
    ) -> Result<Self> {
        let cpu_topo = CpuTopology::new(
            vm_config.machine_config.nr_cpus,
            vm_config.machine_config.nr_sockets,
            vm_config.machine_config.nr_dies,
            vm_config.machine_config.nr_clusters,
            vm_config.machine_config.nr_cores,
            vm_config.machine_config.nr_threads,
            vm_config.machine_config.max_cpus,
        );
        let machine_ram = Arc::new(Region::init_container_region(u64::MAX, "MachineRam"));
        let ioeventfd_enabled = vm_config.machine_config.hypervisor == HypervisorType::Kvm;
        let sys_mem = AddressSpace::new(
            Region::init_container_region(u64::MAX, "SysMem"),
            "sys_mem",
            Some(machine_ram.clone()),
            ioeventfd_enabled,
        )
        .with_context(|| MachineError::CrtIoSpaceErr)?;

        #[cfg(target_arch = "x86_64")]
        let sys_io = AddressSpace::new(
            Region::init_container_region(1 << 16, "SysIo"),
            "SysIo",
            None,
            ioeventfd_enabled,
        )
        .with_context(|| MachineError::CrtIoSpaceErr)?;
        let sysbus = SysBus::new(
            #[cfg(target_arch = "x86_64")]
            &sys_io,
            &sys_mem,
            free_irqs,
            mmio_region,
        );

        let hypervisor: Arc<Mutex<dyn HypervisorOps>>;
        let migration_hypervisor: Arc<Mutex<dyn MigrateOps>>;
        match vm_config.machine_config.hypervisor {
            HypervisorType::Kvm => {
                let kvm_hypervisor = Arc::new(Mutex::new(KvmHypervisor::new()?));
                hypervisor = kvm_hypervisor.clone();
                migration_hypervisor = kvm_hypervisor;
            }
            HypervisorType::Test => {
                let test_hypervisor = Arc::new(Mutex::new(TestHypervisor::new()?));
                hypervisor = test_hypervisor.clone();
                migration_hypervisor = test_hypervisor;
            }
        };

        Ok(MachineBase {
            cpu_topo,
            cpus: Vec::new(),
            #[cfg(target_arch = "aarch64")]
            irq_chip: None,
            sys_mem,
            #[cfg(target_arch = "x86_64")]
            sys_io,
            sysbus: Arc::new(Mutex::new(sysbus)),
            vm_state: Arc::new(Mutex::new(VmState::Created)),
            boot_source: Arc::new(Mutex::new(vm_config.clone().boot_source)),
            vm_config: Arc::new(Mutex::new(vm_config.clone())),
            numa_nodes: None,
            drive_files: Arc::new(Mutex::new(vm_config.init_drive_files()?)),
            fwcfg_dev: None,
            machine_ram,
            hypervisor,
            migration_hypervisor,
            net_devs: HashMap::new(),
            mmds_store: Arc::new(Mutex::new(MmdsStore::new_default())),
            #[cfg(feature = "usb_base")]
            xhci: None,
        })
    }

    #[cfg(target_arch = "x86_64")]
    fn pio_in(&self, addr: u64, mut data: &mut [u8]) -> bool {
        // The function pit_calibrate_tsc() in kernel gets stuck if data read from
        // io-port 0x61 is not 0x20.
        // This problem only happens before Linux version 4.18 (fixed by 368a540e0)
        if addr == 0x61 {
            data[0] = 0x20;
            return true;
        }
        if addr == 0x64 {
            // UEFI will read PS2 Keyboard's Status register 0x64 to detect if
            // this device is present.
            data[0] = 0xFF;
        }

        let length = data.len() as u64;
        self.sys_io
            .read(&mut data, GuestAddress(addr), length, AddressAttr::MMIO)
            .is_ok()
    }

    #[cfg(target_arch = "x86_64")]
    fn pio_out(&self, addr: u64, mut data: &[u8]) -> bool {
        use crate::x86_64::ich9_lpc::SLEEP_CTRL_OFFSET;

        let count = data.len() as u64;
        // Set the BSP to Paused before the sleep register writes shutdown_req,
        // so it does not execute another guest instruction after this exit.
        // pause() is request-only and does not wait for the acknowledgement;
        // the shutdown path stops all vCPUs and joins them afterwards.
        if addr == u64::from(SLEEP_CTRL_OFFSET) {
            if let Err(e) = self.cpus[0].pause() {
                log::error!("Fail to pause bsp, {:?}", e);
            }
        }
        if let Err(e) = self
            .sys_io
            .write(&mut data, GuestAddress(addr), count, AddressAttr::MMIO)
        {
            error!("Failed to io write addr {:x}, error: {:?}", addr, e);
            false
        } else {
            true
        }
    }

    fn mmio_read(&self, addr: u64, mut data: &mut [u8]) -> bool {
        let length = data.len() as u64;
        if let Err(e) = self
            .sys_mem
            .read(&mut data, GuestAddress(addr), length, AddressAttr::MMIO)
        {
            error!("Failed to mmio read addr {:x}, error: {:?}", addr, e);
            false
        } else {
            true
        }
    }

    fn mmio_write(&self, addr: u64, data: &[u8]) -> bool {
        if let Err(e) = self
            .sys_mem
            .write_bytes(data, GuestAddress(addr), AddressAttr::MMIO)
        {
            error!("Failed to mmio write addr {:x}, error: {:?}", addr, e);
            false
        } else {
            true
        }
    }

    pub(crate) fn mmds_put(&self, args: qmp_schema::MmdsPutArgs) -> Response {
        let data = MmdsData {
            instance_id: args.instance_id,
            env_id: args.env_id,
            address: args.address,
            access_token_hash: args.access_token_hash,
        };
        match self.mmds_store.lock().unwrap().put(data) {
            Ok(_) => Response::create_empty_response(),
            Err(e) => Response::create_error_response(
                qmp_schema::QmpErrorClass::GenericError(e.to_string()),
                None,
            ),
        }
    }

    pub(crate) fn mmds_patch(&self, args: qmp_schema::MmdsPatchArgs) -> Response {
        let mut obj = serde_json::Map::new();
        if let Some(v) = args.instance_id {
            obj.insert("instanceID".to_string(), serde_json::Value::String(v));
        }
        if let Some(v) = args.env_id {
            obj.insert("envID".to_string(), serde_json::Value::String(v));
        }
        if let Some(v) = args.address {
            obj.insert("address".to_string(), serde_json::Value::String(v));
        }
        if let Some(v) = args.access_token_hash {
            obj.insert("accessTokenHash".to_string(), serde_json::Value::String(v));
        }
        match self
            .mmds_store
            .lock()
            .unwrap()
            .patch(serde_json::Value::Object(obj))
        {
            Ok(_) => Response::create_empty_response(),
            Err(e) => Response::create_error_response(
                qmp_schema::QmpErrorClass::GenericError(e.to_string()),
                None,
            ),
        }
    }

    pub(crate) fn mmds_get(&self) -> Response {
        Response::create_response(self.mmds_store.lock().unwrap().get_json(), None)
    }

    pub(crate) fn parse_and_update_mmds_config(
        &self,
        args: &qmp_schema::MmdsConfigArgs,
    ) -> Result<(), Response> {
        let version = match MmdsVersion::from_str(&args.version) {
            Ok(v) => v,
            Err(e) => {
                return Err(Response::create_error_response(
                    qmp_schema::QmpErrorClass::GenericError(e.to_string()),
                    None,
                ))
            }
        };
        let ipv4_address = if let Some(addr_str) = &args.ipv4_address {
            match parse_ipv4(addr_str) {
                Some(ip) => ip,
                None => {
                    return Err(Response::create_error_response(
                        qmp_schema::QmpErrorClass::GenericError(format!(
                            "Invalid IPv4 address: {}",
                            addr_str
                        )),
                        None,
                    ))
                }
            }
        } else {
            [169, 254, 169, 254]
        };
        self.mmds_store.lock().unwrap().config = MmdsConfig {
            version,
            network_interfaces: args.network_interfaces.clone(),
            ipv4_address,
        };
        Ok(())
    }
}

macro_rules! create_device_add_matches {
    ( $command:expr; $controller: expr;
        $(($($driver_name:tt)|+, $function_name:tt, $($arg:tt),*)),*;
        $(#[cfg($($features: tt)*)]
        ($($driver_name1:tt)|+, $function_name1:tt, $($arg1:tt),*)),*
    ) => {
        match $command {
            $(
                $($driver_name)|+ => {
                    $controller.$function_name($($arg),*).with_context(|| format!("add {} fail.", $command))?;
                },
            )*
            $(
                #[cfg($($features)*)]
                $($driver_name1)|+ => {
                    $controller.$function_name1($($arg1),*).with_context(|| format!("add {} fail.", $command))?;
                },
            )*
            _ => bail!("Unsupported device: {:?}", $command),
        }
    };
}

pub(crate) fn apply_mmds_to_net_dev(dev: &mut virtio::Net, store: Option<Arc<Mutex<MmdsStore>>>) {
    match store {
        Some(s) => {
            *dev.mmds_tcp_stack.lock().unwrap() =
                Some(machine_manager::mmds::tcp_stack::MmdsTcpStack::new(s));
        }
        None => {
            *dev.mmds_tcp_stack.lock().unwrap() = None;
        }
    }
}

fn sorted_ram_regions(machine_ram: &Region) -> Vec<Region> {
    let mut ram_regions: Vec<Region> = machine_ram
        .subregions()
        .into_iter()
        .filter(|region| region.region_type() == RegionType::Ram)
        .collect();
    ram_regions.sort_by_key(|region| region.offset().raw_value());
    ram_regions
}

fn region_page_size(region: &Region) -> u64 {
    region
        .get_region_page_size()
        .filter(|size| *size != 0)
        .unwrap_or_else(host_page_size)
}

pub(crate) fn build_mem_mappings(machine_ram: &Region) -> Result<qmp_schema::MemMappings> {
    let ram_regions = sorted_ram_regions(machine_ram);
    let mut next_offset = 0_u64;
    let mut mappings = Vec::with_capacity(ram_regions.len());
    for region in ram_regions {
        // SAFETY: Machine RAM regions own valid host mappings for their whole region size.
        let base_host_virt_addr = unsafe { region.get_host_address(AddressAttr::Ram) }
            .with_context(|| format!("RAM region {} has no host address", region.name))?;
        let size = region.size();
        let page_size = region_page_size(&region);

        mappings.push(qmp_schema::MemMapping {
            base_host_virt_addr,
            size,
            offset: next_offset,
            page_size,
        });
        next_offset = next_offset
            .checked_add(size)
            .with_context(|| "RAM mapping offset overflow")?;
    }

    Ok(qmp_schema::MemMappings { mappings })
}

pub(crate) fn build_mem_page_state(machine_ram: &Region) -> Result<qmp_schema::MemPageState> {
    let ram_regions = sorted_ram_regions(machine_ram);
    let base_page_size = host_page_size();
    let page_size = bitmap_page_size(ram_regions.iter().map(region_page_size), base_page_size)?;
    let entries_per_page = page_size / base_page_size;
    let mut pagemap = PagemapBatchReader::new()?;
    let mut page_base = 0_u64;
    let mut resident = Vec::new();
    let mut empty = Vec::new();
    for region in ram_regions {
        let size = region.size();
        let mapping_page_size = region_page_size(&region);
        if mapping_page_size < page_size
            || !mapping_page_size.is_multiple_of(page_size)
            || size % page_size != 0
        {
            bail!(
                "RAM mapping is not aligned to bitmap page size {}",
                page_size
            );
        }
        let page_count = size / page_size;
        if page_count == 0 {
            continue;
        }
        // SAFETY: `sorted_ram_regions()` only returns RAM regions from the
        // address space. The returned host address is validated below before
        // being queried for residency.
        let base_host_virt_addr = unsafe { region.get_host_address(AddressAttr::Ram) }
            .with_context(|| format!("RAM region {} has no host address", region.name))?;

        let mut mincore_resident = vec![0_u8; usize::try_from(size / base_page_size)?];
        // SAFETY: the RAM region owns this page-aligned mapping, and the
        // output vector has one byte for every host page in the range.
        let ret = unsafe {
            libc::mincore(
                base_host_virt_addr as *mut libc::c_void,
                usize::try_from(size)?,
                mincore_resident.as_mut_ptr(),
            )
        };
        if ret != 0 {
            bail!(
                "RAM page-state mincore failed: {}",
                std::io::Error::last_os_error()
            );
        }

        // Read pagemap in base-page batches, sampling the first entry of each
        // bitmap page. Swapped ordinary pages still hold snapshot data and
        // must be read back before zero-page classification.
        pagemap.scan_range(base_host_virt_addr, size, base_page_size, |index, entry| {
            // HugeTLB migration entries can lack both pagemap present and swapped
            // bits. mincore still reports these pages as resident.
            if index % entries_per_page != 0
                || !(entry.is_resident() || mincore_resident[index as usize] & 1 != 0)
            {
                return Ok(());
            }
            let page_index = index / entries_per_page;
            let bitmap_index = page_base
                .checked_add(page_index)
                .with_context(|| "resident bitmap index overflow")?;
            set_dense_bitmap_bit(&mut resident, bitmap_index)?;

            let page_offset = page_index
                .checked_mul(page_size)
                .with_context(|| "page offset overflow")?;
            let bytes_left = size - page_offset;
            let cmp_len = std::cmp::min(page_size, bytes_left);
            let cmp_len_usize =
                usize::try_from(cmp_len).with_context(|| "page comparison length overflow")?;
            // SAFETY: page_offset and cmp_len are bounded by this RAM region's size.
            let page = unsafe {
                std::slice::from_raw_parts(
                    (base_host_virt_addr + page_offset) as *const u8,
                    cmp_len_usize,
                )
            };
            if page.iter().all(|byte| *byte == 0) {
                set_dense_bitmap_bit(&mut empty, bitmap_index)?;
            }
            Ok(())
        })?;

        page_base = page_base
            .checked_add(page_count)
            .with_context(|| "page-state bitmap index overflow")?;
    }

    Ok(qmp_schema::MemPageState {
        resident,
        empty,
        page_size,
    })
}

pub trait MachineOps: MachineLifecycle {
    fn machine_base(&self) -> &MachineBase;

    fn machine_base_mut(&mut self) -> &mut MachineBase;

    fn is_migrating(&self) -> bool {
        self.get_migrate_info().mode != MigrateMode::Unknown
    }

    /// Build all SMBIOS tables and entry, link to fwcfg or write to memory.
    ///
    /// # Arguments
    ///
    /// `fw_cfg` - Optional fwcfg device.
    fn build_smbios(
        &self,
        fw_cfg: Option<&Arc<Mutex<dyn FwCfgOps>>>,
        mem_array: Vec<(u64, u64)>,
    ) -> Result<()> {
        // aarch64 does not support ACPI without fwcfg.
        #[cfg(target_arch = "aarch64")]
        if fw_cfg.is_none() {
            return Ok(());
        }

        let vm_config = self.get_vm_config();
        let vmcfg_lock = vm_config.lock().unwrap();

        let mut smbios = SmbiosTable::new();
        let table = smbios.build_smbios_tables(
            vmcfg_lock.smbios.clone(),
            &vmcfg_lock.machine_config,
            mem_array,
        );

        drop(vmcfg_lock);

        let ep = build_smbios_ep30(
            #[cfg(target_arch = "x86_64")]
            ARCH_SMBIOS_BEGIN,
            table.len() as u32,
        );

        if let Some(fw_cfg) = fw_cfg {
            let mut locked_fw_cfg = fw_cfg.lock().unwrap();
            locked_fw_cfg
                .add_file_entry(SMBIOS_TABLE_FILE, table)
                .with_context(|| "Failed to add smbios table file entry")?;
            locked_fw_cfg
                .add_file_entry(SMBIOS_ANCHOR_FILE, ep)
                .with_context(|| "Failed to add smbios anchor file entry")?;
        } else if !self.is_migrating() {
            #[cfg(target_arch = "x86_64")]
            load_smbios_to_memory(&self.machine_base().sys_mem, table, ep)
                .with_context(|| "Failed to load SMBIOS to guest memory")?;
        }

        Ok(())
    }

    #[cfg(target_arch = "x86_64")]
    fn load_boot_source(
        &self,
        fwcfg: Option<&Arc<Mutex<dyn FwCfgOps>>>,
        mem_rsdp: bool,
        gap_range: (u64, u64),
        ioapic_addr: u32,
        lapic_addr: u32,
        ident_tss_range: Option<(u64, u64)>,
    ) -> Result<CPUBootConfig> {
        let boot_source = self.machine_base().boot_source.lock().unwrap();
        let initrd = boot_source.initrd.as_ref().map(|b| b.initrd_file.clone());

        let bootloader_config = BootLoaderConfig {
            kernel: boot_source.kernel_file.clone(),
            initrd,
            kernel_cmdline: boot_source.kernel_cmdline.to_string(),
            cpu_count: self.machine_base().cpu_topo.nrcpus,
            gap_range,
            ioapic_addr,
            lapic_addr,
            ident_tss_range,
            // go direct_boot if fwcfg is not present.
            prot64_mode: fwcfg.is_none(),
        };
        let write_guest_mem = !self.is_migrating();
        let layout = load_linux(
            &bootloader_config,
            &self.machine_base().sys_mem,
            fwcfg,
            mem_rsdp,
            write_guest_mem,
        )
        .with_context(|| MachineError::LoadKernErr)?;

        Ok(CPUBootConfig {
            prot64_mode: fwcfg.is_none(),
            boot_ip: layout.boot_ip,
            boot_sp: layout.boot_sp,
            boot_selector: layout.boot_selector,
            zero_page: layout.zero_page_addr,
            code_segment: layout.segments.code_segment,
            data_segment: layout.segments.data_segment,
            gdt_base: layout.segments.gdt_base,
            gdt_size: layout.segments.gdt_limit,
            idt_base: layout.segments.idt_base,
            idt_size: layout.segments.idt_limit,
            pml4_start: layout.boot_pml4_addr,
        })
    }

    #[cfg(target_arch = "aarch64")]
    fn load_boot_source(
        &self,
        fwcfg: Option<&Arc<Mutex<dyn FwCfgOps>>>,
        mem_start: u64,
    ) -> Result<CPUBootConfig> {
        let mut boot_source = self.machine_base().boot_source.lock().unwrap();
        let initrd = boot_source.initrd.as_ref().map(|b| b.initrd_file.clone());

        let bootloader_config = BootLoaderConfig {
            kernel: boot_source.kernel_file.clone(),
            initrd,
            mem_start,
        };
        let write_guest_mem = !self.is_migrating();
        let layout = load_linux(
            &bootloader_config,
            &self.machine_base().sys_mem,
            fwcfg,
            write_guest_mem,
        )
        .with_context(|| MachineError::LoadKernErr)?;
        if let Some(rd) = &mut boot_source.initrd {
            rd.initrd_addr = layout.initrd_start;
            rd.initrd_size = layout.initrd_size;
        }

        Ok(CPUBootConfig {
            fdt_addr: layout.dtb_start,
            boot_pc: layout.boot_pc,
        })
    }

    #[cfg(target_arch = "aarch64")]
    fn load_cpu_features(&self, vmcfg: &VmConfig) -> Result<CPUFeatures> {
        Ok((&vmcfg.machine_config.cpu_config).into())
    }

    /// Init memory of vm to architecture.
    ///
    /// # Arguments
    ///
    /// * `mem_config` - memory configuration of VM.
    fn init_machine_ram(
        &self,
        sys_mem: &Arc<AddressSpace>,
        mem_config: &MachineMemConfig,
    ) -> Result<()>;

    fn create_machine_ram(&self, mem_config: &MachineMemConfig, thread_num: u8) -> Result<()> {
        let root = self.get_vm_ram();
        let numa_nodes = self.get_numa_nodes();
        let migrate = self.get_migrate_info();
        let skip_prealloc = migrate.mode == MigrateMode::File && migrate.uffd_sock.is_some();

        if numa_nodes.is_none() || mem_config.membackend_objs.is_none() {
            let default_mem = create_default_mem(mem_config, thread_num, skip_prealloc)?;
            root.add_subregion_not_update(default_mem, 0_u64)?;
            return Ok(());
        }
        let mb_objs = mem_config.membackend_objs.as_ref().unwrap();
        let mut offset = 0_u64;
        for node in numa_nodes.as_ref().unwrap().iter() {
            for mb_obj in mb_objs.iter() {
                if mb_obj.id.eq(&node.1.mem_dev) {
                    let ram = create_backend_mem(
                        mb_obj,
                        thread_num,
                        mem_config.hugepages,
                        skip_prealloc,
                    )?;
                    root.add_subregion_not_update(ram, offset)?;
                    offset = offset
                        .checked_add(mb_obj.size)
                        .with_context(|| "total mem backend size overflow")?;
                    break;
                }
            }
        }
        Ok(())
    }

    fn expected_ram_region_states(
        &self,
        mem_config: &MachineMemConfig,
    ) -> Result<Vec<RamRegionState>> {
        let numa_nodes = self.get_numa_nodes();

        if numa_nodes.is_none() || mem_config.membackend_objs.is_none() {
            return Ok(vec![RamRegionState {
                name: DEFAULT_RAM_REGION_NAME.to_string(),
                offset: 0,
                size: mem_config.mem_size,
            }]);
        }

        let mb_objs = mem_config.membackend_objs.as_ref().unwrap();
        let mut ram_states = Vec::new();
        let mut offset = 0_u64;
        for node in numa_nodes.as_ref().unwrap().iter() {
            for mb_obj in mb_objs.iter() {
                if mb_obj.id.eq(&node.1.mem_dev) {
                    ram_states.push(RamRegionState {
                        name: mb_obj.id.clone(),
                        offset,
                        size: mb_obj.size,
                    });
                    offset = offset
                        .checked_add(mb_obj.size)
                        .with_context(|| "total mem backend size overflow")?;
                    break;
                }
            }
        }

        Ok(ram_states)
    }

    fn expected_alias_region_states(&self, mem_config: &MachineMemConfig) -> Vec<AliasRegionState>;

    fn restore_mapped_ram(
        &self,
        sys_mem: &Arc<AddressSpace>,
        mem_config: &MachineMemConfig,
    ) -> Result<()> {
        let migrate_info = self.get_migrate_info();
        let mut snapshot_path = PathBuf::from(&migrate_info.uri);
        if !snapshot_path.is_dir() {
            bail!("Invalid snapshot path {}", migrate_info.uri);
        }

        snapshot_path.push(MEMORY_PATH_SUFFIX);
        let mut memory_file =
            File::open(&snapshot_path).with_context(|| "Failed to open memory snapshot file")?;
        let memory_header = MigrationManager::restore_header(&mut memory_file)?;
        memory_header.check_header()?;
        if memory_header.format != FileFormat::MemoryFull {
            bail!("Invalid memory snapshot file");
        }

        sys_mem
            .build_mapped_ram_from_snapshot(&mut memory_file)
            .with_context(|| "Failed to restore mapped guest memory layout")?;
        let expected_ram_states = self.expected_ram_region_states(mem_config)?;
        let expected_alias_states = self.expected_alias_region_states(mem_config);
        sys_mem
            .validate_mapped_ram_from_snapshot(&expected_ram_states, &expected_alias_states)
            .with_context(|| "Mapped guest memory layout does not match VM startup config")?;

        let restored_mem_size =
            self.get_vm_ram()
                .subregions()
                .iter()
                .try_fold(0_u64, |size, region| {
                    size.checked_add(region.size())
                        .with_context(|| "Restored guest memory size overflow")
                })?;
        if restored_mem_size != mem_config.mem_size {
            bail!(
                "Snapshot memory size {} does not match configured guest memory size {}",
                restored_mem_size,
                mem_config.mem_size
            );
        }

        Ok(())
    }

    /// Init I/O & memory address space and mmap guest memory.
    ///
    /// # Arguments
    ///
    /// * `mem_config` - Memory setting.
    /// * `sys_io` - IO address space required for x86_64.
    /// * `sys_mem` - Memory address space.
    fn init_memory(
        &self,
        mem_config: &MachineMemConfig,
        sys_mem: &Arc<AddressSpace>,
        nr_cpus: u8,
    ) -> Result<()> {
        trace::trace_scope_start!(init_memory);
        let migrate_info = self.get_migrate_info();
        if migrate_info.mode == MigrateMode::File && migrate_info.mapped {
            self.restore_mapped_ram(sys_mem, mem_config)?;
        } else {
            self.create_machine_ram(mem_config, nr_cpus)?;
            self.init_machine_ram(sys_mem, mem_config)?;
        }

        let plug_base = self.get_plug_addr_base(mem_config);
        virtio::PLUG_ADDR_BASE
            .set(plug_base)
            .expect("Failed to init memory plug base address");

        MigrationManager::register_memory_instance(sys_mem.clone());
        register_ram_list();

        Ok(())
    }

    fn get_plug_addr_base(&self, mem_config: &MachineMemConfig) -> u64;

    fn mem_show(&self) {
        self.machine_base().sys_mem.memspace_show();
        #[cfg(target_arch = "x86_64")]
        self.machine_base().sys_io.memspace_show();
        self.get_vm_ram().mtree(0_u32);
    }

    /// Create vcpu for virtual machine.
    ///
    /// # Arguments
    ///
    /// * `vcpu_id` - The id number of vcpu.
    /// * `vm` - `MachineInterface` to obtain functions cpu can use.
    /// * `max_cpus` - max cpu number of virtual machine.
    fn create_vcpu(
        vcpu_id: u8,
        vm: Arc<Mutex<dyn MachineInterface + Send + Sync>>,
        hypervisor: Arc<Mutex<dyn HypervisorOps>>,
        #[cfg(target_arch = "x86_64")] max_cpus: u8,
    ) -> Result<Arc<CPU>>
    where
        Self: Sized,
    {
        let locked_hypervisor = hypervisor.lock().unwrap();
        let hypervisor_cpu: Arc<dyn CPUHypervisorOps> =
            locked_hypervisor.create_hypervisor_cpu(vcpu_id)?;

        #[cfg(target_arch = "aarch64")]
        let arch_cpu = ArchCPU::new(u32::from(vcpu_id));
        #[cfg(target_arch = "x86_64")]
        let arch_cpu = ArchCPU::new(u32::from(vcpu_id), max_cpus);

        let cpu = Arc::new(CPU::new(
            hypervisor_cpu,
            vcpu_id,
            Arc::new(Mutex::new(arch_cpu)),
            vm.clone(),
        ));
        Ok(cpu)
    }

    /// Init vcpu register with boot message.
    ///
    /// # Arguments
    ///
    /// * `vm` - `MachineInterface` to obtain functions cpu can use.
    /// * `nr_cpus` - The number of vcpus.
    /// * `max_cpus` - The max number of vcpus.
    /// * `boot_cfg` - Boot message generated by reading boot source to guest memory.
    fn init_vcpu(
        vm: Arc<Mutex<dyn MachineInterface + Send + Sync>>,
        hypervisor: Arc<Mutex<dyn HypervisorOps>>,
        nr_cpus: u8,
        #[cfg(target_arch = "x86_64")] max_cpus: u8,
        topology: &CPUTopology,
        boot_cfg: &Option<CPUBootConfig>,
        #[cfg(target_arch = "aarch64")] vcpu_cfg: &CPUFeatures,
    ) -> Result<Vec<Arc<CPU>>>
    where
        Self: Sized,
    {
        let mut cpus = Vec::<Arc<CPU>>::new();

        for vcpu_id in 0..nr_cpus {
            let cpu = Self::create_vcpu(
                vcpu_id,
                vm.clone(),
                hypervisor.clone(),
                #[cfg(target_arch = "x86_64")]
                max_cpus,
            )?;
            cpus.push(cpu.clone());

            MigrationManager::register_cpu_instance(
                cpu.hypervisor_cpu.get_device_desc(),
                cpu,
                vcpu_id,
            );
        }

        for (cpu_index, cpu) in cpus.iter().enumerate() {
            cpu.realize(
                boot_cfg,
                topology,
                #[cfg(target_arch = "aarch64")]
                vcpu_cfg,
            )
            .with_context(|| {
                format!(
                    "Failed to realize arch cpu register/features for CPU {}",
                    cpu_index
                )
            })?;
        }

        Ok(cpus)
    }

    /// Must be called after the CPUs have been realized and GIC has been created.
    ///
    /// # Arguments
    ///
    /// * `CPUFeatures` - The features of vcpu.
    /// * `pvtime_reg_base` - The Memory layout base of pvsteal time.
    /// * `pvtime_reg_size` - The Memory layout size of pvsteal time.
    /// * `max_cpus` - The max cpu numbers.
    #[cfg(target_arch = "aarch64")]
    fn cpu_post_init(
        &mut self,
        vcpu_cfg: &CPUFeatures,
        pvtime_reg_base: u64,
        pvtime_reg_size: u64,
        max_cpus: u8,
    ) -> Result<()> {
        use cpu::PVTIME_SIZE_PER_CPU;

        if vcpu_cfg.steal_time.is_on() {
            let pvtime_size = PVTIME_SIZE_PER_CPU * max_cpus as u64;
            if pvtime_size > pvtime_reg_size {
                bail!("pvtime requires a {pvtime_size} for {max_cpus} cpus, but only {pvtime_reg_size} has been reserved");
            }
            let host_mmap = Arc::new(HostMemMapping::new(
                GuestAddress(0),
                None,
                pvtime_reg_size,
                None,
                false,
                true,
                false,
            )?);
            let mem_region = Region::init_ram_region(host_mmap.clone(), "pvtime_ram");
            self.get_sys_mem()
                .root()
                .add_subregion(mem_region, pvtime_reg_base)?;
            register_ram_region("pvtime".to_string(), host_mmap)?;
        }
        for cpu in self.machine_base().cpus.iter() {
            if vcpu_cfg.pmu.is_on() {
                cpu.hypervisor_cpu.init_pmu()?;
            }

            if vcpu_cfg.steal_time.is_on() {
                cpu.hypervisor_cpu.init_pvtime(pvtime_reg_base)?;
            }

            #[cfg(target_arch = "aarch64")]
            cpu.hypervisor_cpu.vcpu_post_init(vcpu_cfg)?;
        }
        Ok(())
    }

    /// Add interrupt controller.
    ///
    /// # Arguments
    ///
    /// * `vcpu_count` - The number of vcpu.
    fn init_interrupt_controller(&mut self, vcpu_count: u64) -> Result<()>;

    /// Add RTC device.
    fn add_rtc_device(&mut self, #[cfg(target_arch = "x86_64")] _mem_size: u64) -> Result<()> {
        Ok(())
    }

    /// Add i8042 PS/2 controller device.
    #[cfg(target_arch = "x86_64")]
    fn add_i8042_device(&mut self) -> Result<()> {
        Ok(())
    }

    /// Add Generic event device.
    fn add_ged_device(&mut self) -> Result<()> {
        Ok(())
    }

    /// Add Tpm device.
    #[cfg(feature = "tpm")]
    fn add_tpm_device(&mut self, _vm_config: &mut VmConfig, _cfg_args: &str) -> Result<()> {
        Ok(())
    }

    /// Add serial device.
    ///
    /// # Arguments
    ///
    /// * `config` - Device configuration.
    fn add_serial_device(&mut self, config: &SerialConfig) -> Result<()>;

    /// Add block device.
    ///
    /// # Arguments
    ///
    /// * `vm_config` - VM configuration.
    /// * `cfg_args` - Device configuration args.
    fn add_virtio_mmio_block(&mut self, _vm_config: &mut VmConfig, _cfg_args: &str) -> Result<()> {
        bail!("Virtio mmio devices Not supported!");
    }

    /// Add virtio mmio vsock device.
    ///
    /// # Arguments
    ///
    /// * `cfg_args` - Device configuration.
    #[cfg(feature = "vhost_vsock")]
    fn add_virtio_vsock(&mut self, cfg_args: &str) -> Result<()> {
        let device_cfg =
            VhostKern::VsockConfig::try_parse_from(str_slip_to_clap(cfg_args, true, false))?;
        let sys_mem = self.get_sys_mem().clone();
        let vsock = Arc::new(Mutex::new(VhostKern::Vsock::new(&device_cfg, &sys_mem)));
        match device_cfg.classtype.as_str() {
            "vhost-vsock-device" => {
                check_arg_nonexist!(
                    ("bus", device_cfg.bus),
                    ("addr", device_cfg.addr),
                    ("multifunction", device_cfg.multifunction)
                );
                let device = self
                    .add_virtio_mmio_device(device_cfg.id.clone(), vsock.clone())
                    .with_context(|| MachineError::RlzVirtioMmioErr)?;
                MigrationManager::register_device_instance(
                    VirtioMmioState::descriptor(),
                    device,
                    &device_cfg.id,
                );
            }
            _ => {
                check_arg_exist!(("bus", device_cfg.bus), ("addr", device_cfg.addr));
                let bdf = PciBdf::new(device_cfg.bus.clone().unwrap(), device_cfg.addr.unwrap());
                let multi_func = device_cfg.multifunction.unwrap_or_default();
                self.add_virtio_pci_device(&device_cfg.id, &bdf, vsock.clone(), multi_func, true)
                    .with_context(|| "Failed to add virtio pci vsock device")?;
            }
        }

        MigrationManager::register_device_instance(
            VhostKern::VsockState::descriptor(),
            vsock,
            &device_cfg.id,
        );

        Ok(())
    }

    fn add_virtio_mmio_device(
        &mut self,
        _name: String,
        _device: Arc<Mutex<dyn VirtioDevice>>,
    ) -> Result<Arc<Mutex<VirtioMmioDevice>>> {
        bail!("Virtio mmio devices not supported");
    }

    fn get_cpu_topo(&self) -> &CpuTopology {
        &self.machine_base().cpu_topo
    }

    fn get_cpus(&self) -> &Vec<Arc<CPU>> {
        &self.machine_base().cpus
    }

    fn get_sys_mem(&mut self) -> &Arc<AddressSpace> {
        &self.machine_base().sys_mem
    }

    fn get_vm_config(&self) -> Arc<Mutex<VmConfig>> {
        self.machine_base().vm_config.clone()
    }

    fn get_vm_state(&self) -> &Arc<Mutex<VmState>> {
        &self.machine_base().vm_state
    }

    fn get_vm_ram(&self) -> &Arc<Region> {
        &self.machine_base().machine_ram
    }

    fn get_numa_nodes(&self) -> &Option<NumaNodes> {
        &self.machine_base().numa_nodes
    }

    fn get_hypervisor(&self) -> Arc<Mutex<dyn HypervisorOps>> {
        self.machine_base().hypervisor.clone()
    }

    /// Get migration mode and path from VM config. There are four modes in total:
    /// Tcp, Unix, File and Unknown.
    fn get_migrate_info(&self) -> IncomingConfig {
        self.get_vm_config()
            .lock()
            .unwrap()
            .incoming
            .clone()
            .unwrap_or_default()
    }

    /// Add net device.
    ///
    /// # Arguments
    ///
    /// * `vm_config` - VM configuration.
    /// * `cfg_args` - Device configuration args.
    fn add_virtio_mmio_net(&mut self, _vm_config: &mut VmConfig, _cfg_args: &str) -> Result<()> {
        bail!("Virtio mmio device Not supported!");
    }

    #[cfg(feature = "virtio_balloon")]
    fn add_virtio_balloon(&mut self, vm_config: &mut VmConfig, cfg_args: &str) -> Result<()> {
        if vm_config.dev_name.contains_key("balloon") {
            bail!("Only one balloon device is supported for each vm.");
        }
        let config = BalloonConfig::try_parse_from(str_slip_to_clap(cfg_args, true, false))?;
        vm_config.dev_name.insert("balloon".to_string(), 1);

        let sys_mem = self.get_sys_mem();
        let balloon = Arc::new(Mutex::new(Balloon::new(config.clone(), sys_mem.clone())));
        Balloon::object_init(balloon.clone());
        match config.classtype.as_str() {
            "virtio-balloon-device" => {
                check_arg_nonexist!(
                    ("bus", config.bus),
                    ("addr", config.addr),
                    ("multifunction", config.multifunction)
                );
                self.add_virtio_mmio_device(config.id.clone(), balloon.clone())?;
            }
            _ => {
                check_arg_exist!(("bus", config.bus), ("addr", config.addr));
                let bdf = PciBdf::new(config.bus.unwrap(), config.addr.unwrap());
                let multi_func = config.multifunction.unwrap_or_default();
                self.add_virtio_pci_device(&config.id, &bdf, balloon.clone(), multi_func, false)
                    .with_context(|| "Failed to add virtio pci balloon device")?;
            }
        }

        MigrationManager::register_device_instance(BalloonState::descriptor(), balloon, &config.id);

        Ok(())
    }

    #[cfg(not(feature = "virtio_balloon"))]
    fn add_virtio_balloon(&mut self, _vm_config: &mut VmConfig, _cfg_args: &str) -> Result<()> {
        bail!("virtio-balloon is not enabled")
    }

    /// Add virtio memory device.
    ///
    /// # Arguments
    ///
    /// * `vm_config` - VM configuration.
    /// * `cfg_args` - Device configuration args.
    #[cfg(feature = "virtio_mem")]
    fn add_virtio_mem(&mut self, vm_config: &mut VmConfig, cfg_args: &str) -> Result<()> {
        let option = MemoryConfig::try_parse_from(str_slip_to_clap(cfg_args, true, false))?;
        let memoption = vm_config
            .object
            .mem_object
            .remove(&option.memdev)
            .with_context(|| {
                format!(
                    "Object for memory-backend-* {} config not found",
                    option.memdev
                )
            })?;

        let max_size = vm_config.machine_config.mem_config.max_size;
        let device = virtio::Memory::new_arc(option.clone(), memoption)?;

        let current_size = device.lock().unwrap().get_region_size()
            + vm_config.machine_config.mem_config.current_size;
        if current_size > max_size {
            bail!("failed to add virtio-mem, current memory out of maxsize");
        } else {
            vm_config.machine_config.mem_config.current_size = current_size;
        }

        match option.classtype.as_str() {
            "virtio-mem-device" => {
                check_arg_nonexist!(
                    ("bus", option.bus),
                    ("addr", option.addr),
                    ("multifunction", option.multifunction)
                );
                self.add_virtio_mmio_device(option.id.clone(), device)
                    .with_context(|| "Failed to add virtio mmio mem device")?;
            }
            _ => {
                check_arg_exist!(("bus", option.bus), ("addr", option.addr));
                let bdf = PciBdf::new(option.bus.clone().unwrap(), option.addr.unwrap());
                let multi_func = option.multifunction.unwrap_or_default();
                self.add_virtio_pci_device(&option.id, &bdf, device, multi_func, false)
                    .with_context(|| "Failed to add pci mem device")?;
            }
        }
        Ok(())
    }

    #[cfg(not(feature = "virtio_mem"))]
    fn add_virtio_mem(&mut self, _vm_config: &mut VmConfig, _cfg_args: &str) -> Result<()> {
        bail!("virtio-mem is not enabled")
    }

    /// Add virtio pmem device.
    ///
    /// # Arguments
    ///
    /// * `vm_config` - VM configuration.
    /// * `cfg_args` - Device configuration args.
    #[cfg(feature = "virtio_pmem")]
    fn add_virtio_pmem(&mut self, vm_config: &mut VmConfig, cfg_args: &str) -> Result<()> {
        let option = VirtioPmemDevConfig::try_parse_from(str_slip_to_clap(cfg_args, true, false))?;
        let memoption = vm_config
            .object
            .mem_object
            .remove(&option.memdev)
            .with_context(|| {
                format!(
                    "Object for memory-backend-* {} config not found",
                    option.memdev
                )
            })?;

        let pmem = Arc::new(Mutex::new(Pmem::new(option.clone(), memoption)));
        match option.classtype.as_str() {
            "virtio-pmem-device" => {
                check_arg_nonexist!(
                    ("bus", option.bus),
                    ("addr", option.addr),
                    ("multifunction", option.multifunction)
                );
                let device = self
                    .add_virtio_mmio_device(option.id.clone(), pmem.clone())
                    .with_context(|| "Failed to add virtio mmio pmem device")?;
                MigrationManager::register_transport_instance(
                    VirtioMmioState::descriptor(),
                    device,
                    &option.id,
                );
            }
            _ => {
                check_arg_exist!(("bus", option.bus), ("addr", option.addr));
                let bdf = PciBdf::new(option.bus.clone().unwrap(), option.addr.unwrap());
                let multi_func = option.multifunction.unwrap_or_default();
                self.add_virtio_pci_device(&option.id, &bdf, pmem.clone(), multi_func, false)
                    .with_context(|| "Failed to add virtio pci pmem device")?;
            }
        }
        MigrationManager::register_device_instance(PmemState::descriptor(), pmem, &option.id);
        Ok(())
    }

    /// Add virtio sound device.
    ///
    /// # Arguments
    ///
    /// * `vm_config` - VM configuration.
    /// * `cfg_args` - Device configuration args.
    /// * `token_id` - Used for OHOS audio.
    #[cfg(feature = "virtio_snd")]
    fn add_virtio_sound(
        &mut self,
        _vm_config: &mut VmConfig,
        cfg_args: &str,
        token_id: Option<Arc<RwLock<u64>>>,
    ) -> Result<()> {
        let config = SoundConfig::try_parse_from(str_slip_to_clap(cfg_args, true, false))?;
        let sound = Arc::new(Mutex::new(Sound::new(config.clone(), token_id)));

        match config.classtype.as_str() {
            "virtio-sound-device" => {
                check_arg_nonexist!(
                    ("bus", config.bus),
                    ("addr", config.addr),
                    ("multifunction", config.multifunction)
                );
                self.add_virtio_mmio_device(config.id.clone(), sound)?;
            }
            _ => {
                check_arg_exist!(("bus", config.bus), ("addr", config.addr));
                let bdf = PciBdf::new(config.bus.unwrap(), config.addr.unwrap());
                let multi_func = config.multifunction.unwrap_or_default();
                self.add_virtio_pci_device(&config.id, &bdf, sound, multi_func, false)
                    .with_context(|| "Failed to add virtio pci sound device")?;
            }
        }

        Ok(())
    }

    /// Add virtio serial device.
    ///
    /// # Arguments
    ///
    /// * `vm_config` - VM configuration.
    /// * `cfg_args` - Device configuration args.
    #[cfg(feature = "virtio_serial")]
    fn add_virtio_serial(&mut self, vm_config: &mut VmConfig, cfg_args: &str) -> Result<()> {
        if vm_config.virtio_serial.is_some() {
            bail!("Only one virtio serial device is supported");
        }
        let mut serial_cfg =
            VirtioSerialInfo::try_parse_from(str_slip_to_clap(cfg_args, true, false))?;
        serial_cfg.auto_max_ports();
        let serial = Arc::new(Mutex::new(Serial::new(serial_cfg.clone())));

        match serial_cfg.classtype.as_str() {
            "virtio-serial-device" => {
                check_arg_nonexist!(
                    ("bus", serial_cfg.bus),
                    ("addr", serial_cfg.addr),
                    ("multifunction", serial_cfg.multifunction)
                );
                let device = self
                    .add_virtio_mmio_device(serial_cfg.id.clone(), serial.clone())
                    .with_context(|| MachineError::RlzVirtioMmioErr)?;
                MigrationManager::register_device_instance(
                    VirtioMmioState::descriptor(),
                    device,
                    &serial_cfg.id,
                );
            }
            _ => {
                check_arg_exist!(("bus", serial_cfg.bus), ("addr", serial_cfg.addr));
                let bdf = PciBdf::new(serial_cfg.bus.clone().unwrap(), serial_cfg.addr.unwrap());
                let multi_func = serial_cfg.multifunction.unwrap_or_default();
                self.add_virtio_pci_device(&serial_cfg.id, &bdf, serial.clone(), multi_func, false)
                    .with_context(|| "Failed to add virtio pci serial device")?;
            }
        }

        MigrationManager::register_device_instance(
            VirtioSerialState::descriptor(),
            serial,
            &serial_cfg.id,
        );

        vm_config.virtio_serial = Some(serial_cfg);
        Ok(())
    }

    #[cfg(not(feature = "virtio_serial"))]
    fn add_virtio_serial(&mut self, _vm_config: &mut VmConfig, _cfg_args: &str) -> Result<()> {
        bail!("virtio-serial is not enabled")
    }

    /// Add virtio serial port.
    ///
    /// # Arguments
    ///
    /// * `vm_config` - VM configuration.
    /// * `cfg_args` - Device configuration args.
    #[cfg(feature = "virtio_serial")]
    fn add_virtio_serial_port(&mut self, vm_config: &mut VmConfig, cfg_args: &str) -> Result<()> {
        let serial_cfg = vm_config
            .virtio_serial
            .as_ref()
            .with_context(|| "No virtio serial device specified")?;

        let mut virtio_device = None;
        if serial_cfg.bus.is_none() {
            // Micro_vm.
            for dev in self.get_sysbus_devices().values() {
                SYS_BUS_DEVICE!(dev, locked_busdev, sysbusdev);
                if sysbusdev.sysbusdev_base().dev_type == SysBusDevType::VirtioMmio {
                    let virtio_mmio_dev = locked_busdev
                        .as_any()
                        .downcast_ref::<VirtioMmioDevice>()
                        .unwrap();
                    if virtio_mmio_dev.device.lock().unwrap().device_type() == VIRTIO_TYPE_CONSOLE {
                        virtio_device = Some(virtio_mmio_dev.device.clone());
                        break;
                    }
                }
            }
        } else {
            // Standard_vm.
            let pci_dev = self
                .get_pci_dev_by_id_and_type(vm_config, Some(&serial_cfg.id), "virtio-serial-pci")
                .with_context(|| {
                    format!(
                        "Can not find virtio serial pci device {} from pci bus",
                        serial_cfg.id
                    )
                })?;
            let locked_pcidev = pci_dev.lock().unwrap();
            let virtio_pcidev = locked_pcidev
                .as_any()
                .downcast_ref::<VirtioPciDevice>()
                .unwrap();
            virtio_device = Some(virtio_pcidev.get_virtio_device().clone());
        }

        let virtio_dev = virtio_device.with_context(|| "No virtio serial device found")?;
        let mut virtio_dev_h = virtio_dev.lock().unwrap();
        let serial = virtio_dev_h.as_any_mut().downcast_mut::<Serial>().unwrap();

        let mut serialport_cfg =
            VirtioSerialPortCfg::try_parse_from(str_slip_to_clap(cfg_args, true, false))?;
        let free_port0 = find_port_by_nr(&serial.ports, 0).is_none();
        // Note: port 0 is reserved for a virtconsole.
        let free_nr = get_max_nr(&serial.ports) + 1;
        serialport_cfg.auto_nr(free_port0, free_nr, serial.max_nr_ports)?;
        serialport_cfg.check()?;
        if find_port_by_nr(&serial.ports, serialport_cfg.nr.unwrap()).is_some() {
            bail!(
                "Repetitive virtio serial port nr {}.",
                serialport_cfg.nr.unwrap()
            );
        }
        let is_console = matches!(serialport_cfg.classtype.as_str(), "virtconsole");
        let chardev_cfg = vm_config
            .chardev
            .remove(&serialport_cfg.chardev)
            .with_context(|| {
                format!(
                    "Chardev {:?} not found or is in use",
                    &serialport_cfg.chardev
                )
            })?;

        let mut serial_port = SerialPort::new(&serialport_cfg, chardev_cfg)?;
        let port = Arc::new(Mutex::new(serial_port.clone()));
        serial_port.realize()?;
        if !is_console {
            serial_port.chardev.lock().unwrap().set_device(port.clone());
        }
        serial
            .ports
            .lock()
            .unwrap()
            .insert(serialport_cfg.nr.unwrap(), port);

        Ok(())
    }

    #[cfg(not(feature = "virtio_serial"))]
    fn add_virtio_serial_port(&mut self, _vm_config: &mut VmConfig, _cfg_args: &str) -> Result<()> {
        bail!("virtio-serial is not enabled")
    }

    /// Add virtio-rng device.
    ///
    /// # Arguments
    ///
    /// * `vm_config` - VM configuration.
    /// * `cfg_args` - Device configuration arguments.
    #[cfg(feature = "virtio_rng")]
    fn add_virtio_rng(&mut self, vm_config: &mut VmConfig, cfg_args: &str) -> Result<()> {
        let rng_cfg = RngConfig::try_parse_from(str_slip_to_clap(cfg_args, true, false))?;
        rng_cfg.bytes_per_sec()?;
        let rngobj_cfg = vm_config
            .object
            .rng_object
            .remove(&rng_cfg.rng)
            .with_context(|| "Object for rng-random device not found")?;
        let rng_dev = Arc::new(Mutex::new(Rng::new(rng_cfg.clone(), rngobj_cfg)));

        match rng_cfg.classtype.as_str() {
            "virtio-rng-device" => {
                check_arg_nonexist!(
                    ("bus", rng_cfg.bus),
                    ("addr", rng_cfg.addr),
                    ("multifunction", rng_cfg.multifunction)
                );
                self.add_virtio_mmio_device(rng_cfg.id.clone(), rng_dev.clone())
                    .with_context(|| "Failed to add virtio mmio rng device")?;
            }
            _ => {
                check_arg_exist!(("bus", rng_cfg.bus), ("addr", rng_cfg.addr));
                let bdf = PciBdf::new(rng_cfg.bus.clone().unwrap(), rng_cfg.addr.unwrap());
                let multi_func = rng_cfg.multifunction.unwrap_or_default();
                self.add_virtio_pci_device(&rng_cfg.id, &bdf, rng_dev.clone(), multi_func, false)
                    .with_context(|| "Failed to add pci rng device")?;
            }
        }

        MigrationManager::register_device_instance(RngState::descriptor(), rng_dev, &rng_cfg.id);
        Ok(())
    }

    fn get_pci_host(&mut self) -> Result<&Arc<Mutex<PciHost>>> {
        bail!("No pci host found");
    }

    /// Add virtio-input device
    ///
    /// # Arguments
    ///
    /// * `cfg_args` - Device configuration arguments.
    #[cfg(feature = "virtio_input")]
    fn add_virtio_input(&mut self, cfg_args: &str) -> Result<()> {
        let cfg = InputConfig::try_parse_from(str_slip_to_clap(cfg_args, true, false))?;
        let dev = Arc::new(Mutex::new(Input::new(cfg.clone())?));
        match cfg.classtype.as_str() {
            "virtio-input-device" => {
                check_arg_nonexist!(
                    ("bus", cfg.bus),
                    ("addr", cfg.addr),
                    ("multifunction", cfg.multifunction)
                );
                self.add_virtio_mmio_device(cfg.id.clone(), dev)
                    .with_context(|| "Failed to add virtio mmio input device")?;
            }
            _ => {
                check_arg_exist!(("bus", cfg.bus), ("addr", cfg.addr));
                let bdf = PciBdf::new(cfg.bus.clone().unwrap(), cfg.addr.unwrap());
                let multi_func = cfg.multifunction.unwrap_or_default();
                self.add_virtio_pci_device(&cfg.id, &bdf, dev, multi_func, false)
                    .with_context(|| "Failed to add virtio pci input device")?;
            }
        }
        Ok(())
    }

    #[cfg(not(feature = "virtio_input"))]
    fn add_virtio_input(&mut self, _cfg_args: &str) -> Result<()> {
        bail!("virtio-input is not enabled")
    }

    /// Add virtio-multitouch input device
    ///
    /// # Arguments
    ///
    /// * `cfg_args` - Device configuration arguments.
    #[cfg(feature = "virtio_multitouch")]
    fn add_virtio_multitouch(&mut self, cfg_args: &str) -> Result<()> {
        let cfg = MultitouchConfig::try_parse_from(str_slip_to_clap(cfg_args, true, false))?;
        let dev = Arc::new(Mutex::new(Multitouch::new(cfg.clone())));
        match cfg.classtype.as_str() {
            "virtio-multitouch-device" => {
                check_arg_nonexist!(
                    ("bus", cfg.bus),
                    ("addr", cfg.addr),
                    ("multifunction", cfg.multifunction)
                );
                self.add_virtio_mmio_device(cfg.id.clone(), dev.clone())
                    .with_context(|| "Failed to add virtio mmio input device")?;
            }
            _ => {
                check_arg_exist!(("bus", cfg.bus), ("addr", cfg.addr));
                let bdf = PciBdf::new(cfg.bus.clone().unwrap(), cfg.addr.unwrap());
                let multi_func = cfg.multifunction.unwrap_or_default();
                self.add_virtio_pci_device(&cfg.id, &bdf, dev.clone(), multi_func, false)
                    .with_context(|| "Failed to add virtio pci input device")?;
            }
        }

        MigrationManager::register_device_instance(MttState::descriptor(), dev, &cfg.id);

        Ok(())
    }

    #[cfg(not(feature = "virtio_multitouch"))]
    fn add_virtio_multitouch(&mut self, _cfg_args: &str) -> Result<()> {
        bail!("virtio-multitouch is not enabled")
    }

    /// Add virtioFs device.
    ///
    /// # Arguments
    ///
    /// * 'vm_config' - VM configuration.
    /// * 'cfg_args' - Device configuration arguments.
    #[cfg(feature = "vhostuser_fs")]
    fn add_virtio_fs(&mut self, vm_config: &mut VmConfig, cfg_args: &str) -> Result<()> {
        let dev_cfg =
            vhost::user::FsConfig::try_parse_from(str_slip_to_clap(cfg_args, true, false))?;
        let char_dev = vm_config
            .chardev
            .remove(&dev_cfg.chardev)
            .with_context(|| format!("Chardev {:?} not found or is in use", &dev_cfg.chardev))?;
        let sys_mem = self.get_sys_mem().clone();

        if !vm_config.machine_config.mem_config.mem_share {
            bail!("When configuring the vhost-user-fs-device or vhost-user-fs-pci device, the memory must be shared.");
        }

        let device = Arc::new(Mutex::new(vhost::user::Fs::new(
            dev_cfg.clone(),
            char_dev,
            sys_mem,
        )));
        match dev_cfg.classtype.as_str() {
            "vhost-user-fs-device" => {
                check_arg_nonexist!(
                    ("bus", dev_cfg.bus),
                    ("addr", dev_cfg.addr),
                    ("multifunction", dev_cfg.multifunction)
                );
                self.add_virtio_mmio_device(dev_cfg.id.clone(), device.clone())
                    .with_context(|| "Failed to add vhost user fs device")?;
            }
            _ => {
                check_arg_exist!(("bus", dev_cfg.bus), ("addr", dev_cfg.addr));
                let bdf = PciBdf::new(dev_cfg.bus.clone().unwrap(), dev_cfg.addr.unwrap());
                let multi_func = dev_cfg.multifunction.unwrap_or_default();
                let root_bus = self.get_pci_host()?.lock().unwrap().child_bus().unwrap();
                PCI_BUS!(root_bus, locked_bus, root_pci_bus);
                let msi_irq_manager = root_pci_bus.msi_irq_manager.clone();
                drop(locked_bus);
                let need_irqfd = msi_irq_manager.as_ref().unwrap().irqfd_enable();
                self.add_virtio_pci_device(
                    &dev_cfg.id,
                    &bdf,
                    device.clone(),
                    multi_func,
                    need_irqfd,
                )
                .with_context(|| "Failed to add pci fs device")?;
            }
        }

        MigrationManager::register_device_instance(FsState::descriptor(), device, &dev_cfg.id);

        Ok(())
    }

    #[cfg(not(feature = "vhostuser_fs"))]
    fn add_virtio_fs(&mut self, _vm_config: &mut VmConfig, _cfg_args: &str) -> Result<()> {
        bail!("vhost-user-fs is not enabled")
    }

    fn get_sysbus_devices(&self) -> BTreeMap<u64, Arc<Mutex<dyn Device>>> {
        self.machine_base().sysbus.lock().unwrap().child_devices()
    }

    fn get_fwcfg_dev(&mut self) -> Option<Arc<Mutex<dyn FwCfgOps>>> {
        self.machine_base().fwcfg_dev.clone()
    }

    fn get_boot_order_list(&self) -> Option<Arc<Mutex<Vec<BootIndexInfo>>>> {
        None
    }

    fn reset_all_devices(&mut self) -> Result<()> {
        let sysbus = self.machine_base().sysbus.clone();
        sysbus.lock().unwrap().reset()?;

        // Todo: this logic will be deleted after deleting pci_host in machine struct.
        if let Ok(pci_host) = self.get_pci_host() {
            pci_host
                .lock()
                .unwrap()
                .reset(true)
                .with_context(|| "Fail to reset pci host")?;
        }

        Ok(())
    }

    #[cfg(feature = "usb_base")]
    fn check_id_existed_in_xhci(&mut self, id: &str) -> Result<bool> {
        let Ok(controller) = self.get_usb_controller() else {
            return Ok(false);
        };
        let found = controller.lock().unwrap().find_usb_port_by_id(id).is_some();
        Ok(found)
    }

    #[cfg(not(feature = "usb_base"))]
    fn check_id_existed_in_xhci(&mut self, _id: &str) -> Result<bool> {
        Ok(false)
    }

    #[cfg(feature = "usb_base")]
    fn get_usb_controller(&mut self) -> Result<Arc<Mutex<XhciController>>> {
        match self.machine_base().xhci {
            Some(ref controller) => Ok(controller.clone()),
            None => bail!("No XHCI controller found"),
        }
    }

    fn check_device_id_existed(&mut self, name: &str) -> Result<()> {
        if let Ok(pci_host) = self.get_pci_host() {
            // Because device_del needs an id when removing a device, it's necessary to ensure that
            // the id is unique.
            if name.is_empty() {
                bail!("Device id is empty");
            }
            if PciBus::find_attached_bus(&pci_host.lock().unwrap().child_bus().unwrap(), name)
                .is_some()
            {
                bail!("Device id {} existed", name);
            }
        }
        // microVM has no PCI bus and does not require a device id.
        if name.is_empty() {
            return Ok(());
        }
        if self
            .get_sysbus_devices()
            .values()
            .any(|dev| dev.lock().unwrap().name() == name)
        {
            bail!("Device id {} existed", name);
        }
        if self.check_id_existed_in_xhci(name)? {
            bail!("Device id {} existed in xhci", name);
        }
        Ok(())
    }

    fn check_device_id_existed_simple(&mut self, name: &str) -> Result<()> {
        let vm_config = self.get_vm_config();

        let exists = vm_config.lock().unwrap().check_device_exists_by_id(name);

        if exists {
            bail!("Device id {} existed", name);
        }

        Ok(())
    }

    fn reset_fwcfg_boot_order(&mut self) -> Result<()> {
        // SAFETY: unwrap is safe because stand machine always make sure it not return null.
        let boot_order_vec = self.get_boot_order_list().unwrap();
        let mut locked_boot_order_vec = boot_order_vec.lock().unwrap().clone();
        if locked_boot_order_vec.is_empty() {
            return Ok(());
        }
        locked_boot_order_vec.sort_by(|x, y| x.boot_index.cmp(&y.boot_index));
        let mut fwcfg_boot_order_string = String::new();
        for item in &locked_boot_order_vec {
            fwcfg_boot_order_string.push_str(&item.dev_path);
            fwcfg_boot_order_string.push('\n');
        }
        fwcfg_boot_order_string.push('\0');

        let fwcfg = self.get_fwcfg_dev();
        if fwcfg.is_none() {
            warn!("Direct kernel boot mode don't support set boot order");
            return Ok(());
        }
        fwcfg
            .unwrap()
            .lock()
            .unwrap()
            .modify_file_entry("bootorder", fwcfg_boot_order_string.as_bytes().to_vec())
            .with_context(|| "Fail to add bootorder entry for standard VM.")?;
        Ok(())
    }

    /// Check the boot index of device is duplicated or not.
    ///
    /// # Arguments
    ///
    /// * `bootindex` - The boot index of the device.
    fn check_bootindex(&mut self, boot_index: u8) -> Result<()> {
        // SAFETY: Unwrap is safe because StdMachine will overwrite this function,
        // which ensure boot_order_list is not None.
        let boot_order_list = self.get_boot_order_list().unwrap();
        if boot_order_list
            .lock()
            .unwrap()
            .iter()
            .any(|item| item.boot_index == boot_index)
        {
            bail!("Failed to add duplicated bootindex {}.", boot_index);
        }

        Ok(())
    }

    /// Add boot index of device.
    ///
    /// # Arguments
    ///
    /// * `bootindex` - The boot index of the device.
    /// * `dev_path` - The firmware device path of the device.
    /// * `dev_id` - The id of the device.
    fn add_bootindex_devices(&mut self, boot_index: u8, dev_path: &str, dev_id: &str) {
        // SAFETY: Unwrap is safe because StdMachine will overwrite this function,
        // which ensure boot_order_list is not None.
        let boot_order_list = self.get_boot_order_list().unwrap();
        boot_order_list.lock().unwrap().push(BootIndexInfo {
            boot_index,
            id: dev_id.to_string(),
            dev_path: dev_path.to_string(),
        });
    }

    /// Delete boot index of device.
    ///
    /// # Arguments
    ///
    /// * `dev_id` - The id of the device.
    fn del_bootindex_devices(&self, dev_id: &str) {
        // Unwrap is safe because StdMachine will overwrite this function,
        // which ensure boot_order_list is not None.
        let boot_order_list = self.get_boot_order_list().unwrap();
        let mut locked_boot_order_list = boot_order_list.lock().unwrap();
        locked_boot_order_list.retain(|item| item.id != dev_id);
    }

    #[cfg(feature = "pvpanic")]
    fn add_pvpanic(&mut self, cfg_args: &str) -> Result<()> {
        let config = PvpanicDevConfig::try_parse_from(str_slip_to_clap(cfg_args, true, false))?;
        let bdf = PciBdf::new(config.bus.clone(), config.addr);
        let (devfn, parent_bus) = self.get_devfn_and_parent_bus(&bdf)?;
        let sys_mem = self.get_sys_mem();
        let pcidev = PvPanicPci::new(&config, devfn, parent_bus, sys_mem.clone());
        pcidev
            .realize()
            .with_context(|| "Failed to realize pvpanic device")?;

        Ok(())
    }

    fn add_virtio_pci_blk(
        &mut self,
        vm_config: &mut VmConfig,
        cfg_args: &str,
        hotplug: bool,
    ) -> Result<()> {
        let mut device_cfg =
            VirtioBlkDevConfig::try_parse_from(str_slip_to_clap(cfg_args, true, false))?;
        check_arg_exist!(("bus", device_cfg.bus), ("addr", device_cfg.addr));
        let bdf = PciBdf::new(device_cfg.bus.clone().unwrap(), device_cfg.addr.unwrap());
        let multi_func = device_cfg.multifunction.unwrap_or_default();
        if device_cfg.num_queues.is_none() {
            let queues_auto = VirtioPciDevice::virtio_pci_auto_queues_num(
                0,
                vm_config.machine_config.nr_cpus,
                MAX_VIRTIO_QUEUE,
            );
            device_cfg.num_queues = Some(queues_auto);
        }
        if let Some(bootindex) = device_cfg.bootindex {
            self.check_bootindex(bootindex)
                .with_context(|| "Fail to add virtio pci blk device for invalid bootindex")?;
        }

        let drive_cfg = vm_config
            .drives
            .remove(&device_cfg.drive)
            .with_context(|| "No drive configured matched for blk device")?;

        let device = Arc::new(Mutex::new(Block::new(
            device_cfg.clone(),
            drive_cfg,
            self.get_drive_files(),
        )));
        let pci_dev = self
            .add_virtio_pci_device(&device_cfg.id, &bdf, device.clone(), multi_func, false)
            .with_context(|| "Failed to add virtio pci device")?;
        if let Some(bootindex) = device_cfg.bootindex {
            // Eg: OpenFirmware device path(virtio-blk disk):
            // /pci@i0cf8/scsi@6[,3]/disk@0,0
            //   |             |  |       | |
            //   |             |  |       | |
            //   |             |  |     fixed 0.
            //   |         PCI slot,[function] holding disk.
            //  PCI root as system bus port.
            if let Some(dev_path) = pci_dev.lock().unwrap().get_dev_path() {
                self.add_bootindex_devices(bootindex, &dev_path, &device_cfg.id);
            }
        }
        MigrationManager::register_device_instance(
            BlockState::descriptor(),
            device,
            &device_cfg.id,
        );
        if !hotplug {
            self.reset_bus(&device_cfg.id)?;
        }
        Ok(())
    }

    #[cfg(feature = "virtio_scsi")]
    fn add_virtio_pci_scsi(
        &mut self,
        vm_config: &mut VmConfig,
        cfg_args: &str,
        hotplug: bool,
    ) -> Result<()> {
        let mut device_cfg =
            ScsiCntlrConfig::try_parse_from(str_slip_to_clap(cfg_args, true, false))?;
        let bdf = PciBdf::new(device_cfg.bus.clone(), device_cfg.addr);
        let multi_func = device_cfg.multifunction.unwrap_or_default();
        if device_cfg.num_queues.is_none() {
            let queues_auto = VirtioPciDevice::virtio_pci_auto_queues_num(
                0,
                vm_config.machine_config.nr_cpus,
                MAX_VIRTIO_QUEUE,
            );
            device_cfg.num_queues = Some(u32::from(queues_auto));
        }
        let device = Arc::new(Mutex::new(ScsiCntlr::new(device_cfg.clone())));

        let bus_name = format!("{}.0", device_cfg.id);
        scsi_cntlr_create_scsi_bus(&bus_name, &device)?;

        self.add_virtio_pci_device(&device_cfg.id, &bdf, device, multi_func, false)
            .with_context(|| "Failed to add virtio scsi controller")?;
        if !hotplug {
            self.reset_bus(&device_cfg.id)?;
        }
        Ok(())
    }

    #[cfg(feature = "virtio_scsi")]
    fn add_scsi_device(&mut self, vm_config: &mut VmConfig, cfg_args: &str) -> Result<()> {
        let device_cfg = ScsiDevConfig::try_parse_from(str_slip_to_clap(cfg_args, true, false))?;
        let drive_arg = vm_config
            .drives
            .remove(&device_cfg.drive)
            .with_context(|| "No drive configured matched for scsi device")?;
        if let Some(bootindex) = device_cfg.bootindex {
            self.check_bootindex(bootindex)
                .with_context(|| "Failed to add scsi device for invalid bootindex")?;
        }

        // Bus name `$parent_cntlr_name.0` is checked when parsing by clap.
        let cntlr = device_cfg.bus.split('.').collect::<Vec<&str>>()[0].to_string();
        let pci_dev = self
            .get_pci_dev_by_id_and_type(vm_config, Some(&cntlr), "virtio-scsi-pci")
            .with_context(|| format!("Can not find scsi controller from pci bus {}", cntlr))?;
        let locked_pcidev = pci_dev.lock().unwrap();
        let virtio_pcidev = locked_pcidev
            .as_any()
            .downcast_ref::<VirtioPciDevice>()
            .unwrap();
        let prefix = virtio_pcidev.get_dev_path().unwrap();
        let virtio_device = virtio_pcidev.get_virtio_device().lock().unwrap();
        let cntlr = virtio_device.as_any().downcast_ref::<ScsiCntlr>().unwrap();
        let bus = cntlr.bus.as_ref().unwrap();
        let key = get_scsi_key(device_cfg.target, device_cfg.lun);
        if bus.lock().unwrap().child_dev(key).is_some() {
            bail!("Wrong! Two scsi devices have the same scsi-id and lun!");
        }
        let iothread = cntlr.config.iothread.clone();
        let scsi_device = ScsiDevice::new(
            device_cfg.clone(),
            drive_arg,
            self.get_drive_files(),
            iothread,
            bus.clone(),
        );
        let device = scsi_device.realize()?;
        bus.lock().unwrap().attach_child(key, device)?;

        if let Some(bootindex) = device_cfg.bootindex {
            // Eg: OpenFirmware device path(virtio-scsi disk):
            // /pci@i0cf8/scsi@7[,3]/channel@0/disk@2,3
            //   |             |  |      |          | |
            //   |             |  |      |     target,lun.
            //   |             |  |   channel(unused, fixed 0).
            //   |         PCI slot,[function] holding SCSI controller.
            //  PCI root as system bus port.
            let dev_path =
                format! {"{}/channel@0/disk@{:x},{:x}", prefix, device_cfg.target, device_cfg.lun};
            self.add_bootindex_devices(bootindex, &dev_path, &device_cfg.id);
        }
        Ok(())
    }

    fn add_virtio_pci_net(
        &mut self,
        vm_config: &mut VmConfig,
        cfg_args: &str,
        hotplug: bool,
    ) -> Result<()> {
        let mut net_cfg =
            NetworkInterfaceConfig::try_parse_from(str_slip_to_clap(cfg_args, true, false))?;
        net_cfg.auto_iothread();
        let netdev_cfg = vm_config
            .netdevs
            .remove(&net_cfg.netdev)
            .with_context(|| format!("Netdev: {:?} not found for net device", &net_cfg.netdev))?;
        check_arg_exist!(("bus", net_cfg.bus), ("addr", net_cfg.addr));
        let bdf = PciBdf::new(net_cfg.bus.clone().unwrap(), net_cfg.addr.unwrap());
        let multi_func = net_cfg.multifunction.unwrap_or_default();
        let id = net_cfg.id.clone();
        let is_vhost = netdev_cfg.vhost_type().is_some();

        #[cfg(all(not(feature = "vhost_net"), not(feature = "vhostuser_net")))]
        let need_irqfd = false;
        #[cfg(any(feature = "vhost_net", feature = "vhostuser_net"))]
        let mut need_irqfd = false;
        let device: Arc<Mutex<dyn VirtioDevice>> = if is_vhost {
            if netdev_cfg.vhost_type().unwrap() == "vhost-kernel" {
                #[cfg(not(feature = "vhost_net"))]
                bail!("Unsupported Vhost_net");

                #[cfg(feature = "vhost_net")]
                {
                    need_irqfd = true;
                    Arc::new(Mutex::new(VhostKern::Net::new(
                        &net_cfg,
                        netdev_cfg,
                        self.get_sys_mem(),
                    )))
                }
            } else {
                #[cfg(not(feature = "vhostuser_net"))]
                bail!("Unsupported Vhostuser_net");

                #[cfg(feature = "vhostuser_net")]
                {
                    need_irqfd = true;
                    let chardev = netdev_cfg.chardev.clone().with_context(|| {
                        format!("Chardev not configured for netdev {:?}", netdev_cfg.id)
                    })?;
                    let chardev_cfg = vm_config
                        .chardev
                        .remove(&chardev)
                        .with_context(|| format!("Chardev: {:?} not found for netdev", chardev))?;
                    let sock_path = get_chardev_socket_path(chardev_cfg)?;
                    Arc::new(Mutex::new(VhostUser::Net::new(
                        &net_cfg,
                        netdev_cfg,
                        sock_path,
                        self.get_sys_mem(),
                    )))
                }
            }
        } else {
            let device = Arc::new(Mutex::new(virtio::Net::new(net_cfg.clone(), netdev_cfg)));
            MigrationManager::register_device_instance(
                VirtioNetState::descriptor(),
                device.clone(),
                &net_cfg.id,
            );
            device
        };
        self.add_virtio_pci_device(&net_cfg.id, &bdf, device.clone(), multi_func, need_irqfd)?;
        if !hotplug {
            self.reset_bus(&net_cfg.id)?;
        }
        if !is_vhost {
            // Wire mmds_store if this interface was pre-configured before the device was added.
            let store = self.machine_base().mmds_store.clone();
            let configured = store.lock().unwrap().config.network_interfaces.clone();
            if configured.contains(&id) {
                if let Ok(mut dev) = device.lock() {
                    if let Some(net) = dev.as_any_mut().downcast_mut::<virtio::Net>() {
                        crate::apply_mmds_to_net_dev(net, Some(store));
                    }
                }
            }
            self.machine_base_mut().net_devs.insert(id, device);
        }
        Ok(())
    }

    #[cfg(feature = "vhostuser_block")]
    fn add_vhost_user_blk_pci(
        &mut self,
        vm_config: &mut VmConfig,
        cfg_args: &str,
        hotplug: bool,
    ) -> Result<()> {
        let mut device_cfg = VhostUser::VhostUserBlkDevConfig::try_parse_from(str_slip_to_clap(
            cfg_args, true, false,
        ))?;
        check_arg_exist!(("bus", device_cfg.bus), ("addr", device_cfg.addr));
        let bdf = PciBdf::new(device_cfg.bus.clone().unwrap(), device_cfg.addr.unwrap());
        if device_cfg.num_queues.is_none() {
            let queues_auto = VirtioPciDevice::virtio_pci_auto_queues_num(
                0,
                vm_config.machine_config.nr_cpus,
                MAX_VIRTIO_QUEUE,
            );
            device_cfg.num_queues = Some(queues_auto);
        }
        let chardev_cfg = vm_config
            .chardev
            .remove(&device_cfg.chardev)
            .with_context(|| {
                format!(
                    "Chardev: {:?} not found for vhost user blk",
                    &device_cfg.chardev
                )
            })?;

        let device: Arc<Mutex<dyn VirtioDevice>> = Arc::new(Mutex::new(VhostUser::Block::new(
            &device_cfg,
            chardev_cfg,
            self.get_sys_mem(),
        )));
        let pci_dev = self
            .add_virtio_pci_device(&device_cfg.id, &bdf, device.clone(), false, true)
            .with_context(|| {
                format!(
                    "Failed to add virtio pci device, device id: {}",
                    &device_cfg.id
                )
            })?;
        if let Some(bootindex) = device_cfg.bootindex {
            if let Some(dev_path) = pci_dev.lock().unwrap().get_dev_path() {
                self.add_bootindex_devices(bootindex, &dev_path, &device_cfg.id);
            }
        }
        if !hotplug {
            self.reset_bus(&device_cfg.id)?;
        }
        Ok(())
    }

    #[cfg(feature = "vhostuser_gpu")]
    fn add_vhost_user_gpu_pci(&mut self, vm_config: &mut VmConfig, cfg_args: &str) -> Result<()> {
        let device_cfg = VhostUser::VhostUserGpuDevConfig::try_parse_from(str_slip_to_clap(
            cfg_args, true, false,
        ))?;
        check_arg_exist!(("bus", device_cfg.bus), ("addr", device_cfg.addr));
        let bdf = PciBdf::new(device_cfg.bus.clone().unwrap(), device_cfg.addr.unwrap());
        if device_cfg.num_queues.is_none() {
            bail!("invalid num_queues");
        }

        let chardev_cfg = vm_config
            .chardev
            .remove(&device_cfg.chardev)
            .with_context(|| {
                format!(
                    "Chardev: {:?} not found for vhost user gpu",
                    &device_cfg.chardev
                )
            })?;

        let device: Arc<Mutex<dyn VirtioDevice>> = Arc::new(Mutex::new(
            VhostUser::VhostUserGpu::new(&device_cfg, chardev_cfg, self.get_sys_mem())?,
        ));

        let root_bus = self.get_pci_host()?.lock().unwrap().child_bus().unwrap();
        PCI_BUS!(root_bus, locked_bus, _root_pci_bus);
        drop(locked_bus);
        self.add_virtio_pci_device(&device_cfg.id, &bdf, device.clone(), false, false)
            .with_context(|| {
                format!(
                    "Failed to add virtio pci device, device id: {}",
                    &device_cfg.id
                )
            })?;
        Ok(())
    }

    #[cfg(feature = "vhostuser_block")]
    fn add_vhost_user_blk_device(
        &mut self,
        vm_config: &mut VmConfig,
        cfg_args: &str,
    ) -> Result<()> {
        let device_cfg = VhostUser::VhostUserBlkDevConfig::try_parse_from(str_slip_to_clap(
            cfg_args, true, false,
        ))?;
        check_arg_nonexist!(("bus", device_cfg.bus), ("addr", device_cfg.addr));
        let chardev_cfg = vm_config
            .chardev
            .remove(&device_cfg.chardev)
            .with_context(|| {
                format!(
                    "Chardev: {:?} not found for vhost user blk",
                    &device_cfg.chardev
                )
            })?;
        let device: Arc<Mutex<dyn VirtioDevice>> = Arc::new(Mutex::new(VhostUser::Block::new(
            &device_cfg,
            chardev_cfg,
            self.get_sys_mem(),
        )));
        self.add_virtio_mmio_device(device_cfg.id.clone(), device)
            .with_context(|| "Failed to add vhost user block device")?;
        Ok(())
    }

    /// Add a vhost-user-vsock device on the PCI bus.
    ///
    /// The device is a pure passthrough: the guest CID is fetched from the
    /// backend through the config space (negotiated during `realize`), and all
    /// three virtqueues (rx/tx/event) are handed to the backend.
    #[cfg(feature = "vhostuser_vsock")]
    fn add_vhost_user_vsock_pci(
        &mut self,
        vm_config: &mut VmConfig,
        cfg_args: &str,
        hotplug: bool,
    ) -> Result<()> {
        let device_cfg = VhostUser::VhostUserVsockDevConfig::try_parse_from(str_slip_to_clap(
            cfg_args, true, false,
        ))?;
        check_arg_exist!(("bus", device_cfg.bus), ("addr", device_cfg.addr));
        let bdf = PciBdf::new(device_cfg.bus.clone().unwrap(), device_cfg.addr.unwrap());

        let chardev_cfg = vm_config
            .chardev
            .remove(&device_cfg.chardev)
            .with_context(|| {
                format!(
                    "Chardev: {:?} not found for vhost user vsock",
                    &device_cfg.chardev
                )
            })?;

        let device: Arc<Mutex<dyn VirtioDevice>> = Arc::new(Mutex::new(
            VhostUser::VhostUserVsock::new(&device_cfg, chardev_cfg, self.get_sys_mem()),
        ));
        self.add_virtio_pci_device(&device_cfg.id, &bdf, device, false, true)
            .with_context(|| {
                format!(
                    "Failed to add virtio pci vsock device, device id: {}",
                    &device_cfg.id
                )
            })?;
        if !hotplug {
            self.reset_bus(&device_cfg.id)?;
        }
        Ok(())
    }

    /// Add a vhost-user-vsock device on the mmio bus (microvm).
    ///
    /// Mirrors `add_vhost_user_blk_device`: there is no bus/addr on mmio, so
    /// those args must be absent, and the device is attached via
    /// `add_virtio_mmio_device` (overridden by the microvm machine to actually
    /// register the mmio transport).
    #[cfg(feature = "vhostuser_vsock")]
    fn add_vhost_user_vsock_device(
        &mut self,
        vm_config: &mut VmConfig,
        cfg_args: &str,
    ) -> Result<()> {
        let device_cfg = VhostUser::VhostUserVsockDevConfig::try_parse_from(str_slip_to_clap(
            cfg_args, true, false,
        ))?;
        check_arg_nonexist!(("bus", device_cfg.bus), ("addr", device_cfg.addr));
        let chardev_cfg = vm_config
            .chardev
            .remove(&device_cfg.chardev)
            .with_context(|| {
                format!(
                    "Chardev: {:?} not found for vhost user vsock",
                    &device_cfg.chardev
                )
            })?;
        let device: Arc<Mutex<dyn VirtioDevice>> = Arc::new(Mutex::new(
            VhostUser::VhostUserVsock::new(&device_cfg, chardev_cfg, self.get_sys_mem()),
        ));
        self.add_virtio_mmio_device(device_cfg.id.clone(), device)
            .with_context(|| "Failed to add vhost user vsock mmio device")?;
        Ok(())
    }

    /// Add a vhost-user-input device on the PCI bus.
    ///
    /// Pure passthrough: the config space is served over `GET_CONFIG`/
    /// `SET_CONFIG` (read fresh, write forwarded with the exact offset), and
    /// both virtqueues (event + status) are handed to the backend. The frontend
    /// never touches an evdev device.
    #[cfg(feature = "vhostuser_input")]
    fn add_vhost_user_input_pci(
        &mut self,
        vm_config: &mut VmConfig,
        cfg_args: &str,
        hotplug: bool,
    ) -> Result<()> {
        let device_cfg = VhostUser::VhostUserInputDevConfig::try_parse_from(str_slip_to_clap(
            cfg_args, true, false,
        ))?;
        check_arg_exist!(("bus", device_cfg.bus), ("addr", device_cfg.addr));
        let bdf = PciBdf::new(device_cfg.bus.clone().unwrap(), device_cfg.addr.unwrap());

        let chardev_cfg = vm_config
            .chardev
            .remove(&device_cfg.chardev)
            .with_context(|| {
                format!(
                    "Chardev: {:?} not found for vhost user input",
                    &device_cfg.chardev
                )
            })?;

        let device: Arc<Mutex<dyn VirtioDevice>> = Arc::new(Mutex::new(
            VhostUser::VhostUserInput::new(&device_cfg, chardev_cfg, self.get_sys_mem()),
        ));
        self.add_virtio_pci_device(&device_cfg.id, &bdf, device, false, true)
            .with_context(|| {
                format!(
                    "Failed to add virtio pci input device, device id: {}",
                    &device_cfg.id
                )
            })?;
        if !hotplug {
            self.reset_bus(&device_cfg.id)?;
        }
        Ok(())
    }

    /// Add a vhost-user-input device on the mmio bus (microvm).
    ///
    /// Mirrors `add_vhost_user_vsock_device`: no bus/addr on mmio, attached
    /// via `add_virtio_mmio_device` (overridden by the microvm machine).
    #[cfg(feature = "vhostuser_input")]
    fn add_vhost_user_input_device(
        &mut self,
        vm_config: &mut VmConfig,
        cfg_args: &str,
    ) -> Result<()> {
        let device_cfg = VhostUser::VhostUserInputDevConfig::try_parse_from(str_slip_to_clap(
            cfg_args, true, false,
        ))?;
        check_arg_nonexist!(("bus", device_cfg.bus), ("addr", device_cfg.addr));
        let chardev_cfg = vm_config
            .chardev
            .remove(&device_cfg.chardev)
            .with_context(|| {
                format!(
                    "Chardev: {:?} not found for vhost user input",
                    &device_cfg.chardev
                )
            })?;
        let device: Arc<Mutex<dyn VirtioDevice>> = Arc::new(Mutex::new(
            VhostUser::VhostUserInput::new(&device_cfg, chardev_cfg, self.get_sys_mem()),
        ));
        self.add_virtio_mmio_device(device_cfg.id.clone(), device)
            .with_context(|| "Failed to add vhost user input mmio device")?;
        Ok(())
    }
    #[cfg(feature = "vfio_device")]
    fn add_vfio_device(&mut self, cfg_args: &str, hotplug: bool) -> Result<()> {
        let hypervisor = self.get_hypervisor();
        let locked_hypervisor = hypervisor.lock().unwrap();
        *KVM_DEVICE_FD.lock().unwrap() = locked_hypervisor.create_vfio_device();

        let device_cfg = VfioConfig::try_parse_from(str_slip_to_clap(cfg_args, true, false))?;
        let bdf = PciBdf::new(device_cfg.bus.clone(), device_cfg.addr);
        let multi_func = device_cfg.multifunction.unwrap_or_default();
        let (devfn, parent_bus) = self.get_devfn_and_parent_bus(&bdf)?;
        let path = if device_cfg.host.is_some() {
            format!("/sys/bus/pci/devices/{}", device_cfg.host.unwrap())
        } else {
            device_cfg.sysfsdev.unwrap()
        };
        let device = VfioDevice::new(Path::new(&path), self.get_sys_mem())
            .with_context(|| "Failed to create vfio device.")?;
        let vfio_pci = VfioPciDevice::new(
            device,
            devfn,
            device_cfg.id.to_string(),
            parent_bus,
            multi_func,
            self.get_sys_mem().clone(),
        );
        VfioPciDevice::realize(vfio_pci).with_context(|| "Failed to realize vfio-pci device.")?;

        if !hotplug {
            self.reset_bus(&device_cfg.id)?;
        }
        Ok(())
    }

    #[cfg(all(target_env = "ohos", feature = "ohui_srv"))]
    fn update_ohui_srv(&mut self, _passthru: bool) {}

    #[cfg(all(target_env = "ohos", feature = "ohui_srv"))]
    fn get_ohui_fb(&self) -> Option<FileBackend> {
        None
    }

    #[cfg(feature = "virtio_gpu")]
    fn add_virtio_pci_gpu(&mut self, cfg_args: &str) -> Result<()> {
        let config = GpuDevConfig::try_parse_from(str_slip_to_clap(cfg_args, true, false))?;
        config.check();
        let bdf = PciBdf::new(config.bus.clone(), config.addr);
        let device = Arc::new(Mutex::new(Gpu::new(
            config.clone(),
            self.get_sys_mem().clone(),
        )));

        #[cfg(all(target_env = "ohos", feature = "ohui_srv"))]
        if device.lock().unwrap().device_quirk() == Some(VirtioDeviceQuirk::VirtioGpuEnableBar0)
            && self.get_ohui_fb().is_some()
        {
            self.update_ohui_srv(true);
            device.lock().unwrap().set_bar0_fb(self.get_ohui_fb());
        }

        MigrationManager::register_device_instance(
            GpuState::descriptor(),
            device.clone(),
            &config.id,
        );
        MigrationManager::register_gpu_instance(device.clone(), &config.id);
        self.add_virtio_pci_device(&config.id, &bdf, device, false, false)?;
        Ok(())
    }

    fn get_devfn_and_parent_bus(&mut self, bdf: &PciBdf) -> Result<(u8, Weak<Mutex<dyn Bus>>)> {
        let pci_host = self.get_pci_host()?;
        let bus = pci_host.lock().unwrap().child_bus().unwrap().clone();
        let pci_bus = PciBus::find_bus_by_name(&bus, &bdf.bus);
        if pci_bus.is_none() {
            bail!("Parent bus :{} not found", &bdf.bus);
        }
        let parent_bus = Arc::downgrade(&pci_bus.unwrap());
        let devfn = (bdf.addr.0 << 3) + bdf.addr.1;
        Ok((devfn, parent_bus))
    }

    fn add_pci_root_port(&mut self, cfg_args: &str) -> Result<()> {
        let dev_cfg = RootPortConfig::try_parse_from(str_slip_to_clap(cfg_args, true, false))?;
        let bdf = PciBdf::new(dev_cfg.bus.clone(), dev_cfg.addr);
        let (_, parent_bus) = self.get_devfn_and_parent_bus(&bdf)?;
        let pci_host = self.get_pci_host()?;
        let bus = pci_host.lock().unwrap().child_bus().unwrap().clone();
        if PciBus::find_bus_by_name(&bus, &dev_cfg.id).is_some() {
            bail!("ID {} already exists.", &dev_cfg.id);
        }
        let rootport = RootPort::new(dev_cfg, parent_bus);
        rootport
            .realize()
            .with_context(|| "Failed to add pci root port")?;
        Ok(())
    }

    fn add_virtio_pci_device(
        &mut self,
        id: &str,
        bdf: &PciBdf,
        device: Arc<Mutex<dyn VirtioDevice>>,
        multi_func: bool,
        need_irqfd: bool,
    ) -> Result<Arc<Mutex<dyn PciDevOps>>> {
        let (devfn, parent_bus) = self.get_devfn_and_parent_bus(bdf)?;
        let sys_mem = self.get_sys_mem();
        let virtio_pci_dev = VirtioPciDevice::new(
            id.to_string(),
            devfn,
            sys_mem.clone(),
            device,
            parent_bus,
            multi_func,
            need_irqfd,
        );
        let pcidev = virtio_pci_dev
            .realize()
            .with_context(|| "Failed to add virtio pci device")?;
        Ok(pcidev)
    }

    /// Set the parent bus slot on when device attached
    fn reset_bus(&mut self, dev_id: &str) -> Result<()> {
        let pci_host = self.get_pci_host()?;
        let locked_pci_host = pci_host.lock().unwrap();
        let bus = PciBus::find_attached_bus(&locked_pci_host.child_bus().unwrap(), dev_id)
            .with_context(|| format!("Bus not found, dev id {}", dev_id))?
            .0;
        let locked_bus = bus.lock().unwrap();
        if locked_bus.name() == "pcie.0" {
            // No need to reset root bus
            return Ok(());
        }
        let parent_bridge = locked_bus
            .parent_device()
            .with_context(|| format!("Parent bridge does not exist, dev id {}", dev_id))?;
        let dev = parent_bridge.upgrade().unwrap();
        let locked_dev = dev.lock().unwrap();
        let name = locked_dev.name();
        drop(locked_dev);
        let mut devfn = None;
        let bus = locked_pci_host.child_bus().unwrap();
        let locked_bus = bus.lock().unwrap();
        for (id, dev) in &locked_bus.child_devices() {
            if dev.lock().unwrap().name() == name {
                devfn = Some(*id);
                break;
            }
        }
        drop(locked_bus);
        // It's safe to call devfn.unwrap(), because the bus exists.
        match locked_pci_host.find_device(0, u8::try_from(devfn.unwrap())?) {
            Some(dev) => dev
                .lock()
                .unwrap()
                .reset(false)
                .with_context(|| "Failed to reset bus"),
            None => bail!("Failed to found device"),
        }
    }

    /// Init vm global config.
    ///
    /// # Arguments
    ///
    /// * `vm_config` - VM Configuration.
    fn init_global_config(&mut self, vm_config: &mut VmConfig) -> Result<()> {
        let fast_unplug = vm_config
            .global_config
            .get("pcie-root-port.fast-unplug")
            .is_some_and(|val| val == FAST_UNPLUG_ON);

        RootPort::set_fast_unplug_feature(fast_unplug);
        Ok(())
    }

    /// Add numa nodes information to standard machine.
    ///
    /// # Arguments
    ///
    /// * `vm_config` - VM Configuration.
    fn add_numa_nodes(&mut self, vm_config: &mut VmConfig) -> Result<Option<NumaNodes>> {
        if vm_config.numa_nodes.is_empty() {
            return Ok(None);
        }

        let mut numa_nodes: NumaNodes = BTreeMap::new();
        vm_config.numa_nodes.sort_by(|p, n| n.0.cmp(&p.0));
        for numa in vm_config.numa_nodes.iter() {
            match numa.0.as_str() {
                "node" => {
                    let node_config = parse_numa_mem(numa.1.as_str())?;
                    if numa_nodes.contains_key(&node_config.numa_id) {
                        bail!("Numa node id is repeated {}", node_config.numa_id);
                    }
                    let mut numa_node = NumaNode {
                        cpus: node_config.cpus,
                        mem_dev: node_config.mem_dev.clone(),
                        ..Default::default()
                    };

                    numa_node.size = vm_config
                        .object
                        .mem_object
                        .remove(&node_config.mem_dev)
                        .map(|mem_conf| mem_conf.size)
                        .with_context(|| {
                            format!(
                                "Object for memory-backend {} config not found",
                                node_config.mem_dev
                            )
                        })?;
                    numa_nodes.insert(node_config.numa_id, numa_node);
                }
                "dist" => {
                    let dist_config = parse_numa_distance(numa.1.as_str())?;
                    if !numa_nodes.contains_key(&dist_config.numa_id) {
                        bail!("Numa node id is not found {}", dist_config.numa_id);
                    }
                    if !numa_nodes.contains_key(&dist_config.destination) {
                        bail!("Numa node id is not found {}", dist_config.destination);
                    }

                    if let Some(n) = numa_nodes.get_mut(&dist_config.numa_id) {
                        if n.distances.contains_key(&dist_config.destination) {
                            bail!(
                                "Numa destination info {} repeat settings",
                                dist_config.destination
                            );
                        }
                        n.distances
                            .insert(dist_config.destination, dist_config.distance);
                    }
                }
                _ => {
                    bail!("Unsupported args for NUMA node: {}", numa.0.as_str());
                }
            }
        }

        // Complete user parameters if necessary.
        complete_numa_node(
            &mut numa_nodes,
            vm_config.machine_config.nr_cpus,
            vm_config.machine_config.mem_config.mem_size,
        )?;

        Ok(Some(numa_nodes))
    }

    /// Add usb xhci controller.
    ///
    /// # Arguments
    ///
    /// * `cfg_args` - XHCI Configuration.
    #[cfg(feature = "usb_base")]
    fn add_usb_xhci(&mut self, cfg_args: &str) -> Result<()> {
        if self.machine_base().xhci.is_some() {
            bail!("Only one xHCI device is supported");
        }

        let device_cfg = XhciPciConfig::try_parse_from(str_slip_to_clap(cfg_args, true, false))?;
        let bdf = PciBdf::new(device_cfg.bus.clone(), device_cfg.addr);
        let (devfn, parent_bus) = self.get_devfn_and_parent_bus(&bdf)?;

        let pcidev = XhciPciDevice::new(&device_cfg, devfn, parent_bus, self.get_sys_mem())?;

        let xhci_pci_dev = pcidev
            .realize()
            .with_context(|| "Failed to realize usb xhci device")?;
        self.machine_base_mut().xhci = Some(xhci_pci_dev.lock().unwrap().controller().clone());

        Ok(())
    }

    #[cfg(not(feature = "usb_base"))]
    fn add_usb_xhci(&mut self, _cfg_args: &str) -> Result<()> {
        bail!("USB support is disabled")
    }

    /// Add usb xhci mmio controller.
    ///
    /// # Arguments
    ///
    /// * `cfg_args` - XHCI MMIO Configuration.
    #[cfg(all(feature = "usb_base", target_arch = "aarch64"))]
    fn add_usb_xhci_mmio(&mut self, cfg_args: &str) -> Result<()> {
        if self.machine_base().xhci.is_some() {
            bail!("Only one xHCI device is supported");
        }

        let config = XhciMmioConfig::try_parse_from(str_slip_to_clap(cfg_args, true, false))?;
        let sysbus = self.machine_base().sysbus.clone();
        let xhci_mmio_dev = XhciMmioDevice::new(&config, self.get_sys_mem(), &sysbus)?.realize()?;
        self.machine_base_mut().xhci = Some(xhci_mmio_dev.lock().unwrap().controller().clone());

        Ok(())
    }

    /// Add scream sound based on ivshmem.
    ///
    /// # Arguments
    ///
    /// * `cfg_args` - scream configuration.
    #[cfg(feature = "scream")]
    fn add_ivshmem_scream(
        &mut self,
        vm_config: &mut VmConfig,
        cfg_args: &str,
        token_id: Option<Arc<RwLock<u64>>>,
    ) -> Result<()> {
        let config = ScreamConfig::try_parse_from(str_slip_to_clap(cfg_args, true, false))?;
        let bdf = PciBdf::new(config.bus.clone(), config.addr);
        let (_, parent_bus) = self.get_devfn_and_parent_bus(&bdf)?;

        let mem_cfg = vm_config
            .object
            .mem_object
            .remove(&config.memdev)
            .with_context(|| {
                format!(
                    "Object for memory-backend-ram {} config not found",
                    config.memdev
                )
            })?;

        if !mem_cfg.share() {
            bail!("Object for share config is not on");
        }

        let id = config.id.clone();
        let mut scream = Scream::new(mem_cfg.size, config, token_id)?;
        scream
            .realize(parent_bus)
            .with_context(|| "Failed to realize scream device")?;
        MigrationManager::register_device_instance(
            ScreamState::descriptor(),
            Arc::new(Mutex::new(scream)),
            &id,
        );
        Ok(())
    }

    /// Get the corresponding device from the PCI bus based on the device id and device type name.
    ///
    /// # Arguments
    ///
    /// * `vm_config` - VM configuration.
    /// * `id` - Device id.
    /// * `dev_type` - Device type name.
    fn get_pci_dev_by_id_and_type(
        &mut self,
        vm_config: &VmConfig,
        id: Option<&str>,
        dev_type: &str,
    ) -> Option<Arc<Mutex<dyn Device>>> {
        let (id_check, id_str) = if id.is_some() {
            (true, format! {"id={}", id.unwrap()})
        } else {
            (false, "".to_string())
        };

        for dev in &vm_config.devices {
            if dev.0.as_str() != dev_type || id_check && !dev.1.contains(&id_str) {
                continue;
            }

            let cfg_args = dev.1.as_str();
            let bdf = get_pci_bdf(cfg_args).ok()?;
            let devfn = (bdf.addr.0 << 3) + bdf.addr.1;
            let pci_host = self.get_pci_host().ok()?;
            let root_bus = pci_host.lock().unwrap().child_bus().unwrap().clone();
            if let Some(bus) = PciBus::find_bus_by_name(&root_bus, &bdf.bus) {
                PCI_BUS!(bus, locked_bus, pci_bus);
                return pci_bus.get_device(0, devfn);
            } else {
                return None;
            }
        }
        None
    }

    /// Attach usb device to xhci controller.
    ///
    /// # Arguments
    ///
    /// * `usb_dev` - Usb device.
    #[cfg(feature = "usb_base")]
    fn attach_usb_to_xhci_controller(
        &mut self,
        _vm_config: &mut VmConfig,
        usb_dev: Arc<Mutex<dyn UsbDevice>>,
    ) -> Result<()> {
        XhciController::attach_device(&self.get_usb_controller()?, &usb_dev)
    }

    #[cfg(not(feature = "usb_base"))]
    fn attach_usb_to_xhci_controller(
        &mut self,
        _vm_config: &mut VmConfig,
        _usb_dev: Arc<Mutex<dyn Device>>,
    ) -> Result<()> {
        bail!("USB support is disabled")
    }

    /// Detach usb device from xhci controller.
    ///
    /// # Arguments
    ///
    /// * `vm_config` - VM configuration.
    /// * `id` - id of the usb device.
    #[cfg(feature = "usb_base")]
    fn detach_usb_from_xhci_controller(
        &mut self,
        vm_config: Arc<Mutex<VmConfig>>,
        id: String,
    ) -> Result<()> {
        let parent_dev = self.get_usb_controller()?;

        let cmd = XhciAsyncCmd::DeviceDetach {
            id,
            parent_dev,
            vm_config,
        };

        send_async_xhci_cmd(cmd).with_context(|| "Failed to send device detach cmd")
    }

    #[cfg(not(feature = "usb_base"))]
    fn detach_usb_from_xhci_controller(
        &mut self,
        _vm_config: Arc<Mutex<VmConfig>>,
        _id: String,
    ) -> Result<()> {
        bail!("USB support is disabled")
    }

    /// Add usb device.
    ///
    /// # Arguments
    ///
    /// * `driver` - USB device class.
    /// * `cfg_args` - USB device Configuration.
    #[cfg(feature = "usb_base")]
    fn add_usb_device(&mut self, vm_config: &mut VmConfig, cfg_args: &str) -> Result<()> {
        let usb_device = match get_class_type(cfg_args)?.as_str() {
            "usb-kbd" => {
                let config =
                    UsbKeyboardConfig::try_parse_from(str_slip_to_clap(cfg_args, true, false))?;
                let keyboard = UsbKeyboard::new(config);
                keyboard
                    .realize()
                    .with_context(|| "Failed to realize usb keyboard device")?
            }
            "usb-tablet" => {
                let config =
                    UsbTabletConfig::try_parse_from(str_slip_to_clap(cfg_args, true, false))?;
                let tablet = UsbTablet::new(config);
                tablet
                    .realize()
                    .with_context(|| "Failed to realize usb tablet device")?
            }
            #[cfg(feature = "usb_consumer")]
            "usb-consumer" => {
                let config =
                    UsbConsumerConfig::try_parse_from(str_slip_to_clap(cfg_args, true, false))?;
                let consumer = UsbConsumer::new(config);
                consumer
                    .realize()
                    .with_context(|| "Failed to realize usb consumer device")?
            }
            #[cfg(feature = "usb_camera")]
            "usb-camera" => {
                let token_id = match self.get_token_id() {
                    Some(id) => *id.read().unwrap(),
                    None => 0,
                };
                let config =
                    UsbCameraConfig::try_parse_from(str_slip_to_clap(cfg_args, true, false))?;
                let cameradev = get_cameradev_by_id(vm_config, config.cameradev.clone())
                    .with_context(|| {
                        format!(
                            "no cameradev found with id {:?} for usb-camera",
                            config.cameradev
                        )
                    })?;

                let camera = UsbCamera::new(config, cameradev, token_id)?;
                camera
                    .realize()
                    .with_context(|| "Failed to realize usb camera device")?
            }
            #[cfg(feature = "usb_storage")]
            "usb-storage" => {
                let device_cfg =
                    UsbStorageConfig::try_parse_from(str_slip_to_clap(cfg_args, true, false))?;
                let drive_cfg = vm_config
                    .drives
                    .remove(&device_cfg.drive)
                    .with_context(|| "No drive configured matched for usb storage device.")?;
                let storage = UsbStorage::new(device_cfg, drive_cfg, self.get_drive_files())?;
                storage
                    .realize()
                    .with_context(|| "Failed to realize usb storage device")?
            }
            #[cfg(feature = "usb_uas")]
            "usb-uas" => {
                let device_cfg =
                    UsbUasConfig::try_parse_from(str_slip_to_clap(cfg_args, true, false))?;
                let drive_cfg = vm_config
                    .drives
                    .remove(&device_cfg.drive)
                    .with_context(|| "No drive configured matched for usb uas device.")?;
                let uas = UsbUas::new(device_cfg, drive_cfg, self.get_drive_files())?;
                uas.realize()
                    .with_context(|| "Failed to realize usb uas device")?
            }
            #[cfg(feature = "usb_host")]
            "usb-host" => {
                let config =
                    UsbHostConfig::try_parse_from(str_slip_to_clap(cfg_args, true, false))?;
                let parent_dev = self.get_usb_controller()?;

                let update_vm_config = self.get_vm_config();

                let cmd: XhciAsyncCmd = XhciAsyncCmd::UsbHostAdd {
                    config,
                    parent_dev,
                    vm_config: update_vm_config,
                };

                return send_async_xhci_cmd(cmd).with_context(|| "Failed to send usbhost add cmd");
            }
            _ => bail!("Unknown usb device classes."),
        };

        self.attach_usb_to_xhci_controller(vm_config, usb_device)?;
        Ok(())
    }

    #[cfg(not(feature = "usb_base"))]
    fn add_usb_device(&mut self, _vm_config: &mut VmConfig, _cfg_args: &str) -> Result<()> {
        bail!("USB support is disabled")
    }

    /// Add peripheral devices.
    ///
    /// # Arguments
    ///
    /// * `vm_config` - VM Configuration.
    fn add_devices(&mut self, vm_config: &mut VmConfig) -> Result<()> {
        self.add_rtc_device(
            #[cfg(target_arch = "x86_64")]
            vm_config.machine_config.mem_config.mem_size,
        )
        .with_context(|| MachineError::AddDevErr("RTC".to_string()))?;

        #[cfg(target_arch = "x86_64")]
        self.add_i8042_device()
            .with_context(|| MachineError::AddDevErr("I8042".to_string()))?;

        self.add_ged_device()
            .with_context(|| MachineError::AddDevErr("Ged".to_string()))?;

        let cloned_vm_config = vm_config.clone();
        if let Some(serial) = cloned_vm_config.serial.as_ref() {
            self.add_serial_device(serial)
                .with_context(|| MachineError::AddDevErr("serial".to_string()))?;
        }

        if let Some(pflashs) = cloned_vm_config.pflashs.as_ref() {
            self.add_pflash_device(pflashs)
                .with_context(|| MachineError::AddDevErr("pflash".to_string()))?;
        }

        for dev in &cloned_vm_config.devices {
            let cfg_args = dev.1.as_str();
            // Check whether the device id exists to ensure device uniqueness.
            // Some devices (e.g. virtio-serial-device) have an optional id with an
            // empty default; fall back to "" so that microVM (no PCI bus) skips
            // the uniqueness check rather than bailing out here.
            let id = get_value_of_parameter("id", cfg_args).unwrap_or_default();
            self.check_device_id_existed(&id)
                .with_context(|| format!("Failed to check device id: config {}", cfg_args))?;
            #[cfg(any(feature = "scream", feature = "virtio_snd"))]
            let token_id = self.get_token_id();

            create_device_add_matches!(
                dev.0.as_str(); self;
                ("virtio-blk-device", add_virtio_mmio_block, vm_config, cfg_args),
                ("virtio-blk-pci", add_virtio_pci_blk, vm_config, cfg_args, false),
                ("virtio-net-device", add_virtio_mmio_net, vm_config, cfg_args),
                ("virtio-net-pci", add_virtio_pci_net, vm_config, cfg_args, false),
                ("pcie-root-port", add_pci_root_port, cfg_args),
                ("virtio-balloon-device" | "virtio-balloon-pci", add_virtio_balloon, vm_config, cfg_args),
                ("virtio-mem-device" | "virtio-mem-pci", add_virtio_mem, vm_config, cfg_args),
                ("virtio-input-device" | "virtio-input-pci", add_virtio_input, cfg_args),
                ("virtio-multitouch-device" | "virtio-multitouch-pci", add_virtio_multitouch, cfg_args),
                ("virtio-serial-device" | "virtio-serial-pci", add_virtio_serial, vm_config, cfg_args),
                ("virtconsole" | "virtserialport", add_virtio_serial_port, vm_config, cfg_args),
                ("vhost-user-fs-pci" | "vhost-user-fs-device", add_virtio_fs, vm_config, cfg_args),
                ("nec-usb-xhci", add_usb_xhci, cfg_args),
                ("usb-kbd" | "usb-storage" | "usb-uas" | "usb-tablet" | "usb-consumer" | "usb-camera" | "usb-host", add_usb_device,  vm_config, cfg_args);
                #[cfg(all(feature = "usb_base", target_arch = "aarch64"))]
                ("xhci-mmio", add_usb_xhci_mmio, cfg_args),
                #[cfg(feature = "vhostuser_block")]
                ("vhost-user-blk-device",add_vhost_user_blk_device, vm_config, cfg_args),
                #[cfg(feature = "vhostuser_block")]
                ("vhost-user-blk-pci",add_vhost_user_blk_pci, vm_config, cfg_args, false),
                #[cfg(feature = "vhostuser_gpu")]
                ("vhost-user-gpu-pci", add_vhost_user_gpu_pci, vm_config, cfg_args),
                #[cfg(feature = "vhostuser_vsock")]
                ("vhost-user-vsock-pci", add_vhost_user_vsock_pci, vm_config, cfg_args, false),
                #[cfg(feature = "vhostuser_vsock")]
                ("vhost-user-vsock-device", add_vhost_user_vsock_device, vm_config, cfg_args),
                #[cfg(feature = "vhostuser_input")]
                ("vhost-user-input-pci", add_vhost_user_input_pci, vm_config, cfg_args, false),
                #[cfg(feature = "vhostuser_input")]
                ("vhost-user-input-device", add_vhost_user_input_device, vm_config, cfg_args),
                #[cfg(feature = "vhost_vsock")]
                ("vhost-vsock-pci" | "vhost-vsock-device", add_virtio_vsock, cfg_args),
                #[cfg(feature = "virtio_rng")]
                ("virtio-rng-device" | "virtio-rng-pci", add_virtio_rng, vm_config, cfg_args),
                #[cfg(feature = "virtio_pmem")]
                ("virtio-pmem-device" | "virtio-pmem-pci", add_virtio_pmem, vm_config, cfg_args),
                #[cfg(feature = "virtio_snd")]
                ("virtio-sound-device" | "virtio-sound-pci", add_virtio_sound, vm_config, cfg_args, token_id),
                #[cfg(feature = "vfio_device")]
                ("vfio-pci", add_vfio_device, cfg_args, false),
                #[cfg(feature = "virtio_gpu")]
                ("virtio-gpu-pci", add_virtio_pci_gpu, cfg_args),
                #[cfg(feature = "virtio_scsi")]
                ("virtio-scsi-pci", add_virtio_pci_scsi, vm_config, cfg_args, false),
                #[cfg(feature = "virtio_scsi")]
                ("scsi-hd" | "scsi-cd", add_scsi_device, vm_config, cfg_args),
                #[cfg(feature = "ramfb")]
                ("ramfb", add_ramfb, cfg_args),
                #[cfg(feature = "tpm")]
                ("tpm", add_tpm_device, vm_config, cfg_args),
                #[cfg(feature = "demo_device")]
                ("pcie-demo-dev", add_demo_dev, cfg_args),
                #[cfg(feature = "scream")]
                ("ivshmem-scream", add_ivshmem_scream, vm_config, cfg_args, token_id),
                #[cfg(feature = "pvpanic")]
                ("pvpanic", add_pvpanic, cfg_args)
            );
        }

        Ok(())
    }

    fn get_token_id(&self) -> Option<Arc<RwLock<u64>>> {
        None
    }

    fn add_pflash_device(&mut self, _configs: &[DriveConfig]) -> Result<()> {
        bail!("Pflash device is not supported!");
    }

    fn add_ramfb(&mut self, _cfg_args: &str) -> Result<()> {
        bail!("ramfb device is not supported!");
    }

    fn display_init(&mut self, _vm_config: &mut VmConfig) -> Result<()> {
        bail!("Display is not supported.");
    }

    #[cfg(feature = "demo_device")]
    fn add_demo_dev(&mut self, cfg_args: &str) -> Result<()> {
        let config = DemoDevConfig::try_parse_from(str_slip_to_clap(cfg_args, true, false))
            .with_context(|| "failed to parse cmdline for demo dev.")?;
        let bdf = PciBdf::new(config.bus.clone(), config.addr);
        let (devfn, parent_bus) = self.get_devfn_and_parent_bus(&bdf)?;
        let sys_mem = self.get_sys_mem().clone();
        let demo_dev = DemoDev::new(config, devfn, sys_mem, parent_bus);

        demo_dev.realize()?;
        Ok(())
    }

    /// Return the syscall whitelist for seccomp.
    fn syscall_whitelist(&self) -> Vec<BpfRule>;

    /// Register seccomp rules in syscall whitelist to seccomp.
    fn register_seccomp(&self, balloon_enable: bool) -> Result<()> {
        let mut seccomp_filter = SyscallFilter::new(SeccompOpt::Trap);
        let mut bpf_rules = self.syscall_whitelist();
        if balloon_enable {
            balloon_allow_list(&mut bpf_rules);
        }

        if let Ok(cov_enable) = std::env::var("STRATOVIRT_COV") {
            if cov_enable.eq("on") {
                coverage_allow_list(&mut bpf_rules);
            }
        }

        for bpf_rule in &mut bpf_rules {
            seccomp_filter.push(bpf_rule);
        }
        seccomp_filter
            .realize()
            .with_context(|| "Failed to init seccomp filter.")?;
        Ok(())
    }

    /// Get the drive backend files.
    fn get_drive_files(&self) -> Arc<Mutex<HashMap<String, DriveFile>>> {
        self.machine_base().drive_files.clone()
    }

    /// Fetch a cloned file from drive backend files.
    fn fetch_drive_file(&self, path: &str) -> Result<Arc<File>> {
        let files = self.get_drive_files();
        let drive_files = files.lock().unwrap();
        VmConfig::fetch_drive_file(&drive_files, path)
    }

    /// Register a new drive backend file.
    fn register_drive_file(
        &self,
        id: &str,
        path: &str,
        read_only: bool,
        direct: bool,
    ) -> Result<()> {
        let files = self.get_drive_files();
        let mut drive_files = files.lock().unwrap();
        VmConfig::add_drive_file(&mut drive_files, id, path, read_only, direct)?;

        // Lock the added file if VM is running.
        let drive_file = drive_files.get_mut(path).unwrap();
        let vm_state = self.get_vm_state().lock().unwrap();
        if *vm_state == VmState::Running && !drive_file.locked {
            if let Err(e) = lock_file(&drive_file.file, path, read_only) {
                VmConfig::remove_drive_file(&mut drive_files, path)?;
                return Err(e);
            }
            drive_file.locked = true;
        }
        Ok(())
    }

    /// Unregister a drive backend file.
    fn unregister_drive_file(&self, path: &str) -> Result<()> {
        let files = self.get_drive_files();
        let mut drive_files = files.lock().unwrap();
        VmConfig::remove_drive_file(&mut drive_files, path)
    }

    /// Active drive backend files. i.e., Apply lock.
    fn active_drive_files(&self) -> Result<()> {
        for drive_file in self.get_drive_files().lock().unwrap().values_mut() {
            if drive_file.locked {
                continue;
            }
            lock_file(&drive_file.file, &drive_file.path, drive_file.read_only)?;
            drive_file.locked = true;
        }
        Ok(())
    }

    /// Deactive drive backend files. i.e., Release lock.
    fn deactive_drive_files(&self) -> Result<()> {
        for drive_file in self.get_drive_files().lock().unwrap().values_mut() {
            if !drive_file.locked {
                continue;
            }
            unlock_file(&drive_file.file, &drive_file.path)?;
            drive_file.locked = false;
        }
        Ok(())
    }

    /// Realize the machine.
    ///
    /// # Arguments
    ///
    /// * `vm` - The machine structure.
    /// * `vm_config` - VM configuration.
    fn realize(vm: &Arc<Mutex<Self>>, vm_config: &mut VmConfig) -> Result<()>
    where
        Self: Sized;

    /// Run `Machine` with `paused` flag.
    ///
    /// # Arguments
    ///
    /// * `paused` - Flag for `paused` when `LightMachine` starts to run.
    fn run(&self, paused: bool) -> Result<()> {
        self.vm_start(&mut self.get_vm_state().lock().unwrap(), paused)
    }

    /// Start machine as `Running` or `Paused` state.
    ///
    /// # Arguments
    ///
    /// * `vm_state` - Vm state.
    /// * `paused` - After started, paused all vcpu or not.
    fn vm_start(&self, vm_state: &mut VmState, paused: bool) -> Result<()> {
        if !paused {
            EventLoop::get_ctx(None).unwrap().enable_clock();
            self.active_drive_files()?;
        }

        let cpus = &self.machine_base().cpus;
        let nr_vcpus = cpus.len();
        let cpus_thread_barrier = Arc::new(Barrier::new(nr_vcpus + 1));
        for (cpu_index, cpu) in cpus.iter().enumerate() {
            let cpu_thread_barrier = cpus_thread_barrier.clone();
            if let Err(e) = CPU::start(cpu.clone(), cpu_thread_barrier, paused) {
                self.deactive_drive_files()?;
                return Err(anyhow!("Failed to run vcpu{}, {:?}", cpu_index, e));
            }
        }

        if paused {
            *vm_state = VmState::Paused;
        } else {
            *vm_state = VmState::Running;
        }
        cpus_thread_barrier.wait();

        for cpu in cpus.iter() {
            let (cpu_state, _) = cpu.state();
            if *cpu_state.lock().unwrap() == CpuLifecycleState::Stopped {
                self.deactive_drive_files()?;
                return Err(anyhow!("Failed to run vcpu{}", cpu.id()));
            }
        }

        Ok(())
    }

    /// Pause VM as `Paused` state, sleepy all vcpu thread.
    ///
    /// # Arguments
    ///
    /// * `vm_state` - Vm state.
    fn vm_pause(&self, vm_state: &mut VmState) -> Result<()> {
        EventLoop::get_ctx(None).unwrap().disable_clock();

        // Deactive files so that VM on the other end can active files.
        if MigrationManager::is_active() {
            if let Err(e) = self.deactive_drive_files() {
                EventLoop::get_ctx(None).unwrap().enable_clock();
                return Err(e);
            }
        }
        let cpus = &self.machine_base().cpus;

        // Send pause requests to every vCPU first, so no vCPU waits on
        // another one to be kicked.
        for (cpu_index, cpu) in cpus.iter().enumerate() {
            if let Err(e) = cpu.pause() {
                if MigrationManager::is_active() {
                    self.active_drive_files()?;
                }
                // Keep failed and already-paused vCPUs armed so a retry only
                // waits for the acknowledgement; a caller that gives up
                // notifies the VM as Running to restore them.
                return Err(anyhow!("Failed to pause vcpu{}, {:?}", cpu_index, e));
            }
        }

        // Check without waiting. The caller retries after releasing the VM
        // lock, so a vCPU blocked in device emulation can make progress.
        for (cpu_index, cpu) in cpus.iter().enumerate() {
            if !cpu.is_paused() {
                if MigrationManager::is_active() {
                    self.active_drive_files()?;
                }
                return Err(anyhow!("Vcpu{} is not paused yet", cpu_index));
            }
        }

        #[cfg(target_arch = "aarch64")]
        {
            let irq_chip = &self.machine_base().irq_chip;
            // SAFETY: ARM architecture must have interrupt controllers in user mode.
            irq_chip.as_ref().unwrap().stop();
        }

        *vm_state = VmState::Paused;

        // Notify VM paused.
        pause_notify(true);

        Ok(())
    }

    /// Resume VM as `Running` state, awaken all vcpu thread.
    ///
    /// # Arguments
    ///
    /// * `vm_state` - Vm state.
    /// * `full_resume` - Whether this is a normal Paused-to-Running resume:
    ///   notify devices that the VM resumed and, on failure, roll back to the
    ///   paused state. The Running-to-Running recovery path passes `false`
    ///   and skips both, because devices were never told the VM was paused
    ///   and there is no paused state to go back to on failure.
    fn vm_resume(&self, vm_state: &mut VmState, full_resume: bool) -> Result<()> {
        EventLoop::get_ctx(None).unwrap().enable_clock();

        if let Err(e) = self.active_drive_files() {
            if full_resume {
                // The clock was enabled above but the VM is not resuming;
                // keep the clock consistent with the paused state.
                EventLoop::get_ctx(None).unwrap().disable_clock();
            }
            return Err(e);
        }

        let cpus = &self.machine_base().cpus;
        for (cpu_index, cpu) in cpus.iter().enumerate() {
            if let Err(e) = cpu.resume() {
                if full_resume {
                    self.deactive_drive_files()?;
                    EventLoop::get_ctx(None).unwrap().disable_clock();
                }
                return Err(anyhow!("Failed to resume vcpu{}, {:?}", cpu_index, e));
            }
        }

        *vm_state = VmState::Running;

        if full_resume {
            // Notify VM resumed.
            pause_notify(false);
        }

        Ok(())
    }

    /// Destroy VM as `Shutdown` state, destroy vcpu thread.
    ///
    /// # Arguments
    ///
    /// * `vm_state` - Vm state.
    fn vm_destroy(&self, vm_state: &mut VmState) -> Result<()> {
        let cpus = &self.machine_base().cpus;

        for (cpu_index, cpu) in cpus.iter().enumerate() {
            cpu.destroy()
                .with_context(|| format!("Failed to request destroy vcpu{}", cpu_index))?;
        }

        for (cpu_index, cpu) in cpus.iter().enumerate() {
            if !cpu.is_stopped() {
                return Err(anyhow!("Vcpu{} is not stopped yet", cpu_index));
            }
        }

        *vm_state = VmState::Shutdown;

        Ok(())
    }

    /// Transfer VM state from `old` to `new`.
    ///
    /// # Arguments
    ///
    /// * `new_state` - New vm state want to transfer to.
    fn vm_state_transfer(&self, new_state: VmState) -> Result<()> {
        use VmState::*;

        let mut vm_state = self.get_vm_state().lock().unwrap();
        if MigrationManager::is_active() {
            *vm_state = new_state;
            return Ok(());
        }
        let old_state = *vm_state;

        match (old_state, new_state) {
            (Shutdown, _) => {
                info!("Vm is shutdown, vm state can not changed.");
                return Ok(());
            }
            (Created, Running) => self
                .vm_start(&mut vm_state, false)
                .with_context(|| "Failed to start vm.")?,
            (Paused, Running) => self
                .vm_resume(&mut vm_state, true)
                .with_context(|| "Failed to resume vm.")?,
            (Running, Paused) | (Created, Paused) => self
                .vm_pause(&mut vm_state)
                .with_context(|| "Failed to pause vm.")?,
            (Paused, Paused) => return Ok(()),
            // A failed pause may have left vCPUs parked in Paused while the
            // VM state is still Running; restore them and re-enable the
            // virtual clock (no-op when already Running). Devices are not
            // notified and failure rollback is skipped: they were never told
            // the VM was paused, so there is no paused state to go back to.
            (Running, Running) => self
                .vm_resume(&mut vm_state, false)
                .with_context(|| "Failed to restore vCPUs after failed pause.")?,
            (_, Shutdown) => self
                .vm_destroy(&mut vm_state)
                .with_context(|| "Failed to destroy vm.")?,
            (_, _) => {
                bail!("Vm lifecycle error: this transform is illegal.");
            }
        }

        if *vm_state != new_state {
            bail!(
                "Vm lifecycle error: state '{:?} -> {:?}' transform failed.",
                old_state,
                new_state
            );
        }

        Ok(())
    }
}

fn register_shutdown_event(
    shutdown_req: Arc<EventFd>,
    vm: Arc<Mutex<dyn MachineOps>>,
) -> Result<()> {
    let shutdown_req_fd = shutdown_req.as_raw_fd();
    let shutdown_req_handler: Rc<NotifierCallback> = Rc::new(move |_, _| {
        let _ret = shutdown_req.read();
        if handle_destroy_request(&vm) {
            Some(gen_delete_notifiers(&[shutdown_req_fd]))
        } else {
            warn!("Fail to shutdown VM, try again");
            if shutdown_req.write(1).is_err() {
                error!("Failed to send shutdown request");
            }
            None
        }
    });
    let notifier = EventNotifier::new(
        NotifierOperation::AddShared,
        shutdown_req_fd,
        None,
        EventSet::IN,
        vec![shutdown_req_handler],
    );
    EventLoop::update_event(vec![notifier], None)
        .with_context(|| "Failed to register event notifier.")
}

fn handle_destroy_request(vm: &Arc<Mutex<dyn MachineOps>>) -> bool {
    let locked_vm = vm.lock().unwrap();
    if !locked_vm.notify_lifecycle(VmState::Shutdown) {
        // Release the VM lock so vCPUs can finish exiting before retrying.
        drop(locked_vm);
        thread::sleep(VM_LIFECYCLE_RETRY_INTERVAL);
        return false;
    }
    let cpus = locked_vm.machine_base().cpus.clone();
    drop(locked_vm);

    // All vCPUs are Stopped at this point; reap their threads without
    // holding the VM lock.
    for (cpu_index, cpu) in cpus.iter().enumerate() {
        if let Err(e) = cpu.join() {
            error!("Failed to join vcpu{}: {:?}", cpu_index, e);
        }
    }

    info!("vm destroy");
    EventLoop::get_ctx(None).unwrap().kick();

    true
}

/// Normal run or resume virtual machine from migration/snapshot.
///
/// # Arguments
///
/// * `vm` - virtual machine that implement `MachineOps`.
/// * `cmd_args` - Command arguments from user.
pub fn vm_run(
    vm: &Arc<Mutex<dyn MachineOps + Send + Sync>>,
    cmd_args: &arg_parser::ArgMatches,
) -> Result<()> {
    let migrate = vm.lock().unwrap().get_migrate_info();
    if migrate.mode == MigrateMode::Unknown {
        vm.lock()
            .unwrap()
            .run(cmd_args.is_present("freeze_cpu"))
            .with_context(|| "Failed to start VM.")?;
    } else {
        start_incoming_migration(vm, cmd_args.is_present("freeze_cpu"))
            .with_context(|| "Failed to start migration.")?;
    }

    Ok(())
}

/// Start incoming migration from destination.
///
/// `freeze_cpu`: when true (i.e. `-S` was passed on the cmdline), the VM is
/// kept paused after restore regardless of the VmState recorded in the snapshot.
fn start_incoming_migration(
    vm: &Arc<Mutex<dyn MachineOps + Send + Sync>>,
    freeze_cpu: bool,
) -> Result<()> {
    let migrate_info = vm.lock().unwrap().get_migrate_info();
    let path = migrate_info.uri;
    match migrate_info.mode {
        MigrateMode::File => {
            let restore_mode = if let Some(uffd_sock) = migrate_info.uffd_sock.as_ref() {
                RestoreMode::Uffd {
                    socket_path: uffd_sock.clone(),
                    memory: migrate_info.memory,
                }
            } else if migrate_info.mapped {
                RestoreMode::Mapped
            } else {
                RestoreMode::Copy
            };

            MigrationManager::set_status(MigrationStatus::Active)?;
            MigrationManager::notify_status(false, MigrationStatus::Active)?;
            let ret = MigrationManager::restore_snapshot(&path, restore_mode);
            if ret.is_err() {
                let _ = MigrationManager::set_status(MigrationStatus::Failed);
                if let Err(e) = MigrationManager::notify_status(false, MigrationStatus::Failed) {
                    error!("Failed to notify status: {:?}", e);
                }
                ret.with_context(|| "Failed to restore snapshot")?;
            }

            let vm_locked = vm.lock().unwrap();
            // `-S` takes priority over the VmState recorded in the snapshot.
            let pause = freeze_cpu || *vm_locked.get_vm_state().lock().unwrap() == VmState::Paused;
            MigrationManager::set_status(MigrationStatus::Completed)?;
            MigrationManager::notify_status(false, MigrationStatus::Completed)?;
            vm_locked
                .run(pause)
                .with_context(|| "Failed to start VM.")?;
        }
        MigrateMode::Unix => {
            clear_file(path.clone())?;
            let listener = UnixListener::bind(&path)?;
            let (mut sock, _) = listener.accept()?;
            remove_file(&path)?;

            MigrationManager::recv_migration(&mut sock)
                .with_context(|| "Failed to receive migration with unix mode")?;
            vm.lock()
                .unwrap()
                .run(false)
                .with_context(|| "Failed to start VM.")?;
            MigrationManager::finish_migration(&mut sock)
                .with_context(|| "Failed to finish migraton.")?;
        }
        MigrateMode::Tcp => {
            let listener = TcpListener::bind(&path)?;
            let mut sock = listener.accept().map(|(stream, _)| stream)?;

            MigrationManager::recv_migration(&mut sock)
                .with_context(|| "Failed to receive migration with tcp mode")?;
            vm.lock()
                .unwrap()
                .run(false)
                .with_context(|| "Failed to start VM.")?;
            MigrationManager::finish_migration(&mut sock)
                .with_context(|| "Failed to finish migraton.")?;
        }
        MigrateMode::Unknown => {
            bail!("Unknown migration mode");
        }
    }

    // End the migration and reset the mode.
    let locked_vm = vm.lock().unwrap();
    let vm_config = locked_vm.get_vm_config();
    if let Some(incoming) = vm_config.lock().unwrap().incoming.as_mut() {
        incoming.mode = MigrateMode::Unknown;
    }

    Ok(())
}

fn coverage_allow_list(syscall_allow_list: &mut Vec<BpfRule>) {
    syscall_allow_list.extend(vec![
        BpfRule::new(libc::SYS_fcntl),
        BpfRule::new(libc::SYS_ftruncate),
    ])
}

#[cfg(feature = "windows_emu_pid")]
fn check_windows_emu_pid(
    pid_path: String,
    powerdown_req: Arc<EventFd>,
    shutdown_req: Arc<EventFd>,
    vm: Arc<Mutex<dyn MachineOps>>,
    mut win_emu_exit: bool,
) {
    let mut check_delay = Duration::from_millis(WINDOWS_EMU_PID_DEFAULT_INTERVAL);
    if win_emu_exit || !Path::new(&pid_path).exists() {
        info!("Detect emulator exited, let VM exits now");
        let locked_vm = vm.lock().unwrap();
        let mut vm_state = locked_vm.get_vm_state().lock().unwrap();
        if *vm_state == VmState::Paused {
            info!("VM state is paused, resume VM before exit");
            if let Err(e) = locked_vm.vm_resume(&mut vm_state, true) {
                log::error!("Failed to resume VM when check windows emu pid: {:?}", e);
            }
        }
        drop(vm_state);
        drop(locked_vm);
        // The vm exit type for hisysevent: 1-Os, 2-Bios(default).
        let mut exit_type = 2_u32;
        if get_run_stage() == VmRunningStage::Os {
            // Wait 30s for windows normal exit.
            check_delay = Duration::from_millis(WINDOWS_EMU_PID_POWERDOWN_INTERVAL);
            if let Err(e) = powerdown_req.write(1) {
                log::error!("Failed to send powerdown request after emu exits: {:?}", e);
            }
            exit_type = 1;
        } else {
            // Wait 1s for windows shutdown.
            check_delay = Duration::from_millis(WINDOWS_EMU_PID_SHUTDOWN_INTERVAL);
            if let Err(e) = shutdown_req.write(1) {
                log::error!("Failed to send shutdown request after emu exits: {:?}", e);
            }
        }

        if !win_emu_exit {
            hisysevent::STRATOVIRT_WINDOWS_EMU_EXIT(exit_type);
            win_emu_exit = true;
        }
    }

    let check_emu_alive = Box::new(move || {
        check_windows_emu_pid(
            pid_path.clone(),
            powerdown_req.clone(),
            shutdown_req.clone(),
            vm.clone(),
            win_emu_exit,
        );
    });
    EventLoop::get_ctx(None)
        .unwrap()
        .timer_add(check_emu_alive, check_delay);
}

/// When windows emu exits, stratovirt should exits too.
#[cfg(feature = "windows_emu_pid")]
pub(crate) fn watch_windows_emu_pid(
    vm_config: &VmConfig,
    power_button: Arc<EventFd>,
    shutdown_req: Arc<EventFd>,
    vm: Arc<Mutex<dyn MachineOps>>,
) {
    let emu_pid = vm_config.emulator_pid.as_ref();
    if emu_pid.is_none() {
        return;
    }
    info!("Watching on emulator lifetime");
    let pid_path = "/proc/".to_owned() + emu_pid.unwrap();
    let check_delay = Duration::from_millis(WINDOWS_EMU_PID_DEFAULT_INTERVAL);
    let check_emu_alive = Box::new(move || {
        check_windows_emu_pid(
            pid_path.clone(),
            power_button.clone(),
            shutdown_req.clone(),
            vm.clone(),
            false,
        );
    });
    EventLoop::get_ctx(None)
        .unwrap()
        .timer_add(check_emu_alive, check_delay);
}

fn machine_register_pcidevops_type() -> Result<()> {
    #[cfg(target_arch = "x86_64")]
    {
        register_pcidevops_type::<x86_64::ich9_lpc::LPCBridge>()?;
        register_pcidevops_type::<x86_64::mch::Mch>()?;
    }
    #[cfg(target_arch = "aarch64")]
    {
        register_pcidevops_type::<aarch64::pci_host_root::PciHostRoot>()?;
    }

    Ok(())
}

pub fn type_init() -> Result<()> {
    // Register all sysbus devices type.
    virtio_register_sysbusdevops_type()?;
    devices_register_sysbusdevops_type()?;

    // Register all pci devices type.
    machine_register_pcidevops_type()?;
    #[cfg(feature = "vfio_device")]
    vfio_register_pcidevops_type()?;
    virtio_register_pcidevops_type()?;
    devices_register_pcidevops_type()?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use address_space::{GuestAddress, HostMemMapping, Region};

    use super::*;

    #[test]
    fn test_numa_memdev_selects_backend_without_host_nodes() {
        const MEM_SIZE: u64 = 2 * 1024 * 1024;

        let mut vm_config = VmConfig::default();
        vm_config.machine_config.hypervisor = HypervisorType::Test;
        vm_config.machine_config.mem_config.mem_size = MEM_SIZE;
        vm_config
            .add_mem_backend("memory-backend-ram,size=2M,id=main")
            .unwrap();
        vm_config
            .add_numa("node,nodeid=0,cpus=0,memdev=main")
            .unwrap();

        let mut machine = LightMachine::new(&vm_config).unwrap();
        machine.base.numa_nodes = machine.add_numa_nodes(&mut vm_config).unwrap();
        machine
            .create_machine_ram(&vm_config.machine_config.mem_config, 1)
            .unwrap();

        let regions = machine.get_vm_ram().subregions();
        assert_eq!(regions.len(), 1);
        assert_eq!(regions[0].name, "main");
    }

    #[test]
    fn test_build_mem_mappings_sorts_regions_and_assigns_contiguous_offsets() {
        let root = Region::init_container_region(0x4000, "root");
        let high = Arc::new(
            HostMemMapping::new(
                GuestAddress(0x2000),
                None,
                0x1000,
                None,
                false,
                false,
                false,
            )
            .unwrap(),
        );
        let low = Arc::new(
            HostMemMapping::new(GuestAddress(0), None, 0x2000, None, false, false, false).unwrap(),
        );

        root.add_subregion_not_update(Region::init_ram_region(high.clone(), "high"), 0x2000)
            .unwrap();
        root.add_subregion_not_update(Region::init_ram_region(low.clone(), "low"), 0)
            .unwrap();

        let mappings = build_mem_mappings(&root).unwrap();

        assert_eq!(mappings.mappings.len(), 2);
        assert_eq!(mappings.mappings[0].base_host_virt_addr, low.host_address());
        assert_eq!(mappings.mappings[0].size, 0x2000);
        assert_eq!(mappings.mappings[0].offset, 0);
        assert_eq!(
            mappings.mappings[1].base_host_virt_addr,
            high.host_address()
        );
        assert_eq!(mappings.mappings[1].size, 0x1000);
        assert_eq!(mappings.mappings[1].offset, 0x2000);
    }

    #[test]
    fn test_build_mem_page_state_reports_resident_and_empty_pages() {
        let page_size = host_page_size();
        let root = Region::init_container_region(page_size * 3, "root");
        let mem = Arc::new(
            HostMemMapping::new(
                GuestAddress(0),
                None,
                page_size * 3,
                None,
                false,
                false,
                false,
            )
            .unwrap(),
        );
        let host_addr = mem.host_address();
        // SAFETY: The mapping is valid for page_size * 3 bytes.
        let first_page =
            unsafe { std::slice::from_raw_parts_mut(host_addr as *mut u8, page_size as usize) };
        first_page[0] = 1;
        // SAFETY: The second page is valid and this write makes it resident while keeping it zero.
        let second_page = unsafe {
            std::slice::from_raw_parts_mut((host_addr + page_size) as *mut u8, page_size as usize)
        };
        second_page[0] = 0;

        root.add_subregion_not_update(Region::init_ram_region(mem, "mem"), 0)
            .unwrap();

        let state = build_mem_page_state(&root).unwrap();

        assert_eq!(state.page_size, page_size);
        assert_eq!(state.resident, vec![0b11]);
        assert_eq!(state.empty, vec![0b10]);
    }
}

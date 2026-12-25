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

use std::cmp::{max, min};
use std::mem::size_of;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, Mutex, Weak};

use anyhow::{anyhow, bail, Context, Result};
use byteorder::{ByteOrder, LittleEndian};
use log::{debug, error, info, warn};
use serde::{Deserialize, Serialize};
use vmm_sys_util::eventfd::EventFd;

#[cfg(feature = "virtio_gpu")]
use crate::Gpu;
use crate::{
    virtio_has_feature, NotifyEventFds, Queue, VirtioBaseState, VirtioDevice, VirtioDeviceQuirk,
    VirtioInterrupt, VirtioInterruptType,
};
use crate::{
    CONFIG_STATUS_ACKNOWLEDGE, CONFIG_STATUS_DRIVER, CONFIG_STATUS_DRIVER_OK, CONFIG_STATUS_FAILED,
    CONFIG_STATUS_FEATURES_OK, CONFIG_STATUS_NEEDS_RESET, INVALID_VECTOR_NUM,
    QUEUE_TYPE_PACKED_VRING, QUEUE_TYPE_SPLIT_VRING, VIRTIO_F_RING_PACKED, VIRTIO_F_VERSION_1,
    VIRTIO_MMIO_INT_CONFIG, VIRTIO_MMIO_INT_VRING, VIRTIO_TYPE_BLOCK, VIRTIO_TYPE_CONSOLE,
    VIRTIO_TYPE_FS, VIRTIO_TYPE_GPU, VIRTIO_TYPE_NET, VIRTIO_TYPE_SCSI, VIRTIO_TYPE_VSOCK,
};
#[cfg(feature = "virtio_gpu")]
use address_space::HostMemMapping;
use address_space::{
    AddressAttr, AddressRange, AddressSpace, GuestAddress, Region, RegionIoEventFd, RegionOps,
};
use devices::pci::config::{
    RegionType, BAR_SPACE_UNMAPPED, DEVICE_ID, MINIMUM_BAR_SIZE_FOR_MMIO, PCIE_CONFIG_SPACE_SIZE,
    PCI_SUBDEVICE_ID_QEMU, PCI_VENDOR_ID_REDHAT_QUMRANET, REG_SIZE, REVISION_ID, SUBSYSTEM_ID,
    SUBSYSTEM_VENDOR_ID, SUB_CLASS_CODE, VENDOR_ID,
};
use devices::pci::msix::MsixState;
use devices::pci::{
    config::PciConfig, init_intx, init_msix, init_multifunction, le_write_u16, le_write_u32,
    PciBus, PciDevBase, PciDevOps, PciError, PciState,
};
use devices::{convert_bus_ref, Bus, Device, DeviceBase, PCI_BUS};
#[cfg(feature = "virtio_gpu")]
use machine_manager::config::VIRTIO_GPU_ENABLE_BAR0_SIZE;
use migration::{DeviceStateDesc, MigrationHook, MigrationManager, StateTransfer};
use migration_derive::DescSerde;
use util::byte_code::ByteCode;
use util::num_ops::{ranges_overlap, read_data_u32, write_data_u32};
use util::{gen_base_func, offset_of};

const VIRTIO_QUEUE_MAX: u32 = 1024;

const VIRTIO_PCI_VENDOR_ID: u16 = PCI_VENDOR_ID_REDHAT_QUMRANET;
const VIRTIO_PCI_DEVICE_ID_BASE: u16 = 0x1040;
const VIRTIO_PCI_ABI_VERSION: u8 = 1;
const VIRTIO_PCI_CLASS_ID_NET: u16 = 0x0280;
const VIRTIO_PCI_CLASS_ID_BLOCK: u16 = 0x0100;
const VIRTIO_PCI_CLASS_ID_STORAGE_OTHER: u16 = 0x0180;
const VIRTIO_PCI_CLASS_ID_COMMUNICATION_OTHER: u16 = 0x0780;
#[cfg(target_arch = "aarch64")]
const VIRTIO_PCI_CLASS_ID_DISPLAY_OTHER: u16 = 0x0380;
const VIRTIO_PCI_CLASS_ID_DISPLAY_VGA: u16 = 0x0300;
const VIRTIO_PCI_CLASS_ID_OTHERS: u16 = 0x00ff;

const VIRTIO_PCI_CAP_COMMON_OFFSET: u32 = 0x0;
const VIRTIO_PCI_CAP_COMMON_LENGTH: u32 = 0x1000;
const VIRTIO_PCI_CAP_ISR_OFFSET: u32 = 0x1000;
const VIRTIO_PCI_CAP_ISR_LENGTH: u32 = 0x1000;
const VIRTIO_PCI_CAP_DEVICE_OFFSET: u32 = 0x2000;
const VIRTIO_PCI_CAP_DEVICE_LENGTH: u32 = 0x1000;
const VIRTIO_PCI_CAP_NOTIFY_OFFSET: u32 = 0x3000;
const VIRTIO_PCI_CAP_NOTIFY_LENGTH: u32 = 0x1000;
const VIRTIO_PCI_CAP_NOTIFY_OFF_MULTIPLIER: u32 = 4;

const VIRTIO_PCI_BAR_MAX: u8 = 3;
const VIRTIO_PCI_MSIX_BAR_IDX: u8 = 1;
const VIRTIO_PCI_MEM_BAR_IDX: u8 = 2;

const PCI_CAP_VNDR_AND_NEXT_SIZE: u8 = 2;
const PCI_CAP_ID_VNDR: u8 = 0x9;

/// Device (host) features set selector - Read Write.
const COMMON_DFSELECT_REG: u64 = 0x0;
/// Bitmask of the features supported by the device(host) (32 bits per set) - Read Only.
const COMMON_DF_REG: u64 = 0x4;
/// Driver (guest) features set selector - Read Write.
const COMMON_GFSELECT_REG: u64 = 0x8;
/// Bitmask of features activated by the driver (guest) (32 bits per set) - Write Only.
const COMMON_GF_REG: u64 = 0xc;
/// The configuration vector for MSI-X - Read Write.
const COMMON_MSIX_REG: u64 = 0x10;
/// The maximum number of virtqueues supported - Read Only.
const COMMON_NUMQ_REG: u64 = 0x12;
/// Device status - Read Write.
const COMMON_STATUS_REG: u64 = 0x14;
/// Configuration atomicity value - Read Only.
const COMMON_CFGGENERATION_REG: u64 = 0x15;
/// Queue selector - Read Write.
const COMMON_Q_SELECT_REG: u64 = 0x16;
/// The size for the currently selected queue - Read Write.
const COMMON_Q_SIZE_REG: u64 = 0x18;
/// The queue vector for MSI-X - Read Write.
const COMMON_Q_MSIX_REG: u64 = 0x1a;
/// Ready bit for the currently selected queue - Read Write.
const COMMON_Q_ENABLE_REG: u64 = 0x1c;
/// The offset from start of Notification structure at which this virtqueue is located - Read only
const COMMON_Q_NOFF_REG: u64 = 0x1e;
/// The low 32bit of queue's Descriptor Table address - Read Write.
const COMMON_Q_DESCLO_REG: u64 = 0x20;
/// The high 32bit of queue's Descriptor Table address - Read Write.
const COMMON_Q_DESCHI_REG: u64 = 0x24;
/// The low 32 bit of queue's Available Ring address - Read Write.
const COMMON_Q_AVAILLO_REG: u64 = 0x28;
/// The high 32 bit of queue's Available Ring address - Read Write.
const COMMON_Q_AVAILHI_REG: u64 = 0x2c;
/// The low 32bit of queue's Used Ring address - Read Write.
const COMMON_Q_USEDLO_REG: u64 = 0x30;
/// The high 32bit of queue's Used Ring address - Read Write.
const COMMON_Q_USEDHI_REG: u64 = 0x34;

/// The max features select num, only 0 or 1 is valid:
///   0: select feature bits 0 to 31.
///   1: select feature bits 32 to 63.
const MAX_FEATURES_SELECT_NUM: u32 = 2;

#[cfg(feature = "virtio_gpu")]
fn init_gpu_bar0(dev: &Arc<Mutex<dyn VirtioDevice>>, config: &mut PciConfig) -> Result<()> {
    let locked_dev = dev.lock().unwrap();
    let gpu = locked_dev.as_any().downcast_ref::<Gpu>().unwrap();
    let fb = gpu.get_bar0_fb();

    let host_mmap = Arc::new(HostMemMapping::new(
        GuestAddress(0),
        None,
        VIRTIO_GPU_ENABLE_BAR0_SIZE,
        fb,
        false,
        true,
        false,
    )?);

    let ret =
    // SAFETY: self.host_addr and self.size has already been verified during initialization.
    unsafe {
        libc::mlock(
            host_mmap.host_address() as *const libc::c_void,
            host_mmap.size() as libc::size_t,
        )
    };
    if ret != 0 {
        error!(
            "Failed to lock virtio-gpu bar0, ret val as {}",
            std::io::Error::last_os_error()
        );
    }

    let region = Region::init_ram_region(host_mmap, "vgpu.vram");
    config.register_bar(
        0,
        region,
        RegionType::Mem32Bit,
        true,
        VIRTIO_GPU_ENABLE_BAR0_SIZE,
    )?;

    Ok(())
}

/// Get class id according to device type.
///
/// # Arguments
///
/// * `device_type`  - Device type set by the host.
/// * `device_quirk` - Device quirk set by the host.
fn get_virtio_class_id(device_type: u32, _device_quirk: Option<VirtioDeviceQuirk>) -> u16 {
    match device_type {
        VIRTIO_TYPE_BLOCK => VIRTIO_PCI_CLASS_ID_BLOCK,
        VIRTIO_TYPE_SCSI => VIRTIO_PCI_CLASS_ID_BLOCK,
        VIRTIO_TYPE_FS => VIRTIO_PCI_CLASS_ID_STORAGE_OTHER,
        VIRTIO_TYPE_NET => VIRTIO_PCI_CLASS_ID_NET,
        VIRTIO_TYPE_CONSOLE | VIRTIO_TYPE_VSOCK => VIRTIO_PCI_CLASS_ID_COMMUNICATION_OTHER,
        #[cfg(target_arch = "x86_64")]
        VIRTIO_TYPE_GPU => VIRTIO_PCI_CLASS_ID_DISPLAY_VGA,
        #[cfg(target_arch = "aarch64")]
        VIRTIO_TYPE_GPU => {
            if _device_quirk == Some(VirtioDeviceQuirk::VirtioGpuEnableBar0) {
                return VIRTIO_PCI_CLASS_ID_DISPLAY_VGA;
            }
            VIRTIO_PCI_CLASS_ID_DISPLAY_OTHER
        }
        _ => {
            warn!("Unknown device type, please make sure it is supported.");
            VIRTIO_PCI_CLASS_ID_OTHERS
        }
    }
}

#[allow(clippy::upper_case_acronyms)]
#[repr(u8)]
enum VirtioPciCapType {
    Common = 1,
    Notify = 2,
    ISR = 3,
    Device = 4,
    CfgAccess = 5,
}

/// Virtio PCI Capability
#[repr(C, packed)]
#[derive(Debug, Copy, Clone, Default)]
struct VirtioPciCap {
    /// Capability length
    cap_len: u8,
    /// The type identifies the structure
    cfg_type: u8,
    /// The bar id where to find it
    bar_id: u8,
    /// Padding data
    padding: [u8; 3],
    /// Offset within bar
    offset: u32,
    /// Length of this structure, in bytes.
    length: u32,
}

impl ByteCode for VirtioPciCap {}

impl VirtioPciCap {
    fn new(cap_len: u8, cfg_type: u8, bar_id: u8, offset: u32, length: u32) -> Self {
        VirtioPciCap {
            cap_len,
            cfg_type,
            bar_id,
            padding: [0u8; 3],
            offset,
            length,
        }
    }
}

/// The struct of virtio pci capability for accessing BAR regions.
#[repr(C, packed)]
#[derive(Debug, Copy, Clone, Default)]
struct VirtioPciCfgAccessCap {
    /// The struct of virtio pci capability.
    cap: VirtioPciCap,
    /// Data for BAR regions access.
    pci_cfg_data: [u8; 4],
}

impl ByteCode for VirtioPciCfgAccessCap {}

impl VirtioPciCfgAccessCap {
    fn new(cap_len: u8, cfg_type: u8) -> Self {
        VirtioPciCfgAccessCap {
            cap: VirtioPciCap::new(cap_len, cfg_type, 0, 0, 0),
            pci_cfg_data: [0; 4],
        }
    }
}

/// The struct of virtio pci capability for notifying the host
#[repr(C, packed)]
#[derive(Debug, Copy, Clone, Default)]
struct VirtioPciNotifyCap {
    /// The struct of virtio pci capability
    cap: VirtioPciCap,
    /// Multiplier for queue_notify_off
    notify_off_multiplier: u32,
}

impl ByteCode for VirtioPciNotifyCap {}

impl VirtioPciNotifyCap {
    fn new(
        cap_len: u8,
        cfg_type: u8,
        bar_id: u8,
        offset: u32,
        length: u32,
        notify_off_multiplier: u32,
    ) -> Self {
        VirtioPciNotifyCap {
            cap: VirtioPciCap::new(cap_len, cfg_type, bar_id, offset, length),
            notify_off_multiplier,
        }
    }
}

/// The state of virtio-pci device.
#[derive(Clone, Default, DescSerde, Serialize, Deserialize)]
#[desc_version(current_version = "0.1.0")]
struct VirtioPciState {
    dev_id: u16,
    pci_state: PciState,
    virtio_base: VirtioBaseState,
}

/// Virtio-PCI device structure
#[derive(Clone)]
pub struct VirtioPciDevice {
    base: PciDevBase,
    /// The entity of virtio device
    device: Arc<Mutex<dyn VirtioDevice>>,
    /// Device id
    dev_id: Arc<AtomicU16>,
    /// Memory AddressSpace
    sys_mem: Arc<AddressSpace>,
    /// Offset of VirtioPciCfgAccessCap in Pci config space.
    cfg_cap_offset: usize,
    /// Eventfds used for guest notify the Device.
    notify_eventfds: Arc<NotifyEventFds>,
    /// The function for interrupt triggering
    interrupt_cb: Option<Arc<VirtioInterrupt>>,
    /// Multi-Function flag.
    multi_func: bool,
    /// If the device need to register irqfd.
    need_irqfd: bool,
    /// Device activation error
    activate_err: bool,
}

impl VirtioPciDevice {
    pub fn new(
        name: String,
        devfn: u8,
        sys_mem: Arc<AddressSpace>,
        device: Arc<Mutex<dyn VirtioDevice>>,
        parent_bus: Weak<Mutex<dyn Bus>>,
        multi_func: bool,
        need_irqfd: bool,
    ) -> Self {
        let queue_num = device.lock().unwrap().queue_num();
        VirtioPciDevice {
            base: PciDevBase {
                base: DeviceBase::new(name, true, Some(parent_bus)),
                config: PciConfig::new(devfn, PCIE_CONFIG_SPACE_SIZE, VIRTIO_PCI_BAR_MAX),
                devfn,
                bme: Arc::new(AtomicBool::new(false)),
            },
            device,
            dev_id: Arc::new(AtomicU16::new(0)),
            sys_mem,
            cfg_cap_offset: 0,
            notify_eventfds: Arc::new(NotifyEventFds::new(queue_num)),
            interrupt_cb: None,
            multi_func,
            need_irqfd,
            activate_err: false,
        }
    }

    fn assign_interrupt_cb(&mut self) {
        let locked_dev = self.device.lock().unwrap();
        let virtio_base = locked_dev.virtio_base();
        let device_status = virtio_base.device_status.clone();
        let interrupt_status = virtio_base.interrupt_status.clone();
        let msix_config = virtio_base.config_vector.clone();
        let config_generation = virtio_base.config_generation.clone();

        let cloned_msix = self.base.config.msix.as_ref().unwrap().clone();
        let cloned_intx = self.base.config.intx.as_ref().unwrap().clone();
        let dev_id = self.dev_id.clone();

        let cb = Arc::new(Box::new(
            move |int_type: &VirtioInterruptType, queue: Option<&Queue>, needs_reset: bool| {
                let vector = match int_type {
                    VirtioInterruptType::Config => {
                        if needs_reset {
                            device_status.fetch_or(CONFIG_STATUS_NEEDS_RESET, Ordering::SeqCst);
                        }
                        if device_status.load(Ordering::Acquire) & CONFIG_STATUS_DRIVER_OK == 0 {
                            return Ok(());
                        }

                        // Use (CONFIG | VRING) instead of CONFIG, it can be used to solve the
                        // IO stuck problem by change the device configure.
                        interrupt_status.fetch_or(
                            VIRTIO_MMIO_INT_CONFIG | VIRTIO_MMIO_INT_VRING,
                            Ordering::SeqCst,
                        );
                        config_generation.fetch_add(1, Ordering::SeqCst);
                        msix_config.load(Ordering::Acquire)
                    }
                    VirtioInterruptType::Vring => {
                        interrupt_status.fetch_or(VIRTIO_MMIO_INT_VRING, Ordering::SeqCst);
                        queue.map_or(0, |q| q.vring.get_queue_config().vector)
                    }
                };

                let mut locked_msix = cloned_msix.lock().unwrap();
                if locked_msix.enabled {
                    if vector != INVALID_VECTOR_NUM {
                        locked_msix.notify(vector, dev_id.load(Ordering::Acquire));
                    }
                } else {
                    cloned_intx.lock().unwrap().notify(1);
                }

                Ok(())
            },
        ) as VirtioInterrupt);

        self.interrupt_cb = Some(cb);
    }

    fn ioeventfds(&self) -> Vec<RegionIoEventFd> {
        let mut ret = Vec::new();
        let eventfds = (*self.notify_eventfds).clone();
        for (index, eventfd) in eventfds.events.into_iter().enumerate() {
            let addr = index as u64 * u64::from(VIRTIO_PCI_CAP_NOTIFY_OFF_MULTIPLIER);
            ret.push(RegionIoEventFd {
                fd: eventfd.clone(),
                addr_range: AddressRange::from((addr, 2u64)),
                data_match: false,
                data: index as u64,
            })
        }

        ret
    }

    fn modern_mem_region_map<T: ByteCode>(&mut self, data: T) -> Result<usize> {
        let cap_offset = self.base.config.add_pci_cap(
            PCI_CAP_ID_VNDR,
            size_of::<T>() + PCI_CAP_VNDR_AND_NEXT_SIZE as usize,
        )?;

        let write_start = cap_offset + PCI_CAP_VNDR_AND_NEXT_SIZE as usize;
        self.base.config.config[write_start..(write_start + size_of::<T>())]
            .copy_from_slice(data.as_bytes());

        Ok(write_start)
    }

    fn prepare_queues(&mut self) -> bool {
        let mut locked_dev = self.device.lock().unwrap();
        let queue_type = locked_dev.queue_type();
        let features = locked_dev.virtio_base().driver_features;
        let broken = locked_dev.virtio_base().broken.clone();
        let queue_num = locked_dev.queue_num();
        let old_queues = locked_dev.virtio_base().queues.clone();

        let mut queues = Vec::with_capacity(queue_num);
        let queues_config = &mut locked_dev.virtio_base_mut().queues_config;
        for (queue_idx, q_config) in queues_config.iter_mut().enumerate() {
            if let Some(old_queue) = old_queues.get(queue_idx) {
                if old_queue.lock().unwrap().matches_config(q_config) {
                    queues.push(old_queue.clone());
                    continue;
                }
            }

            if !q_config.ready {
                debug!("queue is not ready, please check your init process");
            } else {
                q_config.set_addr_cache(
                    self.sys_mem.clone(),
                    self.interrupt_cb.clone().unwrap(),
                    features,
                    &broken,
                );
            }

            let queue = match Queue::new(*q_config, queue_type) {
                Ok(queue) => queue,
                Err(e) => {
                    error!(
                        "Failed to prepare device {}: invalid queue config, error is {:?}",
                        self.base.base.id, e
                    );
                    return false;
                }
            };
            if q_config.ready && !queue.is_valid(&self.sys_mem) {
                error!(
                    "Failed to prepare device {}: Invalid queue",
                    self.base.base.id
                );
                return false;
            }
            queues.push(Arc::new(Mutex::new(queue)));
        }
        locked_dev.virtio_base_mut().queues = queues;

        true
    }

    fn try_activate_early_queues(&mut self) {
        let locked_dev = self.device.lock().unwrap();
        if locked_dev.device_activated()
            || !locked_dev.check_device_status(
                CONFIG_STATUS_ACKNOWLEDGE | CONFIG_STATUS_DRIVER | CONFIG_STATUS_FEATURES_OK,
                CONFIG_STATUS_DRIVER_OK | CONFIG_STATUS_FAILED,
            )
        {
            return;
        }
        let early_queue_indices = locked_dev.early_queue_indices();
        if early_queue_indices.is_empty() {
            return;
        }
        drop(locked_dev);

        if !self.prepare_queues() {
            return;
        }

        let queue_evts = (*self.notify_eventfds).clone().events;
        let mut locked_dev = self.device.lock().unwrap();
        let result = locked_dev.activate_early_queues(
            self.sys_mem.clone(),
            self.interrupt_cb.clone().unwrap(),
            queue_evts,
        );
        drop(locked_dev);
        if let Err(e) = result {
            error!(
                "Failed to activate early queues for device {}, error is {:?}",
                self.base.base.id, e
            );
        }
    }

    fn activate_device(&mut self) -> bool {
        info!("func: activate_device, id: {:?}", &self.base.base.id);
        let mut locked_dev = self.device.lock().unwrap();
        if locked_dev.device_activated() {
            return true;
        }
        drop(locked_dev);

        if !self.prepare_queues() {
            return false;
        }

        locked_dev = self.device.lock().unwrap();

        let bus = self.parent_bus().unwrap().upgrade().unwrap();
        PCI_BUS!(bus, locked_bus, pci_bus);
        pci_bus.update_dev_id(self.base.devfn, &self.dev_id);
        if self.need_irqfd {
            let mut queue_num = locked_dev.queue_num();
            // No need to create call event for control queue.
            // It will be polled in StratoVirt when activating the device.
            if locked_dev.has_control_queue() && !queue_num.is_multiple_of(2) {
                queue_num -= 1;
            }
            let call_evts = NotifyEventFds::new(queue_num);
            if let Err(e) = locked_dev.set_guest_notifiers(&call_evts.events) {
                error!(
                    "Failed to set guest notifiers, device {} error is {:?}",
                    self.base.base.id, e
                );
                return false;
            }
            drop(locked_dev);
            if !self.queues_register_irqfd(&call_evts.events) {
                error!(
                    "Failed to register queues irqfd for device {}",
                    self.base.base.id
                );
                return false;
            }
            locked_dev = self.device.lock().unwrap();
        }

        let queue_evts = (*self.notify_eventfds).clone().events;
        if let Err(e) = locked_dev.activate(
            self.sys_mem.clone(),
            self.interrupt_cb.clone().unwrap(),
            queue_evts,
        ) {
            // log only first activation error
            if !self.activate_err {
                self.activate_err = true;
                error!(
                    "Failed to activate device {}, error is {:?}",
                    self.base.base.id, e
                );
            }
            return false;
        }
        self.activate_err = false;

        locked_dev.set_device_activated(true);
        true
    }

    fn deactivate_device(&self) {
        info!("func: deactivate_device, id: {:?}", &self.base.base.id);
        if self.need_irqfd && self.base.config.msix.is_some() {
            let msix = self.base.config.msix.as_ref().unwrap();
            if msix.lock().unwrap().unregister_irqfd().is_err() {
                warn!("unregister_irqfd failed");
            }
        }
        // call deactivate unconditionally, since device can be
        // in half initialized state
        let mut locked_dev = self.device.lock().unwrap();
        if let Err(e) = locked_dev.deactivate() {
            error!(
                "Failed to deactivate virtio device {}, error is {:?}",
                self.base.base.id, e
            );
        }
        locked_dev.virtio_base_mut().reset();

        if let Some(intx) = &self.base.config.intx {
            intx.lock().unwrap().reset();
        }
        if let Some(msix) = &self.base.config.msix {
            msix.lock().unwrap().clear_pending_vectors();
        };
    }

    /// Read data from the common config of virtio device.
    /// Return the config value in u32.
    ///
    /// # Arguments
    ///
    /// * `offset` - The offset of common config.
    fn read_common_config(&self, offset: u64) -> Result<u32> {
        trace::virtio_tpt_read_common_config(&self.base.base.id, offset);
        let locked_device = self.device.lock().unwrap();
        let value = match offset {
            COMMON_DFSELECT_REG => locked_device.hfeatures_sel(),
            COMMON_DF_REG => {
                let dfeatures_sel = locked_device.hfeatures_sel();
                if dfeatures_sel < MAX_FEATURES_SELECT_NUM {
                    locked_device.device_features(dfeatures_sel)
                } else {
                    0
                }
            }
            COMMON_GFSELECT_REG => locked_device.gfeatures_sel(),
            COMMON_GF_REG => {
                let gfeatures_sel = locked_device.gfeatures_sel();
                if gfeatures_sel < MAX_FEATURES_SELECT_NUM {
                    locked_device.driver_features(gfeatures_sel)
                } else {
                    0
                }
            }
            COMMON_MSIX_REG => u32::from(locked_device.config_vector()),
            COMMON_NUMQ_REG => locked_device.virtio_base().queues_config.len() as u32,
            COMMON_STATUS_REG => locked_device.device_status(),
            COMMON_CFGGENERATION_REG => u32::from(locked_device.config_generation()),
            COMMON_Q_SELECT_REG => u32::from(locked_device.queue_select()),
            COMMON_Q_SIZE_REG => locked_device
                .queue_config()
                .map(|config| u32::from(config.size))?,
            COMMON_Q_MSIX_REG => locked_device
                .queue_config()
                .map(|config| u32::from(config.vector))?,
            COMMON_Q_ENABLE_REG => locked_device
                .queue_config()
                .map(|config| u32::from(config.ready))?,
            COMMON_Q_NOFF_REG => u32::from(locked_device.queue_select()),
            COMMON_Q_DESCLO_REG => locked_device
                .queue_config()
                .map(|config| config.desc_table.0 as u32)?,
            COMMON_Q_DESCHI_REG => locked_device
                .queue_config()
                .map(|config| (config.desc_table.0 >> 32) as u32)?,
            COMMON_Q_AVAILLO_REG => locked_device
                .queue_config()
                .map(|config| config.avail_ring.0 as u32)?,
            COMMON_Q_AVAILHI_REG => locked_device
                .queue_config()
                .map(|config| (config.avail_ring.0 >> 32) as u32)?,
            COMMON_Q_USEDLO_REG => locked_device
                .queue_config()
                .map(|config| config.used_ring.0 as u32)?,
            COMMON_Q_USEDHI_REG => locked_device
                .queue_config()
                .map(|config| (config.used_ring.0 >> 32) as u32)?,
            _ => 0,
        };

        Ok(value)
    }

    /// Write data to the common config of virtio device.
    ///
    /// # Arguments
    ///
    /// * `offset` - The offset of common config.
    /// * `value` - The value to write.
    ///
    /// # Errors
    ///
    /// Returns Error if the offset is out of bound.
    fn write_common_config(&mut self, offset: u64, value: u32) -> Result<()> {
        trace::virtio_tpt_write_common_config(&self.base.base.id, offset, value);
        let mut locked_device = self.device.lock().unwrap();
        match offset {
            COMMON_DFSELECT_REG => {
                locked_device.set_hfeatures_sel(value);
            }
            COMMON_GFSELECT_REG => {
                locked_device.set_gfeatures_sel(value);
            }
            COMMON_GF_REG => {
                if locked_device.device_status() & CONFIG_STATUS_FEATURES_OK != 0 {
                    error!("it's not allowed to set features after having been negoiated for device {}", self.base.base.id);
                    return Ok(());
                }
                let gfeatures_sel = locked_device.gfeatures_sel();
                if gfeatures_sel >= MAX_FEATURES_SELECT_NUM {
                    return Err(anyhow!(PciError::FeaturesSelect(gfeatures_sel)));
                }
                locked_device.set_driver_features(gfeatures_sel, value);

                if gfeatures_sel == 1 {
                    let features = u64::from(locked_device.driver_features(1)) << 32;
                    if virtio_has_feature(features, VIRTIO_F_RING_PACKED) {
                        locked_device.set_queue_type(QUEUE_TYPE_PACKED_VRING);
                    } else {
                        locked_device.set_queue_type(QUEUE_TYPE_SPLIT_VRING);
                    }
                }
            }
            COMMON_MSIX_REG => {
                if self.base.config.revise_msix_vector(value) {
                    locked_device.set_config_vector(value as u16);
                } else {
                    locked_device.set_config_vector(INVALID_VECTOR_NUM);
                }
                locked_device.set_interrupt_status(0);
            }
            COMMON_STATUS_REG => {
                if value & CONFIG_STATUS_FEATURES_OK != 0 && value & CONFIG_STATUS_DRIVER_OK == 0 {
                    let features = u64::from(locked_device.driver_features(1)) << 32;
                    if !virtio_has_feature(features, VIRTIO_F_VERSION_1) {
                        error!(
                            "Device {} is modern only, but the driver not support VIRTIO_F_VERSION_1", self.base.base.id
                        );
                        return Ok(());
                    }
                }
                if value != 0 && (locked_device.device_status() & !value) != 0 {
                    error!(
                        "Driver must not clear a device status bit, device {}",
                        self.base.base.id
                    );
                    return Ok(());
                }

                let old_status = locked_device.device_status();
                locked_device.set_device_status(value);
                if locked_device.check_device_status(
                    CONFIG_STATUS_ACKNOWLEDGE
                        | CONFIG_STATUS_DRIVER
                        | CONFIG_STATUS_DRIVER_OK
                        | CONFIG_STATUS_FEATURES_OK,
                    CONFIG_STATUS_FAILED,
                ) {
                    drop(locked_device);
                    self.activate_device();
                } else if old_status != 0 && locked_device.device_status() == 0 {
                    drop(locked_device);
                    self.deactivate_device();
                } else {
                    drop(locked_device);
                    self.try_activate_early_queues();
                }
            }
            COMMON_Q_SELECT_REG => {
                if value < VIRTIO_QUEUE_MAX {
                    locked_device.set_queue_select(value as u16);
                }
            }
            COMMON_Q_SIZE_REG => locked_device
                .queue_config_mut(true)
                .map(|config| config.size = value as u16)?,
            COMMON_Q_ENABLE_REG => {
                if value != 1 {
                    error!(
                        "Driver set illegal value for queue_enable {}, device {}",
                        value, self.base.base.id
                    );
                    return Err(anyhow!(PciError::QueueEnable(value)));
                }
                locked_device
                    .queue_config_mut(true)
                    .map(|config| config.ready = true)?;
                drop(locked_device);
                self.try_activate_early_queues();
            }
            COMMON_Q_MSIX_REG => {
                let val = if self.base.config.revise_msix_vector(value) {
                    value as u16
                } else {
                    INVALID_VECTOR_NUM
                };

                locked_device
                    .queue_config_mut(false)
                    .map(|config| config.vector = val)?;
            }
            COMMON_Q_DESCLO_REG => locked_device.queue_config_mut(true).map(|config| {
                config.desc_table = GuestAddress(config.desc_table.0 | u64::from(value));
            })?,
            COMMON_Q_DESCHI_REG => locked_device.queue_config_mut(true).map(|config| {
                config.desc_table = GuestAddress(config.desc_table.0 | (u64::from(value) << 32));
            })?,
            COMMON_Q_AVAILLO_REG => locked_device.queue_config_mut(true).map(|config| {
                config.avail_ring = GuestAddress(config.avail_ring.0 | u64::from(value));
            })?,
            COMMON_Q_AVAILHI_REG => locked_device.queue_config_mut(true).map(|config| {
                config.avail_ring = GuestAddress(config.avail_ring.0 | (u64::from(value) << 32));
            })?,
            COMMON_Q_USEDLO_REG => locked_device.queue_config_mut(true).map(|config| {
                config.used_ring = GuestAddress(config.used_ring.0 | u64::from(value));
            })?,
            COMMON_Q_USEDHI_REG => locked_device.queue_config_mut(true).map(|config| {
                config.used_ring = GuestAddress(config.used_ring.0 | (u64::from(value) << 32));
            })?,
            _ => {
                return Err(anyhow!(PciError::PciRegister(offset)));
            }
        };

        Ok(())
    }

    fn build_common_cfg_ops(virtio_pci: Arc<Mutex<VirtioPciDevice>>) -> RegionOps {
        let cloned_virtio_pci = virtio_pci.clone();
        let common_read = move |data: &mut [u8], _addr: GuestAddress, offset: u64| -> bool {
            let value = match cloned_virtio_pci.lock().unwrap().read_common_config(offset) {
                Ok(v) => v,
                Err(e) => {
                    error!(
                        "Failed to read common config of virtio-pci device, error is {:?}",
                        e,
                    );
                    return false;
                }
            };

            write_data_u32(data, value)
        };

        let common_write = move |data: &[u8], _addr: GuestAddress, offset: u64| -> bool {
            let mut value: u32 = 0;
            if !read_data_u32(data, &mut value) {
                return false;
            }

            if let Err(e) = virtio_pci
                .lock()
                .unwrap()
                .write_common_config(offset, value)
            {
                error!(
                    "Failed to write common config of virtio-pci device, error is {:?}",
                    e,
                );
                return false;
            }
            true
        };

        RegionOps {
            read: Arc::new(common_read),
            write: Arc::new(common_write),
        }
    }

    fn modern_mem_region_init(
        virtio_pci: Arc<Mutex<VirtioPciDevice>>,
        modern_mem_region: &Region,
    ) -> Result<()> {
        // 1. PCI common cap sub-region.
        let common_region_ops = Self::build_common_cfg_ops(virtio_pci.clone());
        let common_region = Region::init_io_region(
            u64::from(VIRTIO_PCI_CAP_COMMON_LENGTH),
            common_region_ops,
            "VirtioPciCommon",
        );
        modern_mem_region
            .add_subregion(common_region, u64::from(VIRTIO_PCI_CAP_COMMON_OFFSET))
            .with_context(|| "Failed to register pci-common-cap region.")?;

        // 2. PCI ISR cap sub-region.
        let cloned_device = virtio_pci.lock().unwrap().device.clone();
        let cloned_intx = virtio_pci.lock().unwrap().base.config.intx.clone().unwrap();
        let isr_read = move |data: &mut [u8], _: GuestAddress, _: u64| -> bool {
            if let Some(val) = data.get_mut(0) {
                let device_lock = cloned_device.lock().unwrap();
                *val = device_lock
                    .virtio_base()
                    .interrupt_status
                    .swap(0, Ordering::SeqCst) as u8;
                cloned_intx.lock().unwrap().notify(0);
            }
            true
        };
        let isr_write = move |_: &[u8], _: GuestAddress, _: u64| -> bool { true };
        let isr_region_ops = RegionOps {
            read: Arc::new(isr_read),
            write: Arc::new(isr_write),
        };
        let isr_region = Region::init_io_region(
            u64::from(VIRTIO_PCI_CAP_ISR_LENGTH),
            isr_region_ops,
            "VirtioIsr",
        );
        modern_mem_region
            .add_subregion(isr_region, u64::from(VIRTIO_PCI_CAP_ISR_OFFSET))
            .with_context(|| "Failed to register pci-isr-cap region.")?;

        // 3. PCI dev cap sub-region.
        let cloned_virtio_dev = virtio_pci.lock().unwrap().device.clone();
        let device_read = move |data: &mut [u8], _addr: GuestAddress, offset: u64| -> bool {
            if let Err(e) = cloned_virtio_dev.lock().unwrap().read_config(offset, data) {
                error!("Failed to read virtio-dev config space, error is {:?}", e);
                return false;
            }
            true
        };

        let cloned_virtio_dev = virtio_pci.lock().unwrap().device.clone();
        let device_write = move |data: &[u8], _addr: GuestAddress, offset: u64| -> bool {
            if let Err(e) = cloned_virtio_dev.lock().unwrap().write_config(offset, data) {
                error!("Failed to write virtio-dev config space, error is {:?}", e);
                return false;
            }
            true
        };
        let device_region_ops = RegionOps {
            read: Arc::new(device_read),
            write: Arc::new(device_write),
        };
        let device_region = Region::init_io_region(
            u64::from(VIRTIO_PCI_CAP_DEVICE_LENGTH),
            device_region_ops,
            "VirtioDevice",
        );
        modern_mem_region
            .add_subregion(device_region, u64::from(VIRTIO_PCI_CAP_DEVICE_OFFSET))
            .with_context(|| "Failed to register pci-dev-cap region.")?;

        // 4. PCI notify cap sub-region.
        let notify_read = move |_: &mut [u8], _: GuestAddress, _: u64| -> bool { true };
        let notify_write = move |_: &[u8], _: GuestAddress, _: u64| -> bool { true };
        let notify_region_ops = RegionOps {
            read: Arc::new(notify_read),
            write: Arc::new(notify_write),
        };
        let notify_region = Region::init_io_region(
            u64::from(VIRTIO_PCI_CAP_NOTIFY_LENGTH),
            notify_region_ops,
            "VirtioNotify",
        );
        notify_region.set_ioeventfds(&virtio_pci.lock().unwrap().ioeventfds());

        modern_mem_region
            .add_subregion(notify_region, u64::from(VIRTIO_PCI_CAP_NOTIFY_OFFSET))
            .with_context(|| "Failed to register pci-notify-cap region.")?;

        Ok(())
    }

    // Access virtio configuration through VirtioPciCfgAccessCap.
    fn do_cfg_access(&mut self, start: usize, end: usize, is_write: bool) {
        let pci_cfg_data_offset =
            self.cfg_cap_offset + offset_of!(VirtioPciCfgAccessCap, pci_cfg_data);
        let cap_size = size_of::<VirtioPciCfgAccessCap>();
        // SAFETY: pci_cfg_data_offset is the offset of VirtioPciCfgAccessCap in Pci config space
        // which is much less than u16::MAX.
        if !ranges_overlap(start, end - start, pci_cfg_data_offset, cap_size).unwrap() {
            return;
        }

        let config = &self.base.config.config[self.cfg_cap_offset..];
        let bar = config[offset_of!(VirtioPciCap, bar_id)];
        let off = LittleEndian::read_u32(&config[offset_of!(VirtioPciCap, offset)..]);
        let len = LittleEndian::read_u32(&config[offset_of!(VirtioPciCap, length)..]);
        if bar >= VIRTIO_PCI_BAR_MAX {
            warn!("The bar_id {} of VirtioPciCfgAccessCap exceeds max", bar);
            return;
        }
        let bar_base = self.base.config.get_bar_address(bar as usize);
        if bar_base == BAR_SPACE_UNMAPPED {
            debug!("The bar {} of VirtioPciCfgAccessCap is not mapped", bar);
            return;
        }
        if ![1, 2, 4].contains(&len) {
            debug!("The length {} of VirtioPciCfgAccessCap is illegal", len);
            return;
        }
        if off & (len - 1) != 0 {
            warn!("The offset {} of VirtioPciCfgAccessCap is not aligned", off);
            return;
        }
        if u64::from(off)
            .checked_add(u64::from(len))
            .filter(|&end| end <= self.base.config.bars[bar as usize].size)
            .is_none()
        {
            warn!("The access range of VirtioPciCfgAccessCap exceeds bar size");
            return;
        }

        let result = if is_write {
            let data = self.base.config.config
                [pci_cfg_data_offset..pci_cfg_data_offset + len as usize]
                .as_ref();
            self.sys_mem.write_bytes(
                data,
                GuestAddress(bar_base + u64::from(off)),
                AddressAttr::MMIO,
            )
        } else {
            let mut data = self.base.config.config[pci_cfg_data_offset..].as_mut();
            self.sys_mem.read(
                &mut data,
                GuestAddress(bar_base + u64::from(off)),
                u64::from(len),
                AddressAttr::MMIO,
            )
        };
        if let Err(e) = result {
            error!(
                "Failed to access virtio configuration through VirtioPciCfgAccessCap. device is {}, error is {:?}", self.base.base.id,
                e
            );
        }
    }

    pub fn virtio_pci_auto_queues_num(queues_fixed: u16, nr_cpus: u8, queues_max: usize) -> u16 {
        // Give each vcpu a vq, allow the vCPU that submit request can handle
        // its own request completion. i.e, If the vq is not enough, vcpu A will
        // receive completion of request that submitted by vcpu B, then A needs
        // to IPI B.
        min(queues_max as u16 - queues_fixed, u16::from(nr_cpus))
    }

    fn queues_register_irqfd(&self, call_fds: &[Arc<EventFd>]) -> bool {
        if self.base.config.msix.is_none() {
            error!(
                "Failed to get msix in virtio pci device configure, device is {}",
                self.base.base.id
            );
            return false;
        }

        let locked_dev = self.device.lock().unwrap();
        let mut locked_msix = self.base.config.msix.as_ref().unwrap().lock().unwrap();

        let queues = &locked_dev.virtio_base().queues;
        for (queue_index, queue_mutex) in queues.iter().enumerate() {
            if locked_dev.has_control_queue()
                && queue_index + 1 == queues.len()
                && !queues.len().is_multiple_of(2)
            {
                break;
            }

            let vector = queue_mutex.lock().unwrap().vring.get_queue_config().vector;
            if vector == INVALID_VECTOR_NUM {
                continue;
            }

            if locked_msix
                .register_irqfd(vector, call_fds[queue_index].clone())
                .is_err()
            {
                return false;
            }
        }

        true
    }

    pub fn get_virtio_device(&self) -> &Arc<Mutex<dyn VirtioDevice>> {
        &self.device
    }
}

impl Device for VirtioPciDevice {
    gen_base_func!(device_base, device_base_mut, DeviceBase, base.base);

    fn reset(&mut self, _reset_child_device: bool) -> Result<()> {
        info!("func: reset, id: {:?}", &self.base.base.id);
        self.deactivate_device();
        self.device
            .lock()
            .unwrap()
            .reset()
            .with_context(|| "Failed to reset virtio device")?;
        self.base.config.reset()?;

        Ok(())
    }

    fn realize(mut self) -> Result<Arc<Mutex<Self>>> {
        info!("func: realize, id: {:?}", &self.base.base.id);
        let parent_bus = self.parent_bus().unwrap();
        self.init_write_mask(false)?;
        self.init_write_clear_mask(false)?;

        let device_quirk = self.device.lock().unwrap().device_quirk();
        let device_type = self.device.lock().unwrap().device_type();
        le_write_u16(
            &mut self.base.config.config,
            VENDOR_ID as usize,
            VIRTIO_PCI_VENDOR_ID,
        )?;
        le_write_u16(
            &mut self.base.config.config,
            DEVICE_ID as usize,
            VIRTIO_PCI_DEVICE_ID_BASE + device_type as u16,
        )?;
        self.base.config.config[REVISION_ID] = VIRTIO_PCI_ABI_VERSION;
        let class_id = get_virtio_class_id(device_type, device_quirk);
        le_write_u16(
            &mut self.base.config.config,
            SUB_CLASS_CODE as usize,
            class_id,
        )?;
        le_write_u16(
            &mut self.base.config.config,
            SUBSYSTEM_VENDOR_ID,
            VIRTIO_PCI_VENDOR_ID,
        )?;
        // For compatibility with windows viogpu as front-end drivers.
        let subsysid = if device_type == VIRTIO_TYPE_GPU {
            PCI_SUBDEVICE_ID_QEMU
        } else {
            0x40 + device_type as u16
        };
        le_write_u16(&mut self.base.config.config, SUBSYSTEM_ID, subsysid)?;

        init_multifunction(
            self.multi_func,
            &mut self.base.config.config,
            self.base.devfn,
            parent_bus.clone(),
        )?;
        #[cfg(target_arch = "aarch64")]
        self.base.config.set_interrupt_pin();

        let common_cap = VirtioPciCap::new(
            size_of::<VirtioPciCap>() as u8 + PCI_CAP_VNDR_AND_NEXT_SIZE,
            VirtioPciCapType::Common as u8,
            VIRTIO_PCI_MEM_BAR_IDX,
            VIRTIO_PCI_CAP_COMMON_OFFSET,
            VIRTIO_PCI_CAP_COMMON_LENGTH,
        );
        self.modern_mem_region_map(common_cap)?;

        let isr_cap = VirtioPciCap::new(
            size_of::<VirtioPciCap>() as u8 + PCI_CAP_VNDR_AND_NEXT_SIZE,
            VirtioPciCapType::ISR as u8,
            VIRTIO_PCI_MEM_BAR_IDX,
            VIRTIO_PCI_CAP_ISR_OFFSET,
            VIRTIO_PCI_CAP_ISR_LENGTH,
        );
        self.modern_mem_region_map(isr_cap)?;

        let device_cap = VirtioPciCap::new(
            size_of::<VirtioPciCap>() as u8 + PCI_CAP_VNDR_AND_NEXT_SIZE,
            VirtioPciCapType::Device as u8,
            VIRTIO_PCI_MEM_BAR_IDX,
            VIRTIO_PCI_CAP_DEVICE_OFFSET,
            VIRTIO_PCI_CAP_DEVICE_LENGTH,
        );
        self.modern_mem_region_map(device_cap)?;

        let notify_cap = VirtioPciNotifyCap::new(
            size_of::<VirtioPciNotifyCap>() as u8 + PCI_CAP_VNDR_AND_NEXT_SIZE,
            VirtioPciCapType::Notify as u8,
            VIRTIO_PCI_MEM_BAR_IDX,
            VIRTIO_PCI_CAP_NOTIFY_OFFSET,
            VIRTIO_PCI_CAP_NOTIFY_LENGTH,
            VIRTIO_PCI_CAP_NOTIFY_OFF_MULTIPLIER,
        );
        self.modern_mem_region_map(notify_cap)?;

        let cfg_cap = VirtioPciCfgAccessCap::new(
            size_of::<VirtioPciCfgAccessCap>() as u8 + PCI_CAP_VNDR_AND_NEXT_SIZE,
            VirtioPciCapType::CfgAccess as u8,
        );
        self.cfg_cap_offset = self.modern_mem_region_map(cfg_cap)?;

        // Make related fields of PCI config writable for VirtioPciCfgAccessCap.
        let write_mask = &mut self.base.config.write_mask[self.cfg_cap_offset..];
        write_mask[offset_of!(VirtioPciCap, bar_id)] = !0;
        le_write_u32(write_mask, offset_of!(VirtioPciCap, offset), !0)?;
        le_write_u32(write_mask, offset_of!(VirtioPciCap, length), !0)?;
        le_write_u32(
            write_mask,
            offset_of!(VirtioPciCfgAccessCap, pci_cfg_data),
            !0,
        )?;

        let nvectors = self.device.lock().unwrap().queue_num() + 1;
        init_msix(
            &mut self.base,
            VIRTIO_PCI_MSIX_BAR_IDX as usize,
            nvectors as u32,
            self.dev_id.clone(),
            None,
            None,
        )?;

        init_intx(
            self.name(),
            &mut self.base.config,
            parent_bus.clone(),
            self.base.devfn,
        )?;

        self.assign_interrupt_cb();

        #[cfg(feature = "virtio_gpu")]
        if device_quirk == Some(VirtioDeviceQuirk::VirtioGpuEnableBar0) {
            init_gpu_bar0(&self.device, &mut self.base.config)?;
        }

        self.device
            .lock()
            .unwrap()
            .realize()
            .with_context(|| "Failed to realize virtio device")?;

        let name = self.name();
        let devfn = u64::from(self.base.devfn);
        let dev = Arc::new(Mutex::new(self));
        let mut mem_region_size =
            u64::from(VIRTIO_PCI_CAP_NOTIFY_OFFSET + VIRTIO_PCI_CAP_NOTIFY_LENGTH)
                .next_power_of_two();
        mem_region_size = max(mem_region_size, MINIMUM_BAR_SIZE_FOR_MMIO as u64);
        let modern_mem_region =
            Region::init_container_region(mem_region_size, "VirtioPciModernMem");
        Self::modern_mem_region_init(dev.clone(), &modern_mem_region)?;

        dev.lock().unwrap().base.config.register_bar(
            VIRTIO_PCI_MEM_BAR_IDX as usize,
            modern_mem_region,
            RegionType::Mem64Bit,
            false,
            mem_region_size,
        )?;

        // Register device to pci bus.
        let bus = parent_bus.upgrade().unwrap();
        bus.lock().unwrap().attach_child(devfn, dev.clone())?;

        MigrationManager::register_transport_instance(
            VirtioPciState::descriptor(),
            dev.clone(),
            &name,
        );

        Ok(dev)
    }

    fn unrealize(&mut self) -> Result<()> {
        info!("func: unrealize, id: {:?}", &self.base.base.id);
        self.device
            .lock()
            .unwrap()
            .unrealize()
            .with_context(|| "Failed to unrealize the virtio device")?;

        let bus = self.parent_bus().unwrap().upgrade().unwrap();
        self.base.config.unregister_bars(&bus)?;

        MigrationManager::unregister_device_instance(MsixState::descriptor(), &self.name());
        MigrationManager::unregister_transport_instance(VirtioPciState::descriptor(), &self.name());

        Ok(())
    }
}

impl PciDevOps for VirtioPciDevice {
    gen_base_func!(pci_base, pci_base_mut, PciDevBase, base);

    fn read_config(&mut self, offset: usize, data: &mut [u8]) {
        trace::virtio_tpt_read_config(&self.base.base.id, offset as u64, data.len());
        self.do_cfg_access(offset, offset + data.len(), false);
        self.base.config.read(offset, data);
    }

    fn write_config(&mut self, offset: usize, data: &[u8]) {
        let data_size = data.len();
        let end = offset + data_size;
        if end > PCIE_CONFIG_SPACE_SIZE || data_size > REG_SIZE {
            error!(
                "Failed to write pcie config space at offset {:#x} with data size {}, device is {}",
                offset, data_size, self.base.base.id
            );
            return;
        }
        trace::virtio_tpt_write_config(&self.base.base.id, offset as u64, data);

        let bus = self.parent_bus().unwrap().upgrade().unwrap();
        PCI_BUS!(bus, locked_bus, pci_bus);
        self.base.config.write(
            offset,
            data,
            self.dev_id.clone().load(Ordering::Acquire),
            #[cfg(target_arch = "x86_64")]
            Some(&pci_bus.io_region),
            Some(&pci_bus.mem_region),
        );
        self.do_cfg_access(offset, end, true);
    }

    fn get_dev_path(&self) -> Option<String> {
        let parent_bus = self.parent_bus().unwrap().upgrade().unwrap();
        match self.device.lock().unwrap().device_type() {
            VIRTIO_TYPE_BLOCK => {
                // The virtio blk device is identified as a single-channel SCSI device,
                // so add scsi controller identification without channel, scsi-id and lun.
                let parent_dev_path = self.get_parent_dev_path(parent_bus);
                let mut dev_path =
                    self.populate_dev_path(parent_dev_path, self.base.devfn, "/scsi@");
                dev_path.push_str("/disk@0,0");
                Some(dev_path)
            }
            VIRTIO_TYPE_SCSI => {
                // The virtio scsi controller can not set boot order, which is set for scsi device.
                // All the scsi devices in the same scsi controller have the same boot path prefix
                // (eg: /pci@XXXXX/scsi@$slot_id[,function_id]). And every scsi device has it's
                // own boot path("/channel@0/disk@$target_id,$lun_id");
                let parent_dev_path = self.get_parent_dev_path(parent_bus);
                let dev_path = self.populate_dev_path(parent_dev_path, self.base.devfn, "/scsi@");
                Some(dev_path)
            }
            _ => None,
        }
    }
}

impl StateTransfer for VirtioPciDevice {
    fn get_state_vec(&self) -> Result<Vec<u8>> {
        let mut state = VirtioPciState {
            dev_id: self.dev_id.load(Ordering::Acquire),
            ..Default::default()
        };

        // Save virtio pci config state.
        state.pci_state = self.base.get_pci_state();

        // Save virtio pci common config state.
        state.virtio_base = self.device.lock().unwrap().virtio_base().get_state();

        Ok(serde_json::to_vec(&state)?)
    }

    fn set_state_mut(&mut self, state: &[u8], _version: u32) -> Result<()> {
        let virito_pci_state: VirtioPciState = serde_json::from_slice(state)
            .with_context(|| migration::error::MigrationError::FromBytesError("PCI_DEVICE"))?;

        // Restore the fallible virtio base state first, and commit the pci
        // state only after it succeeds.
        let mut locked_device = self.device.lock().unwrap();
        locked_device
            .virtio_base_mut()
            .set_state(
                &virito_pci_state.virtio_base,
                self.sys_mem.clone(),
                self.interrupt_cb.clone().unwrap(),
            )
            .with_context(|| "Failed to restore virtio base state")?;
        drop(locked_device);

        self.dev_id
            .store(virito_pci_state.dev_id, Ordering::Release);

        // Set virtio pci config state.
        self.base
            .set_pci_state(&virito_pci_state.pci_state)
            .with_context(|| "Failed to restore virtio pci config state")?;

        Ok(())
    }

    fn get_device_alias(&self) -> u64 {
        MigrationManager::get_desc_alias(&VirtioPciState::descriptor().name).unwrap_or(!0)
    }
}

impl MigrationHook for VirtioPciDevice {
    fn resume(&mut self) -> Result<()> {
        let parent_bus = self.parent_bus().unwrap().upgrade().unwrap();
        PCI_BUS!(parent_bus, locked_bus, pci_bus);
        if let Err(e) = self.base.config.update_bar_mapping(
            #[cfg(target_arch = "x86_64")]
            Some(&pci_bus.io_region),
            Some(&pci_bus.mem_region),
        ) {
            bail!("Failed to update bar, error is {:?}", e);
        }

        if !self.device.lock().unwrap().device_activated() {
            return Ok(());
        }

        // Reregister ioevents for notifies.
        let queue_evts = (*self.notify_eventfds).clone().events;
        if let Some(cb) = self.interrupt_cb.clone() {
            if let Err(e) =
                self.device
                    .lock()
                    .unwrap()
                    .activate(self.sys_mem.clone(), cb, queue_evts)
            {
                error!(
                    "Failed to resume device {}, error is {:?}",
                    self.base.base.id, e
                );
            }
        } else {
            error!(
                "Failed to resume device {}: No interrupt callback",
                self.base.base.id
            );
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use anyhow::Result;
    use vmm_sys_util::eventfd::EventFd;

    use super::*;
    use crate::tests::address_space_init;
    use crate::VirtioBase;
    use address_space::{AddressSpace, GuestAddress};
    use devices::pci::{
        config::{HEADER_TYPE, HEADER_TYPE_MULTIFUNC},
        le_read_u16,
    };

    const VIRTIO_DEVICE_TEST_TYPE: u32 = 1;
    const VIRTIO_DEVICE_QUEUE_NUM: usize = 2;
    const VIRTIO_DEVICE_QUEUE_SIZE: u16 = 256;

    struct VirtioDeviceTest {
        base: VirtioBase,
        is_activated: bool,
    }

    impl VirtioDeviceTest {
        fn new() -> Self {
            let mut base = VirtioBase::new(
                VIRTIO_DEVICE_TEST_TYPE,
                VIRTIO_DEVICE_QUEUE_NUM,
                VIRTIO_DEVICE_QUEUE_SIZE,
            );
            base.device_features = 0xFFFF_FFF0;
            VirtioDeviceTest {
                base,
                is_activated: false,
            }
        }
    }

    impl VirtioDevice for VirtioDeviceTest {
        gen_base_func!(virtio_base, virtio_base_mut, VirtioBase, base);

        fn realize(&mut self) -> Result<()> {
            self.init_config_features()?;
            Ok(())
        }

        fn init_config_features(&mut self) -> Result<()> {
            Ok(())
        }

        fn read_config(&self, _offset: u64, mut _data: &mut [u8]) -> Result<()> {
            Ok(())
        }

        fn write_config(&mut self, _offset: u64, _data: &[u8]) -> Result<()> {
            Ok(())
        }

        fn activate(
            &mut self,
            _mem_space: Arc<AddressSpace>,
            _interrupt_cb: Arc<VirtioInterrupt>,
            _queue_evts: Vec<Arc<EventFd>>,
        ) -> Result<()> {
            self.is_activated = true;
            Ok(())
        }

        fn deactivate(&mut self) -> Result<()> {
            Ok(())
        }
    }

    macro_rules! com_cfg_read_test {
        ($pci_dev: ident, $reg: ident, $expect: expr) => {
            assert_eq!($pci_dev.read_common_config($reg).unwrap(), $expect)
        };
    }
    macro_rules! com_cfg_write_test {
        ($pci_dev: ident, $reg: ident, $val: expr) => {
            assert!($pci_dev.write_common_config($reg, $val).is_ok())
        };
    }

    fn virtio_pci_test_init(
        multi_func: bool,
    ) -> (
        Arc<Mutex<VirtioDeviceTest>>,
        Arc<Mutex<PciBus>>,
        VirtioPciDevice,
    ) {
        let virtio_dev = Arc::new(Mutex::new(VirtioDeviceTest::new()));
        let sys_mem = address_space_init();
        let parent_bus = Arc::new(Mutex::new(PciBus::new(
            String::from("test bus"),
            #[cfg(target_arch = "x86_64")]
            Region::init_container_region(1 << 16, "parent_bus"),
            sys_mem.root().clone(),
        )));
        let virtio_pci = VirtioPciDevice::new(
            String::from("test device"),
            0,
            sys_mem,
            virtio_dev.clone(),
            Arc::downgrade(&(parent_bus.clone() as Arc<Mutex<dyn Bus>>)),
            multi_func,
            false,
        );

        // Note: if parent_bus is used in the code execution during the testing process, a variable needs to
        // be used to maintain the count and avoid rust from automatically releasing this `Arc<Mutex<PciBus>`.
        (virtio_dev, parent_bus, virtio_pci)
    }

    #[test]
    fn test_common_config_dev_feature() {
        let (virtio_dev, _, mut virtio_pci) = virtio_pci_test_init(false);

        // Read virtio device features
        virtio_dev.lock().unwrap().set_hfeatures_sel(0_u32);
        com_cfg_read_test!(virtio_pci, COMMON_DF_REG, 0xFFFF_FFF0_u32);
        virtio_dev.lock().unwrap().set_hfeatures_sel(1_u32);
        com_cfg_read_test!(virtio_pci, COMMON_DF_REG, 0_u32);

        // Write virtio device features
        virtio_dev.lock().unwrap().set_gfeatures_sel(1_u32);
        com_cfg_write_test!(virtio_pci, COMMON_GF_REG, 0xFF);
        // The feature is not supported by this virtio device, and is masked
        assert_eq!(virtio_dev.lock().unwrap().base.driver_features, 0_u64);

        virtio_dev.lock().unwrap().set_gfeatures_sel(0_u32);
        com_cfg_write_test!(virtio_pci, COMMON_GF_REG, 0xCF);
        // The feature is partially supported by this virtio device, and is partially masked
        assert_eq!(virtio_dev.lock().unwrap().base.driver_features, 0xC0_u64);

        // Set the feature of the Queue type
        virtio_dev.lock().unwrap().set_gfeatures_sel(1_u32);
        virtio_dev.lock().unwrap().base.driver_features = 0_u64;
        virtio_dev.lock().unwrap().base.device_features = 0xFFFF_FFFF_0000_0000_u64;
        let driver_features = 1_u32 << (VIRTIO_F_RING_PACKED - 32);
        com_cfg_write_test!(virtio_pci, COMMON_GF_REG, driver_features);
        assert_eq!(
            virtio_dev.lock().unwrap().queue_type(),
            QUEUE_TYPE_PACKED_VRING
        );
        assert_eq!(
            virtio_dev.lock().unwrap().base.driver_features,
            1_u64 << VIRTIO_F_RING_PACKED
        );
    }

    #[test]
    fn test_common_config_queue() {
        let (virtio_dev, _, virtio_pci) = virtio_pci_test_init(false);

        // Read Queue's Descriptor Table address
        virtio_dev
            .lock()
            .unwrap()
            .set_queue_select(VIRTIO_DEVICE_QUEUE_NUM as u16 - 1);
        let queue_select = virtio_dev.lock().unwrap().queue_select();
        virtio_dev.lock().unwrap().virtio_base_mut().queues_config[queue_select as usize]
            .desc_table = GuestAddress(0xAABB_CCDD_FFEE_DDAA);
        com_cfg_read_test!(virtio_pci, COMMON_Q_DESCLO_REG, 0xFFEEDDAA_u32);
        com_cfg_read_test!(virtio_pci, COMMON_Q_DESCHI_REG, 0xAABBCCDD_u32);

        // Read Queue's Available Ring address
        virtio_dev.lock().unwrap().set_queue_select(0);
        virtio_dev.lock().unwrap().virtio_base_mut().queues_config[0].avail_ring =
            GuestAddress(0x1122_3344_5566_7788);
        com_cfg_read_test!(virtio_pci, COMMON_Q_AVAILLO_REG, 0x55667788_u32);
        com_cfg_read_test!(virtio_pci, COMMON_Q_AVAILHI_REG, 0x11223344_u32);

        // Read Queue's Used Ring address
        virtio_dev.lock().unwrap().set_queue_select(0);
        virtio_dev.lock().unwrap().virtio_base_mut().queues_config[0].used_ring =
            GuestAddress(0x5566_7788_99AA_BBCC);
        com_cfg_read_test!(virtio_pci, COMMON_Q_USEDLO_REG, 0x99AABBCC_u32);
        com_cfg_read_test!(virtio_pci, COMMON_Q_USEDHI_REG, 0x55667788_u32);
    }

    #[test]
    fn test_common_config_queue_error() {
        let (virtio_dev, _, mut virtio_pci) = virtio_pci_test_init(false);

        assert!(init_msix(
            &mut virtio_pci.base,
            VIRTIO_PCI_MSIX_BAR_IDX as usize,
            (virtio_dev.lock().unwrap().queue_num() + 1) as u32,
            virtio_pci.dev_id.clone(),
            None,
            None,
        )
        .is_ok());

        // Error occurs when queue selector exceeds queue num
        virtio_dev
            .lock()
            .unwrap()
            .set_queue_select(VIRTIO_DEVICE_QUEUE_NUM as u16);
        assert!(virtio_pci.read_common_config(COMMON_Q_SIZE_REG).is_err());
        assert!(virtio_pci
            .write_common_config(COMMON_Q_SIZE_REG, 128)
            .is_err());

        // Test Queue ready register
        virtio_dev
            .lock()
            .unwrap()
            .set_device_status(CONFIG_STATUS_FEATURES_OK | CONFIG_STATUS_DRIVER);
        virtio_dev.lock().unwrap().set_queue_select(0);
        com_cfg_write_test!(virtio_pci, COMMON_Q_ENABLE_REG, 0x1_u32);
        assert!(
            virtio_dev
                .lock()
                .unwrap()
                .virtio_base()
                .queues_config
                .first()
                .unwrap()
                .ready
        );

        // Succeeded to set Queue MSIX Vector even if device is ready
        virtio_dev.lock().unwrap().set_device_status(
            CONFIG_STATUS_ACKNOWLEDGE
                | CONFIG_STATUS_DRIVER
                | CONFIG_STATUS_FEATURES_OK
                | CONFIG_STATUS_DRIVER_OK,
        );
        virtio_dev.lock().unwrap().set_queue_select(1);
        assert!(virtio_pci
            .write_common_config(COMMON_Q_MSIX_REG, 0x4_u32)
            .is_ok());
    }

    #[test]
    fn test_virtio_pci_config_access() {
        let (_, _parent_bus, mut virtio_pci) = virtio_pci_test_init(false);

        virtio_pci.init_write_mask(false).unwrap();
        virtio_pci.init_write_clear_mask(false).unwrap();

        // Overflows, exceeds size of pcie config space
        let mut data = vec![0_u8; 4];
        virtio_pci.write_config(PCIE_CONFIG_SPACE_SIZE, data.as_slice());
        virtio_pci.read_config(PCIE_CONFIG_SPACE_SIZE, data.as_mut_slice());
        assert_eq!(data, vec![0_u8; 4]);

        let data = vec![1_u8; 4];
        virtio_pci.write_config(PCIE_CONFIG_SPACE_SIZE - 4, data.as_slice());
        let mut data_ret = vec![0_u8; 4];
        virtio_pci.read_config(PCIE_CONFIG_SPACE_SIZE - 4, data_ret.as_mut_slice());
        assert_eq!(data_ret, data);
    }

    #[test]
    fn test_virtio_pci_realize() {
        let (_, _parent_bus, virtio_pci) = virtio_pci_test_init(false);
        assert!(virtio_pci.realize().is_ok());
    }

    #[test]
    fn test_device_activate() {
        let (virtio_dev, _parent_bus, mut virtio_pci) = virtio_pci_test_init(false);

        #[cfg(target_arch = "aarch64")]
        virtio_pci.base.config.set_interrupt_pin();

        init_msix(
            &mut virtio_pci.base,
            VIRTIO_PCI_MSIX_BAR_IDX as usize,
            virtio_pci.device.lock().unwrap().queue_num() as u32 + 1,
            virtio_pci.dev_id.clone(),
            None,
            None,
        )
        .unwrap();

        let parent_bus = virtio_pci.parent_bus().unwrap();
        init_intx(
            virtio_pci.name(),
            &mut virtio_pci.base.config,
            parent_bus.clone(),
            virtio_pci.base.devfn,
        )
        .unwrap();
        // Prepare msix and interrupt callback
        virtio_pci.assign_interrupt_cb();

        // Prepare valid queue config
        for queue_cfg in virtio_dev
            .lock()
            .unwrap()
            .virtio_base_mut()
            .queues_config
            .iter_mut()
        {
            queue_cfg.desc_table = GuestAddress(0);
            queue_cfg.avail_ring = GuestAddress(u64::from(VIRTIO_DEVICE_QUEUE_SIZE) * 16);
            queue_cfg.used_ring = GuestAddress(2 * 4096);
            queue_cfg.ready = true;
            queue_cfg.size = VIRTIO_DEVICE_QUEUE_SIZE;
        }
        let common_cfg_ops =
            VirtioPciDevice::build_common_cfg_ops(Arc::new(Mutex::new(virtio_pci)));

        // Device status is not ok, failed to activate virtio device
        let status = (CONFIG_STATUS_ACKNOWLEDGE | CONFIG_STATUS_DRIVER | CONFIG_STATUS_FEATURES_OK)
            .as_bytes();
        (common_cfg_ops.write)(status, GuestAddress(0), COMMON_STATUS_REG);
        assert!(!virtio_dev.lock().unwrap().device_activated());
        // Device status is not ok, failed to activate virtio device
        let status = (CONFIG_STATUS_ACKNOWLEDGE
            | CONFIG_STATUS_DRIVER
            | CONFIG_STATUS_FAILED
            | CONFIG_STATUS_FEATURES_OK)
            .as_bytes();
        (common_cfg_ops.write)(status, GuestAddress(0), COMMON_STATUS_REG);
        assert!(!virtio_dev.lock().unwrap().device_activated());
        // Status is ok, virtio device is activated.
        let status = (CONFIG_STATUS_ACKNOWLEDGE
            | CONFIG_STATUS_DRIVER
            | CONFIG_STATUS_DRIVER_OK
            | CONFIG_STATUS_FEATURES_OK)
            .as_bytes();
        (common_cfg_ops.write)(status, GuestAddress(0), COMMON_STATUS_REG);
        assert!(virtio_dev.lock().unwrap().device_activated());

        // If device status(not zero) is set to zero, reset the device
        (common_cfg_ops.write)(0_u32.as_bytes(), GuestAddress(0), COMMON_STATUS_REG);
        assert!(!virtio_dev.lock().unwrap().device_activated());
    }

    #[test]
    fn test_multifunction() {
        let (_, _parent_bus, mut virtio_pci) = virtio_pci_test_init(true);

        let parent_bus = virtio_pci.parent_bus().unwrap();
        assert!(init_multifunction(
            virtio_pci.multi_func,
            &mut virtio_pci.base.config.config,
            virtio_pci.base.devfn,
            parent_bus,
        )
        .is_ok());
        let header_type =
            le_read_u16(&virtio_pci.base.config.config, HEADER_TYPE as usize).unwrap();
        assert_eq!(header_type, u16::from(HEADER_TYPE_MULTIFUNC));
    }
}

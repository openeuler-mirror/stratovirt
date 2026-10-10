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

//! # Micro VM
//!
//! Micro VM is a extremely light machine type.
//! It has a very simple machine model, which benefits to a very short
//! boot-time and tiny memory usage.
//!
//! ## Design
//!
//! This module offers support for:
//! 1. Create and manage lifecycle for `Micro VM`.
//! 2. Set cmdline arguments parameters for `Micro VM`.
//! 3. Manage mainloop to handle events for `Micro VM` and its devices.
//!
//! ## Platform Support
//!
//! - `x86_64`
//! - `aarch64`

pub mod syscall;

use std::fmt;
use std::fmt::Debug;
use std::os::unix::io::RawFd;
use std::sync::{Arc, Mutex};
use std::vec::Vec;

use anyhow::{anyhow, bail, Context, Result};
use clap::Parser;
use log::error;
use vmm_sys_util::eventfd::EventFd;

#[cfg(target_arch = "aarch64")]
use crate::aarch64::micro::{LayoutEntryType, MEM_LAYOUT};
#[cfg(target_arch = "x86_64")]
use crate::x86_64::micro::{LayoutEntryType, MEM_LAYOUT};
use crate::{MachineBase, MachineError, MachineOps};
use block_backend::qcow2::QCOW2_LIST;
use cpu::CpuLifecycleState;
#[cfg(target_arch = "x86_64")]
use devices::sysbus::SysBusDevOps;
use devices::sysbus::{IRQ_BASE, IRQ_MAX};
use devices::Device;
#[cfg(feature = "vhostuser_net")]
use machine_manager::config::get_chardev_socket_path;
#[cfg(target_arch = "x86_64")]
use machine_manager::config::Param;
use machine_manager::config::{
    parse_migrate_uri, parse_size, str_slip_to_clap, ConfigCheck, DriveConfig, MigrateMode,
    NetDevcfg, NetworkInterfaceConfig, VmConfig,
};
use machine_manager::machine::{
    DeviceInterface, MachineAddressInterface, MachineExternalInterface, MachineInterface,
    MachineLifecycle, MigrateInterface, VmState,
};
use machine_manager::qmp::{
    qmp_channel::QmpChannel, qmp_response::Response, qmp_schema, qmp_schema::UpdateRegionArgument,
};
use machine_manager::{check_arg_nonexist, event};
use migration::MigrationManager;
use util::loop_context::{create_new_eventfd, EventLoopManager};
use util::{num_ops::str_to_num, set_termi_canon_mode};
use virtio::device::block::VirtioBlkDevConfig;
#[cfg(feature = "vhost_net")]
use virtio::VhostKern;
#[cfg(feature = "vhostuser_net")]
use virtio::VhostUser;
use virtio::{
    create_tap, qmp_balloon, qmp_query_balloon, Block, BlockState, Net, VirtioDevice,
    VirtioMmioDevice, VirtioMmioState, VirtioNetState,
};

// The replaceable block device maximum count.
const MMIO_REPLACEABLE_BLK_NR: usize = 4;
// The replaceable network device maximum count.
const MMIO_REPLACEABLE_NET_NR: usize = 2;

// The backend configuration of a replaceable device.
#[derive(Debug)]
struct MmioReplaceableConfig {
    // The registration id of the backend, i.e. the id the backend itself
    // is known by: the `node-name` of blockdev-add, the `id` of netdev_add,
    // or the id of the drive/netdev backend configured on the cmdline.
    id: String,
    // The config of the related backend device.
    // Eg: Drive config of virtio mmio block. Netdev config of virtio mmio net.
    back_config: Arc<dyn ConfigCheck>,
}

// The device information of replaceable device.
struct MmioReplaceableDevInfo {
    // The related MMIO device.
    device: Arc<Mutex<dyn VirtioDevice>>,
    // Device id.
    id: String,
    // The registration id of the backend configuration bound to this device.
    backend_id: String,
    // Identify if this device is be used.
    used: bool,
}

impl fmt::Debug for MmioReplaceableDevInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MmioReplaceableDevInfo")
            .field("device_type", &self.device.lock().unwrap().device_type())
            .field("id", &self.id)
            .field("backend_id", &self.backend_id)
            .field("used", &self.used)
            .finish()
    }
}

// The kind of a replaceable device, mapped from the `driver` of QMP
// device_add.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReplaceableDevKind {
    // Virtio mmio block device, driver "virtio-blk-device".
    Blk,
    // Virtio mmio net device, driver "virtio-net-device".
    Net,
}

impl ReplaceableDevKind {
    // Map the `driver` of QMP device_add to a replaceable device kind.
    // New replaceable devices supported by QMP should be added here.
    fn from_driver(driver: &str) -> Result<Self> {
        match driver {
            "virtio-blk-device" => Ok(ReplaceableDevKind::Blk),
            "virtio-net-device" => Ok(ReplaceableDevKind::Net),
            _ => bail!("Unsupported device driver {}.", driver),
        }
    }
}

// The gather of config, info and count of all replaceable devices.
#[derive(Debug)]
pub(crate) struct MmioReplaceableInfo {
    // The registry of backend configurations, keyed by their registration ids.
    configs: Arc<Mutex<Vec<MmioReplaceableConfig>>>,
    // The arrays of all replaceable device information.
    devices: Arc<Mutex<Vec<MmioReplaceableDevInfo>>>,
    // The count of block device which is plugin.
    pub(crate) block_count: usize,
    // The count of network device which is plugin.
    pub(crate) net_count: usize,
}

impl MmioReplaceableInfo {
    fn new() -> Self {
        MmioReplaceableInfo {
            configs: Arc::new(Mutex::new(Vec::new())),
            devices: Arc::new(Mutex::new(Vec::new())),
            block_count: 0_usize,
            net_count: 0_usize,
        }
    }
}

/// A wrapper around creating and using a micro VM.
pub struct LightMachine {
    // Machine base members.
    pub(crate) base: MachineBase,
    // All replaceable device information.
    pub(crate) replaceable_info: MmioReplaceableInfo,
    /// Shutdown request, handle VM `shutdown` event.
    pub(crate) shutdown_req: Arc<EventFd>,
}

impl LightMachine {
    /// Constructs a new `LightMachine`.
    ///
    /// # Arguments
    ///
    /// * `vm_config` - Represents the configuration for VM.
    pub fn new(vm_config: &VmConfig) -> Result<Self> {
        let free_irqs: (i32, i32) = (IRQ_BASE, IRQ_MAX);
        let mmio_region: (u64, u64) = (
            MEM_LAYOUT[LayoutEntryType::Mmio as usize].0,
            MEM_LAYOUT[LayoutEntryType::Mmio as usize + 1].0,
        );
        let base = MachineBase::new(vm_config, free_irqs, mmio_region)?;

        Ok(LightMachine {
            base,
            replaceable_info: MmioReplaceableInfo::new(),
            shutdown_req: Arc::new(
                create_new_eventfd()
                    .with_context(|| MachineError::InitEventFdErr("shutdown_req".to_string()))?,
            ),
        })
    }

    pub(crate) fn create_replaceable_devices(&mut self) -> Result<()> {
        for id in 0..MMIO_REPLACEABLE_BLK_NR {
            let block = Arc::new(Mutex::new(Block::new(
                VirtioBlkDevConfig::default(),
                DriveConfig::default(),
                self.get_drive_files(),
            )));
            MigrationManager::register_device_instance(
                BlockState::descriptor(),
                block.clone(),
                &id.to_string(),
            );

            let blk_mmio = self.add_virtio_mmio_device(id.to_string(), block.clone())?;
            let info = MmioReplaceableDevInfo {
                device: block,
                id: id.to_string(),
                backend_id: "".to_string(),
                used: false,
            };
            self.replaceable_info.devices.lock().unwrap().push(info);
            MigrationManager::register_transport_instance(
                VirtioMmioState::descriptor(),
                blk_mmio,
                &id.to_string(),
            );
        }
        for id in 0..MMIO_REPLACEABLE_NET_NR {
            let total_id = id + MMIO_REPLACEABLE_BLK_NR;
            let net = Arc::new(Mutex::new(Net::new(
                NetworkInterfaceConfig::default(),
                NetDevcfg::default(),
            )));
            MigrationManager::register_device_instance(
                VirtioNetState::descriptor(),
                net.clone(),
                &total_id.to_string(),
            );

            let net_mmio = self.add_virtio_mmio_device(total_id.to_string(), net.clone())?;
            let info = MmioReplaceableDevInfo {
                device: net,
                id: total_id.to_string(),
                backend_id: "".to_string(),
                used: false,
            };
            self.replaceable_info.devices.lock().unwrap().push(info);
            MigrationManager::register_transport_instance(
                VirtioMmioState::descriptor(),
                net_mmio,
                &total_id.to_string(),
            );
        }

        Ok(())
    }

    pub(crate) fn fill_replaceable_device(
        &mut self,
        id: &str,
        backend_id: &str,
        dev_config: Vec<Arc<dyn ConfigCheck>>,
        index: usize,
    ) -> Result<()> {
        let mut replaceable_devices = self.replaceable_info.devices.lock().unwrap();
        if let Some(device_info) = replaceable_devices.get_mut(index) {
            if device_info.used {
                bail!("{}: index {} is already used.", id, index);
            }

            device_info.id = id.to_string();
            device_info.backend_id = backend_id.to_string();
            device_info.used = true;
            device_info
                .device
                .lock()
                .unwrap()
                .update_config(dev_config.clone())
                .with_context(|| MachineError::UpdCfgErr(id.to_string()))?;
        }

        self.add_replaceable_config(backend_id, dev_config[0].clone())
    }

    fn add_replaceable_config(&self, id: &str, back_config: Arc<dyn ConfigCheck>) -> Result<()> {
        let mut configs_lock = self.replaceable_info.configs.lock().unwrap();
        let limit = MMIO_REPLACEABLE_BLK_NR + MMIO_REPLACEABLE_NET_NR;
        if configs_lock.len() >= limit {
            return Err(anyhow!(MachineError::RplDevLmtErr("".to_string(), limit)));
        }

        for config in configs_lock.iter() {
            if config.id == id {
                bail!("{} is already registered.", id);
            }
        }

        let config = MmioReplaceableConfig {
            id: id.to_string(),
            back_config,
        };

        trace::mmio_replaceable_config(&config);
        configs_lock.push(config);
        Ok(())
    }

    fn add_replaceable_device(
        &self,
        args: Box<qmp_schema::DeviceAddArgument>,
        dev_kind: ReplaceableDevKind,
        slot: usize,
    ) -> Result<()> {
        let id = args.id;
        let driver = args.driver;

        // The backend reference of the device: the `drive` argument for block
        // devices and the `netdev` argument for net devices, which must match
        // the `node-name` of blockdev-add or the `id` of netdev_add.
        let back_ref = match dev_kind {
            ReplaceableDevKind::Net => args.netdev.clone().with_context(|| "No netdev set")?,
            ReplaceableDevKind::Blk => args.drive.clone().with_context(|| "No drive set")?,
        };

        // Find the backend configuration registered for the backend reference.
        let backend_config = {
            let registry = self.replaceable_info.configs.lock().unwrap();
            registry
                .iter()
                .find(|config| config.id == back_ref)
                .map(|config| config.back_config.clone())
                .with_context(|| match dev_kind {
                    ReplaceableDevKind::Net => {
                        format!("Netdev: {:?} not found for net device", back_ref)
                    }
                    ReplaceableDevKind::Blk => {
                        "No drive configured matched for blk device".to_string()
                    }
                })?
        };

        // The configs to update the replaceable device with: the backend
        // config followed by the frontend device config.
        let mut update_configs: Vec<Arc<dyn ConfigCheck>> = vec![backend_config];

        // Sanity check for config, driver and slot.
        let backend_cfg_any = update_configs[0].as_any();
        let index = match dev_kind {
            ReplaceableDevKind::Net => {
                if slot >= MMIO_REPLACEABLE_NET_NR {
                    return Err(anyhow!(MachineError::RplDevLmtErr(
                        "net".to_string(),
                        MMIO_REPLACEABLE_NET_NR
                    )));
                }
                if backend_cfg_any.downcast_ref::<NetDevcfg>().is_none() {
                    return Err(anyhow!(MachineError::DevTypeErr("net".to_string())));
                }
                let mut net_config = NetworkInterfaceConfig {
                    classtype: driver,
                    id: id.clone(),
                    netdev: back_ref.clone(),
                    mac: args.mac,
                    iothread: args.iothread,
                    ..Default::default()
                };
                net_config.auto_iothread();
                update_configs.push(Arc::new(net_config));
                slot + MMIO_REPLACEABLE_BLK_NR
            }
            ReplaceableDevKind::Blk => {
                if slot >= MMIO_REPLACEABLE_BLK_NR {
                    return Err(anyhow!(MachineError::RplDevLmtErr(
                        "block".to_string(),
                        MMIO_REPLACEABLE_BLK_NR
                    )));
                }
                if backend_cfg_any.downcast_ref::<DriveConfig>().is_none() {
                    return Err(anyhow!(MachineError::DevTypeErr("blk".to_string())));
                }
                let dev_config = VirtioBlkDevConfig {
                    classtype: driver,
                    id: id.clone(),
                    drive: back_ref.clone(),
                    bootindex: args.boot_index,
                    iothread: args.iothread,
                    serial: args.serial_num,
                    ..Default::default()
                };
                update_configs.push(Arc::new(dev_config));
                slot
            }
        };

        // Read the MMDS whitelist before acquiring the devices lock to keep lock
        // order consistent with mmds_config (mmds_store → devices).
        let mmds_ifaces = if dev_kind == ReplaceableDevKind::Net {
            self.base
                .mmds_store
                .lock()
                .unwrap()
                .config
                .network_interfaces
                .clone()
        } else {
            Vec::new()
        };

        // Find the replaceable device and replace it.
        let mut replaceable_devices = self.replaceable_info.devices.lock().unwrap();
        for device_info in replaceable_devices.iter() {
            if device_info.used && device_info.id == id {
                bail!("Device {} already exists.", id);
            }
            if device_info.used && device_info.backend_id == back_ref {
                if dev_kind == ReplaceableDevKind::Net {
                    bail!(
                        "Netdev '{}' is already in use by device '{}'",
                        back_ref,
                        device_info.id
                    );
                }
                bail!(
                    "Drive '{}' is already in use by device '{}'",
                    back_ref,
                    device_info.id
                );
            }
        }
        if let Some(device_info) = replaceable_devices.get_mut(index) {
            if device_info.used {
                bail!("The slot {} is occupied already.", slot);
            }

            device_info.id = id.to_string();
            device_info.backend_id = back_ref;
            device_info.used = true;
            device_info
                .device
                .lock()
                .unwrap()
                .update_config(update_configs)
                .with_context(|| MachineError::UpdCfgErr(id.to_string()))?;
        }

        // Propagate mmds_store if this is a net slot and mmds_config already named it.
        // Reuse the already-held replaceable_devices guard instead of re-locking.
        if mmds_ifaces.contains(&id) {
            if let Some(info) = replaceable_devices.get(index) {
                if let Ok(mut dev) = info.device.lock() {
                    if let Some(net_dev) = dev.as_any_mut().downcast_mut::<Net>() {
                        crate::apply_mmds_to_net_dev(net_dev, Some(self.base.mmds_store.clone()));
                    }
                }
            }
        }

        Ok(())
    }

    fn del_replaceable_device(&self, id: &str) -> Result<String> {
        // Find the device by id, and get the id of its backend configuration.
        let backend_id = self
            .replaceable_info
            .devices
            .lock()
            .unwrap()
            .iter()
            .find(|info| info.used && info.id == id)
            .map(|info| info.backend_id.clone())
            .with_context(|| format!("Device {} not found", id))?;

        // Remove the backend configuration registered by blockdev-add or netdev_add.
        let mut configs_lock = self.replaceable_info.configs.lock().unwrap();
        if let Some(index) = configs_lock
            .iter()
            .position(|config| config.id == backend_id)
        {
            if let Some(drive_config) = configs_lock[index]
                .back_config
                .as_any()
                .downcast_ref::<DriveConfig>()
            {
                self.unregister_drive_file(&drive_config.path_on_host)?;
            }
            configs_lock.remove(index);
        }

        // Set the status of the device to 'unused'.
        let mut replaceable_devices = self.replaceable_info.devices.lock().unwrap();
        for device_info in replaceable_devices.iter_mut() {
            if device_info.used && device_info.id == id {
                device_info.id = "".to_string();
                device_info.backend_id = "".to_string();
                device_info.used = false;
                device_info
                    .device
                    .lock()
                    .unwrap()
                    .update_config(Vec::new())
                    .with_context(|| MachineError::UpdCfgErr(id.to_string()))?;
                // Clear mmds_store so the slot doesn't leak it to the next device.
                if let Ok(mut dev) = device_info.device.lock() {
                    if let Some(net_dev) = dev.as_any_mut().downcast_mut::<Net>() {
                        crate::apply_mmds_to_net_dev(net_dev, None);
                    }
                }
            }
        }

        Ok(id.to_string())
    }

    pub(crate) fn add_virtio_mmio_net(
        &mut self,
        vm_config: &mut VmConfig,
        cfg_args: &str,
    ) -> Result<()> {
        let mut net_cfg =
            NetworkInterfaceConfig::try_parse_from(str_slip_to_clap(cfg_args, true, false))?;
        net_cfg.auto_iothread();
        check_arg_nonexist!(
            ("bus", net_cfg.bus),
            ("addr", net_cfg.addr),
            ("multifunction", net_cfg.multifunction)
        );
        let netdev_cfg = vm_config
            .netdevs
            .remove(&net_cfg.netdev)
            .with_context(|| format!("Netdev: {:?} not found for net device", &net_cfg.netdev))?;
        if netdev_cfg.vhost_type().is_some() {
            if netdev_cfg.vhost_type().unwrap() == "vhost-kernel" {
                #[cfg(not(feature = "vhost_net"))]
                bail!("Unsupported Vhost_Net");

                #[cfg(feature = "vhost_net")]
                {
                    let net = Arc::new(Mutex::new(VhostKern::Net::new(
                        &net_cfg,
                        netdev_cfg,
                        &self.base.sys_mem,
                    )));
                    self.add_virtio_mmio_device(net_cfg.id.clone(), net)?;
                }
            } else {
                #[cfg(not(feature = "vhostuser_net"))]
                bail!("Unsupported Vhostuser_Net");

                #[cfg(feature = "vhostuser_net")]
                {
                    let chardev = netdev_cfg.chardev.clone().with_context(|| {
                        format!("Chardev not configured for netdev {:?}", netdev_cfg.id)
                    })?;
                    let chardev_cfg = vm_config
                        .chardev
                        .remove(&chardev)
                        .with_context(|| format!("Chardev: {:?} not found for netdev", chardev))?;
                    let sock_path = get_chardev_socket_path(chardev_cfg)?;
                    let net = Arc::new(Mutex::new(VhostUser::Net::new(
                        &net_cfg,
                        netdev_cfg,
                        sock_path,
                        &self.base.sys_mem,
                    )));
                    self.add_virtio_mmio_device(net_cfg.id.clone(), net)?;
                }
            };
        } else {
            let index = MMIO_REPLACEABLE_BLK_NR + self.replaceable_info.net_count;
            if index >= MMIO_REPLACEABLE_BLK_NR + MMIO_REPLACEABLE_NET_NR {
                bail!(
                    "A maximum of {} net replaceable devices are supported.",
                    MMIO_REPLACEABLE_NET_NR
                );
            }
            let configs: Vec<Arc<dyn ConfigCheck>> =
                vec![Arc::new(netdev_cfg), Arc::new(net_cfg.clone())];
            self.fill_replaceable_device(&net_cfg.id, &net_cfg.netdev, configs, index)?;
            self.replaceable_info.net_count += 1;
        }
        Ok(())
    }

    pub(crate) fn add_virtio_mmio_block(
        &mut self,
        vm_config: &mut VmConfig,
        cfg_args: &str,
    ) -> Result<()> {
        let device_cfg =
            VirtioBlkDevConfig::try_parse_from(str_slip_to_clap(cfg_args, true, false))?;
        check_arg_nonexist!(
            ("bus", device_cfg.bus),
            ("addr", device_cfg.addr),
            ("multifunction", device_cfg.multifunction)
        );
        let drive_cfg = vm_config
            .drives
            .remove(&device_cfg.drive)
            .with_context(|| "No drive configured matched for blk device")?;
        if self.replaceable_info.block_count >= MMIO_REPLACEABLE_BLK_NR {
            bail!(
                "A maximum of {} block replaceable devices are supported.",
                MMIO_REPLACEABLE_BLK_NR
            );
        }
        let index = self.replaceable_info.block_count;
        let configs: Vec<Arc<dyn ConfigCheck>> =
            vec![Arc::new(drive_cfg), Arc::new(device_cfg.clone())];
        self.fill_replaceable_device(&device_cfg.id, &device_cfg.drive, configs, index)?;
        self.replaceable_info.block_count += 1;
        Ok(())
    }

    pub(crate) fn add_virtio_mmio_device(
        &mut self,
        name: String,
        device: Arc<Mutex<dyn VirtioDevice>>,
    ) -> Result<Arc<Mutex<VirtioMmioDevice>>> {
        let sys_mem = self.get_sys_mem().clone();
        let region_size = MEM_LAYOUT[LayoutEntryType::Mmio as usize].1;
        let region_base = self
            .base
            .sysbus
            .lock()
            .unwrap()
            .allocate_region_base(region_size)?;
        let dev = VirtioMmioDevice::new(
            &sys_mem,
            name,
            device,
            &self.base.sysbus,
            region_base,
            region_size,
        )?;
        let mmio_device = dev
            .realize()
            .with_context(|| MachineError::RlzVirtioMmioErr)?;
        #[cfg(target_arch = "x86_64")]
        {
            let res = mmio_device.lock().unwrap().get_sys_resource().clone();
            let mut bs = self.base.boot_source.lock().unwrap();
            bs.kernel_cmdline.push(Param {
                param_type: "virtio_mmio.device".to_string(),
                value: format!("{}@0x{:08x}:{}", res.region_size, res.region_base, res.irq),
            });
        }
        Ok(mmio_device)
    }
}

impl MachineLifecycle for LightMachine {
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

    fn reset(&mut self) -> bool {
        // For micro vm, the reboot command is equivalent to the shutdown command.
        for cpu in self.base.cpus.iter() {
            let (cpu_state, _) = cpu.state();
            *cpu_state.lock().unwrap() = CpuLifecycleState::Stopped;
        }

        self.destroy()
    }

    fn notify_lifecycle(&self, new: VmState) -> bool {
        if let Err(e) = self.vm_state_transfer(new) {
            error!("VM state transfer failed: {:?}", e);
            return false;
        }
        true
    }
}

impl MachineAddressInterface for LightMachine {
    #[cfg(target_arch = "x86_64")]
    fn pio_in(&self, addr: u64, data: &mut [u8]) -> bool {
        self.machine_base().pio_in(addr, data)
    }

    #[cfg(target_arch = "x86_64")]
    fn pio_out(&self, addr: u64, mut data: &[u8]) -> bool {
        use address_space::AddressAttr;
        use address_space::GuestAddress;

        let count = data.len() as u64;
        self.base
            .sys_io
            .write(&mut data, GuestAddress(addr), count, AddressAttr::MMIO)
            .is_ok()
    }

    fn mmio_read(&self, addr: u64, data: &mut [u8]) -> bool {
        self.machine_base().mmio_read(addr, data)
    }

    fn mmio_write(&self, addr: u64, data: &[u8]) -> bool {
        self.machine_base().mmio_write(addr, data)
    }
}

impl DeviceInterface for LightMachine {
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
        let mut hotplug_vec: Vec<serde_json::Value> = Vec::new();
        #[cfg(target_arch = "x86_64")]
        let cpu_type = String::from("host-x86-cpu");
        #[cfg(target_arch = "aarch64")]
        let cpu_type = String::from("host-aarch64-cpu");

        for cpu_index in 0..self.base.cpu_topo.max_cpus {
            if self.base.cpu_topo.get_mask(cpu_index as usize) == 0 {
                let cpu_instance = self.base.cpu_topo.get_topo_instance_for_qmp(cpu_index);
                let hotpluggable_cpu = qmp_schema::HotpluggableCPU {
                    type_: cpu_type.clone(),
                    vcpus_count: 1,
                    props: cpu_instance,
                    qom_path: None,
                };
                hotplug_vec.push(serde_json::to_value(hotpluggable_cpu).unwrap());
            } else {
                let cpu_instance = self.base.cpu_topo.get_topo_instance_for_qmp(cpu_index);
                let hotpluggable_cpu = qmp_schema::HotpluggableCPU {
                    type_: cpu_type.clone(),
                    vcpus_count: 1,
                    props: cpu_instance,
                    qom_path: Some(
                        String::from("/machine/unattached/device[") + &cpu_index.to_string() + "]",
                    ),
                };
                hotplug_vec.push(serde_json::to_value(hotpluggable_cpu).unwrap());
            }
        }
        Response::create_response(hotplug_vec.into(), None)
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

    /// VNC is not supported by light machine currently.
    fn query_vnc(&self) -> Response {
        Response::create_error_response(
            qmp_schema::QmpErrorClass::GenericError(
                "The service of VNC is not supported".to_string(),
            ),
            None,
        )
    }

    fn query_display_image(&self) -> Response {
        Response::create_error_response(
            qmp_schema::QmpErrorClass::GenericError(
                "query-display-image is not supported".to_string(),
            ),
            None,
        )
    }

    fn device_add(&mut self, args: Box<qmp_schema::DeviceAddArgument>) -> Response {
        if args.id.is_empty() {
            return Response::create_error_response(
                qmp_schema::QmpErrorClass::GenericError("Device id is empty".to_string()),
                None,
            );
        }

        // Validate the driver against the replaceable devices supported by
        // the micro VM.
        let dev_kind = match ReplaceableDevKind::from_driver(&args.driver) {
            Ok(kind) => kind,
            Err(ref e) => {
                error!(
                    "Failed to add device: id {}, type {}, error: {:?}",
                    args.id, args.driver, e
                );
                return Response::create_error_response(
                    qmp_schema::QmpErrorClass::GenericError(e.to_string()),
                    None,
                );
            }
        };

        // get slot of bus by addr or lun
        let mut slot = 0_usize;
        if let Some(addr) = args.addr.clone() {
            if let Ok(num) = str_to_num::<usize>(&addr) {
                slot = num;
            } else {
                return Response::create_error_response(
                    qmp_schema::QmpErrorClass::GenericError(format!(
                        "Invalid addr for device {}",
                        args.id
                    )),
                    None,
                );
            }
        } else if let Some(lun) = args.lun {
            slot = lun + 1;
        }

        match self.add_replaceable_device(args.clone(), dev_kind, slot) {
            Ok(()) => Response::create_empty_response(),
            Err(ref e) => {
                error!(
                    "Failed to add device: id {}, type {}, error: {:?}",
                    args.id, args.driver, e
                );
                Response::create_error_response(
                    qmp_schema::QmpErrorClass::GenericError(e.to_string()),
                    None,
                )
            }
        }
    }

    fn device_del(&mut self, device_id: String) -> Response {
        if device_id.is_empty() {
            return Response::create_error_response(
                qmp_schema::QmpErrorClass::GenericError("Device id is empty".to_string()),
                None,
            );
        }

        match self.del_replaceable_device(&device_id) {
            Ok(path) => {
                let block_del_event = qmp_schema::DeviceDeleted {
                    device: Some(device_id),
                    path,
                };
                event!(DeviceDeleted; block_del_event);

                Response::create_empty_response()
            }
            Err(ref e) => {
                error!("Failed to delete device: {:?}", e);
                Response::create_error_response(
                    qmp_schema::QmpErrorClass::GenericError(e.to_string()),
                    None,
                )
            }
        }
    }

    fn human_monitor_command(&self, args: qmp_schema::HumanMonitorCmdArgument) -> Response {
        let cmd_args: Vec<&str> = args.command_line.split(' ').collect();
        match cmd_args[0] {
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

                Response::create_response(serde_json::to_value(info_str).unwrap(), None)
            }
            _ => Response::create_error_response(
                qmp_schema::QmpErrorClass::GenericError(format!(
                    "Unsupported command: {}",
                    cmd_args[0]
                )),
                None,
            ),
        }
    }

    fn blockdev_add(&self, args: Box<qmp_schema::BlockDevAddArgument>) -> Response {
        let readonly = args.read_only.unwrap_or(false);
        let mut direct = true;
        if args.cache.is_some() && !args.cache.unwrap().direct.unwrap_or(true) {
            direct = false;
        }

        let config = DriveConfig {
            id: args.node_name.clone(),
            drive_type: "none".to_string(),
            path_on_host: args.file.filename.clone(),
            readonly,
            direct,
            aio: args.file.aio,
            ..Default::default()
        };

        if let Err(e) = config.check() {
            error!("{:?}", e);
            return Response::create_error_response(
                qmp_schema::QmpErrorClass::GenericError(e.to_string()),
                None,
            );
        }
        // Register drive backend file for hotplugged drive.
        if let Err(e) = self.register_drive_file(&config.id, &args.file.filename, readonly, direct)
        {
            error!("{:?}", e);
            return Response::create_error_response(
                qmp_schema::QmpErrorClass::GenericError(e.to_string()),
                None,
            );
        }
        match self.add_replaceable_config(&args.node_name, Arc::new(config)) {
            Ok(()) => Response::create_empty_response(),
            Err(ref e) => {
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

    fn blockdev_del(&self, _node_name: String) -> Response {
        Response::create_error_response(
            qmp_schema::QmpErrorClass::GenericError("blockdev_del not support yet".to_string()),
            None,
        )
    }

    fn netdev_add(&mut self, args: Box<qmp_schema::NetDevAddArgument>) -> Response {
        let mut netdev_cfg = NetDevcfg {
            id: args.id.clone(),
            ..Default::default()
        };

        if let Some(fds) = args.fds {
            let netdev_fd = if fds.contains(':') {
                let col: Vec<_> = fds.split(':').collect();
                String::from(col[col.len() - 1])
            } else {
                String::from(&fds)
            };

            if let Some(fd_num) = QmpChannel::get_fd(&netdev_fd) {
                netdev_cfg.tap_fds = Some(vec![fd_num]);
            } else {
                // try to convert string to RawFd
                let fd_num = match netdev_fd.parse::<i32>() {
                    Ok(fd) => fd,
                    _ => {
                        error!(
                            "Add netdev error: failed to convert {} to RawFd.",
                            netdev_fd
                        );
                        return Response::create_error_response(
                            qmp_schema::QmpErrorClass::GenericError(
                                "Add netdev error: failed to convert {} to RawFd.".to_string(),
                            ),
                            None,
                        );
                    }
                };
                netdev_cfg.tap_fds = Some(vec![fd_num]);
            }
        } else if let Some(if_name) = args.if_name {
            netdev_cfg.ifname = if_name.clone();
            if create_tap(None, Some(&if_name), None, 1, netdev_cfg.macnat).is_err() {
                return Response::create_error_response(
                    qmp_schema::QmpErrorClass::GenericError(
                        "Tap device already in use".to_string(),
                    ),
                    None,
                );
            }
        }

        match self.add_replaceable_config(&args.id, Arc::new(netdev_cfg)) {
            Ok(()) => Response::create_empty_response(),
            Err(ref e) => {
                error!("{:?}", e);
                Response::create_error_response(
                    qmp_schema::QmpErrorClass::GenericError(e.to_string()),
                    None,
                )
            }
        }
    }

    fn netdev_del(&mut self, _node_name: String) -> Response {
        Response::create_error_response(
            qmp_schema::QmpErrorClass::GenericError("netdev_del not support yet".to_string()),
            None,
        )
    }

    fn chardev_add(&mut self, _args: qmp_schema::CharDevAddArgument) -> Response {
        Response::create_error_response(
            qmp_schema::QmpErrorClass::GenericError(
                "chardev_add not supported yet for microVM".to_string(),
            ),
            None,
        )
    }

    fn chardev_remove(&mut self, _id: String) -> Response {
        Response::create_error_response(
            qmp_schema::QmpErrorClass::GenericError(
                "chardev_remove not supported yet for microVM".to_string(),
            ),
            None,
        )
    }

    fn cameradev_add(&mut self, _args: qmp_schema::CameraDevAddArgument) -> Response {
        Response::create_error_response(
            qmp_schema::QmpErrorClass::GenericError(
                "cameradev_add not supported for MicroVM".to_string(),
            ),
            None,
        )
    }

    fn cameradev_del(&mut self, _id: String) -> Response {
        Response::create_error_response(
            qmp_schema::QmpErrorClass::GenericError(
                "cameradev_del not supported for MicroVM".to_string(),
            ),
            None,
        )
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

    fn update_region(&mut self, _args: UpdateRegionArgument) -> Response {
        Response::create_error_response(
            qmp_schema::QmpErrorClass::GenericError("The micro vm is not supported".to_string()),
            None,
        )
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
        if let Err(resp) = self.base.parse_and_update_mmds_config(&args) {
            return resp;
        }

        // Walk all used replaceable net devices and enable/disable MMDS.
        let devices = self.replaceable_info.devices.lock().unwrap();
        for info in devices.iter() {
            if !info.used {
                continue;
            }
            if let Ok(mut dev) = info.device.lock() {
                if let Some(net_dev) = dev.as_any_mut().downcast_mut::<Net>() {
                    let store = if args.network_interfaces.contains(&info.id) {
                        Some(self.base.mmds_store.clone())
                    } else {
                        None
                    };
                    crate::apply_mmds_to_net_dev(net_dev, store);
                }
            }
        }

        Response::create_empty_response()
    }
}

impl MigrateInterface for LightMachine {
    fn migrate(&self, uri: String) -> Response {
        match parse_migrate_uri(&uri) {
            Ok(incoming) => match incoming.mode {
                MigrateMode::File => migration::snapshot(incoming.uri, incoming.memory),
                MigrateMode::Unix | MigrateMode::Tcp => Response::create_error_response(
                    qmp_schema::QmpErrorClass::GenericError(
                        "MicroVM does not support migration".to_string(),
                    ),
                    None,
                ),
                _ => Response::create_error_response(
                    qmp_schema::QmpErrorClass::GenericError(format!(
                        "Unknown mode: invalid uri {}",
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
}

impl MachineInterface for LightMachine {}
impl MachineExternalInterface for LightMachine {}

impl EventLoopManager for LightMachine {
    fn loop_should_exit(&self) -> bool {
        let vmstate = self.get_vm_state().lock().unwrap();
        *vmstate == VmState::Shutdown
    }

    fn loop_cleanup(&self) -> Result<()> {
        set_termi_canon_mode().with_context(|| "Failed to set terminal to canonical mode")?;
        Ok(())
    }
}

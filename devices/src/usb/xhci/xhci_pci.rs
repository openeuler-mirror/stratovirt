// Copyright (c) 2022 Huawei Technologies Co.,Ltd. All rights reserved.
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

use std::cmp::max;
use std::os::unix::io::AsRawFd;
use std::os::unix::prelude::RawFd;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use clap::{ArgAction, Parser};
use log::error;
use serde::{Deserialize, Serialize};
use vmm_sys_util::epoll::EventSet;
use vmm_sys_util::eventfd::EventFd;

use super::xhci_controller::{
    dma_read_u32, DwordOrder, XhciDevState, XhciDevice, XhciEpCtx, EP_RUNNING, EP_STATE_MASK,
    MAX_INTRS, MAX_SLOTS,
};
use super::xhci_regs::{
    build_cap_ops, build_doorbell_ops, build_oper_ops, build_port_ops, build_runtime_ops,
    XHCI_CAP_LENGTH, XHCI_OFF_DOORBELL, XHCI_OFF_RUNTIME,
};
use crate::pci::config::{
    RegionType, DEVICE_ID, MINIMUM_BAR_SIZE_FOR_MMIO, PCI_CONFIG_SPACE_SIZE,
    PCI_DEVICE_ID_REDHAT_XHCI, PCI_VENDOR_ID_REDHAT, REVISION_ID, SUB_CLASS_CODE, VENDOR_ID,
};
use crate::pci::{
    init_intx, init_msix, le_write_u16, PciBus, PciConfig, PciDevBase, PciDevOps, PciState,
};
use crate::usb::UsbDevice;
use crate::{convert_bus_ref, Bus, Device, DeviceBase, PCI_BUS};
use address_space::{AddressRange, AddressSpace, Region, RegionIoEventFd};
use machine_manager::config::{get_pci_df, parse_bool, valid_id};
use machine_manager::event_loop::{register_event_helper, EventLoop};
use migration::{DeviceStateDesc, MigrationHook, MigrationManager, StateTransfer};
use migration_derive::DescSerde;
use util::gen_base_func;
use util::loop_context::{
    create_new_eventfd, read_fd, EventNotifier, EventNotifierHelper, NotifierCallback,
    NotifierOperation,
};

/// 5.2 PCI Configuration Registers(USB)
const PCI_CLASS_PI: u16 = 0x09;
const PCI_CACHE_LINE_SIZE: u16 = 0x0c;
const PCI_SERIAL_BUS_RELEASE_NUMBER: u8 = 0x60;
const PCI_FRAME_LENGTH_ADJUSTMENT: u8 = 0x61;
const PCI_SERIAL_BUS_RELEASE_VERSION_3_0: u8 = 0x30;
const PCI_CLASS_SERIAL_USB: u16 = 0x0c03;
const PCI_NO_FRAME_LENGTH_TIMING_CAP: u8 = 0x40;
/// PCI capability offset or size.
const XHCI_PCI_CONFIG_LENGTH: u32 = 0x4000;
const XHCI_PCI_CAP_OFFSET: u32 = 0x0;
const XHCI_PCI_CAP_LENGTH: u32 = XHCI_CAP_LENGTH;
const XHCI_PCI_OPER_OFFSET: u32 = XHCI_PCI_CAP_LENGTH;
const XHCI_PCI_OPER_LENGTH: u32 = 0x400;
const XHCI_PCI_RUNTIME_OFFSET: u32 = XHCI_OFF_RUNTIME;
const XHCI_PCI_RUNTIME_LENGTH: u32 = (MAX_INTRS + 1) * 0x20;
const XHCI_PCI_DOORBELL_OFFSET: u32 = XHCI_OFF_DOORBELL;
const XHCI_PCI_DOORBELL_LENGTH: u32 = (MAX_SLOTS + 1) * 0x20;
const XHCI_PCI_PORT_OFFSET: u32 = XHCI_PCI_OPER_OFFSET + XHCI_PCI_OPER_LENGTH;
const XHCI_PCI_PORT_LENGTH: u32 = 0x10;
const XHCI_MSIX_TABLE_OFFSET: u32 = 0x3000;
const XHCI_MSIX_PBA_OFFSET: u32 = 0x3800;

/// XHCI controller configuration.
#[derive(Parser, Clone, Debug, Default)]
#[command(no_binary_name(true))]
pub struct XhciConfig {
    #[arg(long)]
    pub classtype: String,
    #[arg(long, value_parser = valid_id)]
    id: Option<String>,
    #[arg(long)]
    pub bus: String,
    #[arg(long, value_parser = get_pci_df)]
    pub addr: (u8, u8),
    // number of usb2.0 ports.
    #[arg(long, value_parser = clap::value_parser!(u8).range(1..u8::MAX as i64))]
    pub p2: Option<u8>,
    // number of usb3.0 ports.
    #[arg(long, value_parser = clap::value_parser!(u8).range(1..u8::MAX as i64))]
    pub p3: Option<u8>,
    #[arg(long)]
    pub iothread: Option<String>,
    #[arg(long, value_parser = parse_bool, action = ArgAction::Append)]
    pub streams: Option<bool>,
}

/// Registers offset.
/// 0x0    0x40    0x440    0x1000    0x2000      0x3000   0x4000
/// | cap  | oper  | port   | runtime | doorbell  | MSIX   |
///
/// XHCI pci device which can be attached to PCI bus.
pub struct XhciPciDevice {
    base: PciDevBase,
    pub xhci: Arc<Mutex<XhciDevice>>,
    dev_id: Arc<AtomicU16>,
    mem_region: Region,
    doorbell_fd: Arc<EventFd>,
    delete_evts: Vec<RawFd>,
    iothread: Option<String>,
}

#[derive(Clone, DescSerde, Serialize, Deserialize)]
#[desc_version(current_version = "0.2.0")]
struct XhciPciDevState {
    pci_state: PciState,
    dev_id: u16,
    dev_state: XhciDevState,
}

impl XhciPciDevice {
    pub fn new(
        config: &XhciConfig,
        devfn: u8,
        parent_bus: Weak<Mutex<dyn Bus>>,
        mem_space: &Arc<AddressSpace>,
    ) -> Self {
        let bme = Arc::new(AtomicBool::new(false));
        Self {
            base: PciDevBase {
                base: DeviceBase::new(config.id.clone().unwrap(), true, Some(parent_bus)),
                config: PciConfig::new(devfn, PCI_CONFIG_SPACE_SIZE, 1),
                devfn,
                bme: bme.clone(),
            },
            xhci: XhciDevice::new(mem_space, config, &bme),
            dev_id: Arc::new(AtomicU16::new(0)),
            mem_region: Region::init_container_region(
                u64::from(XHCI_PCI_CONFIG_LENGTH),
                "XhciPciContainer",
            ),
            doorbell_fd: Arc::new(create_new_eventfd().unwrap()),
            delete_evts: Vec::new(),
            iothread: config.iothread.clone(),
        }
    }

    fn mem_region_init(&mut self) -> Result<()> {
        let cap_region = Region::init_io_region(
            u64::from(XHCI_PCI_CAP_LENGTH),
            build_cap_ops(&self.xhci),
            "XhciPciCapRegion",
        );
        self.mem_region
            .add_subregion(cap_region, u64::from(XHCI_PCI_CAP_OFFSET))
            .with_context(|| "Failed to register cap region.")?;

        let mut oper_region = Region::init_io_region(
            u64::from(XHCI_PCI_OPER_LENGTH),
            build_oper_ops(&self.xhci),
            "XhciPciOperRegion",
        );
        oper_region.set_access_size(4);
        self.mem_region
            .add_subregion(oper_region, u64::from(XHCI_PCI_OPER_OFFSET))
            .with_context(|| "Failed to register oper region.")?;

        let port_num = self.xhci.lock().unwrap().usb_ports.len();
        for i in 0..port_num {
            let port = &self.xhci.lock().unwrap().usb_ports[i];
            let port_region = Region::init_io_region(
                u64::from(XHCI_PCI_PORT_LENGTH),
                build_port_ops(port),
                "XhciPciPortRegion",
            );
            let offset = u64::from(XHCI_PCI_PORT_OFFSET + XHCI_PCI_PORT_LENGTH * i as u32);
            self.mem_region
                .add_subregion(port_region, offset)
                .with_context(|| "Failed to register port region.")?;
        }

        let mut runtime_region = Region::init_io_region(
            u64::from(XHCI_PCI_RUNTIME_LENGTH),
            build_runtime_ops(&self.xhci),
            "XhciPciRuntimeRegion",
        );
        runtime_region.set_access_size(4);
        self.mem_region
            .add_subregion(runtime_region, u64::from(XHCI_PCI_RUNTIME_OFFSET))
            .with_context(|| "Failed to register runtime region.")?;

        let doorbell_region = Region::init_io_region(
            u64::from(XHCI_PCI_DOORBELL_LENGTH),
            build_doorbell_ops(&self.xhci),
            "XhciPciDoorbellRegion",
        );
        doorbell_region.set_ioeventfds(&self.ioeventfds());

        self.mem_region
            .add_subregion(doorbell_region, u64::from(XHCI_PCI_DOORBELL_OFFSET))
            .with_context(|| "Failed to register doorbell region.")?;
        Ok(())
    }

    fn ioeventfds(&self) -> Vec<RegionIoEventFd> {
        vec![RegionIoEventFd {
            fd: self.doorbell_fd.clone(),
            addr_range: AddressRange::from((0, 4u64)),
            data_match: false,
            data: 0,
        }]
    }

    pub fn attach_device(&self, dev: &Arc<Mutex<dyn UsbDevice>>) -> Result<()> {
        let mut locked_xhci = self.xhci.lock().unwrap();
        let usb_port = locked_xhci
            .assign_usb_port(dev)
            .with_context(|| "No available USB port.")?;
        locked_xhci.port_update(&usb_port, false)?;
        trace::usb_xhci_attach_device(
            &usb_port.lock().unwrap().port_id,
            &dev.lock().unwrap().device_id(),
        );
        let mut locked_dev = dev.lock().unwrap();
        locked_dev.handle_attach()?;
        locked_dev.set_controller(Arc::downgrade(&self.xhci));
        Ok(())
    }

    pub fn detach_device(&self, id: &str) -> Result<()> {
        let port = {
            let mut locked_xhci = self.xhci.lock().unwrap();

            let usb_port = locked_xhci
                .find_usb_port_by_id(id)
                .ok_or_else(|| anyhow!("Failed to detach device: id {} not found", id))?;

            let slot_id = {
                let locked_port = usb_port.lock().unwrap();
                locked_port.slot_id
            };

            locked_xhci.port_update(&usb_port, true)?;
            locked_xhci.detach_slot(slot_id)?;

            usb_port
        };

        let dev = port
            .lock()
            .unwrap()
            .dev
            .as_ref()
            .map(Clone::clone)
            .with_context(|| "no device attached to port")?;

        let dev_id = {
            let mut locked_dev = dev.lock().unwrap();
            locked_dev.usb_device_base_mut().unplugged = true;
            locked_dev.unrealize()?;
            locked_dev.device_id().to_string()
        };

        let mut locked_xhci = self.xhci.lock().unwrap();

        let mut locked_port = port.lock().unwrap();

        trace::usb_xhci_detach_device(&locked_port.port_id, &dev_id);

        locked_xhci.discharge_usb_port(&mut locked_port);

        Ok(())
    }
}

impl Device for XhciPciDevice {
    gen_base_func!(device_base, device_base_mut, DeviceBase, base.base);

    fn reset(&mut self, _reset_child_device: bool) -> Result<()> {
        self.xhci.lock().unwrap().reset();
        self.base.config.reset()?;
        self.base.bme.store(false, Ordering::SeqCst);
        Ok(())
    }

    fn realize(mut self) -> Result<Arc<Mutex<Self>>> {
        self.init_write_mask(false)?;
        self.init_write_clear_mask(false)?;
        le_write_u16(
            &mut self.base.config.config,
            VENDOR_ID as usize,
            PCI_VENDOR_ID_REDHAT,
        )?;
        le_write_u16(
            &mut self.base.config.config,
            DEVICE_ID as usize,
            PCI_DEVICE_ID_REDHAT_XHCI,
        )?;
        le_write_u16(&mut self.base.config.config, REVISION_ID, 0x3_u16)?;
        le_write_u16(
            &mut self.base.config.config,
            SUB_CLASS_CODE as usize,
            PCI_CLASS_SERIAL_USB,
        )?;
        self.base.config.config[PCI_CLASS_PI as usize] = 0x30;

        #[cfg(target_arch = "aarch64")]
        self.base.config.set_interrupt_pin();

        self.base.config.config[PCI_CACHE_LINE_SIZE as usize] = 0x10;
        self.base.config.config[PCI_SERIAL_BUS_RELEASE_NUMBER as usize] =
            PCI_SERIAL_BUS_RELEASE_VERSION_3_0;
        self.base.config.config[PCI_FRAME_LENGTH_ADJUSTMENT as usize] =
            PCI_NO_FRAME_LENGTH_TIMING_CAP;
        self.dev_id
            .store(u16::from(self.base.devfn), Ordering::SeqCst);
        self.mem_region_init()?;

        let handler = Arc::new(Mutex::new(DoorbellHandler::new(
            self.xhci.clone(),
            self.doorbell_fd.clone(),
        )));

        register_event_helper(
            EventNotifierHelper::internal_notifiers(handler),
            self.iothread.as_ref(),
            &mut self.delete_evts,
        )?;

        let intrs_num = self.xhci.lock().unwrap().intrs.len() as u32;
        init_msix(
            &mut self.base,
            0_usize,
            intrs_num,
            self.dev_id.clone(),
            Some(&self.mem_region),
            Some((XHCI_MSIX_TABLE_OFFSET, XHCI_MSIX_PBA_OFFSET)),
        )?;

        let parent_bus = self.parent_bus().unwrap();
        init_intx(
            self.name(),
            &mut self.base.config,
            parent_bus,
            self.base.devfn,
        )?;

        let mut mem_region_size = u64::from(XHCI_PCI_CONFIG_LENGTH).next_power_of_two();
        mem_region_size = max(mem_region_size, MINIMUM_BAR_SIZE_FOR_MMIO as u64);
        self.base.config.register_bar(
            0_usize,
            self.mem_region.clone(),
            RegionType::Mem64Bit,
            false,
            mem_region_size,
        )?;

        let devfn = u64::from(self.base.devfn);
        // It is safe to unwrap, because it is initialized in init_msix.
        let cloned_msix = self.base.config.msix.as_ref().unwrap().clone();
        let cloned_intx = self.base.config.intx.as_ref().unwrap().clone();
        let cloned_dev_id = self.dev_id.clone();
        // Registers the msix to the xhci device for interrupt notification.
        self.xhci
            .lock()
            .unwrap()
            .set_interrupt_ops(Arc::new(move |n: u32, level: u8| -> bool {
                let mut locked_msix = cloned_msix.lock().unwrap();
                if locked_msix.enabled && level != 0 {
                    locked_msix.notify(n as u16, cloned_dev_id.load(Ordering::Acquire));
                    return true;
                }
                if n == 0 && !locked_msix.enabled {
                    cloned_intx.lock().unwrap().notify(level);
                }

                false
            }));
        let device_name = self.name();
        let dev = Arc::new(Mutex::new(self));
        // Attach to the PCI bus.
        let bus = dev.lock().unwrap().parent_bus().unwrap().upgrade().unwrap();
        bus.lock().unwrap().attach_child(devfn, dev.clone())?;

        MigrationManager::register_device_instance(
            XhciPciDevState::descriptor(),
            dev.clone(),
            &device_name,
        );

        Ok(dev)
    }

    fn unrealize(&mut self) -> Result<()> {
        MigrationManager::unregister_device_instance(XhciPciDevState::descriptor(), &self.name());
        trace::usb_xhci_exit();
        Ok(())
    }
}

impl PciDevOps for XhciPciDevice {
    gen_base_func!(pci_base, pci_base_mut, PciDevBase, base);

    fn write_config(&mut self, offset: usize, data: &[u8]) {
        let parent_bus = self.parent_bus().unwrap().upgrade().unwrap();
        PCI_BUS!(parent_bus, locked_bus, pci_bus);
        pci_bus.update_dev_id(self.base.devfn, &self.dev_id);

        self.base.config.write(
            offset,
            data,
            self.dev_id.clone().load(Ordering::Acquire),
            #[cfg(target_arch = "x86_64")]
            Some(&pci_bus.io_region),
            Some(&pci_bus.mem_region),
        );

        // Make sure synchronize with memory or I/O access.
        let _locked_xhci = self.xhci.lock().unwrap();
        self.base
            .bme
            .store(self.base.config.bus_maser_enable(), Ordering::SeqCst);
    }
}

impl StateTransfer for XhciPciDevice {
    fn get_state_vec(&self) -> Result<Vec<u8>> {
        let state = XhciPciDevState {
            pci_state: self.base.get_pci_state(),
            dev_id: self.dev_id.load(Ordering::Acquire),
            dev_state: self.xhci.lock().unwrap().get_snapshot_state(),
        };

        Ok(serde_json::to_vec(&state)?)
    }

    fn set_state_mut(&mut self, state: &[u8], version: u32) -> Result<()> {
        let current_version = XhciPciDevState::descriptor().current_version;
        if current_version < version {
            bail!(
                "Unable to restore a new version snapshot (v{}) on an older version StratoVirt (v{}).",
                version, current_version
            );
        }

        let xhci_pci_state: XhciPciDevState = serde_json::from_slice(state)
            .with_context(|| migration::error::MigrationError::FromBytesError("XHCI"))?;

        self.dev_id.store(xhci_pci_state.dev_id, Ordering::Release);
        self.base
            .set_pci_state(&xhci_pci_state.pci_state)
            .with_context(|| "Failed to restore xhci config state")?;
        self.xhci
            .lock()
            .unwrap()
            .set_snapshot_state(&xhci_pci_state.dev_state);

        Ok(())
    }

    fn get_device_alias(&self) -> u64 {
        MigrationManager::get_desc_alias(&XhciPciDevState::descriptor().name).unwrap_or(!0)
    }
}

impl MigrationHook for XhciPciDevice {
    fn resume(&mut self) -> Result<()> {
        // re-register mmio region in kvm/hmv
        let parent_bus = self.parent_bus().unwrap().upgrade().unwrap();
        PCI_BUS!(parent_bus, locked_bus, pci_bus);
        if let Err(e) = self.base.config.update_bar_mapping(
            #[cfg(target_arch = "x86_64")]
            Some(&pci_bus.io_region),
            Some(&pci_bus.mem_region),
        ) {
            bail!("Failed to update bar, error is {:?}", e);
        }

        // rebuild relationship between slots and ports
        let cloned_xhci_device = self.xhci.clone();
        let mut locked_xhci_device = self.xhci.lock().unwrap();
        let mem = locked_xhci_device.mem_space.clone();
        for (slot_idx, slot) in locked_xhci_device.slots.iter_mut().enumerate() {
            if !slot.addressed
                || slot.usb_port.is_none()
                || slot
                    .usb_port
                    .as_ref()
                    .unwrap()
                    .lock()
                    .unwrap()
                    .dev
                    .is_none()
            {
                continue;
            }

            for (ep_idx, ep) in slot.endpoints.iter_mut().enumerate() {
                // read the corresponding endpoint context from the guest RAM
                let ep_id = ep_idx + 1;
                let slot_ctx_addr = slot.slot_ctx_addr;
                let ep_ctx_addr = match slot_ctx_addr.checked_add(32 * ep_id as u64) {
                    Some(addr) => addr,
                    None => bail!("Endpoint context address overflow"),
                };
                let mut ep_ctx = XhciEpCtx::default();
                dma_read_u32(&mem, ep_ctx_addr, ep_ctx.as_mut_dwords())?;

                // restore the endpoint state to the state that the front-end xhci driver believes it to be
                ep.init_ctx(ep_ctx_addr.raw_value(), &ep_ctx)?;
                ep.set_ep_state(ep_ctx.get_ep_state());

                // re-kick endpoint based on its state
                let state = ep.get_ep_state() & EP_STATE_MASK;
                if state == EP_RUNNING {
                    let cloned_kick_xhci = cloned_xhci_device.clone();
                    let ep_kick = Box::new(move || {
                        if let Err(e) = cloned_kick_xhci.lock().unwrap().kick_endpoint(
                            slot_idx as u32 + 1,
                            ep_id as u32,
                            0,
                        ) {
                            error!(
                                "Kick slot {} endpoint {} failed while resuming Xhci device, {}",
                                slot_idx + 1,
                                ep_id,
                                e
                            );
                        }
                    });
                    EventLoop::get_ctx(None)
                        .unwrap()
                        .timer_add(ep_kick, Duration::from_secs(0));
                }
            }
        }

        Ok(())
    }
}

struct DoorbellHandler {
    xhci: Arc<Mutex<XhciDevice>>,
    fd: Arc<EventFd>,
}

impl DoorbellHandler {
    fn new(xhci: Arc<Mutex<XhciDevice>>, fd: Arc<EventFd>) -> Self {
        DoorbellHandler { xhci, fd }
    }
}

impl EventNotifierHelper for DoorbellHandler {
    fn internal_notifiers(io_handler: Arc<Mutex<Self>>) -> Vec<EventNotifier> {
        let cloned_io_handler = io_handler.clone();
        let handler: Rc<NotifierCallback> = Rc::new(move |_event, fd: RawFd| {
            read_fd(fd);
            let locked_handler = cloned_io_handler.lock().unwrap();
            let mut locked_xhci = locked_handler.xhci.lock().unwrap();

            if !locked_xhci.running() {
                error!("Failed to write doorbell, XHCI is not running");
                return None;
            }
            if let Err(e) = locked_xhci.handle_command() {
                error!("Failed to handle command: {:?}", e);
                locked_xhci.host_controller_error();
            }

            None
        });
        vec![EventNotifier::new(
            NotifierOperation::AddShared,
            io_handler.lock().unwrap().fd.as_raw_fd(),
            None,
            EventSet::IN,
            vec![handler],
        )]
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;

    use super::*;
    use crate::pci::PciHost;
    use crate::usb::xhci::xhci_controller::INVALID_SLOT_ID;
    use crate::{convert_bus_ref, convert_device_mut, PCI_BUS};
    use address_space::GuestAddress;

    /// Convert from Arc<Mutex<dyn Device>> to &mut XhciPciDevice.
    #[macro_export]
    macro_rules! MUT_XHCI_PCI {
        ($trait_device:expr, $lock_device: ident, $struct_device: ident) => {
            convert_device_mut!($trait_device, $lock_device, $struct_device, XhciPciDevice);
        };
    }

    fn init_xhci_dev(devfn: u8, dev_id: &str) -> Arc<Mutex<PciHost>> {
        EventLoop::object_init(&None).unwrap();

        #[cfg(target_arch = "x86_64")]
        let sys_io = AddressSpace::new(
            Region::init_container_region(1 << 16, "sysio"),
            "sysio",
            None,
            false,
        )
        .unwrap();
        let sys_mem = AddressSpace::new(
            Region::init_container_region(u64::max_value(), "sysmem"),
            "sysmem",
            None,
            false,
        )
        .unwrap();
        let pci_host = Arc::new(Mutex::new(PciHost::new(
            #[cfg(target_arch = "x86_64")]
            &sys_io,
            &sys_mem,
            (0xB000_0000, 0x1000_0000),
            (0xC000_0000, 0x3000_0000),
            #[cfg(target_arch = "aarch64")]
            (0xF000_0000, 0x1000_0000),
            #[cfg(target_arch = "aarch64")]
            (512 << 30, 512 << 30),
            16,
        )));
        let locked_pci_host = pci_host.lock().unwrap();
        let root_bus = Arc::downgrade(&locked_pci_host.child_bus().unwrap());

        let config = XhciConfig {
            classtype: "nec-usb-xhci".to_string(),
            id: Some(dev_id.to_string()),
            bus: "pcie.0".to_string(),
            addr: (3, 0), // It doesn't actually work; just skips the bdf conversion
            p2: Some(7),
            p3: Some(7),
            iothread: None,
            streams: None,
        };
        let xhci_dev: XhciPciDevice = XhciPciDevice::new(&config, devfn, root_bus, &sys_mem);
        assert_eq!(xhci_dev.base.base.id, "xhci".to_string());

        xhci_dev.realize().unwrap();
        drop(locked_pci_host);

        pci_host
    }

    fn get_xhci_dev(devfn: u8, dev_id: &str) -> Arc<Mutex<dyn Device>> {
        let pci_host = init_xhci_dev(devfn, dev_id);
        let root_bus = pci_host.lock().unwrap().child_bus().unwrap();
        PCI_BUS!(root_bus, locked_bus, pci_bus);
        pci_bus.get_device(0, devfn).unwrap()
    }

    #[test]
    fn test_xhci_snapshot() {
        // init xhci device
        let xhci_dev = get_xhci_dev(7, "xhci");
        MUT_XHCI_PCI!(xhci_dev, locked_dev, xhci);

        // build state A
        if let Ok(mut locked_xhci) = xhci.xhci.lock() {
            // oper register
            locked_xhci.oper.usb_cmd.store(7, Ordering::SeqCst);
            locked_xhci.oper.usb_status.store(7, Ordering::SeqCst);
            locked_xhci.oper.dev_notify_ctrl = 7;
            locked_xhci.oper.cmd_ring_ctrl = 7;
            locked_xhci.oper.dcbaap = GuestAddress(7);
            locked_xhci.oper.config = 7;

            // ports
            if let Ok(mut locked_port) = locked_xhci.usb_ports[6].lock() {
                locked_port.portsc = 7;
                locked_port.port_id = 7;
                locked_port.used = true;
                locked_port.slot_id = 7;
            }

            // slots
            locked_xhci.slots[7].enabled = true;
            locked_xhci.slots[7].addressed = true;
            locked_xhci.slots[7].slot_ctx_addr = GuestAddress(7);
            locked_xhci.slots[7].usb_port = Some(locked_xhci.usb_ports[6].clone()); // bound slot 7 with port 6

            // interrupters
            if let Ok(mut locked_intr) = locked_xhci.intrs[0].lock() {
                locked_intr.iman = 7;
                locked_intr.imod = 7;
                locked_intr.erstsz = 7;
                locked_intr.erstba = GuestAddress(7);
                locked_intr.erdp = GuestAddress(7);
                locked_intr.er_pcs = true;
                locked_intr.er_start = GuestAddress(7);
                locked_intr.er_size = 7;
                locked_intr.er_ep_idx = 7;
            }

            // command ring
            locked_xhci.cmd_ring.dequeue = GuestAddress(7);
            locked_xhci.cmd_ring.ccs = true;
        }

        // get snapshot state vec
        let dev_state = xhci.get_state_vec();
        assert!(dev_state.is_ok());

        // modify device state to B
        if let Ok(mut locked_xhci) = xhci.xhci.lock() {
            // oper register
            locked_xhci.oper.usb_cmd.store(u32::MAX, Ordering::SeqCst);
            locked_xhci
                .oper
                .usb_status
                .store(u32::MAX, Ordering::SeqCst);
            locked_xhci.oper.dev_notify_ctrl = u32::MAX;
            locked_xhci.oper.cmd_ring_ctrl = u64::MAX;
            locked_xhci.oper.dcbaap = GuestAddress(u64::MAX);
            locked_xhci.oper.config = u32::MAX;

            // ports
            if let Ok(mut locked_port) = locked_xhci.usb_ports[6].lock() {
                locked_port.portsc = u32::MAX;
                locked_port.port_id = u8::MAX;
                locked_port.used = false;
                locked_port.slot_id = u32::MAX;
            }

            // slots
            locked_xhci.slots[7].enabled = false;
            locked_xhci.slots[7].addressed = false;
            locked_xhci.slots[7].slot_ctx_addr = GuestAddress(u64::MAX);

            // interrupters
            if let Ok(mut locked_intr) = locked_xhci.intrs[0].lock() {
                locked_intr.iman = u32::MAX;
                locked_intr.imod = u32::MAX;
                locked_intr.erstsz = u32::MAX;
                locked_intr.erstba = GuestAddress(u64::MAX);
                locked_intr.erdp = GuestAddress(u64::MAX);
                locked_intr.er_pcs = true;
                locked_intr.er_start = GuestAddress(u64::MAX);
                locked_intr.er_size = u32::MAX;
                locked_intr.er_ep_idx = u32::MAX;
            }

            // command ring
            locked_xhci.cmd_ring.dequeue = GuestAddress(u64::MAX);
            locked_xhci.cmd_ring.ccs = true;
        }

        // set snapshot state
        let ret = xhci.set_state_mut(dev_state.unwrap().as_mut(), 0_u32);
        assert!(ret.is_ok());

        // test whether state equals to A
        if let Ok(locked_xhci) = xhci.xhci.lock() {
            // oper register
            assert_eq!(locked_xhci.oper.usb_cmd.load(Ordering::SeqCst), 7);
            assert_eq!(locked_xhci.oper.usb_status.load(Ordering::SeqCst), 7);
            assert_eq!(locked_xhci.oper.dev_notify_ctrl, 7);
            assert_eq!(locked_xhci.oper.cmd_ring_ctrl, 7);
            assert_eq!(locked_xhci.oper.dcbaap, GuestAddress(7));
            assert_eq!(locked_xhci.oper.config, 7);

            // ports, since slot 7 and port 6 have been bound together previously, there will be some chain reactions
            if let Ok(locked_port) = locked_xhci.usb_ports[6].lock() {
                assert_eq!(locked_port.portsc, 0);
                assert_eq!(locked_port.port_id, 7);
                assert_eq!(locked_port.used, false);
                assert_eq!(locked_port.slot_id, INVALID_SLOT_ID);
            }

            // slots
            assert_eq!(locked_xhci.slots[7].enabled, false); // will turn true first, then false due to no dev attached
            assert_eq!(locked_xhci.slots[7].addressed, false);
            assert_eq!(locked_xhci.slots[7].slot_ctx_addr, GuestAddress(0));

            // interrupters
            if let Ok(locked_intr) = locked_xhci.intrs[0].lock() {
                assert_eq!(locked_intr.iman, 7);
                assert_eq!(locked_intr.imod, 7);
                assert_eq!(locked_intr.erstsz, 7);
                assert_eq!(locked_intr.erstba, GuestAddress(7));
                assert_eq!(locked_intr.erdp, GuestAddress(7));
                assert_eq!(locked_intr.er_pcs, true);
                assert_eq!(locked_intr.er_start, GuestAddress(7));
                assert_eq!(locked_intr.er_size, 7);
                assert_eq!(locked_intr.er_ep_idx, 7);
            }

            // command ring
            assert_eq!(locked_xhci.cmd_ring.dequeue, GuestAddress(7));
            assert_eq!(locked_xhci.cmd_ring.ccs, true);
        };
    }
}

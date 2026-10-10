// Copyright (c) 2026 Huawei Technologies Co.,Ltd. All rights reserved.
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

use std::os::unix::io::{AsRawFd, RawFd};
use std::rc::Rc;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use clap::ArgAction;
use log::error;
use vmm_sys_util::epoll::EventSet;
use vmm_sys_util::eventfd::EventFd;

use super::dma_read_u32;
use super::xhci_async::AsyncCmdHandler;
use super::xhci_controller::{
    DwordOrder, XhciController, XhciEpCtx, EP_RUNNING, EP_STATE_MASK, MAX_INTRS, MAX_SLOTS,
};
use super::xhci_regs::{
    build_cap_ops, build_doorbell_ops, build_oper_ops, build_port_ops, build_runtime_ops,
    XHCI_CAP_LENGTH, XHCI_OFF_DOORBELL, XHCI_OFF_RUNTIME,
};
use address_space::{AddressRange, AddressSpace, Region, RegionIoEventFd};
use machine_manager::config::{parse_bool, valid_id};
use machine_manager::event_loop::{register_event_helper, unregister_event_helper, EventLoop};
use util::loop_context::{
    create_new_eventfd, read_fd, EventNotifier, EventNotifierHelper, NotifierCallback,
    NotifierOperation,
};

pub const XHCI_REGION_SIZE: u64 = 0x4000;

/// Register offset or size.
const XHCI_CAP_OFFSET: u32 = 0x0;
const XHCI_OPER_OFFSET: u32 = XHCI_CAP_LENGTH;
const XHCI_OPER_LENGTH: u32 = 0x400;
const XHCI_RUNTIME_OFFSET: u32 = XHCI_OFF_RUNTIME;
const XHCI_RUNTIME_LENGTH: u32 = (MAX_INTRS + 1) * 0x20;
const XHCI_DOORBELL_OFFSET: u32 = XHCI_OFF_DOORBELL;
const XHCI_DOORBELL_LENGTH: u32 = (MAX_SLOTS + 1) * 0x20;
const XHCI_PORT_OFFSET: u32 = XHCI_OPER_OFFSET + XHCI_OPER_LENGTH;
const XHCI_PORT_LENGTH: u32 = 0x10;

/// XHCI controller configuration.
#[derive(clap::Args, Clone, Debug, Default)]
pub struct XhciConfig {
    #[arg(long, value_parser = valid_id)]
    pub id: String,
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

/// The base of the PCI and MMIO transports: register mapping, command doorbell and IOThread.
pub struct XhciBaseDevice {
    pub controller: Arc<Mutex<XhciController>>,
    pub mem_region: Region,
    doorbell_fd: Arc<EventFd>,
    delete_evts: Vec<RawFd>,
    iothread: Option<String>,
}

impl XhciBaseDevice {
    pub fn new(
        config: &XhciConfig,
        mem: &Arc<AddressSpace>,
        dma_enabled: &Arc<AtomicBool>,
    ) -> Result<Self> {
        AsyncCmdHandler::init()?;
        Ok(Self {
            controller: XhciController::new(mem, config, dma_enabled),
            mem_region: Region::init_container_region(XHCI_REGION_SIZE, "XhciContainer"),
            doorbell_fd: Arc::new(create_new_eventfd()?),
            delete_evts: Vec::new(),
            iothread: config.iothread.clone(),
        })
    }

    pub fn realize(&mut self) -> Result<()> {
        self.mem_region_init()?;
        let handler = Arc::new(Mutex::new(DoorbellHandler::new(
            self.controller.clone(),
            self.doorbell_fd.clone(),
        )));
        register_event_helper(
            EventNotifierHelper::internal_notifiers(handler),
            self.iothread.as_ref(),
            &mut self.delete_evts,
        )
    }

    pub fn unrealize(&mut self) -> Result<()> {
        unregister_event_helper(self.iothread.as_ref(), &mut self.delete_evts)
    }

    pub fn resume(&self) -> Result<()> {
        let controller = &self.controller;
        // rebuild relationship between slots and ports
        let cloned_controller = controller.clone();
        let mut locked_controller = controller.lock().unwrap();
        let mem = locked_controller.mem_space.clone();
        for (slot_idx, slot) in locked_controller.slots.iter_mut().enumerate() {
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
                    let cloned_kick_controller = cloned_controller.clone();
                    let ep_kick = Box::new(move || {
                        if let Err(e) = cloned_kick_controller.lock().unwrap().kick_endpoint(
                            slot_idx as u32 + 1,
                            ep_id as u32,
                            0,
                        ) {
                            error!(
                                "Kick slot {} endpoint {} failed while resuming XHCI controller, {}",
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

    fn mem_region_init(&mut self) -> Result<()> {
        let cap_region = Region::init_io_region(
            u64::from(XHCI_CAP_LENGTH),
            build_cap_ops(&self.controller),
            "XhciCapRegion",
        );
        self.mem_region
            .add_subregion(cap_region, u64::from(XHCI_CAP_OFFSET))
            .with_context(|| "Failed to register cap region.")?;

        let mut oper_region = Region::init_io_region(
            u64::from(XHCI_OPER_LENGTH),
            build_oper_ops(&self.controller),
            "XhciOperRegion",
        );
        oper_region.set_access_size(4);
        self.mem_region
            .add_subregion(oper_region, u64::from(XHCI_OPER_OFFSET))
            .with_context(|| "Failed to register oper region.")?;

        let port_num = self.controller.lock().unwrap().usb_ports.len();
        for i in 0..port_num {
            let port = &self.controller.lock().unwrap().usb_ports[i];
            let port_region = Region::init_io_region(
                u64::from(XHCI_PORT_LENGTH),
                build_port_ops(port),
                "XhciPortRegion",
            );
            let offset = u64::from(XHCI_PORT_OFFSET + XHCI_PORT_LENGTH * i as u32);
            self.mem_region
                .add_subregion(port_region, offset)
                .with_context(|| "Failed to register port region.")?;
        }

        let mut runtime_region = Region::init_io_region(
            u64::from(XHCI_RUNTIME_LENGTH),
            build_runtime_ops(&self.controller),
            "XhciRuntimeRegion",
        );
        runtime_region.set_access_size(4);
        self.mem_region
            .add_subregion(runtime_region, u64::from(XHCI_RUNTIME_OFFSET))
            .with_context(|| "Failed to register runtime region.")?;

        let doorbell_region = Region::init_io_region(
            u64::from(XHCI_DOORBELL_LENGTH),
            build_doorbell_ops(&self.controller),
            "XhciDoorbellRegion",
        );
        doorbell_region.set_ioeventfds(&self.ioeventfds());

        self.mem_region
            .add_subregion(doorbell_region, u64::from(XHCI_DOORBELL_OFFSET))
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
}

impl Drop for XhciBaseDevice {
    fn drop(&mut self) {
        if !self.delete_evts.is_empty() {
            if let Err(e) = self.unrealize() {
                error!("Failed to unregister XHCI doorbell: {:?}", e);
            }
        }
    }
}

struct DoorbellHandler {
    controller: Arc<Mutex<XhciController>>,
    fd: Arc<EventFd>,
}

impl DoorbellHandler {
    fn new(controller: Arc<Mutex<XhciController>>, fd: Arc<EventFd>) -> Self {
        DoorbellHandler { controller, fd }
    }
}

impl EventNotifierHelper for DoorbellHandler {
    fn internal_notifiers(io_handler: Arc<Mutex<Self>>) -> Vec<EventNotifier> {
        let cloned_io_handler = io_handler.clone();
        let handler: Rc<NotifierCallback> = Rc::new(move |_event, fd: RawFd| {
            read_fd(fd);
            let locked_handler = cloned_io_handler.lock().unwrap();
            let mut locked_controller = locked_handler.controller.lock().unwrap();

            if !locked_controller.running() {
                error!("Failed to write doorbell, XHCI is not running");
                return None;
            }
            if let Err(e) = locked_controller.handle_command() {
                error!("Failed to handle command: {:?}", e);
                locked_controller.host_controller_error();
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

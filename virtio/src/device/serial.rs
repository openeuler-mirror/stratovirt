// Copyright (c) 2023 Huawei Technologies Co.,Ltd. All rights reserved.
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

use std::cmp;
use std::collections::HashMap;
use std::mem::size_of;
use std::os::unix::io::{AsRawFd, RawFd};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::thread::yield_now;

use anyhow::{anyhow, bail, Context, Result};
use byteorder::{ByteOrder, LittleEndian};
use log::{error, info, warn};
use serde::{Deserialize, Serialize};

use machine_manager::config::ChardevConfig;
use vmm_sys_util::epoll::EventSet;
use vmm_sys_util::eventfd::EventFd;

use crate::{
    gpa_hva_iovec_map, iov_read_object, read_config_default, report_virtio_error, ElemIovec,
    Element, Queue, VirtioBase, VirtioDevice, VirtioError, VirtioInterrupt, VirtioInterruptType,
    VIRTIO_CONSOLE_F_MULTIPORT, VIRTIO_CONSOLE_F_SIZE, VIRTIO_F_VERSION_1, VIRTIO_TYPE_CONSOLE,
};
use address_space::{AddressAttr, AddressSpace, RegionCache};
use chardev_backend::chardev::{Chardev, ChardevNotifyDevice, ChardevStatus, InputReceiver};
use machine_manager::{
    config::{ChardevType, VirtioSerialInfo, VirtioSerialPortCfg},
    event_loop::EventLoop,
    event_loop::{register_event_helper, unregister_event_helper},
};
use migration::{DeviceStateDesc, MigrationHook, MigrationManager, MigrationStatus, StateTransfer};
use migration_derive::DescSerde;
use util::aio::{iov_discard_front_direct, iov_from_buf_direct, iov_to_buf_direct};
use util::byte_code::ByteCode;
use util::gen_base_func;
use util::loop_context::{
    read_fd, EventNotifier, EventNotifierHelper, NotifierCallback, NotifierOperation,
};

// Buffer size for chardev backend.
const BUF_SIZE: usize = 4096;

// The values for event.
// Sent by the driver at initialization to indicate that it is ready to receive control message.
const VIRTIO_CONSOLE_DEVICE_READY: u16 = 0;
// Sent by the device, to create a new port.
const VIRTIO_CONSOLE_PORT_ADD: u16 = 1;
// Sent by the device, to remove an existing port.
#[allow(unused)]
const VIRTIO_CONSOLE_PORT_REMOVE: u16 = 2;
// Sent by the driver in response to the device's VIRTIO_CONSOLE_PORT_ADD message.
// To indicate that the port is ready to be used.
const VIRTIO_CONSOLE_PORT_READY: u16 = 3;
// Sent by the device to nominate a port as a console port.
// There may be more than one console port.
const VIRTIO_CONSOLE_CONSOLE_PORT: u16 = 4;
// Sent by the device to indicate a console size change.
#[allow(unused)]
const VIRTIO_CONSOLE_RESIZE: u16 = 5;
// This message is sent by both the device and the driver. This allows for ports to be used
// directly by guest and host processes to communicate in an application-defined manner.
const VIRTIO_CONSOLE_PORT_OPEN: u16 = 6;
// Sent by the device to give a tag to the port.
const VIRTIO_CONSOLE_PORT_NAME: u16 = 7;

const DEFAULT_PORT_QUEUE_SIZE: u16 = 128;
const DEFAULT_CTRL_QUEUE_SIZE: u16 = 32;
// Bounds each host allocation for guest output, whatever the descriptor chain size.
const SERIAL_OUTPUT_CHUNK_SIZE: usize = 4096;
const CTRL_IN_QUEUE_IDX: usize = 2;
const CTRL_OUT_QUEUE_IDX: usize = 3;
const CTRL_QUEUE_INDICES: &[usize] = &[CTRL_IN_QUEUE_IDX, CTRL_OUT_QUEUE_IDX];

/// If the driver negotiated the VIRTIO_CONSOLE_F_MULTIPORT, the two control queues are used.
/// The layout of the control message is VirtioConsoleControl.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
struct VirtioConsoleControl {
    // Port number.
    id: u32,
    // The kind of control event.
    event: u16,
    // Extra information for event.
    value: u16,
}

impl ByteCode for VirtioConsoleControl {}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Serialize, Deserialize)]
struct VirtioConsoleConfig {
    // The size of the console is supplied if VIRTIO_CONSOLE_F_SIZE feature is set.
    cols: u16,
    rows: u16,
    // The maximum number of ports supported by the device can be fetched
    // if VIRTIO_CONSOLE_F_MULTIPORT feature is set.
    max_nr_ports: u32,
    // The driver can use emergency write to output a single character without
    // initializing virtio queues if VIRTIO_CONSOLE_F_EMERG_WRITE is set.
    emerg_wr: u32,
}

impl ByteCode for VirtioConsoleConfig {}

impl VirtioConsoleConfig {
    /// Create configuration of virtio-serial devices.
    fn new(max_nr_ports: u32) -> Self {
        VirtioConsoleConfig {
            cols: 0_u16,
            rows: 0_u16,
            max_nr_ports,
            emerg_wr: 0_u32,
        }
    }
}

/// Output queue element whose copy into the chardev stopped because the chardev had no room.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct PendingOutput {
    /// Descriptor index of the element, which stays in the available ring.
    index: u16,
    /// Number of bytes of the element already handed to the chardev.
    offset: u64,
}

#[derive(Copy, Clone, Default, Serialize, Deserialize)]
struct PortState {
    /// Number id.
    nr: u32,
    /// Whether the guest open the serial port.
    guest_connected: bool,
    /// Whether the host open the serial socket.
    host_connected: bool,
    /// Absent from snapshots of versions before 0.2.0, hence the default.
    #[serde(default)]
    pending_output: Option<PendingOutput>,
}

/// Status of serial device.
#[derive(Clone, Default, DescSerde, Serialize, Deserialize)]
#[desc_version(current_version = "0.2.0")]
pub struct VirtioSerialState {
    /// Bit mask of features supported by the backend.
    device_features: u64,
    /// Bit mask of features negotiated by the backend and the frontend.
    driver_features: u64,
    /// Virtio serial config space.
    config_space: VirtioConsoleConfig,
    /// State of serial port.
    port_state: Vec<PortState>,
    /// Device broken status.
    broken: bool,
}

type SharedSerialPort = Arc<Mutex<SerialPort>>;

/// Virtio serial device structure.
#[derive(Default)]
pub struct Serial {
    /// Virtio device base property.
    base: VirtioBase,
    /// Virtio serial config space.
    config_space: VirtioConsoleConfig,
    /// Max serial ports number.
    pub max_nr_ports: u32,
    /// Serial port hashmap for serialport.
    pub ports: Arc<Mutex<HashMap<u32, SharedSerialPort>>>,
    /// If the vm is doing memory snapshot.
    migrating: Arc<AtomicBool>,
    /// If there is a queue in processing.
    processing_queue: Arc<AtomicBool>,
    /// The queue notify events for handling IO.
    queue_evts: Arc<Mutex<Vec<Arc<EventFd>>>>,
    /// Whether control queues have been activated before DRIVER_OK.
    ctrl_queues_activated: bool,
    /// If the queues are deactivated; an output handler which starts after that leaves them alone.
    deactivated: Arc<AtomicBool>,
}

impl Serial {
    /// Create a virtio-serial device.
    ///
    /// # Arguments
    ///
    /// * `serial_cfg` - Device configuration set by user.
    pub fn new(serial_cfg: VirtioSerialInfo) -> Self {
        // Each port has 2 queues(receiveq/transmitq).
        // And there exist 2 control queues(control receiveq/control transmitq).
        let queue_num = serial_cfg.max_ports as usize * 2 + 2;

        let mut serial = Serial {
            base: VirtioBase::new(VIRTIO_TYPE_CONSOLE, queue_num, DEFAULT_PORT_QUEUE_SIZE),
            config_space: VirtioConsoleConfig::new(serial_cfg.max_ports),
            max_nr_ports: serial_cfg.max_ports,
            migrating: Arc::new(AtomicBool::new(false)),
            processing_queue: Arc::new(AtomicBool::new(false)),
            deactivated: Arc::new(AtomicBool::new(true)),
            queue_evts: Arc::new(Mutex::new(Vec::new())),
            ..Default::default()
        };

        serial.base.queues_config[CTRL_IN_QUEUE_IDX].update_queue_size(DEFAULT_CTRL_QUEUE_SIZE);
        serial.base.queues_config[CTRL_OUT_QUEUE_IDX].update_queue_size(DEFAULT_CTRL_QUEUE_SIZE);

        serial
    }

    fn control_queues_activate(
        &mut self,
        mem_space: Arc<AddressSpace>,
        interrupt_cb: Arc<VirtioInterrupt>,
        queues: &[Arc<Mutex<Queue>>],
        queue_evts: Vec<Arc<EventFd>>,
        device_broken: Arc<AtomicBool>,
    ) -> Result<()> {
        // queue[2]: control receiveq(host to guest).
        // queue[3]: control transmitq(guest to host).
        let handler = SerialControlHandler {
            input_queue: queues[CTRL_IN_QUEUE_IDX].clone(),
            output_queue: queues[CTRL_OUT_QUEUE_IDX].clone(),
            output_queue_evt: queue_evts[CTRL_OUT_QUEUE_IDX].clone(),
            mem_space,
            interrupt_cb,
            driver_features: self.base.driver_features,
            device_broken,
            ports: self.ports.clone(),
            migrating: self.migrating.clone(),
            processing_queue: self.processing_queue.clone(),
        };
        self.queue_evts
            .lock()
            .unwrap()
            .push(handler.output_queue_evt.clone());

        let handler_h = Arc::new(Mutex::new(handler));
        for port in self.ports.lock().unwrap().values() {
            port.lock().unwrap().ctrl_handler = Some(Arc::downgrade(&handler_h.clone()));
        }
        let notifiers = EventNotifierHelper::internal_notifiers(handler_h);
        register_event_helper(notifiers, None, &mut self.base.deactivate_evts)?;

        Ok(())
    }
}

pub fn get_max_nr(ports: &Arc<Mutex<HashMap<u32, SharedSerialPort>>>) -> u32 {
    let mut max: u32 = 0;
    for nr in ports.lock().unwrap().keys() {
        if *nr > max {
            max = *nr;
        }
    }
    max
}

#[inline]
pub fn find_port_by_nr(
    ports: &Arc<Mutex<HashMap<u32, SharedSerialPort>>>,
    nr: u32,
) -> Option<SharedSerialPort> {
    ports.lock().unwrap().get(&nr).cloned()
}

impl VirtioDevice for Serial {
    gen_base_func!(virtio_base, virtio_base_mut, VirtioBase, base);

    fn realize(&mut self) -> Result<()> {
        self.init_config_features()?;
        Ok(())
    }

    fn init_config_features(&mut self) -> Result<()> {
        self.base.device_features = (1_u64 << VIRTIO_F_VERSION_1)
            | (1_u64 << VIRTIO_CONSOLE_F_SIZE)
            | (1_u64 << VIRTIO_CONSOLE_F_MULTIPORT);
        Ok(())
    }

    fn read_config(&self, offset: u64, data: &mut [u8]) -> Result<()> {
        read_config_default(self.config_space.as_bytes(), offset, data)
    }

    fn write_config(&mut self, _offset: u64, _data: &[u8]) -> Result<()> {
        bail!("Writing device config space for virtio serial is not supported.")
    }

    fn activate(
        &mut self,
        mem_space: Arc<AddressSpace>,
        interrupt_cb: Arc<VirtioInterrupt>,
        queue_evts: Vec<Arc<EventFd>>,
    ) -> Result<()> {
        let queues = self.base.queues.clone();
        if queues.len() != self.queue_num() {
            return Err(anyhow!(VirtioError::IncorrectQueueNum(
                self.queue_num(),
                queues.len()
            )));
        }
        // A handler registered below may run at once and must not find the device deactivated.
        self.deactivated.store(false, Ordering::SeqCst);

        for queue_id in 0..queues.len() / 2 {
            // queues[i * 2] (note: i != 1): receiveq(host to guest).
            // queues[i * 2 + 1] (note: i != 1): transmitq(guest to host).
            let nr = match queue_id {
                0 => 0,
                1 => continue,
                _ => queue_id - 1,
            } as u32;
            let port = find_port_by_nr(&self.ports, nr);
            let handler = SerialPortHandler {
                input_queue: queues[queue_id * 2].clone(),
                input_queue_evt: queue_evts[queue_id * 2].clone(),
                output_queue: queues[queue_id * 2 + 1].clone(),
                output_queue_evt: queue_evts[queue_id * 2 + 1].clone(),
                mem_space: mem_space.clone(),
                interrupt_cb: interrupt_cb.clone(),
                driver_features: self.base.driver_features,
                device_broken: self.base.broken.clone(),
                port: port.clone(),
                nr,
                migrating: self.migrating.clone(),
                processing_queue: self.processing_queue.clone(),
                deactivated: self.deactivated.clone(),
            };
            if port.is_some() {
                self.queue_evts.lock().unwrap().append(&mut vec![
                    handler.input_queue_evt.clone(),
                    handler.output_queue_evt.clone(),
                ]);
            }
            let handler_h = Arc::new(Mutex::new(handler));
            let notifiers = EventNotifierHelper::internal_notifiers(handler_h.clone());
            register_event_helper(notifiers, None, &mut self.base.deactivate_evts)?;

            if let Some(port_h) = port {
                port_h.lock().unwrap().activate(&handler_h);
            }
        }

        if !self.ctrl_queues_activated {
            self.control_queues_activate(
                mem_space,
                interrupt_cb,
                &queues,
                queue_evts,
                self.base.broken.clone(),
            )?;
            self.ctrl_queues_activated = true;
        }

        Ok(())
    }

    fn deactivate(&mut self) -> Result<()> {
        // No output handler may leave `pending_output` behind the port reset
        // below: one which starts from now on stops at once, and one still
        // running is waited for.
        self.deactivated.store(true, Ordering::SeqCst);
        let result = unregister_event_helper(None, &mut self.base.deactivate_evts);
        while self.processing_queue.load(Ordering::SeqCst) {
            yield_now();
        }
        for port in self.ports.lock().unwrap().values() {
            port.lock().unwrap().deactivate();
        }
        result?;
        self.queue_evts.lock().unwrap().clear();
        self.ctrl_queues_activated = false;

        Ok(())
    }

    fn early_queue_indices(&self) -> &'static [usize] {
        if !self.ctrl_queues_activated
            && self.base.driver_features & (1_u64 << VIRTIO_CONSOLE_F_MULTIPORT) != 0
            && CTRL_QUEUE_INDICES.iter().all(|idx| {
                self.base
                    .queues_config
                    .get(*idx)
                    .map(|cfg| cfg.ready)
                    .unwrap_or(false)
            })
        {
            CTRL_QUEUE_INDICES
        } else {
            &[]
        }
    }

    fn activate_early_queues(
        &mut self,
        mem_space: Arc<AddressSpace>,
        interrupt_cb: Arc<VirtioInterrupt>,
        queue_evts: Vec<Arc<EventFd>>,
    ) -> Result<()> {
        let queues = self.base.queues.clone();
        if queues.len() != self.queue_num() {
            return Err(anyhow!(VirtioError::IncorrectQueueNum(
                self.queue_num(),
                queues.len()
            )));
        }

        self.control_queues_activate(
            mem_space,
            interrupt_cb,
            &queues,
            queue_evts,
            self.base.broken.clone(),
        )?;
        self.ctrl_queues_activated = true;
        Ok(())
    }
}

impl StateTransfer for Serial {
    fn get_state_vec(&self) -> Result<Vec<u8>> {
        let mut state = VirtioSerialState {
            device_features: self.base.device_features,
            driver_features: self.base.driver_features,
            config_space: self.config_space,
            broken: self.base.broken.load(Ordering::SeqCst),
            ..Default::default()
        };

        for port in self.ports.lock().unwrap().iter() {
            let locked_port = port.1.lock().unwrap();
            state.port_state.push(PortState {
                nr: locked_port.nr,
                guest_connected: locked_port.guest_connected,
                host_connected: locked_port.host_connected,
                pending_output: locked_port.pending_output,
            });
        }

        Ok(serde_json::to_vec(&state)?)
    }

    fn set_state_mut(&mut self, state: &[u8], _version: u32) -> Result<()> {
        let state: VirtioSerialState = serde_json::from_slice(state)
            .with_context(|| migration::error::MigrationError::FromBytesError("SERIAL"))?;
        self.base.device_features = state.device_features;
        self.base.driver_features = state.driver_features;
        self.base.broken.store(state.broken, Ordering::SeqCst);
        self.config_space = state.config_space;

        for port_state in state.port_state.iter() {
            let port = find_port_by_nr(&self.ports, port_state.nr)
                .with_context(|| format!("Don't find port {}", port_state.nr))?;
            let mut locked_port = port.lock().unwrap();
            // There is no risk in directly assigning the `host_connected` status from the source to the destination.
            // This is mainly to maintain consistency with the state of the drivers within the virtual machine.
            // 1) If the source end is `host_connected = false`, the destination will open the port when it receives
            //    a new chardev link.
            // 2) If the source end is `host_connected = true`, the destination does not need to open the port again
            //    when receiving a new socket connection.
            // 3) If the source end is `host_connected = true` and the destination end keeps not opening the port.
            //    The data issued within the virtual machine will be discarded in `output_handle`. See function `fill_outbuf`.
            locked_port.host_connected = port_state.host_connected;
            locked_port.guest_connected = port_state.guest_connected;
            locked_port.pending_output = port_state.pending_output;
        }

        Ok(())
    }

    fn get_device_alias(&self) -> u64 {
        MigrationManager::get_desc_alias(&VirtioSerialState::descriptor().name).unwrap_or(!0)
    }
}

impl MigrationHook for Serial {
    fn resume(&mut self) -> Result<()> {
        let locked_evts = self.queue_evts.lock().unwrap();
        for evt in locked_evts.iter() {
            if let Err(e) = evt.write(1) {
                error!("Failed to trigger queue event {}, {:?}", evt.as_raw_fd(), e);
            }
        }
        Ok(())
    }

    fn notify_status(&self, save: bool, status: MigrationStatus) -> Result<()> {
        if save {
            match status {
                MigrationStatus::Active => {
                    self.migrating.store(true, Ordering::SeqCst);
                    while self.processing_queue.load(Ordering::SeqCst) {
                        yield_now();
                    }
                    info!("No queue in processing for serial device");
                }
                MigrationStatus::Completed
                | MigrationStatus::Failed
                | MigrationStatus::Canceled => {
                    self.migrating.store(false, Ordering::SeqCst);
                }
                _ => {}
            }
        }
        Ok(())
    }
}

/// Virtio serial port structure.
#[derive(Clone)]
pub struct SerialPort {
    name: Option<String>,
    /// Whether rx paused
    paused: bool,
    /// Chardev vector for serialport.
    pub chardev: Arc<Mutex<Chardev>>,
    /// Number id.
    nr: u32,
    /// Whether the port is a console port.
    pub is_console: bool,
    /// Whether the guest open the serial port.
    guest_connected: bool,
    /// Whether the host open the serial socket.
    host_connected: bool,
    /// The handler used to send control event to guest.
    ctrl_handler: Option<Weak<Mutex<SerialControlHandler>>>,
    pending_output: Option<PendingOutput>,
}

impl SerialPort {
    pub fn new(port_cfg: &VirtioSerialPortCfg, chardev_cfg: ChardevConfig) -> Result<Self> {
        // Socket chardevs become connected after accept. Other backends are
        // available after realize.
        let is_console = matches!(port_cfg.classtype.as_str(), "virtconsole");
        let host_connected =
            is_console || !matches!(&chardev_cfg.classtype, ChardevType::Socket { .. });

        Ok(SerialPort {
            name: Some(port_cfg.id.clone()),
            paused: false,
            chardev: Arc::new(Mutex::new(Chardev::new(chardev_cfg)?)),
            nr: port_cfg.nr.unwrap(),
            is_console,
            guest_connected: false,
            host_connected,
            ctrl_handler: None,
            pending_output: None,
        })
    }

    pub fn realize(&mut self) -> Result<()> {
        self.chardev
            .lock()
            .unwrap()
            .realize()
            .with_context(|| "Failed to realize chardev")?;
        EventLoop::update_event(
            EventNotifierHelper::internal_notifiers(self.chardev.clone()),
            None,
        )?;
        Ok(())
    }

    fn unpause_chardev_rx(&mut self) {
        trace::virtio_serial_unpause_chardev_rx();
        if self.paused {
            self.paused = false;
            self.chardev.lock().unwrap().unpause_rx();
        }
    }

    fn activate(&mut self, handler: &Arc<Mutex<SerialPortHandler>>) {
        self.chardev.lock().unwrap().set_receiver(handler);
    }

    fn deactivate(&mut self) {
        self.guest_connected = false;
        // The guest resets the queues before the device is activated again, so
        // an element left half copied must not be resumed then.
        self.pending_output = None;
    }
}

/// Handler for queues which are used for port.
struct SerialPortHandler {
    input_queue: Arc<Mutex<Queue>>,
    input_queue_evt: Arc<EventFd>,
    output_queue: Arc<Mutex<Queue>>,
    output_queue_evt: Arc<EventFd>,
    mem_space: Arc<AddressSpace>,
    interrupt_cb: Arc<VirtioInterrupt>,
    driver_features: u64,
    /// Virtio serial device is broken or not.
    device_broken: Arc<AtomicBool>,
    port: Option<SharedSerialPort>,
    nr: u32,
    /// If the vm is doing memory snapshot.
    migrating: Arc<AtomicBool>,
    /// If there is a queue in processing.
    processing_queue: Arc<AtomicBool>,
    /// If the queues are deactivated.
    deactivated: Arc<AtomicBool>,
}

/// Handler for queues which are used for control.
struct SerialControlHandler {
    input_queue: Arc<Mutex<Queue>>,
    output_queue: Arc<Mutex<Queue>>,
    output_queue_evt: Arc<EventFd>,
    mem_space: Arc<AddressSpace>,
    interrupt_cb: Arc<VirtioInterrupt>,
    driver_features: u64,
    /// Virtio serial device is broken or not.
    device_broken: Arc<AtomicBool>,
    ports: Arc<Mutex<HashMap<u32, SharedSerialPort>>>,
    /// If the vm is doing memory snapshot.
    migrating: Arc<AtomicBool>,
    /// If there is a queue in processing.
    processing_queue: Arc<AtomicBool>,
}

/// Action the sink of `copy_iovec_in_chunks()` asks for after it was offered a chunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SinkFlow {
    /// Take the chunk and ask for the next one.
    Continue,
    /// Leave the chunk to be dropped together with the rest of the data.
    Discard,
    /// Leave the chunk: the sink has no room for it right now.
    Pause,
}

/// Copy the device-readable descriptors `iovec` out of guest memory in chunks
/// of at most `chunk_size` bytes, handing every chunk to `sink`. The copy
/// starts at byte `offset` of `iovec`.
///
/// The chain is mapped and the bytes before `offset` skipped only once, so the
/// cost of a chunk does not depend on the number of descriptors. Return the
/// number of bytes taken by `sink` in this call and the last flow it asked for.
///
/// # Arguments
///
/// * `mem_space` - Address space of the guest.
/// * `cache` - Region cache of the queue owning the descriptors.
/// * `iovec` - Device-readable descriptors, which have been checked in `pop_avail()`.
/// * `offset` - Number of bytes of `iovec` to skip, e.g. those taken by `sink` in an earlier call.
/// * `chunk_size` - Maximum size of a single chunk.
/// * `sink` - Consumer of the chunks, e.g. the chardev.
fn copy_iovec_in_chunks(
    mem_space: &Arc<AddressSpace>,
    cache: &Option<RegionCache>,
    iovec: &[ElemIovec],
    offset: u64,
    chunk_size: usize,
    mut sink: impl FnMut(Vec<u8>) -> Result<SinkFlow>,
) -> Result<(u64, SinkFlow)> {
    let (_, mut mapped_iovec) = gpa_hva_iovec_map(iovec, mem_space, cache)?;
    let mut total: u64 = 0;
    let mut flow = SinkFlow::Continue;
    let mut rest = iov_discard_front_direct(&mut mapped_iovec, offset);

    while let Some(remaining) = rest {
        let mut chunk = vec![0u8; chunk_size];
        // SAFETY: iovec has been checked in pop_avail() and mapped_iovec is
        // translated from it, so every address in it is valid.
        let size = unsafe { iov_to_buf_direct(remaining, 0, &mut chunk)? } as u64;
        if size == 0 {
            break;
        }
        // Trim the unused tail of the chunk buffer, so that only guest data reaches the sink.
        chunk.truncate(size as usize);
        flow = sink(chunk)?;
        if flow != SinkFlow::Continue {
            // A chunk the sink did not take is not counted, so a resumed copy starts with it.
            break;
        }
        total += size;
        if size < chunk_size as u64 {
            break;
        }
        rest = iov_discard_front_direct(remaining, size);
    }

    Ok((total, flow))
}

impl SerialPortHandler {
    fn output_handle(&mut self) {
        trace::virtio_receive_request("Serial".to_string(), "to IO".to_string());
        self.output_handle_internal().unwrap_or_else(|e| {
            error!("Port {} handle output error: {:?}", self.nr, e);
            report_virtio_error(
                self.interrupt_cb.clone(),
                self.driver_features,
                &self.device_broken,
            );
        });
    }

    fn input_avail_handle(&mut self) {
        // new buffer appeared in input queue. Unpause RX
        trace::virtio_serial_new_inputqueue_buf();

        self.enable_inputqueue_notify(false);
        let mut port_locked = self.port.as_ref().unwrap().lock().unwrap();
        port_locked.unpause_chardev_rx();
    }

    fn output_handle_internal(&mut self) -> Result<()> {
        let mut queue_lock = self.output_queue.lock().unwrap();

        loop {
            if self.deactivated.load(Ordering::SeqCst) {
                break;
            }
            if let Some(port) = self.port.as_ref() {
                let locked_port = port.lock().unwrap();
                let mut locked_cdev = locked_port.chardev.lock().unwrap();
                if locked_cdev.outbuf_is_full() {
                    // disable further notifications until space appears
                    locked_cdev.set_outbuf_listener(Some(self.output_queue_evt.clone()));
                    queue_lock
                        .vring
                        .suppress_queue_notify(self.driver_features, true)
                        .with_context(|| "Failed to disable tx queue notify")?;
                    break;
                } else {
                    queue_lock
                        .vring
                        .suppress_queue_notify(self.driver_features, false)
                        .with_context(|| "Failed to enable tx queue notify")?;
                }
            }
            if self.migrating.load(Ordering::SeqCst) {
                break;
            }

            let elem = queue_lock
                .vring
                .pop_avail(&self.mem_space, self.driver_features)?;
            if elem.desc_num == 0 {
                break;
            }
            // Discard requests when there is no port using this queue. Popping elements without
            // processing means discarding the request.
            if let Some(port) = self.port.as_ref() {
                // An element put back because the chardev had no room is popped again:
                // go on from where its copy stopped.
                let offset = match port.lock().unwrap().pending_output.take() {
                    Some(pending) if pending.index == elem.index => pending.offset,
                    _ => 0,
                };
                let iovec_size = Element::iovec_size(&elem.out_iovec);
                let cache = queue_lock.vring.get_cache();
                let output_queue_evt = self.output_queue_evt.clone();
                let (copied, flow) = copy_iovec_in_chunks(
                    &self.mem_space,
                    cache,
                    &elem.out_iovec,
                    offset,
                    SERIAL_OUTPUT_CHUNK_SIZE,
                    |chunk| {
                        let locked_port = port.lock().unwrap();
                        if !locked_port.host_connected {
                            return Ok(SinkFlow::Discard);
                        }
                        let mut locked_cdev = locked_port.chardev.lock().unwrap();
                        if locked_cdev.outbuf_is_full() {
                            return Ok(SinkFlow::Pause);
                        }
                        if let Err(e) =
                            locked_cdev.fill_outbuf(chunk, Some(output_queue_evt.clone()))
                        {
                            error!("Failed to append elem buffer to chardev with error {:?}", e);
                            return Ok(SinkFlow::Discard);
                        }
                        Ok(SinkFlow::Continue)
                    },
                )?;
                let delivered = offset + copied;
                if flow == SinkFlow::Pause {
                    // Give the element back to the queue instead of dropping the rest of
                    // its data: the top of the loop then stops at the full chardev, and the
                    // element is popped again to copy on from `delivered`.
                    queue_lock.vring.push_back();
                    port.lock().unwrap().pending_output = Some(PendingOutput {
                        index: elem.index,
                        offset: delivered,
                    });
                    continue;
                }
                trace::virtio_serial_output_data(iovec_size, delivered);
            }

            queue_lock.vring.add_used(elem.index, 0).with_context(|| {
                format!(
                    "Failed to add used ring for virtio serial port output, index: {} len: {}",
                    elem.index, 0,
                )
            })?;
        }

        if queue_lock.vring.should_notify(self.driver_features) {
            (self.interrupt_cb)(&VirtioInterruptType::Vring, Some(&queue_lock), false)
                .with_context(|| {
                    VirtioError::InterruptTrigger(
                        "serial port output queue",
                        VirtioInterruptType::Vring,
                    )
                })?;
            trace::virtqueue_send_interrupt("Serial", &*queue_lock as *const _ as u64);
        }

        Ok(())
    }

    fn get_input_avail_bytes(&mut self, max_size: usize) -> usize {
        let port = self.port.as_ref();
        if port.is_none() || !port.unwrap().lock().unwrap().guest_connected {
            trace::virtio_serial_disconnected_port();
            return 0;
        }

        if self.device_broken.load(Ordering::SeqCst) {
            warn!("virtio-serial device is broken");
            return 0;
        }

        let mut locked_queue = self.input_queue.lock().unwrap();
        match locked_queue
            .vring
            .get_avail_bytes(&self.mem_space, max_size, true)
        {
            Ok(n) => n,
            Err(_) => {
                warn!(
                    "error occurred while port {} getting available bytes of vring",
                    self.nr
                );
                0
            }
        }
    }

    fn enable_inputqueue_notify(&mut self, enable: bool) {
        if self.device_broken.load(Ordering::SeqCst) {
            return;
        }

        let mut queue_lock = self.input_queue.lock().unwrap();
        let _ = queue_lock
            .vring
            .suppress_queue_notify(self.driver_features, !enable);
    }

    fn input_handle_internal(&mut self, buffer: &[u8]) -> Result<()> {
        let mut queue_lock = self.input_queue.lock().unwrap();

        let mut left = buffer.len();
        let port = self.port.as_ref();
        if left == 0 || port.is_none() {
            return Ok(());
        }
        let port_locked = port.unwrap().lock().unwrap();
        if !port_locked.guest_connected {
            return Ok(());
        }

        let mut written_count = 0_usize;
        loop {
            if self.migrating.load(Ordering::SeqCst) {
                break;
            }

            let elem = queue_lock
                .vring
                .pop_avail(&self.mem_space, self.driver_features)?;
            if elem.desc_num == 0 {
                break;
            }

            let mut once_count = 0_usize;
            for elem_iov in elem.in_iovec.iter() {
                let len = cmp::min(elem_iov.len as usize, left);
                let write_end = written_count + len;
                let source_slice = &buffer[written_count..write_end];

                // GPAChecked: the elem_iov has been checked in pop_avail().
                self.mem_space
                    .write_bytes(source_slice, elem_iov.addr, AddressAttr::Ram)
                    .with_context(|| {
                        format!(
                            "Failed to write slice for virtio serial port input: addr {:X} len {}",
                            elem_iov.addr.0, len
                        )
                    })?;

                written_count = write_end;
                once_count += len;
                left -= len;
                if left == 0 {
                    break;
                }
            }

            queue_lock
                .vring
                .add_used(elem.index, once_count as u32)
                .with_context(|| {
                    format!(
                        "Failed to add used ring for virtio serial port input: index {} len {}",
                        elem.index, once_count
                    )
                })?;

            if queue_lock.vring.should_notify(self.driver_features) {
                (self.interrupt_cb)(&VirtioInterruptType::Vring, Some(&queue_lock), false)
                    .with_context(|| {
                        VirtioError::InterruptTrigger(
                            "serial port input queue",
                            VirtioInterruptType::Vring,
                        )
                    })?;
                trace::virtqueue_send_interrupt("Serial", &*queue_lock as *const _ as u64);
            }

            if left == 0 {
                break;
            }
        }

        Ok(())
    }
}

impl EventNotifierHelper for SerialPortHandler {
    fn internal_notifiers(serial_handler: Arc<Mutex<Self>>) -> Vec<EventNotifier> {
        let mut notifiers = Vec::new();

        let cloned_cls = serial_handler.clone();
        let handler: Rc<NotifierCallback> = Rc::new(move |_, fd: RawFd| {
            read_fd(fd);
            let mut h_lock = cloned_cls.lock().unwrap();
            if h_lock.device_broken.load(Ordering::SeqCst) {
                return None;
            }
            h_lock.processing_queue.store(true, Ordering::SeqCst);
            h_lock.output_handle();
            h_lock.processing_queue.store(false, Ordering::SeqCst);
            None
        });

        let cloned_inp_cls = serial_handler.clone();
        let input_avail_handler: Rc<NotifierCallback> = Rc::new(move |_, fd: RawFd| {
            read_fd(fd);
            let mut h_lock = cloned_inp_cls.lock().unwrap();
            if h_lock.device_broken.load(Ordering::SeqCst) {
                return None;
            }
            h_lock.input_avail_handle();
            None
        });

        notifiers.push(EventNotifier::new(
            NotifierOperation::AddShared,
            serial_handler.lock().unwrap().output_queue_evt.as_raw_fd(),
            None,
            EventSet::IN,
            vec![handler],
        ));

        notifiers.push(EventNotifier::new(
            NotifierOperation::AddShared,
            serial_handler.lock().unwrap().input_queue_evt.as_raw_fd(),
            None,
            EventSet::IN,
            vec![input_avail_handler],
        ));

        notifiers
    }
}

impl InputReceiver for SerialPortHandler {
    fn receive(&mut self, buffer: &[u8]) {
        self.processing_queue.store(true, Ordering::SeqCst);
        self.input_handle_internal(buffer).unwrap_or_else(|e| {
            error!("Port {} handle input error: {:?}", self.nr, e);
            report_virtio_error(
                self.interrupt_cb.clone(),
                self.driver_features,
                &self.device_broken,
            );
        });
        self.processing_queue.store(false, Ordering::SeqCst);
    }

    fn remain_size(&mut self) -> usize {
        self.get_input_avail_bytes(BUF_SIZE)
    }

    fn set_paused(&mut self) {
        trace::virtio_serial_pause_rx();
        if self.port.is_none() {
            return;
        }

        let mut locked_port = self.port.as_ref().unwrap().lock().unwrap();
        locked_port.paused = true;
        if locked_port.guest_connected {
            drop(locked_port);
            self.enable_inputqueue_notify(true);
        }
    }
}

impl SerialControlHandler {
    fn output_control(&mut self) {
        self.output_control_internal().unwrap_or_else(|e| {
            error!("handle output control error: {:?}", e);
            report_virtio_error(
                self.interrupt_cb.clone(),
                self.driver_features,
                &self.device_broken,
            );
        });
    }

    fn output_control_internal(&mut self) -> Result<()> {
        let output_queue = self.output_queue.clone();
        let mut queue_lock = output_queue.lock().unwrap();

        loop {
            if self.migrating.load(Ordering::SeqCst) {
                break;
            }

            let elem = queue_lock
                .vring
                .pop_avail(&self.mem_space, self.driver_features)?;
            if elem.desc_num == 0 {
                break;
            }

            let mut req = iov_read_object::<VirtioConsoleControl>(
                &self.mem_space,
                &elem.out_iovec,
                queue_lock.vring.get_cache(),
            )?;
            req.id = LittleEndian::read_u32(req.id.as_bytes());
            req.event = LittleEndian::read_u16(req.event.as_bytes());
            req.value = LittleEndian::read_u16(req.value.as_bytes());

            info!(
                "Serial port {} handle control message: event({}), value({})",
                req.id, req.event, req.value
            );
            self.handle_control_message(&mut req);

            queue_lock.vring.add_used(elem.index, 0).with_context(|| {
                format!(
                    "Failed to add used ring for control port, index: {} len: {}.",
                    elem.index, 0
                )
            })?;
        }

        if queue_lock.vring.should_notify(self.driver_features) {
            (self.interrupt_cb)(&VirtioInterruptType::Vring, Some(&queue_lock), false)
                .with_context(|| {
                    VirtioError::InterruptTrigger(
                        "serial input control queue",
                        VirtioInterruptType::Vring,
                    )
                })?;
            trace::virtqueue_send_interrupt("Serial", &*queue_lock as *const _ as u64);
        }

        Ok(())
    }

    fn handle_control_message(&mut self, ctrl: &mut VirtioConsoleControl) {
        if ctrl.event == VIRTIO_CONSOLE_DEVICE_READY {
            if ctrl.value == 0 {
                error!("Guest is not ready to receive control message.");
                return;
            }

            let mut port_ids: Vec<u32> = self.ports.lock().unwrap().keys().copied().collect();
            port_ids.sort_unstable();
            for port_id in port_ids {
                self.send_control_event(port_id, VIRTIO_CONSOLE_PORT_ADD, 1);
            }
            return;
        }

        let port = if let Some(port) = find_port_by_nr(&self.ports, ctrl.id) {
            port
        } else {
            error!("Invalid port id {}", ctrl.id);
            return;
        };

        match ctrl.event {
            VIRTIO_CONSOLE_PORT_READY => {
                if ctrl.value == 0 {
                    error!("Driver failed to add port {}", ctrl.id);
                    return;
                }

                let locked_port = port.lock().unwrap();
                if locked_port.is_console {
                    self.send_control_event(locked_port.nr, VIRTIO_CONSOLE_CONSOLE_PORT, 1);
                }

                if let Some(name) = &locked_port.name {
                    let mut extra_data: Vec<u8> = Vec::new();
                    extra_data.extend(name.as_bytes());
                    extra_data.push(0);
                    self.send_input_control_msg(
                        locked_port.nr,
                        VIRTIO_CONSOLE_PORT_NAME,
                        1,
                        &extra_data,
                    )
                    .unwrap_or_else(|e| {
                        error!("Send input control message error: {:?}", e);
                        report_virtio_error(
                            self.interrupt_cb.clone(),
                            self.driver_features,
                            &self.device_broken,
                        );
                    });
                }

                if locked_port.host_connected {
                    self.send_control_event(locked_port.nr, VIRTIO_CONSOLE_PORT_OPEN, 1);
                }
            }
            VIRTIO_CONSOLE_PORT_OPEN => {
                let mut locked_port = port.lock().unwrap();
                locked_port.guest_connected = ctrl.value != 0;
                if ctrl.value != 0 {
                    locked_port.unpause_chardev_rx();
                }
            }
            _ => (),
        }
    }

    fn send_control_event(&mut self, id: u32, event: u16, value: u16) {
        info!(
            "Serial port {} send control message: event({}), value({})",
            id, event, value
        );
        self.send_input_control_msg(id, event, value, &[])
            .unwrap_or_else(|e| {
                error!("send input control message error: {:?}", e);
                report_virtio_error(
                    self.interrupt_cb.clone(),
                    self.driver_features,
                    &self.device_broken,
                );
            });
    }

    fn send_input_control_msg(
        &mut self,
        id: u32,
        event: u16,
        value: u16,
        extra: &[u8],
    ) -> Result<()> {
        if self.migrating.load(Ordering::SeqCst) {
            return Ok(());
        }

        let mut queue_lock = self.input_queue.lock().unwrap();
        let elem = queue_lock
            .vring
            .pop_avail(&self.mem_space, self.driver_features)?;
        if elem.desc_num == 0 {
            warn!("empty input queue buffer!");
            return Ok(());
        }

        let cache = queue_lock.vring.get_cache();
        let (in_size, ctrl_vec) = gpa_hva_iovec_map(&elem.in_iovec, &self.mem_space, cache)?;
        let len = size_of::<VirtioConsoleControl>() + extra.len();
        if in_size < len as u64 {
            bail!(
                "Invalid length for input control msg: get {}, expected {}",
                in_size,
                len,
            );
        }

        let ctrl_msg = VirtioConsoleControl { id, event, value };
        let mut msg_data: Vec<u8> = Vec::new();
        msg_data.extend(ctrl_msg.as_bytes());
        if !extra.is_empty() {
            msg_data.extend(extra);
        }

        // SAFETY: ctrl_vec is generated by address_space.
        unsafe { iov_from_buf_direct(&ctrl_vec, &msg_data) }.and_then(|size| {
            if size != len {
                bail!(
                    "Expected send msg length is {}, actual send length {}.",
                    len,
                    size
                );
            }
            Ok(())
        })?;

        queue_lock
            .vring
            .add_used(elem.index, len as u32)
            .with_context(|| {
                format!(
                    "Failed to add used ring(serial input control queue), index {}, len {}",
                    elem.index, len,
                )
            })?;

        if queue_lock.vring.should_notify(self.driver_features) {
            (self.interrupt_cb)(&VirtioInterruptType::Vring, Some(&queue_lock), false)
                .with_context(|| {
                    VirtioError::InterruptTrigger(
                        "serial input control queue",
                        VirtioInterruptType::Vring,
                    )
                })?;
            trace::virtqueue_send_interrupt("Serial", &*queue_lock as *const _ as u64);
        }

        Ok(())
    }
}

impl EventNotifierHelper for SerialControlHandler {
    fn internal_notifiers(serial_handler: Arc<Mutex<Self>>) -> Vec<EventNotifier> {
        let mut notifiers = Vec::new();

        let cloned_cls = serial_handler.clone();
        let handler: Rc<NotifierCallback> = Rc::new(move |_, fd: RawFd| {
            read_fd(fd);
            let mut h_lock = cloned_cls.lock().unwrap();
            if h_lock.device_broken.load(Ordering::SeqCst) {
                return None;
            }
            h_lock.processing_queue.store(true, Ordering::SeqCst);
            h_lock.output_control();
            h_lock.processing_queue.store(false, Ordering::SeqCst);
            None
        });
        notifiers.push(EventNotifier::new(
            NotifierOperation::AddShared,
            serial_handler.lock().unwrap().output_queue_evt.as_raw_fd(),
            None,
            EventSet::IN,
            vec![handler],
        ));

        notifiers
    }
}

impl ChardevNotifyDevice for SerialPort {
    fn chardev_notify(&mut self, status: ChardevStatus) {
        match (&status, self.host_connected) {
            (ChardevStatus::Close, _) => self.host_connected = false,
            (ChardevStatus::Open, false) => self.host_connected = true,
            (ChardevStatus::Open, true) => return,
        }

        if self.ctrl_handler.is_none() {
            warn!("No control handler for port {}.", self.nr);
            return;
        }

        let handler = self.ctrl_handler.as_ref().unwrap().upgrade();
        if handler.is_none() {
            warn!("Control handler for port {} is invalid", self.nr);
            return;
        }

        // Note: when virtio serial devices are deactivated, all handlers will be unregistered.
        // For this action is in the same thread with `chardev_notify`, these two operations will
        // not be executed concurrently. So, `handler` must be effective here.
        handler.unwrap().lock().unwrap().send_control_event(
            self.nr,
            VIRTIO_CONSOLE_PORT_OPEN,
            status as u16,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Copying in chunks must hand the sink exactly the guest bytes: chunks of
    // SERIAL_OUTPUT_CHUNK_SIZE, a short final chunk without zero padding and
    // data spread over several descriptors. A copy which the sink pauses is
    // resumed from the number of bytes the sink took.
    #[test]
    fn test_copy_iovec_in_chunks() {
        use address_space::GuestAddress;

        let mem_space = crate::tests::address_space_init();
        // Two full chunks and a 100-byte tail, split over two descriptors at
        // an offset that is not a chunk boundary.
        let data: Vec<u8> = (0..(SERIAL_OUTPUT_CHUNK_SIZE as u64 * 2 + 100))
            .map(|i| (i % 251) as u8)
            .collect();
        let split = SERIAL_OUTPUT_CHUNK_SIZE + 123;
        let base = GuestAddress(0x1000);
        mem_space
            .write_bytes(&data, base, AddressAttr::Ram)
            .unwrap();
        let iovec = [
            ElemIovec {
                addr: base,
                len: split as u32,
            },
            ElemIovec {
                addr: base.unchecked_add(split as u64),
                len: (data.len() - split) as u32,
            },
        ];

        let mut chunks: Vec<Vec<u8>> = Vec::new();
        let (total, flow) = copy_iovec_in_chunks(
            &mem_space,
            &None,
            &iovec,
            0,
            SERIAL_OUTPUT_CHUNK_SIZE,
            |chunk| {
                chunks.push(chunk);
                Ok(SinkFlow::Continue)
            },
        )
        .unwrap();

        assert_eq!(flow, SinkFlow::Continue);
        assert_eq!(total, data.len() as u64);
        assert_eq!(
            chunks.iter().map(Vec::len).collect::<Vec<usize>>(),
            vec![SERIAL_OUTPUT_CHUNK_SIZE, SERIAL_OUTPUT_CHUNK_SIZE, 100]
        );
        assert_eq!(chunks.concat(), data);

        // The sink takes the first chunk and then has no room for the second one.
        // Resuming from the bytes it took copies exactly the rest of the data.
        let mut chunks: Vec<Vec<u8>> = Vec::new();
        let (copied, flow) = copy_iovec_in_chunks(
            &mem_space,
            &None,
            &iovec,
            0,
            SERIAL_OUTPUT_CHUNK_SIZE,
            |chunk| {
                if !chunks.is_empty() {
                    return Ok(SinkFlow::Pause);
                }
                chunks.push(chunk);
                Ok(SinkFlow::Continue)
            },
        )
        .unwrap();
        assert_eq!(flow, SinkFlow::Pause);
        assert_eq!(copied, SERIAL_OUTPUT_CHUNK_SIZE as u64);
        let (rest, flow) = copy_iovec_in_chunks(
            &mem_space,
            &None,
            &iovec,
            copied,
            SERIAL_OUTPUT_CHUNK_SIZE,
            |chunk| {
                chunks.push(chunk);
                Ok(SinkFlow::Continue)
            },
        )
        .unwrap();
        assert_eq!(flow, SinkFlow::Continue);
        assert_eq!(rest, (SERIAL_OUTPUT_CHUNK_SIZE + 100) as u64);
        assert_eq!(
            chunks.iter().map(Vec::len).collect::<Vec<usize>>(),
            vec![SERIAL_OUTPUT_CHUNK_SIZE, SERIAL_OUTPUT_CHUNK_SIZE, 100]
        );
        assert_eq!(chunks.concat(), data);

        let mut sink_called = false;
        let (total, flow) =
            copy_iovec_in_chunks(&mem_space, &None, &[], 0, SERIAL_OUTPUT_CHUNK_SIZE, |_| {
                sink_called = true;
                Ok(SinkFlow::Continue)
            })
            .unwrap();
        assert_eq!(flow, SinkFlow::Continue);
        assert_eq!(total, 0);
        assert!(!sink_called);
    }

    // When the chardev runs out of room in the middle of an element, the element
    // is given back to the queue and popped again once the chardev has room, so
    // that no data is lost.
    #[test]
    fn test_output_handle_pause_and_resume() {
        use address_space::GuestAddress;
        use machine_manager::config::{ChardevConfig, ChardevType, VirtioSerialPortCfg};
        use vmm_sys_util::tempfile::TempFile;

        use crate::{QueueConfig, QUEUE_TYPE_SPLIT_VRING};

        let mem_space = crate::tests::address_space_init();
        let queue_size: u16 = 8;
        let desc_table = GuestAddress(0x1000);
        let avail_ring = GuestAddress(0x2000);
        let used_ring = GuestAddress(0x4000);
        let data_addr = GuestAddress(0x10000);
        // A single device-readable descriptor holding three chunks of data.
        let data: Vec<u8> = (0..(SERIAL_OUTPUT_CHUNK_SIZE * 3) as u64)
            .map(|i| (i % 251) as u8)
            .collect();
        mem_space
            .write_bytes(&data, data_addr, AddressAttr::Ram)
            .unwrap();
        let mut desc = [0u8; 16];
        LittleEndian::write_u64(&mut desc[0..8], data_addr.0);
        LittleEndian::write_u32(&mut desc[8..12], data.len() as u32);
        mem_space
            .write_bytes(&desc, desc_table, AddressAttr::Ram)
            .unwrap();
        // Available ring with flags 0, idx 1 and descriptor 0 as its first chain.
        let mut avail = [0u8; 6];
        LittleEndian::write_u16(&mut avail[2..4], 1);
        mem_space
            .write_bytes(&avail, avail_ring, AddressAttr::Ram)
            .unwrap();

        let mut queue_config = QueueConfig::new(queue_size);
        queue_config.desc_table = desc_table;
        queue_config.avail_ring = avail_ring;
        queue_config.used_ring = used_ring;
        queue_config.size = queue_size;
        queue_config.ready = true;
        // SAFETY: the rings are in the RAM of `mem_space`.
        unsafe {
            queue_config.addr_cache.desc_table_host = mem_space
                .get_host_address(desc_table, AddressAttr::Ram)
                .unwrap();
            queue_config.addr_cache.avail_ring_host = mem_space
                .get_host_address(avail_ring, AddressAttr::Ram)
                .unwrap();
            queue_config.addr_cache.used_ring_host = mem_space
                .get_host_address(used_ring, AddressAttr::Ram)
                .unwrap();
        }
        let output_queue = Arc::new(Mutex::new(
            Queue::new(queue_config, QUEUE_TYPE_SPLIT_VRING).unwrap(),
        ));
        assert!(output_queue.lock().unwrap().is_valid(&mem_space));

        // The pipe chardev only buffers its output, and nothing drains the buffer in
        // this test, so it merely fills up: one of its 128 entries is left free.
        let pipe_path = TempFile::new().unwrap();
        let port_cfg = VirtioSerialPortCfg {
            classtype: "virtserialport".to_string(),
            id: "serialport".to_string(),
            chardev: "chardev".to_string(),
            nr: Some(1),
        };
        let pipe_cfg = ChardevConfig {
            classtype: ChardevType::Pipe {
                id: "chardev".to_string(),
                path: pipe_path.as_path().to_str().unwrap().to_string(),
            },
        };
        let port = Arc::new(Mutex::new(SerialPort::new(&port_cfg, pipe_cfg).unwrap()));
        {
            let port = port.lock().unwrap();
            let mut chardev = port.chardev.lock().unwrap();
            chardev.realize().unwrap();
            for _ in 0..127 {
                chardev.fill_outbuf(vec![0], None).unwrap();
            }
        }

        let mut handler = SerialPortHandler {
            input_queue: Arc::new(Mutex::new(
                Queue::new(QueueConfig::new(queue_size), QUEUE_TYPE_SPLIT_VRING).unwrap(),
            )),
            input_queue_evt: Arc::new(EventFd::new(0).unwrap()),
            output_queue: output_queue.clone(),
            output_queue_evt: Arc::new(EventFd::new(0).unwrap()),
            mem_space: mem_space.clone(),
            interrupt_cb: Arc::new(Box::new(|_, _, _| Ok(()))),
            driver_features: 1_u64 << VIRTIO_F_VERSION_1,
            device_broken: Arc::new(AtomicBool::new(false)),
            port: Some(port.clone()),
            nr: 1,
            migrating: Arc::new(AtomicBool::new(false)),
            processing_queue: Arc::new(AtomicBool::new(false)),
            deactivated: Arc::new(AtomicBool::new(false)),
        };
        let pending_output = || port.lock().unwrap().pending_output;

        // The first chunk takes the last free entry, so the element is given back
        // to the queue and the port keeps the bytes handed to the chardev so far.
        handler.output_handle_internal().unwrap();
        assert_eq!(
            pending_output(),
            Some(PendingOutput {
                index: 0,
                offset: SERIAL_OUTPUT_CHUNK_SIZE as u64,
            })
        );
        {
            let mut queue = output_queue.lock().unwrap();
            assert_eq!(queue.vring.avail_ring_len().unwrap(), 1);
            assert_eq!(queue.vring.get_used_idx().unwrap(), 0);
        }

        // While the chardev is still full, the element is left alone.
        handler.output_handle_internal().unwrap();
        assert_eq!(
            pending_output(),
            Some(PendingOutput {
                index: 0,
                offset: SERIAL_OUTPUT_CHUNK_SIZE as u64,
            })
        );
        {
            let mut queue = output_queue.lock().unwrap();
            assert_eq!(queue.vring.avail_ring_len().unwrap(), 1);
            assert_eq!(queue.vring.get_used_idx().unwrap(), 0);
        }

        // With a chardev that has room, the copy goes on from the second chunk.
        let file_path = TempFile::new().unwrap();
        let file_cfg = ChardevConfig {
            classtype: ChardevType::File {
                id: "chardev".to_string(),
                path: file_path.as_path().to_str().unwrap().to_string(),
            },
        };
        let file_chardev = Arc::new(Mutex::new(Chardev::new(file_cfg).unwrap()));
        file_chardev.lock().unwrap().realize().unwrap();
        port.lock().unwrap().chardev = file_chardev;
        handler.output_handle_internal().unwrap();
        assert_eq!(pending_output(), None);
        {
            let mut queue = output_queue.lock().unwrap();
            assert_eq!(queue.vring.avail_ring_len().unwrap(), 0);
            assert_eq!(queue.vring.get_used_idx().unwrap(), 1);
        }
        assert_eq!(
            std::fs::read(file_path.as_path()).unwrap(),
            data[SERIAL_OUTPUT_CHUNK_SIZE..]
        );

        // A handler which runs once the device is deactivated leaves the queue alone.
        handler.deactivated.store(true, Ordering::SeqCst);
        let mut avail = [0u8; 8];
        LittleEndian::write_u16(&mut avail[2..4], 2);
        mem_space
            .write_bytes(&avail, avail_ring, AddressAttr::Ram)
            .unwrap();
        handler.output_handle_internal().unwrap();
        {
            let mut queue = output_queue.lock().unwrap();
            assert_eq!(queue.vring.avail_ring_len().unwrap(), 1);
            assert_eq!(queue.vring.get_used_idx().unwrap(), 1);
        }
    }

    #[test]
    fn test_set_driver_features() {
        let mut serial = Serial::new(VirtioSerialInfo {
            classtype: "virtio-serial-pci".to_string(),
            id: "serial".to_string(),
            multifunction: Some(false),
            max_ports: 31,
            bus: Some("pcie.0".to_string()),
            addr: Some((0, 0)),
        });

        // If the device feature is 0, all driver features are not supported.
        serial.base.device_features = 0;
        let driver_feature: u32 = 0xFF;
        let page = 0_u32;
        serial.set_driver_features(page, driver_feature);
        assert_eq!(serial.base.driver_features, 0_u64);
        assert_eq!(u64::from(serial.driver_features(page)), 0_u64);

        let driver_feature: u32 = 0xFF;
        let page = 1_u32;
        serial.set_driver_features(page, driver_feature);
        assert_eq!(serial.base.driver_features, 0_u64);
        assert_eq!(u64::from(serial.driver_features(page)), 0_u64);

        // If both the device feature bit and the front-end driver feature bit are
        // supported at the same time, this driver feature bit is supported.
        serial.base.device_features = 1_u64 << VIRTIO_F_VERSION_1 | 1_u64 << VIRTIO_CONSOLE_F_SIZE;
        let driver_feature: u32 = (1_u64 << VIRTIO_CONSOLE_F_SIZE) as u32;
        let page = 0_u32;
        serial.set_driver_features(page, driver_feature);
        assert_eq!(
            serial.base.driver_features,
            (1_u64 << VIRTIO_CONSOLE_F_SIZE)
        );
        assert_eq!(
            u64::from(serial.driver_features(page)),
            (1_u64 << VIRTIO_CONSOLE_F_SIZE)
        );
        serial.base.driver_features = 0;

        serial.base.device_features = 1_u64 << VIRTIO_F_VERSION_1;
        let driver_feature: u32 = (1_u64 << VIRTIO_CONSOLE_F_SIZE) as u32;
        let page = 0_u32;
        serial.set_driver_features(page, driver_feature);
        assert_eq!(serial.base.driver_features, 0);
        serial.base.driver_features = 0;

        serial.base.device_features = 1_u64 << VIRTIO_F_VERSION_1
            | 1_u64 << VIRTIO_CONSOLE_F_SIZE
            | 1_u64 << VIRTIO_CONSOLE_F_MULTIPORT;
        let driver_feature: u32 = (1_u64 << VIRTIO_CONSOLE_F_MULTIPORT) as u32;
        let page = 0_u32;
        serial.set_driver_features(page, driver_feature);
        assert_eq!(
            serial.base.driver_features,
            (1_u64 << VIRTIO_CONSOLE_F_MULTIPORT)
        );
        let driver_feature: u32 = ((1_u64 << VIRTIO_F_VERSION_1) >> 32) as u32;
        let page = 1_u32;
        serial.set_driver_features(page, driver_feature);
        assert_eq!(
            serial.base.driver_features,
            (1_u64 << VIRTIO_F_VERSION_1 | 1_u64 << VIRTIO_CONSOLE_F_MULTIPORT)
        );
    }

    #[test]
    fn test_read_config() {
        let max_ports: u8 = 31;
        let serial = Serial::new(VirtioSerialInfo {
            classtype: "virtio-serial-pci".to_string(),
            id: "serial".to_string(),
            multifunction: Some(false),
            max_ports: u32::from(max_ports),
            bus: Some("pcie.0".to_string()),
            addr: Some((0, 0)),
        });

        // The offset of configuration that needs to be read exceeds the maximum.
        let offset = size_of::<VirtioConsoleConfig>() as u64;
        let mut read_data: Vec<u8> = vec![0; 8];
        assert!(serial.read_config(offset, &mut read_data).is_err());

        // Check the configuration that needs to be read.
        let offset = 0_u64;
        let mut read_data: Vec<u8> = vec![0; 12];
        let expect_data: Vec<u8> = vec![0, 0, 0, 0, max_ports, 0, 0, 0, 0, 0, 0, 0];
        assert!(serial.read_config(offset, &mut read_data).is_ok());
        assert_eq!(read_data, expect_data);
    }

    // Create a serial port whose chardev needs no realize.
    fn new_serial_port() -> SerialPort {
        use machine_manager::config::{ChardevConfig, ChardevType, VirtioSerialPortCfg};

        let port_cfg = VirtioSerialPortCfg {
            classtype: "virtserialport".to_string(),
            id: "serialport".to_string(),
            chardev: "chardev".to_string(),
            nr: Some(1),
        };
        let chardev_cfg = ChardevConfig {
            classtype: ChardevType::Null {
                id: "chardev".to_string(),
            },
        };
        SerialPort::new(&port_cfg, chardev_cfg).unwrap()
    }

    // Test get/set device state.
    #[test]
    fn test_state_transfer() {
        let max_ports: u8 = 31;
        let mut serial = Serial::new(VirtioSerialInfo {
            classtype: "virtio-serial-pci".to_string(),
            id: "serial".to_string(),
            multifunction: Some(false),
            max_ports: u32::from(max_ports),
            bus: Some("pcie.0".to_string()),
            addr: Some((0, 0)),
        });
        serial.realize().unwrap();
        let port = Arc::new(Mutex::new(new_serial_port()));
        serial.ports.lock().unwrap().insert(1, port.clone());

        // A port waiting for room in its chardev is migrated with its offset.
        let pending = PendingOutput {
            index: 3,
            offset: 4096,
        };
        port.lock().unwrap().pending_output = Some(pending);

        let device_features = serial.base.device_features;
        let driver_features = serial.base.driver_features;
        let broken = serial.base.broken.load(Ordering::SeqCst);

        // Get and modify the device state.
        let init_state = serial.get_state_vec().unwrap();
        serial.base.device_features = 0;
        serial.base.driver_features = 0;
        serial.base.broken.store(true, Ordering::SeqCst);
        port.lock().unwrap().pending_output = None;

        // Set and check the device state.
        serial.set_state_mut(&init_state, 0u32).unwrap();
        assert_eq!(device_features, serial.base.device_features);
        assert_eq!(driver_features, serial.base.driver_features);
        assert_eq!(broken, serial.base.broken.load(Ordering::SeqCst));
        assert_eq!(port.lock().unwrap().pending_output, Some(pending));
    }

    // A handler of an output queue which is still running while the device is
    // deactivated may set `pending_output` again: the device waits until it is
    // over before the port is reset, and a handler which starts later stops.
    #[test]
    fn test_deactivate_waits_for_running_handler() {
        crate::tests::eventloop_init();
        let mut serial = Serial::new(VirtioSerialInfo {
            classtype: "virtio-serial-pci".to_string(),
            id: "serial".to_string(),
            multifunction: Some(false),
            max_ports: 1,
            bus: Some("pcie.0".to_string()),
            addr: Some((0, 0)),
        });
        let port = Arc::new(Mutex::new(new_serial_port()));
        serial.ports.lock().unwrap().insert(1, port.clone());

        // A handler is running, and, finding a full chardev, it leaves a pending
        // element behind while the device is deactivated elsewhere.
        serial.processing_queue.store(true, Ordering::SeqCst);
        let handling_port = port.clone();
        let processing_queue = serial.processing_queue.clone();
        let handler = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(100));
            handling_port.lock().unwrap().pending_output = Some(PendingOutput {
                index: 3,
                offset: 4096,
            });
            processing_queue.store(false, Ordering::SeqCst);
        });

        serial.deactivate().unwrap();
        handler.join().unwrap();
        assert!(serial.deactivated.load(Ordering::SeqCst));
        assert_eq!(port.lock().unwrap().pending_output, None);
    }
}

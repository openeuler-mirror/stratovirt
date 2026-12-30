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

mod host_usblib;
#[cfg(all(target_arch = "aarch64", target_env = "ohos"))]
mod ohusb;

use std::{
    collections::{HashMap, VecDeque},
    ffi::{c_char, CStr},
    os::unix::io::RawFd,
    ptr::NonNull,
    rc::Rc,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, Weak,
    },
    time::Duration,
};

#[cfg(not(all(target_arch = "aarch64", target_env = "ohos")))]
use anyhow::Context as anyhowContext;
use anyhow::{anyhow, bail, Result};
use clap::Parser;
use libc::{c_int, c_void};
use libusb1_sys::{
    constants::{LIBUSB_ERROR_NO_MEM, LIBUSB_LOG_CB_GLOBAL},
    libusb_device_handle, libusb_get_iso_packet_buffer, libusb_set_iso_packet_lengths,
    libusb_set_log_cb, libusb_transfer,
};
use log::{debug, error, info, warn};
use rusb::{
    constants::LIBUSB_CLASS_HUB, Context, Device, DeviceDescriptor, DeviceHandle, Direction, Error,
    TransferType, UsbContext,
};

use super::{USB_DT_ENDPOINT_COMPANION, USB_DT_SS_EP_COMP_SIZE};

use crate::usb::{
    config::{
        USB_DEVICE_OUT_REQUEST, USB_DIRECTION_DEVICE_TO_HOST, USB_ENDPOINT_ATTR_BULK,
        USB_ENDPOINT_ATTR_INT, USB_ENDPOINT_ATTR_INVALID, USB_ENDPOINT_ATTR_ISOC,
        USB_ENDPOINT_OUT_REQUEST, USB_INTERFACE_OUT_REQUEST, USB_REQUEST_CLEAR_FEATURE,
        USB_REQUEST_SET_ADDRESS, USB_REQUEST_SET_CONFIGURATION, USB_REQUEST_SET_INTERFACE,
        USB_TOKEN_IN, USB_TOKEN_OUT,
    },
    descriptor::USB_MAX_INTERFACES,
    quirks::{get_device_quirks, UsbQuirk},
    xhci::xhci_controller::XhciController,
    UsbDevice, UsbDeviceBase, UsbDeviceRequest, UsbEndpoint, UsbPacket, UsbPacketStatus,
};
use host_usblib::*;
use machine_manager::{
    config::valid_id,
    event_loop::{register_event_helper, unregister_event_helper},
    temp_cleaner::{ExitNotifier, TempCleaner},
};
#[cfg(all(target_arch = "aarch64", target_env = "ohos"))]
use ohusb::OhUsbDev;
use util::byte_code::ByteCode;
use util::gen_base_func;
use util::link_list::{List, Node};
use util::loop_context::{EventNotifier, EventNotifierHelper, NotifierCallback};
use util::num_ops::str_to_num;

const NON_ISO_PACKETS_NUMS: c_int = 0;
const HANDLE_TIMEOUT_MS: u64 = 2;
const USB_HOST_BUFFER_LEN: usize = 12 * 1024;
const USBHOST_ADDR_MAX: i64 = 127;
const USBHOST_DEV_MEM_SIZE: usize = 1 << 20;
const USBHOST_XFER_SIZE_LIMIT: u64 = 1 << 24;

pub const USBHOST_ADD_RESP: u32 = 0;

#[derive(Default, Copy, Clone)]
struct InterfaceStatus {
    detached: bool,
    claimed: bool,
}

pub struct UsbHostRequest {
    pub hostbus: u8,
    pub hostaddr: u8,
    pub requests: Weak<Mutex<List<UsbHostRequest>>>,
    pub packet: Arc<Mutex<UsbPacket>>,
    pub host_transfer: *mut libusb_transfer,
    /// Async data buffer.
    pub buffer: Option<Vec<u8>>,
    pub dev_mem: Option<Arc<UsbDevMem>>,
    pub is_control: bool,
}

// SAFETY: `UsbHostRequest` contains a raw pointer (`*mut libusb_transfer`)
// which is not inherently thread-safe. We guarantee `Send`/`Sync` safety under
// the following conditions:
// - The `libusb_transfer` object is created and freed only through libusb APIs,
//   which ensure proper memory management.
// - Access to the underlying `libusb_transfer` is externally synchronized:
//   concurrent reads/writes are protected by higher-level synchronization.
//   Once this data is processed, it is cleaned up.
// - Therefore, transferring `UsbHostRequest` across threads (`Send`) and
//   sharing references between threads (`Sync`) does not introduce data races
//   or dangling pointers.
unsafe impl Sync for UsbHostRequest {}
// SAFETY: The reason is same as above.
unsafe impl Send for UsbHostRequest {}

impl UsbHostRequest {
    pub fn new(
        hostbus: u8,
        hostaddr: u8,
        requests: Weak<Mutex<List<UsbHostRequest>>>,
        packet: Arc<Mutex<UsbPacket>>,
        host_transfer: *mut libusb_transfer,
        is_control: bool,
    ) -> Self {
        Self {
            hostbus,
            hostaddr,
            requests,
            packet,
            host_transfer,
            buffer: None,
            dev_mem: None,
            is_control,
        }
    }

    pub fn setup_data_buffer(&mut self, dev_mem: &Option<Arc<UsbDevMem>>) -> Result<()> {
        let mut locked_packet = self.packet.lock().unwrap();
        let size = locked_packet.get_iovecs_size();
        if size > USBHOST_XFER_SIZE_LIMIT {
            bail!(
                "Transfer size {} exceeds the limit {}",
                size,
                USBHOST_XFER_SIZE_LIMIT
            );
        }
        let data_buffer;

        match dev_mem {
            Some(mem) if !mem.is_used() && mem.can_cover(size) => {
                mem.mark_used();
                self.dev_mem = Some(Arc::clone(mem));
                // SAFETY: pointer is valid with len until usbhost is dropped.
                data_buffer = unsafe { std::slice::from_raw_parts_mut(mem.as_mut_ptr(), mem.len) };
            }
            _ => {
                let mut buffer = Vec::new();
                if buffer.try_reserve_exact(size as usize).is_err() {
                    bail!("Failed to reserve {} bytes for usb host transfer", size);
                }
                buffer.resize(size as usize, 0);
                self.buffer = Some(buffer);
                data_buffer = self.buffer.as_mut().unwrap().as_mut();
            }
        }

        if locked_packet.pid as u8 == USB_TOKEN_OUT {
            locked_packet.transfer_packet(data_buffer, size as usize);
        }
        Ok(())
    }

    pub fn setup_ctrl_buffer(&mut self, data_buf: &[u8], device_req: &UsbDeviceRequest) {
        let mut buffer = vec![0; (device_req.length + 8) as usize];
        buffer[..8].copy_from_slice(device_req.as_bytes());
        if self.packet.lock().unwrap().pid as u8 == USB_TOKEN_OUT {
            buffer[8..].copy_from_slice(data_buf);
        }
        self.buffer = Some(buffer);
    }

    pub fn free(&mut self) {
        free_host_transfer(self.host_transfer);
        self.buffer = None;
        if let Some(dev_mem) = &self.dev_mem {
            dev_mem.release();
        }
        self.host_transfer = std::ptr::null_mut();
    }

    pub fn abort_req(&mut self) {
        let mut locked_packet = self.packet.lock().unwrap();
        if locked_packet.is_async {
            locked_packet.status = UsbPacketStatus::NoDev;
            locked_packet.is_async = false;
            trace::usb_host_req_complete(
                self.hostbus,
                self.hostaddr,
                &*locked_packet as *const UsbPacket as u64,
                &locked_packet.status,
                locked_packet.actual_length as usize,
            );
            cancel_host_transfer(self.host_transfer)
                .unwrap_or_else(|e| warn!("usb-host cancel host transfer is error: {:?}", e));

            if let Some(transfer) = locked_packet.xfer_ops.as_ref() {
                if let Some(ops) = transfer.clone().upgrade() {
                    if self.is_control {
                        self.ctrl_transfer_packet(&mut locked_packet, 0);
                    }
                    drop(locked_packet);
                    ops.lock().unwrap().transfer_complete_cb();
                }
            }
        }
    }

    pub fn ctrl_transfer_packet(&self, packet: &mut UsbPacket, actual_length: usize) {
        // SAFETY:
        // - `host_transfer` is provided by libusb callback and guaranteed valid here.
        // - `transfer.buffer` is allocated and has at least `len` bytes.
        // - We will only use the slice within the scope.
        let setup_buf = unsafe { get_buffer_from_transfer(self.host_transfer, 8) };
        let mut len = ((setup_buf[7] as usize) << 8) | setup_buf[6] as usize;
        if len > actual_length {
            len = actual_length;
        }

        if packet.pid as u8 == USB_TOKEN_IN && actual_length != 0 {
            // SAFETY: same as above
            let data = unsafe { get_buffer_from_transfer(self.host_transfer, len + 8) };
            packet.transfer_packet(&mut data[8..], len);
        }
    }
}

pub struct IsoTransfer {
    host_transfer: *mut libusb_transfer,
    copy_completed: bool,
    packet: u32,
    buffer: Vec<u8>,
    iso_queue: Weak<Mutex<IsoQueue>>,
}

impl IsoTransfer {
    pub fn new(packets: u32, iso_queue: Weak<Mutex<IsoQueue>>) -> Self {
        let host_transfer = alloc_host_transfer(packets as i32);
        Self {
            host_transfer,
            copy_completed: false,
            packet: 0,
            buffer: Vec::new(),
            iso_queue,
        }
    }

    pub fn realize(
        &mut self,
        handle: &mut DeviceHandle<Context>,
        packets: u32,
        pid: u8,
        ep_number: u8,
        ep_max_packet_size: u32,
        user_data: *mut libc::c_void,
    ) {
        let mut ep = ep_number;
        let length = ep_max_packet_size * packets;
        if pid == USB_TOKEN_IN {
            ep |= USB_DIRECTION_DEVICE_TO_HOST;
        }
        self.buffer = vec![0; length as usize];
        fill_iso_transfer(
            self.host_transfer,
            handle,
            ep,
            user_data,
            packets,
            length,
            &mut self.buffer,
        );
    }

    pub fn reset(&mut self, max_packet_size: u32) {
        // SAFETY:
        // - `self.host_transfer` is a valid pointer to a `libusb_transfer`
        //   allocated and managed by libusb.
        // - The transfer object is alive for the duration of this call
        //   and not freed concurrently.
        // - No aliasing mutable references exist while this function runs.
        unsafe { libusb_set_iso_packet_lengths(self.host_transfer, max_packet_size) };
        self.packet = 0;
        self.copy_completed = false;
    }

    pub fn clear(&mut self, inflight: bool) {
        if inflight {
            // SAFETY:
            // - `self.host_transfer` is a valid pointer to a `libusb_transfer`
            //   allocated and managed by libusb.
            // - The transfer object is alive for the duration of this call
            //   and not freed concurrently.
            // - No aliasing mutable references exist while this function runs.
            unsafe {
                (*self.host_transfer).user_data = std::ptr::null_mut();
            }
        } else {
            self.buffer.clear();
            free_host_transfer(self.host_transfer);
        }
    }

    pub fn copy_data(&mut self, packet: Arc<Mutex<UsbPacket>>, ep_max_packet_size: u32) -> bool {
        let mut locked_packet = packet.lock().unwrap();
        let mut size: usize;
        if locked_packet.pid == u32::from(USB_TOKEN_OUT) {
            size = locked_packet.get_iovecs_size() as usize;
            if size > ep_max_packet_size as usize {
                size = ep_max_packet_size as usize;
            }
            set_iso_packet_length(self.host_transfer, self.packet, size as u32);
        } else {
            size = get_iso_packet_acl_length(self.host_transfer, self.packet) as usize;
            if size > locked_packet.get_iovecs_size() as usize {
                size = locked_packet.get_iovecs_size() as usize;
            }
        }
        let buffer =
            // SAFETY:
            // - `self.host_transfer` points to a valid `libusb_transfer`
            //   allocated and managed by libusb, and has not been freed.
            // - `self.packet` is less than the number of packets in this transfer,
            //   ensured by the logic in `copy_data` which updates `self.packet`
            //   and checks against `get_iso_packet_nums`.
            unsafe { libusb_get_iso_packet_buffer(self.host_transfer, self.packet) };

        locked_packet.transfer_packet(
            // SAFETY:
            // - `buffer` was obtained from `libusb_get_iso_packet_buffer`, which
            //   returns a pointer to valid, writable packet memory owned by libusb.
            // - `size` is at most the packet length as computed above,
            //   so the slice will not exceed the buffer boundary.
            // - No other mutable reference to this packet buffer exists while
            //   `transfer_packet` is operating.
            unsafe { std::slice::from_raw_parts_mut(buffer, size) },
            size,
        );

        self.packet += 1;
        self.copy_completed = self.packet == get_iso_packet_nums(self.host_transfer);
        self.copy_completed
    }
}

// SAFETY:
// `IsoTransfer` contains a raw pointer to a `libusb_transfer`.
// - The transfer object is allocated and managed by libusb and remains
//   valid for the lifetime of this `IsoTransfer`.
// - The transfer is only accessed from one thread at a time, and is
//   protected by lock therefore it is safe to move `IsoTransfer` between
//   threads (`Send`).
unsafe impl Sync for IsoTransfer {}
// SAFETY: The reason is same as above.
unsafe impl Send for IsoTransfer {}

pub struct IsoQueue {
    hostbus: u8,
    hostaddr: u8,
    ep: UsbEndpoint,
    unused: VecDeque<Arc<Mutex<IsoTransfer>>>,
    inflight: VecDeque<Arc<Mutex<IsoTransfer>>>,
    copy: VecDeque<Arc<Mutex<IsoTransfer>>>,
}

impl IsoQueue {
    pub fn new(hostbus: u8, hostaddr: u8, ep: UsbEndpoint) -> Self {
        Self {
            hostbus,
            hostaddr,
            ep,
            unused: VecDeque::new(),
            inflight: VecDeque::new(),
            copy: VecDeque::new(),
        }
    }

    pub fn realize(
        &mut self,
        id: &str,
        handle: &mut DeviceHandle<Context>,
        iso_urb_count: u32,
        iso_urb_frames: u32,
        ep: &UsbEndpoint,
        iso_queue: Arc<Mutex<IsoQueue>>,
    ) -> Result<()> {
        let packets: u32 = iso_urb_frames;
        let pid = if ep.in_direction {
            USB_TOKEN_IN
        } else {
            USB_TOKEN_OUT
        };
        let ep_number = ep.ep_number;
        let max_packet_size = ep.max_packet_size;

        for i in 0..iso_urb_count {
            let iso_xfer = Arc::new(Mutex::new(IsoTransfer::new(
                packets,
                Arc::downgrade(&iso_queue),
            )));

            if iso_xfer.lock().unwrap().host_transfer.is_null() {
                return Err(anyhow!(
                    "Failed to allocate host transfer for {}th iso urb of device {} ep {}",
                    i,
                    id,
                    ep_number
                ));
            }

            let cloned_iso_xfer = iso_xfer.clone();
            iso_xfer.lock().unwrap().realize(
                handle,
                packets,
                pid,
                ep_number,
                max_packet_size,
                (Arc::into_raw(cloned_iso_xfer) as *mut Mutex<IsoTransfer>).cast::<libc::c_void>(),
            );
            self.unused.push_back(iso_xfer);
        }
        Ok(())
    }

    pub fn clear(&mut self) {
        for xfer in self.unused.iter_mut() {
            xfer.lock().unwrap().clear(false);
        }

        for xfer in self.inflight.iter_mut() {
            xfer.lock().unwrap().clear(true);
        }

        for xfer in self.copy.iter_mut() {
            xfer.lock().unwrap().clear(false);
        }
    }
}

#[derive(Parser, Clone, Debug, Default)]
#[command(no_binary_name(true))]
pub struct UsbHostConfig {
    #[arg(long)]
    pub classtype: String,
    #[arg(long, value_parser = valid_id)]
    pub id: String,
    #[arg(long, default_value = "0")]
    hostbus: u8,
    #[arg(long, default_value = "0", value_parser = clap::value_parser!(u8).range(..=USBHOST_ADDR_MAX))]
    hostaddr: u8,
    #[arg(long)]
    hostport: Option<String>,
    #[arg(long, default_value = "0", value_parser = str_to_num::<u16>)]
    vendorid: u16,
    #[arg(long, default_value = "0", value_parser = str_to_num::<u16>)]
    productid: u16,
    #[arg(long = "isobsize", default_value = "32")]
    iso_urb_frames: u32,
    #[arg(long = "isobufs", default_value = "4")]
    iso_urb_count: u32,
}

pub struct UsbDevMem {
    mem: NonNull<u8>,
    len: usize,
    handle: *mut libusb_device_handle,
    used: Arc<AtomicBool>,
}

impl UsbDevMem {
    pub fn new(dev_handle: &mut DeviceHandle<Context>, length: usize) -> Result<Arc<Self>> {
        // SAFETY:
        // - `dev_handle.as_raw()` returns a valid `*mut libusb_device_handle`
        //   because `DeviceHandle` guarantees the handle is open and alive
        //   for the lifetime of `dev_handle`.
        // - Calling `libusb_dev_mem_alloc` with a valid handle and a non-zero
        //   `length` is safe; if allocation fails, it returns a null pointer.
        // - The returned pointer, if non-null, is exclusively owned by this
        //   `UsbDevMem` instance
        let mem = unsafe { libusb_dev_mem_alloc(dev_handle.as_raw(), length) };
        if mem.is_null() {
            return Err(from_libusb(LIBUSB_ERROR_NO_MEM).into());
        }

        Ok(Arc::new(Self {
            // SAFETY: `mem` points to the previously allocated dev mem buffer with `length`
            mem: unsafe { NonNull::new_unchecked(mem) },
            len: length,
            handle: dev_handle.as_raw(),
            used: Arc::new(AtomicBool::new(false)),
        }))
    }

    pub fn mark_used(&self) {
        self.used.store(true, Ordering::SeqCst);
    }

    pub fn release(&self) {
        self.used.store(false, Ordering::SeqCst);
    }

    pub fn is_used(&self) -> bool {
        self.used.load(Ordering::SeqCst)
    }

    pub fn can_cover(&self, size: u64) -> bool {
        size as usize <= self.len
    }

    pub fn as_mut_ptr(&self) -> *mut u8 {
        self.mem.as_ptr()
    }
}

impl Drop for UsbDevMem {
    fn drop(&mut self) {
        let ptr = self.mem.as_ptr();
        // SAFETY:
        // - `self.handle` is guaranteed to be a valid, open libusb device handle
        // - `self.mem` points to a buffer previously allocated by
        //   `libusb_dev_mem_alloc` and has not been freed yet.
        // - `size` is exactly the size used when allocating `self.mem`.
        // - `Drop` is only called once for this `UsbDevMem`, ensuring no double free.
        unsafe {
            libusb_dev_mem_free(self.handle, ptr, self.len);
        }
    }
}

// SAFETY:
// - UsbDevMem only contains raw pointers to libusb-managed memory.
// - libusb guarantees that memory returned by libusb_dev_mem_alloc
//   is safe to access across threads, as long as freed only once.
// - Drop ensures single free, and `used: Arc<AtomicBool>` protects
//   concurrent usage state.
unsafe impl Send for UsbDevMem {}
// SAFETY: same as above
unsafe impl Sync for UsbDevMem {}

/// Abstract object of the host USB device.
pub struct UsbHost {
    base: UsbDeviceBase,
    config: UsbHostConfig,
    /// Libusb context.
    context: Context,
    /// A reference to a USB device.
    libdev: Option<Device<Context>>,
    /// A handle to an open USB device.
    handle: Option<DeviceHandle<Context>>,
    /// The direct DMA memory used for transfer.
    devmem: Option<Arc<UsbDevMem>>,
    /// Describes a device.
    ddesc: Option<DeviceDescriptor>,
    /// EventFd for libusb.
    libevt: Vec<RawFd>,
    /// Configuration interface number.
    ifs_num: u8,
    ifs: [InterfaceStatus; USB_MAX_INTERFACES as usize],
    /// All pending asynchronous usb request.
    requests: Arc<Mutex<List<UsbHostRequest>>>,
    /// ISO queues corresponding to all endpoints.
    iso_queues: Arc<Mutex<HashMap<u8, Arc<Mutex<IsoQueue>>>>>,
    iso_urb_frames: u32,
    iso_urb_count: u32,
    #[cfg(all(target_arch = "aarch64", target_env = "ohos"))]
    oh_dev: OhUsbDev,
    /// Indicate whether default state.
    is_default_state: bool,
    quirks: UsbQuirk,
}

// SAFETY: Send and Sync is not auto-implemented for util::link_list::List.
// Implementing them is safe because List add Mutex.
unsafe impl Sync for UsbHost {}
// SAFETY: The reason is same as above.
unsafe impl Send for UsbHost {}

impl UsbHost {
    pub fn new(config: UsbHostConfig) -> Result<Self> {
        #[cfg(all(target_arch = "aarch64", target_env = "ohos"))]
        let oh_dev = OhUsbDev::new(config.hostbus, config.hostaddr)?;

        let mut context = Context::new()?;
        context.set_log_level(rusb::LogLevel::Error);
        // SAFETY: all params for ffi have been checked.
        unsafe {
            libusb_set_log_cb(
                context.as_raw(),
                Some(libusb_log_callback),
                LIBUSB_LOG_CB_GLOBAL,
            );
        }
        let iso_urb_frames = config.iso_urb_frames;
        let iso_urb_count = config.iso_urb_count;
        let id = config.id.clone();
        Ok(Self {
            config,
            context,
            libdev: None,
            handle: None,
            devmem: None,
            ddesc: None,
            libevt: Vec::new(),
            ifs_num: 0,
            ifs: [InterfaceStatus::default(); USB_MAX_INTERFACES as usize],
            base: UsbDeviceBase::new(id, USB_HOST_BUFFER_LEN),
            requests: Arc::new(Mutex::new(List::new())),
            iso_queues: Arc::new(Mutex::new(HashMap::new())),
            iso_urb_frames,
            iso_urb_count,
            #[cfg(all(target_arch = "aarch64", target_env = "ohos"))]
            oh_dev,
            is_default_state: false,
            quirks: UsbQuirk::empty(),
        })
    }

    #[cfg(not(all(target_arch = "aarch64", target_env = "ohos")))]
    fn find_libdev(&self) -> Option<Device<Context>> {
        if self.config.vendorid != 0 && self.config.productid != 0 {
            self.find_dev_by_vendor_product()
        } else if self.config.hostport.is_some() {
            self.find_dev_by_bus_port()
        } else if self.config.hostbus != 0 && self.config.hostaddr != 0 {
            self.find_dev_by_bus_addr()
        } else {
            None
        }
    }

    #[cfg(not(all(target_arch = "aarch64", target_env = "ohos")))]
    fn find_dev_by_bus_addr(&self) -> Option<Device<Context>> {
        self.context
            .devices()
            .ok()
            .map(|devices| {
                devices.iter().find(|device| {
                    if check_device_valid(device) {
                        return device.bus_number() == self.config.hostbus
                            && device.address() == self.config.hostaddr;
                    }
                    false
                })
            })
            .unwrap_or_else(|| None)
    }

    #[cfg(not(all(target_arch = "aarch64", target_env = "ohos")))]
    fn find_dev_by_vendor_product(&self) -> Option<Device<Context>> {
        self.context
            .devices()
            .ok()
            .map(|devices| {
                devices.iter().find(|device| {
                    if check_device_valid(device) {
                        let ddesc = device.device_descriptor().unwrap();
                        return ddesc.vendor_id() == self.config.vendorid
                            && ddesc.product_id() == self.config.productid;
                    }
                    false
                })
            })
            .unwrap_or_else(|| None)
    }

    #[cfg(not(all(target_arch = "aarch64", target_env = "ohos")))]
    fn find_dev_by_bus_port(&self) -> Option<Device<Context>> {
        let hostport: Vec<&str> = self.config.hostport.as_ref().unwrap().split('.').collect();
        let mut port: Vec<u8> = Vec::new();
        for elem in hostport {
            let elem = elem.to_string().parse::<u8>();
            if elem.is_err() {
                return None;
            }
            port.push(elem.unwrap());
        }

        if port.is_empty() {
            return None;
        }

        self.context
            .devices()
            .ok()
            .map(|devices| {
                devices.iter().find(|device| {
                    if check_device_valid(device) {
                        return device.bus_number() == self.config.hostbus
                            && port.eq(device.port_numbers().as_ref().unwrap());
                    }
                    false
                })
            })
            .unwrap_or_else(|| None)
    }

    fn detach_kernel(&mut self, reset: bool) -> Result<()> {
        // set it to default state
        if reset {
            self.reset();
        }

        let num_interface = match self.libdev.as_ref().unwrap().active_config_descriptor() {
            Ok(conf) => {
                // The interfaces of the device are tracked in arrays of USB_MAX_INTERFACES
                // entries, so interfaces beyond that are ignored.
                self.ifs_num = std::cmp::min(conf.num_interfaces(), USB_MAX_INTERFACES as u8);
                self.ifs_num
            }
            Err(e) => {
                warn!(
                    "Current USB host device is in unconfigured state, with calling ret: {:?}",
                    e
                );
                USB_MAX_INTERFACES as u8
            }
        };

        for i in 0..num_interface {
            if !match self.handle.as_ref().unwrap().kernel_driver_active(i) {
                Ok(rc) => {
                    if !rc {
                        self.ifs[i as usize].detached = true;
                    }
                    rc
                }
                Err(e) => {
                    error!("Failed to detect kernel driver active status: {:?}", e);
                    false
                }
            } {
                continue;
            }
            trace::usb_host_detach_kernel(self.config.hostbus, self.config.hostaddr, i);
            self.handle
                .as_mut()
                .unwrap()
                .detach_kernel_driver(i)
                .unwrap_or_else(|e| error!("Failed to detach kernel driver: {:?}", e));
            self.ifs[i as usize].detached = true;
        }

        Ok(())
    }

    fn attach_kernel(&mut self) {
        if let Err(e) = self.libdev.as_ref().unwrap().active_config_descriptor() {
            warn!("Failed to get active config descriptor: {:?}.", e);
            return;
        }
        for i in 0..self.ifs_num {
            if !self.ifs[i as usize].detached {
                continue;
            }
            trace::usb_host_attach_kernel(self.config.hostbus, self.config.hostaddr, i);
            self.handle
                .as_mut()
                .unwrap()
                .attach_kernel_driver(i)
                .unwrap_or_else(|e| error!("Failed to attach kernel driver: {:?}", e));
            self.ifs[i as usize].detached = false;
        }
    }

    fn ep_update(&mut self) {
        self.base.reset_usb_endpoint();
        let conf = match self.libdev.as_ref().unwrap().active_config_descriptor() {
            Ok(conf) => conf,
            Err(_) => return,
        };

        trace::usb_host_parse_config(self.config.hostbus, self.config.hostaddr, conf.number());
        for (i, intf) in conf.interfaces().enumerate() {
            // The usb_deviec.altsetting indexes alternate settings by the interface number.
            // Get the 0th alternate setting first so that we can get the interface number,
            // and then correct the alternate setting value if necessary.
            let mut intf_desc = intf.descriptors().next();
            if intf_desc.is_none() {
                continue;
            }
            // The interface number comes from the descriptor of the host device and is used as
            // an index into arrays of USB_MAX_INTERFACES entries, so ignore interfaces beyond
            // that.
            let iface_num = intf_desc.as_ref().unwrap().interface_number();
            if u32::from(iface_num) >= USB_MAX_INTERFACES {
                error!(
                    "Interface number {} of the host device exceeds the limit {}",
                    iface_num, USB_MAX_INTERFACES
                );
                continue;
            }
            let alt = self.base.altsetting[iface_num as usize];
            if alt != 0 {
                if alt >= intf.descriptors().count() as u32 {
                    error!(
                        "Interface index {} exceeds max counts {}",
                        alt,
                        intf.descriptors().count()
                    );
                    return;
                }
                intf_desc = intf.descriptors().nth(alt as usize);
            }

            trace::usb_host_parse_interface(
                self.config.hostbus,
                self.config.hostaddr,
                intf_desc.as_ref().unwrap().interface_number(),
                intf_desc.as_ref().unwrap().setting_number(),
            );
            // Avoid process crashes caused by non-standard device implementations.
            // Skip calling endpoint_descriptors() on interface descriptors with an endpoint count of 0.
            if intf_desc.as_ref().unwrap().num_endpoints() == 0 {
                warn!("Encountered a weird device");
                continue;
            }
            for ep in intf_desc.as_ref().unwrap().endpoint_descriptors() {
                let pid = match ep.direction() {
                    Direction::In => USB_TOKEN_IN,
                    Direction::Out => USB_TOKEN_OUT,
                };
                let ep_num = ep.address() & 0xf;
                let ep_type = ep.transfer_type() as u8;
                if ep_num == 0 {
                    trace::usb_host_parse_error(
                        self.config.hostbus,
                        self.config.hostaddr,
                        "invalid endpoint address",
                    );
                    return;
                }
                let in_direction = pid == USB_TOKEN_IN;
                if self.base.get_endpoint(in_direction, ep_num).ep_type != USB_ENDPOINT_ATTR_INVALID
                {
                    trace::usb_host_parse_error(
                        self.config.hostbus,
                        self.config.hostaddr,
                        "duplicate endpoint address",
                    );
                }

                trace::usb_host_parse_endpoint(
                    self.config.hostbus,
                    self.config.hostaddr,
                    ep_num,
                    &ep.direction(),
                    &ep.transfer_type(),
                );
                let usb_ep = self.base.get_mut_endpoint(in_direction, ep_num);
                usb_ep.set_max_packet_size(ep.max_packet_size());
                usb_ep.ep_type = ep_type;
                usb_ep.ifnum = i as u8;
                usb_ep.halted = false;

                if let Some(extra) = ep.extra() {
                    // The extra data comes from the host device. The fourth byte is read when
                    // it holds an endpoint companion descriptor, so it must be long enough.
                    if extra.len() >= 4
                        && extra[1] == USB_DT_ENDPOINT_COMPANION
                        && extra[0] == USB_DT_SS_EP_COMP_SIZE
                    {
                        usb_ep.set_max_streams(extra[3]);
                    }
                }
            }
        }
    }

    fn init_usbdev(&mut self) -> Result<()> {
        self.config.hostbus = self.libdev.as_ref().unwrap().bus_number();
        self.config.hostaddr = self.libdev.as_ref().unwrap().address();
        trace::usb_host_open_started(self.config.hostbus, self.config.hostaddr);

        self.detach_kernel(true)?;

        self.ddesc = self.libdev.as_ref().unwrap().device_descriptor().ok();
        self.config.vendorid = self.ddesc.as_ref().unwrap().vendor_id();
        self.config.productid = self.ddesc.as_ref().unwrap().product_id();
        self.quirks = get_device_quirks(self.config.vendorid, self.config.productid);

        self.ep_update();

        match self.libdev.as_ref().unwrap().speed() as u32 {
            0 => {
                return Err(anyhow!(
                    "Failed to realize usb host device due to unknown device speed."
                ))
            }
            speed => self.base.speed = speed - 1,
        };

        match UsbDevMem::new(self.handle.as_mut().unwrap(), USBHOST_DEV_MEM_SIZE) {
            Ok(mem) => {
                self.devmem = Some(mem);
            }
            Err(_) => {
                warn!(
                    "Failed to alloc dev mem for usbhost device {}",
                    self.device_id()
                );
            }
        }

        trace::usb_host_open_success(self.config.hostbus, self.config.hostaddr);

        Ok(())
    }

    fn release_interfaces(&mut self) {
        for i in 0..self.ifs_num {
            if !self.ifs[i as usize].claimed {
                continue;
            }
            trace::usb_host_release_interface(self.config.hostbus, self.config.hostaddr, i);
            self.handle
                .as_mut()
                .unwrap()
                .release_interface(i)
                .unwrap_or_else(|e| error!("Failed to release interface: {:?}", e));
            self.ifs[i as usize].claimed = false;
        }
    }

    fn claim_interfaces(&mut self) -> UsbPacketStatus {
        self.base.altsetting = [0; USB_MAX_INTERFACES as usize];
        if let Err(e) = self.detach_kernel(false) {
            error!("Failed to detach kernel for usbhost: {:?}.", e);
            return UsbPacketStatus::Stall;
        }

        let conf = match self.libdev.as_ref().unwrap().active_config_descriptor() {
            Ok(conf) => conf,
            Err(e) => {
                if e == Error::NotFound {
                    // Ignore address state
                    return UsbPacketStatus::Success;
                }
                return UsbPacketStatus::Stall;
            }
        };

        let mut claimed = 0;
        for i in 0..self.ifs_num {
            trace::usb_host_claim_interface(self.config.hostbus, self.config.hostaddr, i);
            if self.handle.as_mut().unwrap().claim_interface(i).is_ok() {
                self.ifs[i as usize].claimed = true;
                claimed += 1;
                if claimed == conf.num_interfaces() {
                    break;
                }
            }
        }

        if claimed != conf.num_interfaces() {
            return UsbPacketStatus::Stall;
        }

        UsbPacketStatus::Success
    }

    fn set_config(&mut self, config: u8, packet: &mut UsbPacket) {
        trace::usb_host_set_config(self.config.hostbus, self.config.hostaddr, config);
        self.release_interfaces();

        let current_config = self
            .handle
            .as_mut()
            .unwrap()
            .active_configuration()
            .unwrap_or(0);

        let needs_set = if current_config == config {
            self.quirks.always_set_config()
        } else {
            !self.quirks.ignore_set_config()
        };

        if needs_set {
            if let Err(e) = self
                .handle
                .as_mut()
                .unwrap()
                .set_active_configuration(config)
            {
                error!("Failed to set active configuration: {:?}", e);
                if e == Error::NoDevice {
                    packet.status = UsbPacketStatus::NoDev
                } else {
                    packet.status = UsbPacketStatus::Stall;
                }
                return;
            }
        }

        packet.status = self.claim_interfaces();
        if packet.status == UsbPacketStatus::Success {
            self.ep_update();
        }
    }

    fn set_interface(&mut self, iface: u16, alt: u16, packet: &mut UsbPacket) {
        trace::usb_host_set_interface(self.config.hostbus, self.config.hostaddr, iface, alt);
        self.clear_iso_queues();

        if iface >= USB_MAX_INTERFACES as u16 {
            packet.status = UsbPacketStatus::Stall;
            return;
        }
        match self
            .handle
            .as_mut()
            .unwrap()
            .set_alternate_setting(iface as u8, alt as u8)
        {
            Ok(_) => {
                self.base.altsetting[iface as usize] = u32::from(alt);
                self.ep_update();
            }
            Err(e) => {
                if e == Error::NoDevice {
                    packet.status = UsbPacketStatus::NoDev
                } else {
                    packet.status = UsbPacketStatus::Stall;
                }
            }
        }
    }

    fn clear_halt(&mut self, pid: u8, index: u8) {
        if self.handle.as_mut().unwrap().clear_halt(index).is_err() {
            warn!("Failed to clear halt");
        }
        self.base
            .get_mut_endpoint(pid == USB_TOKEN_IN, index & 0x0f)
            .halted = false;
    }

    fn release_dev_to_host(&mut self) {
        if self.handle.is_none() {
            return;
        }

        trace::usb_host_close(self.config.hostbus, self.config.hostaddr);

        self.abort_host_transfers()
            .unwrap_or_else(|e| error!("Failed to abort all libusb transfers: {:?}", e));

        if self.devmem.is_some() {
            self.devmem = None;
        }

        self.release_interfaces();
        self.handle.as_mut().unwrap().reset().unwrap_or_else(|e| {
            error!(
                "Failed to reset the handle of UsbHost device {}: {:?}",
                self.device_id(),
                e
            )
        });
        self.attach_kernel();

        self.handle = None;
    }

    fn clear_iso_queues(&mut self) {
        let mut locked_iso_queues = self.iso_queues.lock().unwrap();
        for queue in locked_iso_queues.values() {
            queue.lock().unwrap().clear();
        }
        locked_iso_queues.clear();
    }

    pub fn abort_host_transfers(&mut self) -> Result<()> {
        for req in self.requests.lock().unwrap().iter_mut() {
            req.abort_req();
        }

        // Max counts of uncompleted request to be handled.
        let mut limit: i32 = 100;
        loop {
            if self.requests.lock().unwrap().is_empty() {
                return Ok(());
            }
            let timeout = Some(Duration::from_millis(HANDLE_TIMEOUT_MS));
            self.context.handle_events(timeout)?;
            if limit == 0 {
                self.requests = Arc::new(Mutex::new(List::new()));
                return Ok(());
            }
            limit -= 1;
        }
    }

    fn find_iso_queue(&self, ep: &UsbEndpoint) -> Option<Arc<Mutex<IsoQueue>>> {
        let ep_address = ep.get_address();
        self.iso_queues.lock().unwrap().get(&ep_address).cloned()
    }

    fn create_iso_queue(&mut self, ep: &UsbEndpoint) -> Result<Arc<Mutex<IsoQueue>>> {
        let iso_queue = Arc::new(Mutex::new(IsoQueue::new(
            self.config.hostbus,
            self.config.hostaddr,
            *ep,
        )));
        let cloned_iso_queue = iso_queue.clone();
        let id = self.device_id().to_string();
        iso_queue.lock().unwrap().realize(
            &id,
            self.handle.as_mut().unwrap(),
            self.iso_urb_count,
            self.iso_urb_frames,
            ep,
            cloned_iso_queue,
        )?;
        let ep_address = ep.get_address();
        self.iso_queues
            .lock()
            .unwrap()
            .insert(ep_address, iso_queue.clone());
        Ok(iso_queue)
    }

    fn handle_iso_data_in(&mut self, packet: Arc<Mutex<UsbPacket>>) {
        let cloned_packet = packet.clone();
        let locked_packet = packet.lock().unwrap();
        let in_direction = locked_packet.pid == u32::from(USB_TOKEN_IN);
        let ep = *self
            .base
            .get_endpoint(in_direction, locked_packet.ep_number);
        drop(locked_packet);

        let iso_queue = if let Some(queue) = self.find_iso_queue(&ep) {
            queue
        } else {
            match self.create_iso_queue(&ep) {
                Ok(queue) => queue,
                Err(e) => {
                    warn!("Failed to create iso queue: {:?}", e);
                    return;
                }
            }
        };

        let mut locked_iso_queue = iso_queue.lock().unwrap();
        let iso_transfer = locked_iso_queue.copy.front_mut();
        if iso_transfer.is_some()
            && iso_transfer
                .unwrap()
                .lock()
                .unwrap()
                .copy_data(cloned_packet, ep.max_packet_size)
        {
            let iso_transfer = locked_iso_queue.copy.pop_front().unwrap();
            locked_iso_queue.unused.push_back(iso_transfer);
        }
        drop(locked_iso_queue);

        loop {
            let mut iso_transfer = iso_queue.lock().unwrap().unused.pop_front();
            if iso_transfer.is_none() {
                break;
            }
            iso_transfer
                .as_mut()
                .unwrap()
                .lock()
                .unwrap()
                .reset(ep.max_packet_size);
            let host_transfer = iso_transfer.as_ref().unwrap().lock().unwrap().host_transfer;
            let mut locked_iso_queue = iso_queue.lock().unwrap();
            match submit_host_transfer(host_transfer) {
                Ok(()) => {
                    if locked_iso_queue.inflight.is_empty() {
                        trace::usb_host_iso_start(
                            self.config.hostbus,
                            self.config.hostaddr,
                            ep.ep_number,
                        );
                    }
                    locked_iso_queue
                        .inflight
                        .push_back(iso_transfer.unwrap().clone());
                }
                Err(e) => {
                    locked_iso_queue.unused.push_back(iso_transfer.unwrap());
                    if e == Error::NoDevice {
                        // When the host USB device is physically detached, notify the guest via
                        // NoDev status so that the control plane can initiate device removal mechanisms.
                        packet.lock().unwrap().status = UsbPacketStatus::NoDev;
                    } else {
                        // NOTE: For other IO errors (e.g., ENOMEM from the host kernel), we intentionally
                        // DO NOT alter the packet status (keeping it as Success) and simply drop this frame.
                        // Emulating a STALL here violates the specs. It would force the guest driver to
                        // issue a Reset Endpoint command on an endpoint that is still structurally in the
                        // RUNNING state, permanently deadlocking the guest's xHCI state machine.
                        debug!("Host in iso transfer submission failed (err: {:?}), skipping current frame", e);
                    }
                    break;
                }
            };
        }
    }

    fn handle_iso_data_out(&mut self, packet: Arc<Mutex<UsbPacket>>) {
        let cloned_packet = packet.clone();
        let locked_packet = packet.lock().unwrap();
        let in_direction = locked_packet.pid == u32::from(USB_TOKEN_IN);
        let ep = *self
            .base
            .get_endpoint(in_direction, locked_packet.ep_number);
        drop(locked_packet);

        let iso_queue = if let Some(queue) = self.find_iso_queue(&ep) {
            queue
        } else {
            match self.create_iso_queue(&ep) {
                Ok(queue) => queue,
                Err(e) => {
                    warn!("Failed to create iso queue: {:?}", e);
                    return;
                }
            }
        };

        let mut filled = 0;
        let mut iso_transfer = None;
        let mut locked_iso_queue = iso_queue.lock().unwrap();

        for xfer in locked_iso_queue.copy.iter() {
            if xfer.lock().unwrap().copy_completed {
                filled += 1;
            } else {
                iso_transfer = Some(xfer.clone());
                break;
            }
        }

        if iso_transfer.is_none() {
            match locked_iso_queue.unused.pop_front() {
                Some(xfer) => {
                    xfer.lock().unwrap().reset(ep.max_packet_size);
                    iso_transfer = Some(xfer.clone());
                    locked_iso_queue.copy.push_back(xfer);
                }
                None => return,
            }
        }

        iso_transfer
            .unwrap()
            .lock()
            .unwrap()
            .copy_data(cloned_packet, ep.max_packet_size);

        if locked_iso_queue.inflight.is_empty() && filled * 2 < self.iso_urb_count {
            return;
        }

        loop {
            if locked_iso_queue.copy.is_empty()
                || !locked_iso_queue
                    .copy
                    .front()
                    .unwrap()
                    .lock()
                    .unwrap()
                    .copy_completed
            {
                break;
            }

            let iso_transfer = locked_iso_queue.copy.pop_front().unwrap();
            let host_transfer = iso_transfer.lock().unwrap().host_transfer;

            match submit_host_transfer(host_transfer) {
                Ok(()) => {
                    if locked_iso_queue.inflight.is_empty() {
                        trace::usb_host_iso_start(
                            self.config.hostbus,
                            self.config.hostaddr,
                            ep.ep_number,
                        );
                    }
                    locked_iso_queue.inflight.push_back(iso_transfer.clone());
                }
                Err(e) => {
                    locked_iso_queue.unused.push_back(iso_transfer);
                    if e == Error::NoDevice {
                        // When the host USB device is physically detached, notify the guest via
                        // NoDev status so that the control plane can initiate device removal mechanisms.
                        packet.lock().unwrap().status = UsbPacketStatus::NoDev;
                    } else {
                        // NOTE: For other IO errors (e.g., ENOMEM from the host kernel), we intentionally
                        // DO NOT alter the packet status (keeping it as Success) and simply drop this frame.
                        // Emulating a STALL here violates the specs. It would force the guest driver to
                        // issue a Reset Endpoint command on an endpoint that is still structurally in the
                        // RUNNING state, permanently deadlocking the guest's xHCI state machine.
                        debug!("Host out iso transfer submission failed (err: {:?}), skipping current frame", e);
                    }
                    break;
                }
            };
        }
    }

    fn submit_host_transfer(
        &mut self,
        host_transfer: *mut libusb_transfer,
        packet: &Arc<Mutex<UsbPacket>>,
    ) {
        let mut locked_packet = packet.lock().unwrap();
        match submit_host_transfer(host_transfer) {
            Ok(()) => {}
            Err(Error::NoDevice) => {
                locked_packet.status = UsbPacketStatus::NoDev;
                trace::usb_host_req_complete(
                    self.config.hostbus,
                    self.config.hostaddr,
                    &*locked_packet as *const UsbPacket as u64,
                    &locked_packet.status,
                    locked_packet.actual_length as usize,
                );
                return;
            }
            _ => {
                locked_packet.status = UsbPacketStatus::Stall;
                self.reset();
                return;
            }
        };

        locked_packet.is_async = true;
    }

    #[cfg(not(all(target_arch = "aarch64", target_env = "ohos")))]
    fn open_usbdev(&mut self) -> Result<()> {
        self.libdev = Some(
            self.find_libdev()
                .with_context(|| format!("Invalid USB host config: {:?}", self.config))?,
        );
        self.handle = Some(self.libdev.as_ref().unwrap().open()?);
        Ok(())
    }

    #[cfg(all(target_arch = "aarch64", target_env = "ohos"))]
    fn open_usbdev(&mut self) -> Result<()> {
        self.handle = Some(
            self.oh_dev
                .open(self.config.clone(), self.context.clone())?,
        );
        self.libdev = Some(self.handle.as_ref().unwrap().device());
        Ok(())
    }

    fn do_reset(&mut self, force: bool) {
        info!(
            "Usb Host device {} reset force {} default_state {}",
            self.device_id(),
            force,
            self.is_default_state
        );
        if self.handle.is_none() || (!force && self.is_default_state) {
            return;
        }

        self.clear_iso_queues();

        trace::usb_host_reset(self.config.hostbus, self.config.hostaddr);

        self.handle
            .as_mut()
            .unwrap()
            .reset()
            .unwrap_or_else(|e| error!("Failed to reset the usb host device {:?}", e));
        self.is_default_state = true;
    }
}

impl Drop for UsbHost {
    fn drop(&mut self) {
        self.release_dev_to_host();
    }
}

impl EventNotifierHelper for UsbHost {
    fn internal_notifiers(usbhost: Arc<Mutex<Self>>) -> Vec<EventNotifier> {
        let cloned_usbhost = usbhost.clone();
        let mut notifiers = Vec::new();

        let timeout = Some(Duration::new(0, 0));
        let handler: Rc<NotifierCallback> = Rc::new(move |_, _fd: RawFd| {
            let ctx = cloned_usbhost.lock().unwrap().context.clone();
            ctx.handle_events(timeout)
                .unwrap_or_else(|e| error!("Failed to handle event: {:?}", e));
            None
        });

        if let Ok(pollfds) = PollFds::new(usbhost) {
            set_pollfd_notifiers(pollfds, &mut notifiers, handler);
        }

        notifiers
    }
}

fn register_exit(usbhost: Arc<Mutex<UsbHost>>) {
    let usbhost_cloned = usbhost.clone();
    let exit_notifier = Arc::new(move || {
        usbhost_cloned.lock().unwrap().release_dev_to_host();
    }) as Arc<ExitNotifier>;
    TempCleaner::add_exit_notifier(
        usbhost.lock().unwrap().device_id().to_string(),
        exit_notifier,
    );
}

fn endpoints_to_numbers(endpoints: &[UsbEndpoint]) -> Vec<u8> {
    let mut ep_numbers = Vec::new();

    for ep in endpoints.iter() {
        if ep.in_direction {
            ep_numbers.push(ep.ep_number | USB_DIRECTION_DEVICE_TO_HOST);
        } else {
            ep_numbers.push(ep.ep_number);
        }
    }

    ep_numbers
}

impl UsbDevice for UsbHost {
    gen_base_func!(usb_device_base, usb_device_base_mut, UsbDeviceBase, base);

    fn alloc_streams(&mut self, endpoints: &[UsbEndpoint], streams_nr: u32) -> Result<()> {
        if self.handle.is_none() {
            bail!(
                "USB Host {} device failed to allocate {} streams: device handle is empty.",
                self.device_id(),
                streams_nr,
            );
        }

        let mut ep_nrs = endpoints_to_numbers(endpoints);

        // SAFETY: Handle was checked to be Some and endpoints slice is guaranteed to outlive the
        // libusb_alloc_streams function call.
        let ret = unsafe {
            libusb1_sys::libusb_alloc_streams(
                self.handle.as_ref().unwrap().as_raw(),
                streams_nr,
                ep_nrs.as_mut_ptr(),
                ep_nrs.len() as i32,
            )
        };

        if ret != streams_nr as i32 {
            bail!(
                "USB Host {} device failed to allocate {} streams: libusb error.",
                self.device_id(),
                streams_nr
            );
        }

        Ok(())
    }

    fn free_streams(&mut self, endpoints: &[UsbEndpoint]) {
        if self.handle.is_none() {
            error!(
                "USB Host {} device failed to free streams: device handle is empty.",
                self.device_id(),
            );
            return;
        }

        let mut ep_nrs = endpoints_to_numbers(endpoints);

        // SAFETY: Handle was checked to be Some and endpoints slice is guaranteed to outlive the
        // libusb_free_streams function call.
        unsafe {
            libusb1_sys::libusb_free_streams(
                self.handle.as_ref().unwrap().as_raw(),
                ep_nrs.as_mut_ptr(),
                ep_nrs.len() as i32,
            );
        };
    }

    fn realize(mut self) -> Result<Arc<Mutex<dyn UsbDevice>>> {
        info!("Open and init usbhost device: {:?}", self.config);
        self.open_usbdev()?;
        self.init_usbdev()?;

        let usbhost = Arc::new(Mutex::new(self));
        let notifiers = EventNotifierHelper::internal_notifiers(usbhost.clone());
        register_event_helper(notifiers, None, &mut usbhost.lock().unwrap().libevt)?;
        // UsbHost addr is changed after Arc::new, so so the registration must be here.
        register_exit(usbhost.clone());

        Ok(usbhost)
    }

    fn unrealize(&mut self) -> Result<()> {
        TempCleaner::remove_exit_notifier(self.device_id());
        unregister_event_helper(None, &mut self.libevt)?;

        self.release_dev_to_host();

        info!("Usb Host device {} is unrealized", self.device_id());
        Ok(())
    }

    fn cancel_packet(&mut self, packet: &Arc<Mutex<UsbPacket>>) {
        let locked_requests = self.requests.lock().unwrap();
        let req = locked_requests
            .iter()
            .find(|r| Arc::ptr_eq(&r.packet, packet));

        if let Some(req) = req {
            req.packet.lock().unwrap().is_async = false;
            if let Err(e) = cancel_host_transfer(req.host_transfer) {
                warn!(
                    "Usb Host device {} failed to abort host transfers: {:?}",
                    self.device_id(),
                    e
                );
            }
        }
    }

    fn reset(&mut self) {
        self.do_reset(false);
    }

    fn force_reset(&mut self) {
        self.do_reset(true);
    }

    fn set_controller(&mut self, _cntlr: std::sync::Weak<Mutex<XhciController>>) {}

    fn get_controller(&self) -> Option<Weak<Mutex<XhciController>>> {
        None
    }

    fn handle_control(&mut self, packet: &Arc<Mutex<UsbPacket>>, device_req: &UsbDeviceRequest) {
        trace::usb_host_req_control(self.config.hostbus, self.config.hostaddr, device_req);
        let mut locked_packet = packet.lock().unwrap();
        if self.handle.is_none() {
            locked_packet.status = UsbPacketStatus::NoDev;
            trace::usb_host_req_emulated(
                self.config.hostbus,
                self.config.hostaddr,
                &*locked_packet as *const UsbPacket as u64,
                &locked_packet.status,
            );
            return;
        }
        match device_req.request_type {
            USB_DEVICE_OUT_REQUEST => {
                if device_req.request == USB_REQUEST_SET_ADDRESS {
                    self.base.addr = device_req.value as u8;
                    trace::usb_host_set_address(
                        self.config.hostbus,
                        self.config.hostaddr,
                        self.base.addr,
                    );
                    trace::usb_host_req_emulated(
                        self.config.hostbus,
                        self.config.hostaddr,
                        &*locked_packet as *const UsbPacket as u64,
                        &locked_packet.status,
                    );
                    self.is_default_state = false;
                    return;
                } else if device_req.request == USB_REQUEST_SET_CONFIGURATION {
                    self.set_config(device_req.value as u8, &mut locked_packet);
                    trace::usb_host_req_emulated(
                        self.config.hostbus,
                        self.config.hostaddr,
                        &*locked_packet as *const UsbPacket as u64,
                        &locked_packet.status,
                    );
                    return;
                }
            }
            USB_INTERFACE_OUT_REQUEST => {
                if device_req.request == USB_REQUEST_SET_INTERFACE {
                    self.set_interface(device_req.index, device_req.value, &mut locked_packet);
                    trace::usb_host_req_emulated(
                        self.config.hostbus,
                        self.config.hostaddr,
                        &*locked_packet as *const UsbPacket as u64,
                        &locked_packet.status,
                    );
                    return;
                }
            }
            USB_ENDPOINT_OUT_REQUEST => {
                if device_req.request == USB_REQUEST_CLEAR_FEATURE && device_req.value == 0 {
                    self.clear_halt(locked_packet.pid as u8, device_req.index as u8);
                    trace::usb_host_req_emulated(
                        self.config.hostbus,
                        self.config.hostaddr,
                        &*locked_packet as *const UsbPacket as u64,
                        &locked_packet.status,
                    );
                    return;
                }
            }
            _ => {}
        }
        drop(locked_packet);

        let host_transfer = alloc_host_transfer(NON_ISO_PACKETS_NUMS);
        let mut node = Box::new(Node::new(UsbHostRequest::new(
            self.config.hostbus,
            self.config.hostaddr,
            Arc::downgrade(&self.requests),
            packet.clone(),
            host_transfer,
            true,
        )));
        node.value.setup_ctrl_buffer(
            &self.base.data_buf[..device_req.length as usize],
            device_req,
        );

        fill_transfer_by_type(
            host_transfer,
            self.handle.as_mut(),
            0,
            0,
            &mut (*node) as *mut Node<UsbHostRequest>,
            TransferType::Control,
        );

        self.requests.lock().unwrap().add_tail(node);

        self.submit_host_transfer(host_transfer, packet);
    }

    fn handle_data(&mut self, packet: &Arc<Mutex<UsbPacket>>) {
        let cloned_packet = packet.clone();
        let mut locked_packet = packet.lock().unwrap();

        trace::usb_host_req_data(
            self.config.hostbus,
            self.config.hostaddr,
            &*locked_packet as *const UsbPacket as u64,
            locked_packet.pid,
            locked_packet.ep_number,
            locked_packet.iovecs.len(),
        );

        if self.handle.is_none() {
            locked_packet.status = UsbPacketStatus::NoDev;
            trace::usb_host_req_emulated(
                self.config.hostbus,
                self.config.hostaddr,
                &*locked_packet as *const UsbPacket as u64,
                &locked_packet.status,
            );
            return;
        }
        let in_direction = locked_packet.pid as u8 == USB_TOKEN_IN;
        if self
            .base
            .get_endpoint(in_direction, locked_packet.ep_number)
            .halted
        {
            locked_packet.status = UsbPacketStatus::Stall;
            trace::usb_host_req_emulated(
                self.config.hostbus,
                self.config.hostaddr,
                &*locked_packet as *const UsbPacket as u64,
                &locked_packet.status,
            );
            return;
        }

        let mut ep_number = locked_packet.ep_number;
        let stream = locked_packet.stream;
        let host_transfer: *mut libusb_transfer;
        drop(locked_packet);

        match self.base.get_endpoint(in_direction, ep_number).ep_type {
            USB_ENDPOINT_ATTR_BULK => {
                host_transfer = alloc_host_transfer(NON_ISO_PACKETS_NUMS);
                let mut node = Box::new(Node::new(UsbHostRequest::new(
                    self.config.hostbus,
                    self.config.hostaddr,
                    Arc::downgrade(&self.requests),
                    cloned_packet,
                    host_transfer,
                    false,
                )));
                if let Err(e) = node.value.setup_data_buffer(&self.devmem) {
                    free_host_transfer(host_transfer);
                    error!("Failed to setup bulk data buffer, err {:?}", e);
                    let mut locked_packet = packet.lock().unwrap();
                    locked_packet.status = UsbPacketStatus::IoError;
                    trace::usb_host_req_complete(
                        self.config.hostbus,
                        self.config.hostaddr,
                        &*locked_packet as *const UsbPacket as u64,
                        &locked_packet.status,
                        locked_packet.actual_length as usize,
                    );
                    return;
                }

                if packet.lock().unwrap().pid as u8 != USB_TOKEN_OUT {
                    ep_number |= USB_DIRECTION_DEVICE_TO_HOST;
                }
                fill_transfer_by_type(
                    host_transfer,
                    self.handle.as_mut(),
                    ep_number,
                    stream,
                    &mut (*node) as *mut Node<UsbHostRequest>,
                    TransferType::Bulk,
                );
                self.requests.lock().unwrap().add_tail(node);
            }
            USB_ENDPOINT_ATTR_INT => {
                host_transfer = alloc_host_transfer(NON_ISO_PACKETS_NUMS);
                let mut node = Box::new(Node::new(UsbHostRequest::new(
                    self.config.hostbus,
                    self.config.hostaddr,
                    Arc::downgrade(&self.requests),
                    cloned_packet,
                    host_transfer,
                    false,
                )));
                if let Err(e) = node.value.setup_data_buffer(&self.devmem) {
                    free_host_transfer(host_transfer);
                    error!("Failed to setup interrupt data buffer, err {:?}", e);
                    let mut locked_packet = packet.lock().unwrap();
                    locked_packet.status = UsbPacketStatus::IoError;
                    trace::usb_host_req_complete(
                        self.config.hostbus,
                        self.config.hostaddr,
                        &*locked_packet as *const UsbPacket as u64,
                        &locked_packet.status,
                        locked_packet.actual_length as usize,
                    );
                    return;
                }

                if packet.lock().unwrap().pid as u8 != USB_TOKEN_OUT {
                    ep_number |= USB_DIRECTION_DEVICE_TO_HOST;
                }
                fill_transfer_by_type(
                    host_transfer,
                    self.handle.as_mut(),
                    ep_number,
                    stream,
                    &mut (*node) as *mut Node<UsbHostRequest>,
                    TransferType::Interrupt,
                );
                self.requests.lock().unwrap().add_tail(node);
            }
            USB_ENDPOINT_ATTR_ISOC => {
                if packet.lock().unwrap().pid as u8 == USB_TOKEN_IN {
                    self.handle_iso_data_in(packet.clone());
                } else {
                    self.handle_iso_data_out(packet.clone());
                }
                let locked_packet = packet.lock().unwrap();
                trace::usb_host_req_complete(
                    self.config.hostbus,
                    self.config.hostaddr,
                    &*locked_packet as *const UsbPacket as u64,
                    &locked_packet.status,
                    locked_packet.actual_length as usize,
                );
                return;
            }
            _ => {
                packet.lock().unwrap().status = UsbPacketStatus::Stall;
                let locked_packet = packet.lock().unwrap();
                trace::usb_host_req_complete(
                    self.config.hostbus,
                    self.config.hostaddr,
                    &*locked_packet as *const UsbPacket as u64,
                    &locked_packet.status,
                    locked_packet.actual_length as usize,
                );
                return;
            }
        };
        self.submit_host_transfer(host_transfer, packet);
    }
}

pub fn check_device_valid(device: &Device<Context>) -> bool {
    let ddesc = match device.device_descriptor() {
        Ok(ddesc) => ddesc,
        Err(_) => return false,
    };
    if ddesc.class_code() == LIBUSB_CLASS_HUB {
        return false;
    }
    true
}

extern "system" fn libusb_log_callback(
    _ctx: *mut rusb::ffi::libusb_context,
    _level: c_int,
    str_ptr: *mut c_void,
) {
    if str_ptr.is_null() {
        return;
    }

    // SAFETY: str_ptr is a valid ptr passed from libusb, and has been checked
    let c_str = unsafe { CStr::from_ptr(str_ptr as *const c_char) };
    let message = c_str.to_string_lossy();
    let trimmed_message = message.trim();

    error!("{trimmed_message}");
}

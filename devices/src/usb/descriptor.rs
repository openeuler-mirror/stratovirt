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

use std::mem::size_of;
use std::sync::Arc;

use anyhow::{bail, Context, Result};

use super::config::*;
use super::UsbDeviceBase;
use util::byte_code::ByteCode;

pub const USB_MAX_INTERFACES: u32 = 16;
const USB_DESCRIPTOR_TYPE_SHIFT: u32 = 8;
const USB_DESCRIPTOR_INDEX_MASK: u32 = 0xff;
// The max length of the string descriptor is 255.
// And the header occupies 2 bytes, and each character occupies 2 bytes.
const USB_STRING_MAX_LEN: usize = 126;
// The alternate settings of an interface are tracked in a mask of this many bits.
const USB_MAX_ALT_SETTINGS: u32 = 128;

/// USB device descriptor for transfer
#[allow(non_snake_case)]
#[repr(C, packed)]
#[derive(Copy, Clone, Debug, Default)]
pub struct UsbDeviceDescriptor {
    pub bLength: u8,
    pub bDescriptorType: u8,
    pub bcdUSB: u16,
    pub bDeviceClass: u8,
    pub bDeviceSubClass: u8,
    pub bDeviceProtocol: u8,
    pub bMaxPacketSize0: u8,
    pub idVendor: u16,
    pub idProduct: u16,
    pub bcdDevice: u16,
    pub iManufacturer: u8,
    pub iProduct: u8,
    pub iSerialNumber: u8,
    pub bNumConfigurations: u8,
}

impl ByteCode for UsbDeviceDescriptor {}

/// USB device qualifier descriptor for transfer
#[allow(non_snake_case)]
#[repr(C, packed)]
#[derive(Copy, Clone, Debug, Default)]
pub struct UsbDeviceQualifierDescriptor {
    pub bLength: u8,
    pub bDescriptorType: u8,
    pub bcdUSB: u16,
    pub bDeviceClass: u8,
    pub bDeviceSubClass: u8,
    pub bDeviceProtocol: u8,
    pub bMaxPacketSize0: u8,
    pub bNumConfigurations: u8,
    pub bReserved: u8,
}
impl ByteCode for UsbDeviceQualifierDescriptor {}

/// USB config descriptor for transfer
#[allow(non_snake_case)]
#[repr(C, packed)]
#[derive(Copy, Clone, Debug, Default)]
pub struct UsbConfigDescriptor {
    pub bLength: u8,
    pub bDescriptorType: u8,
    pub wTotalLength: u16,
    pub bNumInterfaces: u8,
    pub bConfigurationValue: u8,
    pub iConfiguration: u8,
    pub bmAttributes: u8,
    pub bMaxPower: u8,
}

impl ByteCode for UsbConfigDescriptor {}

/// USB interface descriptor for transfer
#[allow(non_snake_case)]
#[repr(C, packed)]
#[derive(Copy, Clone, Debug, Default)]
pub struct UsbInterfaceDescriptor {
    pub bLength: u8,
    pub bDescriptorType: u8,
    pub bInterfaceNumber: u8,
    pub bAlternateSetting: u8,
    pub bNumEndpoints: u8,
    pub bInterfaceClass: u8,
    pub bInterfaceSubClass: u8,
    pub bInterfaceProtocol: u8,
    pub iInterface: u8,
}

impl ByteCode for UsbInterfaceDescriptor {}

/// USB endpoint descriptor for transfer
#[allow(non_snake_case)]
#[repr(C, packed)]
#[derive(Copy, Clone, Debug, Default)]
pub struct UsbEndpointDescriptor {
    pub bLength: u8,
    pub bDescriptorType: u8,
    pub bEndpointAddress: u8,
    pub bmAttributes: u8,
    pub wMaxPacketSize: u16,
    pub bInterval: u8,
}

impl ByteCode for UsbEndpointDescriptor {}

/// USB binary device object store descriptor for transfer.
#[allow(non_snake_case)]
#[repr(C, packed)]
#[derive(Copy, Clone, Debug, Default)]
struct UsbBOSDescriptor {
    pub bLength: u8,
    pub bDescriptorType: u8,
    pub wTotalLength: u16,
    pub bNumDeviceCaps: u8,
}

impl ByteCode for UsbBOSDescriptor {}

/// USB super speed capability descriptor for transfer.
#[allow(non_snake_case)]
#[repr(C, packed)]
#[derive(Copy, Clone, Debug, Default)]
pub struct UsbSuperSpeedCapDescriptor {
    pub bLength: u8,
    pub bDescriptorType: u8,
    pub bDevCapabilityType: u8,
    pub bmAttributes: u8,
    pub wSpeedsSupported: u16,
    pub bFunctionalitySupport: u8,
    pub bU1DevExitLat: u8,
    pub wU2DevExitLat: u16,
}

impl ByteCode for UsbSuperSpeedCapDescriptor {}

/// USB super speed endpoint companion descriptor for transfer.
#[cfg(any(feature = "usb_camera", feature = "usb_uas"))]
#[allow(non_snake_case)]
#[repr(C, packed)]
#[derive(Copy, Clone, Debug, Default)]
pub struct UsbSuperSpeedEndpointCompDescriptor {
    pub bLength: u8,
    pub bDescriptorType: u8,
    pub bMaxBurst: u8,
    pub bmAttributes: u8,
    pub wBytesPerInterval: u16,
}

#[cfg(any(feature = "usb_camera", feature = "usb_uas"))]
impl ByteCode for UsbSuperSpeedEndpointCompDescriptor {}

/// USB device descriptor.
pub struct UsbDescDevice {
    pub device_desc: UsbDeviceDescriptor,
    pub configs: Vec<Arc<UsbDescConfig>>,
}

/// Name of the interface described by the descriptor, used in error messages.
fn iface_name(desc: &UsbInterfaceDescriptor) -> String {
    format!(
        "interface {} alternate setting {}",
        desc.bInterfaceNumber, desc.bAlternateSetting
    )
}

/// Validate a string index referenced by a descriptor.
fn validate_string_index(index: u8, strings: &[String]) -> Result<()> {
    if index != 0 && usize::from(index) >= strings.len() {
        bail!(
            "The string index {} is out of the string table of {} entries",
            index,
            strings.len()
        );
    }
    Ok(())
}

fn validate_endpoint(ep: &UsbDescEndpoint) -> Result<()> {
    let desc = &ep.endpoint_desc;
    let address = desc.bEndpointAddress;
    if desc.bLength != USB_DT_ENDPOINT_SIZE || desc.bDescriptorType != USB_DT_ENDPOINT {
        bail!(
            "The descriptor of endpoint {:#04x} has bLength {} and bDescriptorType {}",
            address,
            desc.bLength,
            desc.bDescriptorType
        );
    }
    if address & USB_ENDPOINT_ADDRESS_NUMBER_MASK == 0 {
        bail!(
            "The endpoint address {:#04x} has endpoint number 0",
            address
        );
    }
    // Bits 7 to 2 of bmAttributes are reserved for all the transfer types except isochronous.
    if desc.bmAttributes & USB_ENDPOINT_ATTR_TRANSFER_TYPE_MASK != USB_ENDPOINT_ATTR_ISOC
        && desc.bmAttributes & !USB_ENDPOINT_ATTR_TRANSFER_TYPE_MASK != 0
    {
        bail!(
            "The reserved bits of bmAttributes {:#04x} of endpoint {:#04x} are set",
            desc.bmAttributes,
            address
        );
    }
    // The endpoint extra may hold an endpoint companion descriptor, which is followed by class
    // specific descriptors.
    let extra = &ep.extra;
    if !extra.is_empty()
        && (extra.len() < usize::from(USB_DT_SS_EP_COMP_SIZE)
            || extra[0] != USB_DT_SS_EP_COMP_SIZE
            || extra[1] != USB_DT_ENDPOINT_COMPANION)
    {
        bail!(
            "The extra data of endpoint {:#04x} does not start with a complete endpoint companion \
             descriptor",
            address
        );
    }
    Ok(())
}

fn validate_interface(iface: &UsbDescIface, strings: &[String]) -> Result<()> {
    let desc = &iface.interface_desc;
    if desc.bLength != USB_DT_INTERFACE_SIZE || desc.bDescriptorType != USB_DT_INTERFACE {
        bail!(
            "The descriptor of {} has bLength {} and bDescriptorType {}",
            iface_name(desc),
            desc.bLength,
            desc.bDescriptorType
        );
    }
    if usize::from(desc.bNumEndpoints) != iface.endpoints.len() {
        bail!(
            "The {} declares {} endpoints but provides {}",
            iface_name(desc),
            desc.bNumEndpoints,
            iface.endpoints.len()
        );
    }
    validate_string_index(desc.iInterface, strings)
        .with_context(|| format!("Invalid string index of {}", iface_name(desc)))?;

    let mut addresses = Vec::new();
    for ep in &iface.endpoints {
        validate_endpoint(ep)
            .with_context(|| format!("Invalid endpoint descriptor of {}", iface_name(desc)))?;
        let address = ep.endpoint_desc.bEndpointAddress;
        if addresses.contains(&address) {
            bail!(
                "The endpoint {:#04x} is described more than once in the {}",
                address,
                iface_name(desc)
            );
        }
        addresses.push(address);
    }
    Ok(())
}

fn validate_iad(iad: &UsbDescIAD, desc: &UsbConfigDescriptor, strings: &[String]) -> Result<()> {
    let iad_desc = &iad.iad_desc;
    if usize::from(iad_desc.bLength) != size_of::<UsbIadDescriptor>()
        || iad_desc.bDescriptorType != USB_DT_INTERFACE_ASSOCIATION
    {
        bail!(
            "The interface association descriptor of interface {} has bLength {} and bDescriptorType {}",
            iad_desc.bFirstInterface,
            iad_desc.bLength,
            iad_desc.bDescriptorType
        );
    }
    if usize::from(iad_desc.bFirstInterface) + usize::from(iad_desc.bInterfaceCount)
        > usize::from(desc.bNumInterfaces)
    {
        bail!(
            "The interface association descriptor of interface {} covers {} interfaces, \
             which does not fit in the {} interfaces of the configuration",
            iad_desc.bFirstInterface,
            iad_desc.bInterfaceCount,
            desc.bNumInterfaces
        );
    }
    validate_string_index(iad_desc.iFunction, strings)
}

fn validate_interface_numbering(
    desc: &UsbConfigDescriptor,
    ifaces: &[&UsbDescIface],
) -> Result<()> {
    // The interfaces shall be numbered from 0 to bNumInterfaces - 1, so exactly that many lowest
    // bits shall be set; a number not fitting the mask is invalid and folded into the top bit.
    let mut numbers = 0u32;
    for iface in ifaces {
        numbers |= 1 << usize::from(iface.interface_desc.bInterfaceNumber).min(31);
    }
    if numbers != (1 << desc.bNumInterfaces) - 1 {
        bail!(
            "The configuration {} declares {} interfaces, but the interface numbers in use \
             are {:032b}",
            desc.bConfigurationValue,
            desc.bNumInterfaces,
            numbers
        );
    }

    // The alternate settings of each interface shall be numbered from 0 without duplicates, so
    // exactly as many lowest bits shall be set as the interface has descriptors.
    let mut alts = vec![(0u128, 0u32); usize::from(desc.bNumInterfaces)];
    for iface in ifaces {
        let iface_desc = &iface.interface_desc;
        let alt = u32::from(iface_desc.bAlternateSetting);
        if alt >= USB_MAX_ALT_SETTINGS {
            bail!(
                "The interface {} in configuration {} has the alternate setting {}, more than \
                 the {} supported",
                iface_desc.bInterfaceNumber,
                desc.bConfigurationValue,
                alt,
                USB_MAX_ALT_SETTINGS
            );
        }
        let (mask, count) = &mut alts[usize::from(iface_desc.bInterfaceNumber)];
        *mask |= 1 << alt;
        *count += 1;
    }
    for (number, (mask, count)) in alts.iter().enumerate() {
        if mask.trailing_ones() != *count {
            bail!(
                "The alternate settings of interface {} in configuration {} are {:b} \
                 for {} interface descriptors",
                number,
                desc.bConfigurationValue,
                mask,
                count
            );
        }
    }
    Ok(())
}

fn validate_config(conf: &UsbDescConfig, strings: &[String]) -> Result<()> {
    let desc = &conf.config_desc;
    if desc.bLength != USB_DT_CONFIG_SIZE || desc.bDescriptorType != USB_DT_CONFIGURATION {
        bail!(
            "The configuration descriptor has bLength {} and bDescriptorType {}",
            desc.bLength,
            desc.bDescriptorType
        );
    }
    validate_string_index(desc.iConfiguration, strings)?;
    // Bit 7 of bmAttributes is reserved and set to 1, and bits 4 to 0 are reserved and set to 0.
    if desc.bmAttributes & USB_CONFIGURATION_ATTR_ONE == 0
        || desc.bmAttributes
            & !(USB_CONFIGURATION_ATTR_ONE
                | USB_CONFIGURATION_ATTR_SELF_POWER
                | USB_CONFIGURATION_ATTR_REMOTE_WAKEUP)
            != 0
    {
        bail!(
            "The reserved bits of bmAttributes {:#04x} of the configuration are not set as required",
            desc.bmAttributes
        );
    }
    // The device model tracks at most USB_MAX_INTERFACES interfaces of a configuration.
    if u32::from(desc.bNumInterfaces) > USB_MAX_INTERFACES {
        bail!(
            "The configuration {} declares {} interfaces, more than the {} supported",
            desc.bConfigurationValue,
            desc.bNumInterfaces,
            USB_MAX_INTERFACES
        );
    }

    let mut ifaces: Vec<&UsbDescIface> = Vec::new();
    for iad in &conf.iad_desc {
        validate_iad(iad, desc, strings)?;
        ifaces.extend(iad.itfs.iter().map(|iface| iface.as_ref()));
    }
    ifaces.extend(conf.interfaces.iter().map(|iface| iface.as_ref()));

    for iface in &ifaces {
        validate_interface(iface, strings)?;
    }
    validate_interface_numbering(desc, &ifaces)
}

impl UsbDescDevice {
    /// Validate the descriptor tree against the structural rules of the USB specification.
    ///
    /// Values which depend on the speed of the device, such as `wMaxPacketSize` and `bInterval`,
    /// are not validated.
    fn validate(&self, strings: &[String]) -> Result<()> {
        let desc = &self.device_desc;
        if desc.bLength != USB_DT_DEVICE_SIZE || desc.bDescriptorType != USB_DT_DEVICE {
            bail!(
                "The device descriptor has bLength {} and bDescriptorType {}",
                desc.bLength,
                desc.bDescriptorType
            );
        }
        if desc.bNumConfigurations == 0 {
            bail!("The device declares no configuration");
        }
        if usize::from(desc.bNumConfigurations) != self.configs.len() {
            bail!(
                "The device declares {} configurations but provides {}",
                desc.bNumConfigurations,
                self.configs.len()
            );
        }
        for index in [desc.iManufacturer, desc.iProduct, desc.iSerialNumber] {
            validate_string_index(index, strings)?;
        }

        let mut values = Vec::new();
        for conf in &self.configs {
            let value = conf.config_desc.bConfigurationValue;
            if value == 0 {
                bail!("A configuration has bConfigurationValue 0");
            }
            if values.contains(&value) {
                bail!("The configuration value {} is used more than once", value);
            }
            values.push(value);
            validate_config(conf, strings)
                .with_context(|| format!("Invalid configuration {}", value))?;
        }
        Ok(())
    }
}

/// USB config descriptor.
pub struct UsbDescConfig {
    pub config_desc: UsbConfigDescriptor,
    pub iad_desc: Vec<Arc<UsbDescIAD>>,
    pub interfaces: Vec<Arc<UsbDescIface>>,
}

/// USB Interface Association Descriptor, and related interfaces
pub struct UsbDescIAD {
    pub iad_desc: UsbIadDescriptor,
    pub itfs: Vec<Arc<UsbDescIface>>,
}

#[allow(non_snake_case)]
#[repr(C, packed)]
#[derive(Copy, Clone, Debug, Default)]
pub struct UsbIadDescriptor {
    pub bLength: u8,
    pub bDescriptorType: u8,
    pub bFirstInterface: u8,
    pub bInterfaceCount: u8,
    pub bFunctionClass: u8,
    pub bFunctionSubClass: u8,
    pub bFunctionProtocol: u8,
    pub iFunction: u8,
}

impl ByteCode for UsbIadDescriptor {}

/// USB interface descriptor.
pub struct UsbDescIface {
    pub interface_desc: UsbInterfaceDescriptor,
    pub other_desc: Vec<Arc<UsbDescOther>>,
    pub endpoints: Vec<Arc<UsbDescEndpoint>>,
}

/// USB other descriptor.
#[derive(Debug)]
pub struct UsbDescOther {
    pub data: Vec<u8>,
}

/// USB endpoint descriptor.
pub struct UsbDescEndpoint {
    pub endpoint_desc: UsbEndpointDescriptor,
    pub extra: Vec<u8>,
}

/// USB Descriptor.
pub struct UsbDescriptor {
    pub device_desc: Option<Arc<UsbDescDevice>>,
    pub configuration_selected: Option<Arc<UsbDescConfig>>,
    pub interfaces: Vec<Option<Arc<UsbDescIface>>>,
    pub altsetting: Vec<u32>,
    pub interface_number: u32,
    pub strings: Vec<String>,
    pub capabilities: Vec<UsbSuperSpeedCapDescriptor>,
}

impl UsbDescriptor {
    pub fn new() -> Self {
        Self {
            device_desc: None,
            configuration_selected: None,
            interfaces: vec![None; USB_MAX_INTERFACES as usize],
            altsetting: vec![0; USB_MAX_INTERFACES as usize],
            interface_number: 0,
            strings: Vec::new(),
            capabilities: Vec::new(),
        }
    }

    fn get_device_descriptor(&self) -> Result<Vec<u8>> {
        if let Some(desc) = self.device_desc.as_ref() {
            Ok(desc.device_desc.as_bytes().to_vec())
        } else {
            bail!("Device descriptor not found");
        }
    }

    fn get_config_descriptor(&self, index: u32) -> Result<Vec<u8>> {
        let confs = self
            .device_desc
            .as_ref()
            .map(|desc| &desc.configs)
            .with_context(|| "Device descriptor not found")?;
        let conf = confs
            .get(index as usize)
            .with_context(|| format!("Config descriptor index {} is invalid", index))?;
        let mut config_desc = conf.config_desc;
        let mut iads = self.get_iads_descriptor(conf.iad_desc.as_ref())?;
        let mut ifs = self.get_interfaces_descriptor(conf.interfaces.as_ref())?;

        config_desc.wTotalLength =
            u16::from(config_desc.bLength) + iads.len() as u16 + ifs.len() as u16;

        let mut buf = config_desc.as_bytes().to_vec();
        buf.append(&mut iads);
        buf.append(&mut ifs);
        Ok(buf)
    }

    fn get_iads_descriptor(&self, iad_desc: &[Arc<UsbDescIAD>]) -> Result<Vec<u8>> {
        let mut iads = Vec::new();
        for iad in iad_desc {
            let mut buf = self.get_single_iad_descriptor(iad.as_ref())?;
            iads.append(&mut buf);
        }
        Ok(iads)
    }

    fn get_single_iad_descriptor(&self, iad: &UsbDescIAD) -> Result<Vec<u8>> {
        let mut buf = iad.iad_desc.as_bytes().to_vec();

        let mut ifs = self.get_interfaces_descriptor(iad.itfs.as_ref())?;
        buf.append(&mut ifs);

        Ok(buf)
    }

    fn get_interfaces_descriptor(&self, ifaces: &[Arc<UsbDescIface>]) -> Result<Vec<u8>> {
        let mut ifs = Vec::new();
        for iface in ifaces {
            let mut buf = self.get_single_interface_descriptor(iface.as_ref())?;
            ifs.append(&mut buf);
        }

        Ok(ifs)
    }

    fn get_single_interface_descriptor(&self, iface: &UsbDescIface) -> Result<Vec<u8>> {
        let desc = iface.interface_desc;
        let mut buf = desc.as_bytes().to_vec();
        for i in 0..iface.other_desc.len() {
            let desc = iface.other_desc[i].as_ref();
            for x in &desc.data {
                buf.push(*x);
            }
        }
        for i in 0..desc.bNumEndpoints as usize {
            let mut ep = self.get_endpoint_descriptor(iface.endpoints[i].as_ref())?;
            buf.append(&mut ep);
        }
        Ok(buf)
    }

    fn get_endpoint_descriptor(&self, ep: &UsbDescEndpoint) -> Result<Vec<u8>> {
        let desc = ep.endpoint_desc;
        let mut buf = desc.as_bytes().to_vec();
        buf.append(&mut ep.extra.clone());
        Ok(buf)
    }

    fn get_string_descriptor(&self, index: u32) -> Result<Vec<u8>> {
        if index == 0 {
            // Language ID
            let str: [u8; 4] = [4, 3, 9, 4];
            return Ok(str.to_vec());
        }
        let found_str = self
            .strings
            .get(index as usize)
            .with_context(|| format!("String descriptor index {} is invalid", index))?;
        let str_max_len = std::cmp::min(USB_STRING_MAX_LEN, found_str.len());
        let len = str_max_len as u8 * 2 + 2;
        let mut vec = vec![0_u8; len as usize];
        vec[0] = len;
        vec[1] = USB_DT_STRING;

        let mut pos = 2;
        for i in 0..str_max_len {
            vec[pos] = found_str.as_bytes()[i];
            vec[pos + 1] = 0;
            pos += 2;
        }
        Ok(vec)
    }

    fn get_device_qualifier_descriptor(&self) -> Result<Vec<u8>> {
        if self.device_desc.is_none() {
            bail!("device qualifier descriptor not found");
        }

        // SAFETY: device_desc has just been checked
        let device_desc = &self.device_desc.as_ref().unwrap().device_desc;
        let device_qualifier_desc = UsbDeviceQualifierDescriptor {
            bLength: USB_DT_DEVICE_QUALIFIER_SIZE,
            bDescriptorType: USB_DT_DEVICE_QUALIFIER,
            bcdUSB: device_desc.bcdUSB,
            bDeviceClass: device_desc.bDeviceClass,
            bDeviceSubClass: device_desc.bDeviceSubClass,
            bDeviceProtocol: device_desc.bDeviceProtocol,
            bMaxPacketSize0: device_desc.bMaxPacketSize0,
            bNumConfigurations: device_desc.bNumConfigurations,
            bReserved: 0,
        };

        Ok(device_qualifier_desc.as_bytes().to_vec())
    }

    fn get_debug_descriptor(&self) -> Result<Vec<u8>> {
        log::debug!("usb DEBUG descriptor");
        Ok(vec![])
    }

    fn get_bos_descriptor(&self, speed: u32) -> Result<Vec<u8>> {
        let mut total = u16::from(USB_DT_BOS_SIZE);
        let mut cap = Vec::new();
        let mut cap_num = 0;

        if speed == USB_SPEED_SUPER {
            let default_cap = if self.capabilities.is_empty() {
                vec![UsbSuperSpeedCapDescriptor {
                    bLength: USB_DT_SS_CAP_SIZE,
                    bDescriptorType: USB_DT_DEVICE_CAPABILITY,
                    bDevCapabilityType: USB_SS_DEVICE_CAP,
                    bmAttributes: 0,
                    wSpeedsSupported: USB_SS_DEVICE_SPEED_SUPPORTED_SUPER,
                    bFunctionalitySupport: USB_SS_DEVICE_FUNCTIONALITY_SUPPORT_SUPER,
                    bU1DevExitLat: 0xa,
                    wU2DevExitLat: 0x20,
                }]
            } else {
                Vec::new()
            };

            for desc in default_cap.iter().chain(self.capabilities.iter()) {
                let mut super_buf = (*desc).as_bytes().to_vec();
                cap_num += 1;
                total += super_buf.len() as u16;
                cap.append(&mut super_buf);
            }
        }

        let bos = UsbBOSDescriptor {
            bLength: USB_DT_BOS_SIZE,
            bDescriptorType: USB_DT_BOS,
            wTotalLength: total,
            bNumDeviceCaps: cap_num,
        };
        let mut buf = bos.as_bytes().to_vec();
        buf.append(&mut cap);
        Ok(buf)
    }

    fn find_interface(&self, nif: u32, alt: u32) -> Option<Arc<UsbDescIface>> {
        let conf = self.configuration_selected.as_ref()?;

        for i in 0..conf.iad_desc.len() {
            let ifaces = &conf.iad_desc[i].as_ref().itfs;
            for iface in ifaces {
                if u32::from(iface.interface_desc.bInterfaceNumber) == nif
                    && u32::from(iface.interface_desc.bAlternateSetting) == alt
                {
                    return Some(iface.clone());
                }
            }
        }
        for i in 0..conf.interfaces.len() {
            let iface = conf.interfaces[i].as_ref();
            if u32::from(iface.interface_desc.bInterfaceNumber) == nif
                && u32::from(iface.interface_desc.bAlternateSetting) == alt
            {
                return Some(conf.interfaces[i].clone());
            }
        }
        None
    }
}

impl Default for UsbDescriptor {
    fn default() -> Self {
        Self::new()
    }
}

/// USB descriptor ops including get/set descriptor.
pub trait UsbDescriptorOps {
    /// Get device/configuration/string descriptor.
    fn get_descriptor(&self, value: u32) -> Result<Vec<u8>>;

    /// Set configuration descriptor with the Configuration Value.
    fn set_config_descriptor(&mut self, v: u8) -> Result<()>;

    /// Set interface descriptor with the Interface and Alternate Setting.
    fn set_interface_descriptor(&mut self, index: u32, v: u32) -> Result<()>;

    /// Set super speed capability descriptors.
    #[cfg(feature = "usb_uas")]
    fn set_capability_descriptors(&mut self, caps: Vec<UsbSuperSpeedCapDescriptor>);

    /// Init all endpoint descriptors and reset the USB endpoint.
    fn init_endpoint(&mut self) -> Result<()>;

    /// Init descriptor with the device descriptor and string descriptors.
    fn init_descriptor(&mut self, desc: Arc<UsbDescDevice>, str: Vec<String>) -> Result<()>;
}

impl UsbDescriptorOps for UsbDeviceBase {
    fn get_descriptor(&self, value: u32) -> Result<Vec<u8>> {
        let desc_type = value >> USB_DESCRIPTOR_TYPE_SHIFT;
        let index = value & USB_DESCRIPTOR_INDEX_MASK;
        let vec = match desc_type as u8 {
            USB_DT_DEVICE => self.descriptor.get_device_descriptor()?,
            USB_DT_CONFIGURATION => self.descriptor.get_config_descriptor(index)?,
            USB_DT_STRING => self.descriptor.get_string_descriptor(index)?,
            USB_DT_DEVICE_QUALIFIER => self.descriptor.get_device_qualifier_descriptor()?,
            USB_DT_DEBUG => self.descriptor.get_debug_descriptor()?,
            USB_DT_BOS => self.descriptor.get_bos_descriptor(self.speed)?,
            _ => {
                bail!("Unknown descriptor type {}", desc_type);
            }
        };
        Ok(vec)
    }

    fn set_config_descriptor(&mut self, v: u8) -> Result<()> {
        if v == 0 {
            self.descriptor.interface_number = 0;
            self.descriptor.configuration_selected = None;
        } else {
            let desc = self
                .descriptor
                .device_desc
                .as_ref()
                .with_context(|| "Device Descriptor not found")?;
            let num = desc.device_desc.bNumConfigurations;
            let mut found = false;
            for i in 0..num as usize {
                if desc.configs[i].config_desc.bConfigurationValue == v {
                    self.descriptor.interface_number =
                        u32::from(desc.configs[i].config_desc.bNumInterfaces);
                    self.descriptor.configuration_selected = Some(desc.configs[i].clone());
                    found = true;
                }
            }
            if !found {
                bail!("Invalid bConfigurationValue {}", v);
            }
        }
        for i in 0..self.descriptor.interface_number {
            self.set_interface_descriptor(i, 0)?;
        }
        for i in self.descriptor.altsetting.iter_mut() {
            *i = 0;
        }
        for it in self.descriptor.interfaces.iter_mut() {
            *it = None;
        }
        Ok(())
    }

    fn set_interface_descriptor(&mut self, index: u32, v: u32) -> Result<()> {
        let iface = self.descriptor.find_interface(index, v).with_context(|| {
            format!(
                "Interface descriptor not found. index {} value {}",
                index, v
            )
        })?;
        self.descriptor.altsetting[index as usize] = v;
        self.descriptor.interfaces[index as usize] = Some(iface);
        self.init_endpoint()?;
        Ok(())
    }

    #[cfg(feature = "usb_uas")]
    fn set_capability_descriptors(&mut self, caps: Vec<UsbSuperSpeedCapDescriptor>) {
        self.descriptor.capabilities = caps;
    }

    fn init_endpoint(&mut self) -> Result<()> {
        self.reset_usb_endpoint();
        for i in 0..self.descriptor.interface_number {
            let iface = self.descriptor.interfaces[i as usize].as_ref();
            if iface.is_none() {
                continue;
            }
            let iface = iface.unwrap().clone();
            for e in 0..iface.interface_desc.bNumEndpoints {
                let in_direction = iface.endpoints[e as usize].endpoint_desc.bEndpointAddress
                    & USB_DIRECTION_DEVICE_TO_HOST
                    == USB_DIRECTION_DEVICE_TO_HOST;
                let ep = iface.endpoints[e as usize].endpoint_desc.bEndpointAddress
                    & USB_ENDPOINT_ADDRESS_NUMBER_MASK;
                let usb_ep = self.get_mut_endpoint(in_direction, ep);
                usb_ep.ep_type = iface.endpoints[e as usize].endpoint_desc.bmAttributes
                    & USB_ENDPOINT_ATTR_TRANSFER_TYPE_MASK;
                usb_ep
                    .set_max_packet_size(iface.endpoints[e as usize].endpoint_desc.wMaxPacketSize);
                let extra = &iface.endpoints[e as usize].extra;
                if !extra.is_empty()
                    && extra[1] == USB_DT_ENDPOINT_COMPANION
                    && extra[0] == USB_DT_SS_EP_COMP_SIZE
                {
                    usb_ep.set_max_streams(extra[3]);
                }
            }
        }
        Ok(())
    }

    fn init_descriptor(&mut self, device_desc: Arc<UsbDescDevice>, str: Vec<String>) -> Result<()> {
        device_desc
            .validate(&str)
            .with_context(|| format!("Invalid descriptors of the USB device {}", self.base.id))?;
        self.descriptor.device_desc = Some(device_desc);
        self.descriptor.strings = str;
        self.set_config_descriptor(0)?;
        Ok(())
    }
}

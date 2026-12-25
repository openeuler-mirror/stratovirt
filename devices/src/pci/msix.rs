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

use std::cmp::max;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex};

use anyhow::{bail, Context, Result};
use log::{error, warn};
use serde::{Deserialize, Serialize};
use vmm_sys_util::eventfd::EventFd;

use crate::pci::config::{CapId, RegionType, MINIMUM_BAR_SIZE_FOR_MMIO};
use crate::pci::{
    le_read_u16, le_read_u32, le_read_u64, le_write_u16, le_write_u32, le_write_u64, PciBus,
    PciDevBase,
};
use crate::{convert_bus_ref, MsiIrqManager, PCI_BUS};
use address_space::{GuestAddress, Region, RegionOps};
use migration::{DeviceStateDesc, MigrationError, MigrationHook, MigrationManager, StateTransfer};
use migration_derive::DescSerde;
use util::num_ops::{ranges_overlap, round_up};

pub const MSIX_TABLE_ENTRY_SIZE: u16 = 16;
pub const MSIX_TABLE_SIZE_MAX: u16 = 0x7ff;
const MSIX_TABLE_VEC_CTL: u16 = 0x0c;
const MSIX_TABLE_MASK_BIT: u8 = 0x01;
pub const MSIX_TABLE_BIR: u16 = 0x07;
pub const MSIX_TABLE_OFFSET: u32 = 0xffff_fff8;
const MSIX_MSG_UPPER_ADDR: u16 = 0x04;
const MSIX_MSG_DATA: u16 = 0x08;

pub const MSIX_CAP_CONTROL: u8 = 0x02;
pub const MSIX_CAP_ENABLE: u16 = 0x8000;
pub const MSIX_CAP_FUNC_MASK: u16 = 0x4000;
pub const MSIX_CAP_SIZE: u8 = 12;
pub const MSIX_CAP_ID: u8 = 0x11;
pub const MSIX_CAP_TABLE: u8 = 0x04;
const MSIX_CAP_PBA: u8 = 0x08;

/// Basic data for msi vector.
#[derive(Copy, Clone, Default)]
pub struct MsiVector {
    pub msg_addr_lo: u32,
    pub msg_addr_hi: u32,
    pub msg_data: u32,
    pub masked: bool,
    #[cfg(target_arch = "aarch64")]
    pub dev_id: u32,
}

/// MSI-X message structure.
#[derive(Copy, Clone)]
pub struct Message {
    /// Lower 32bit address of MSI-X address.
    pub address_lo: u32,
    /// Higher 32bit address of MSI-X address.
    pub address_hi: u32,
    /// MSI-X data.
    pub data: u32,
}

/// GSI information for routing msix.
struct GsiMsiRoute {
    irq_fd: Arc<EventFd>,
    gsi: i32,
    msg: Message,
}

/// The state of msix device.
#[repr(C)]
#[derive(Clone, DescSerde, Deserialize, Serialize)]
#[desc_version(current_version = "0.1.0")]
pub struct MsixState {
    table: Vec<u8>,
    pba: Vec<u8>,
    func_masked: bool,
    enabled: bool,
    msix_cap_offset: u16,
    dev_id: u16,
}

/// MSI-X structure.
pub struct Msix {
    /// MSI-X table.
    pub table: Vec<u8>,
    pba: Vec<u8>,
    pub func_masked: bool,
    pub enabled: bool,
    pub msix_cap_offset: u16,
    pub dev_id: Arc<AtomicU16>,
    /// Maintains a list of GSI with irqfds that are registered to kvm.
    gsi_msi_routes: HashMap<u16, GsiMsiRoute>,
    pub msi_irq_manager: Option<Arc<dyn MsiIrqManager>>,
}

impl Msix {
    /// Construct a new MSI-X structure.
    ///
    /// # Arguments
    ///
    /// * `table_size` - Size in bytes of MSI-X table.
    /// * `pba_size` - Size in bytes of MSI-X PBA.
    /// * `msix_cap_offset` - Offset of MSI-X capability in configuration space.
    /// * `dev_id` - Dev_id for device.
    pub fn new(
        table_size: u32,
        pba_size: u32,
        msix_cap_offset: u16,
        dev_id: Arc<AtomicU16>,
        msi_irq_manager: Option<Arc<dyn MsiIrqManager>>,
    ) -> Self {
        let mut msix = Msix {
            table: vec![0; table_size as usize],
            pba: vec![0; pba_size as usize],
            func_masked: true,
            enabled: true,
            msix_cap_offset,
            dev_id,
            gsi_msi_routes: HashMap::new(),
            msi_irq_manager,
        };
        msix.mask_all_vectors();
        msix
    }

    pub fn reset(&mut self) {
        self.table.fill(0);
        self.pba.fill(0);
        self.func_masked = true;
        self.enabled = true;
        self.mask_all_vectors();
    }

    pub fn is_enabled(&self, config: &[u8]) -> bool {
        let offset: usize = self.msix_cap_offset as usize + MSIX_CAP_CONTROL as usize;
        // Treat a restored out-of-range cap offset as not enabled.
        let Ok(msix_ctl) = le_read_u16(config, offset) else {
            return false;
        };
        if msix_ctl & MSIX_CAP_ENABLE > 0 {
            return true;
        }
        false
    }

    pub fn is_func_masked(&self, config: &[u8]) -> bool {
        let offset: usize = self.msix_cap_offset as usize + MSIX_CAP_CONTROL as usize;
        // Treat a restored out-of-range cap offset as masked.
        let Ok(msix_ctl) = le_read_u16(config, offset) else {
            return true;
        };
        if msix_ctl & MSIX_CAP_FUNC_MASK > 0 {
            return true;
        }
        false
    }

    fn mask_all_vectors(&mut self) {
        let nr_vectors: usize = self.table.len() / MSIX_TABLE_ENTRY_SIZE as usize;
        for v in 0..nr_vectors {
            let offset: usize = v * MSIX_TABLE_ENTRY_SIZE as usize + MSIX_TABLE_VEC_CTL as usize;
            self.table[offset] |= MSIX_TABLE_MASK_BIT;
        }
    }

    pub fn is_vector_masked(&self, vector: u16) -> bool {
        if !self.enabled || self.func_masked {
            return true;
        }

        let offset = (vector * MSIX_TABLE_ENTRY_SIZE + MSIX_TABLE_VEC_CTL) as usize;
        if self.table[offset] & MSIX_TABLE_MASK_BIT == 0 {
            return false;
        }
        true
    }

    fn is_vector_pending(&self, vector: u16) -> bool {
        let offset: usize = vector as usize / 64;
        let pending_bit: u64 = 1 << (u64::from(vector) % 64);
        let value = le_read_u64(&self.pba, offset).unwrap();
        if value & pending_bit > 0 {
            return true;
        }
        false
    }

    fn set_pending_vector(&mut self, vector: u16) {
        let offset: usize = vector as usize / 64;
        let pending_bit: u64 = 1 << (u64::from(vector) % 64);
        let old_val = le_read_u64(&self.pba, offset).unwrap();
        le_write_u64(&mut self.pba, offset, old_val | pending_bit).unwrap();
    }

    fn clear_pending_vector(&mut self, vector: u16) {
        let offset: usize = vector as usize / 64;
        let pending_bit: u64 = !(1 << (u64::from(vector) % 64));
        let old_val = le_read_u64(&self.pba, offset).unwrap();
        le_write_u64(&mut self.pba, offset, old_val & pending_bit).unwrap();
    }

    pub fn clear_pending_vectors(&mut self) {
        let max_vector_nr = self.table.len() as u16 / MSIX_TABLE_ENTRY_SIZE;
        for v in 0..max_vector_nr {
            self.clear_pending_vector(v);
        }
    }

    fn update_irq_routing(&mut self, vector: u16, is_masked: bool) -> Result<()> {
        let entry = self.get_message(vector);
        let route = if let Some(route) = self.gsi_msi_routes.get_mut(&vector) {
            route
        } else {
            return Ok(());
        };

        let msix_vector = MsiVector {
            msg_addr_lo: entry.address_lo,
            msg_addr_hi: entry.address_hi,
            msg_data: entry.data,
            masked: false,
            #[cfg(target_arch = "aarch64")]
            dev_id: u32::from(self.dev_id.load(Ordering::Acquire)),
        };

        let irq_manager = self.msi_irq_manager.as_ref().unwrap();

        if is_masked {
            irq_manager.unregister_irqfd(route.irq_fd.clone(), route.gsi as u32)?;
        } else {
            let msg = &route.msg;
            if msg.data != entry.data
                || msg.address_lo != entry.address_lo
                || msg.address_hi != entry.address_hi
            {
                irq_manager.update_route_table(route.gsi as u32, msix_vector)?;
                route.msg = entry;
            }

            irq_manager.register_irqfd(route.irq_fd.clone(), route.gsi as u32)?;
        }
        Ok(())
    }

    pub fn register_irqfd(&mut self, vector: u16, call_fd: Arc<EventFd>) -> Result<()> {
        if vector as usize >= self.table.len() / MSIX_TABLE_ENTRY_SIZE as usize {
            bail!("Invalid msix vector {}", vector);
        }
        let entry = self.get_message(vector);
        let msix_vector = MsiVector {
            msg_addr_lo: entry.address_lo,
            msg_addr_hi: entry.address_hi,
            msg_data: entry.data,
            masked: false,
            #[cfg(target_arch = "aarch64")]
            dev_id: u32::from(self.dev_id.load(Ordering::Acquire)),
        };

        let irq_manager = self.msi_irq_manager.as_ref().unwrap();

        let gsi = irq_manager.allocate_irq(msix_vector)?;
        irq_manager.register_irqfd(call_fd.clone(), gsi)?;

        let gsi_route = GsiMsiRoute {
            irq_fd: call_fd,
            gsi: gsi as i32,
            msg: entry,
        };
        self.gsi_msi_routes.insert(vector, gsi_route);
        Ok(())
    }

    pub fn unregister_irqfd(&mut self) -> Result<()> {
        let irq_manager = &self.msi_irq_manager.as_ref().unwrap();
        for (_, route) in self.gsi_msi_routes.iter() {
            irq_manager.unregister_irqfd(route.irq_fd.clone(), route.gsi as u32)?;
            irq_manager.release_irq(route.gsi as u32)?;
        }
        self.gsi_msi_routes.clear();
        Ok(())
    }

    fn register_memory_region(
        msix: Arc<Mutex<Self>>,
        region: &Region,
        dev_id: Arc<AtomicU16>,
        table_offset: u64,
        pba_offset: u64,
    ) -> Result<()> {
        let locked_msix = msix.lock().unwrap();
        let table_size = locked_msix.table.len() as u64;
        let pba_size = locked_msix.pba.len() as u64;

        let cloned_msix = msix.clone();
        let table_read = move |data: &mut [u8], _addr: GuestAddress, offset: u64| -> bool {
            let offset = offset as usize;
            if offset
                .checked_add(data.len())
                .filter(|&sum| sum <= cloned_msix.lock().unwrap().table.len())
                .is_none()
            {
                error!(
                    "It's forbidden to read out of the msix table(size: {}), with offset of {} and size of {}",
                    cloned_msix.lock().unwrap().table.len(),
                    offset,
                    data.len()
                );
                return false;
            }
            data.copy_from_slice(&cloned_msix.lock().unwrap().table[offset..(offset + data.len())]);
            true
        };
        let cloned_msix = msix.clone();
        let table_write = move |data: &[u8], _addr: GuestAddress, offset: u64| -> bool {
            let offset = offset as usize;
            if offset
                .checked_add(data.len())
                .filter(|&sum| sum <= cloned_msix.lock().unwrap().table.len())
                .is_none()
                || data.len() != 4
            {
                error!(
                    "It's forbidden to write out of the msix table(size: {}), with offset of {} and size of {}",
                    cloned_msix.lock().unwrap().table.len(),
                    offset,
                    data.len()
                );
                return false;
            }
            let mut locked_msix = cloned_msix.lock().unwrap();
            let vector: u16 = offset as u16 / MSIX_TABLE_ENTRY_SIZE;
            let was_masked: bool = locked_msix.is_vector_masked(vector);
            locked_msix.table[offset..(offset + 4)].copy_from_slice(data);

            let is_masked: bool = locked_msix.is_vector_masked(vector);
            if was_masked != is_masked {
                if let Err(e) = locked_msix.update_irq_routing(vector, is_masked) {
                    error!("Failed to update irq routing: {:?}", e);
                    return false;
                }
            }

            // Clear the pending vector just when it is pending. Otherwise, it
            // will cause unknown error.
            if was_masked && !is_masked && locked_msix.is_vector_pending(vector) {
                locked_msix.clear_pending_vector(vector);
                locked_msix.notify(vector, dev_id.load(Ordering::Acquire));
            }

            true
        };
        let table_region_ops = RegionOps {
            read: Arc::new(table_read),
            write: Arc::new(table_write),
        };
        let table_region = Region::init_io_region(table_size, table_region_ops, "MsixTable");
        region
            .add_subregion(table_region, table_offset)
            .with_context(|| "Failed to register MSI-X table region.")?;

        let cloned_msix = msix.clone();
        let pba_read = move |data: &mut [u8], _addr: GuestAddress, offset: u64| -> bool {
            let offset = offset as usize;
            if offset
                .checked_add(data.len())
                .filter(|&sum| sum <= cloned_msix.lock().unwrap().pba.len())
                .is_none()
            {
                error!(
                    "Fail to read msi pba, illegal data length {}, offset {}",
                    data.len(),
                    offset
                );
                return false;
            }
            data.copy_from_slice(&cloned_msix.lock().unwrap().pba[offset..(offset + data.len())]);
            true
        };
        let pba_write = move |_data: &[u8], _addr: GuestAddress, _offset: u64| -> bool { true };
        let pba_region_ops = RegionOps {
            read: Arc::new(pba_read),
            write: Arc::new(pba_write),
        };
        let pba_region = Region::init_io_region(pba_size, pba_region_ops, "MsixPba");
        region
            .add_subregion(pba_region, pba_offset)
            .with_context(|| "Failed to register MSI-X PBA region.")?;

        Ok(())
    }

    pub fn get_message(&self, vector: u16) -> Message {
        let entry_offset: u16 = vector * MSIX_TABLE_ENTRY_SIZE;
        let mut offset = entry_offset as usize;
        let address_lo = le_read_u32(&self.table, offset).unwrap();
        offset = (entry_offset + MSIX_MSG_UPPER_ADDR) as usize;
        let address_hi = le_read_u32(&self.table, offset).unwrap();
        offset = (entry_offset + MSIX_MSG_DATA) as usize;
        let data = le_read_u32(&self.table, offset).unwrap();

        Message {
            address_lo,
            address_hi,
            data,
        }
    }

    pub fn send_msix(&self, vector: u16, dev_id: u16) {
        let msg = self.get_message(vector);

        let msix_vector = MsiVector {
            msg_addr_lo: msg.address_lo,
            msg_addr_hi: msg.address_hi,
            msg_data: msg.data,
            masked: false,
            #[cfg(target_arch = "aarch64")]
            dev_id: u32::from(dev_id),
        };

        let irq_manager = self.msi_irq_manager.as_ref().unwrap();
        if let Err(e) = irq_manager.trigger(None, msix_vector, u32::from(dev_id)) {
            error!("Send msix error: {:?}", e);
        };
    }

    pub fn notify(&mut self, vector: u16, dev_id: u16) {
        if vector >= self.table.len() as u16 / MSIX_TABLE_ENTRY_SIZE {
            warn!("Invalid msix vector {}.", vector);
            return;
        }

        if self.is_vector_masked(vector) {
            self.set_pending_vector(vector);
            return;
        }

        self.send_msix(vector, dev_id);
    }

    pub fn write_config(&mut self, config: &[u8], dev_id: u16, offset: usize, data: &[u8]) {
        let len = data.len();
        let msix_cap_control_off: usize = self.msix_cap_offset as usize + MSIX_CAP_CONTROL as usize;
        // Only care about the bits Masked(14) & Enabled(15) in msix control register.
        // SAFETY: msix_cap_control_off is less than u16::MAX.
        // Offset and len have been checked in call function PciConfig::write.
        if !ranges_overlap(offset, len, msix_cap_control_off + 1, 1).unwrap() {
            return;
        }

        let masked: bool = self.is_func_masked(config);
        let enabled: bool = self.is_enabled(config);
        trace::msix_write_config(self.dev_id.load(Ordering::Relaxed), masked, enabled);

        let mask_state_changed = !((self.func_masked == masked) && (self.enabled == enabled));

        self.func_masked = masked;
        self.enabled = enabled;

        if mask_state_changed && (self.enabled && !self.func_masked) {
            let max_vectors_nr: u16 = self.table.len() as u16 / MSIX_TABLE_ENTRY_SIZE;
            for v in 0..max_vectors_nr {
                if !self.is_vector_masked(v) && self.is_vector_pending(v) {
                    self.clear_pending_vector(v);
                    self.send_msix(v, dev_id);
                }
            }
        }
    }
}

impl StateTransfer for Msix {
    fn get_state_vec(&self) -> Result<Vec<u8>> {
        let state = MsixState {
            table: self.table.clone(),
            pba: self.pba.clone(),
            func_masked: self.func_masked,
            enabled: self.enabled,
            msix_cap_offset: self.msix_cap_offset,
            dev_id: self.dev_id.load(Ordering::Acquire),
        };

        Ok(serde_json::to_vec(&state)?)
    }

    fn set_state_mut(&mut self, state: &[u8], _version: u32) -> Result<()> {
        let msix_state: MsixState = serde_json::from_slice(state)
            .with_context(|| MigrationError::FromBytesError("MsixState"))?;

        // The restored table must match this device's MSI-X geometry, so vector
        // lookups and the PBA stay within the buffers sized at init.
        if msix_state.table.len() != self.table.len() || msix_state.pba.len() != self.pba.len() {
            bail!(
                "Invalid msix state length: table {}, pba {}, expected {} and {}",
                msix_state.table.len(),
                msix_state.pba.len(),
                self.table.len(),
                self.pba.len()
            );
        }

        self.table = msix_state.table.clone();
        self.pba = msix_state.pba.clone();
        self.func_masked = msix_state.func_masked;
        self.enabled = msix_state.enabled;
        self.msix_cap_offset = msix_state.msix_cap_offset;
        self.dev_id = Arc::new(AtomicU16::new(msix_state.dev_id));

        Ok(())
    }

    fn get_device_alias(&self) -> u64 {
        MigrationManager::get_desc_alias(&MsixState::descriptor().name).unwrap_or(!0)
    }
}

impl MigrationHook for Msix {
    fn resume(&mut self) -> Result<()> {
        if self.enabled && !self.func_masked {
            for vector in 0..self.table.len() as u16 / MSIX_TABLE_ENTRY_SIZE {
                if self.is_vector_masked(vector) {
                    continue;
                }

                let msg = self.get_message(vector);

                // update and commit irq routing
                let msi_vector = MsiVector {
                    msg_addr_hi: msg.address_hi,
                    msg_addr_lo: msg.address_lo,
                    msg_data: msg.data,
                    masked: false,
                    #[cfg(target_arch = "aarch64")]
                    dev_id: u32::from(self.dev_id.load(Ordering::Acquire)),
                };
                let irq_manager = self.msi_irq_manager.as_ref().unwrap();
                irq_manager.allocate_irq(msi_vector)?;

                if self.is_vector_pending(vector) {
                    self.clear_pending_vector(vector);
                    self.send_msix(vector, self.dev_id.load(Ordering::Acquire));
                }
            }
        }

        Ok(())
    }
}

/// MSI-X initialization.
///
/// # Arguments
///
/// * `pcidev_base ` - The Base of PCI device
/// * `bar_id` - BAR id.
/// * `vector_nr` - The number of vector.
/// * `dev_id` - Dev id.
/// * `parent_region` - Parent region which the MSI-X region registered. If none, registered in BAR.
/// * `offset_opt` - Offset of table(table_offset) and Offset of pba(pba_offset). Set the
///   table_offset and pba_offset together.
pub fn init_msix(
    pcidev_base: &mut PciDevBase,
    bar_id: usize,
    vector_nr: u32,
    dev_id: Arc<AtomicU16>,
    parent_region: Option<&Region>,
    offset_opt: Option<(u32, u32)>,
) -> Result<()> {
    let config = &mut pcidev_base.config;
    let parent_bus = pcidev_base.base.parent.as_ref().unwrap();
    if vector_nr == 0 || vector_nr > u32::from(MSIX_TABLE_SIZE_MAX) + 1 {
        bail!(
            "invalid msix vectors, which should be in [1, {}]",
            MSIX_TABLE_SIZE_MAX + 1
        );
    }

    let msix_cap_offset: usize = config.add_pci_cap(CapId::Msix as u8, MSIX_CAP_SIZE as usize)?;
    let mut offset: usize = msix_cap_offset + MSIX_CAP_CONTROL as usize;
    le_write_u16(&mut config.config, offset, vector_nr as u16 - 1)?;
    le_write_u16(
        &mut config.write_mask,
        offset,
        MSIX_CAP_FUNC_MASK | MSIX_CAP_ENABLE,
    )?;
    offset = msix_cap_offset + MSIX_CAP_TABLE as usize;
    let table_size = vector_nr * u32::from(MSIX_TABLE_ENTRY_SIZE);
    let pba_size = ((round_up(u64::from(vector_nr), 64).unwrap() / 64) * 8) as u32;
    let (table_offset, pba_offset) = offset_opt.unwrap_or((0, table_size));
    if ranges_overlap(
        table_offset as usize,
        table_size as usize,
        pba_offset as usize,
        pba_size as usize,
    )
    .unwrap()
    {
        bail!("msix table and pba table overlapped.");
    }
    le_write_u32(&mut config.config, offset, table_offset | bar_id as u32)?;
    offset = msix_cap_offset + MSIX_CAP_PBA as usize;
    le_write_u32(&mut config.config, offset, pba_offset | bar_id as u32)?;

    let msi_irq_manager = if let Some(bus) = parent_bus.upgrade() {
        PCI_BUS!(bus, locked_bus, pci_bus);
        pci_bus.get_msi_irq_manager()
    } else {
        error!("Msi irq controller is none");
        None
    };

    let msix = Arc::new(Mutex::new(Msix::new(
        table_size,
        pba_size,
        msix_cap_offset as u16,
        dev_id.clone(),
        msi_irq_manager,
    )));
    if let Some(region) = parent_region {
        Msix::register_memory_region(
            msix.clone(),
            region,
            dev_id,
            u64::from(table_offset),
            u64::from(pba_offset),
        )?;
    } else {
        let mut bar_size = u64::from(table_size + pba_size).next_power_of_two();
        bar_size = max(bar_size, MINIMUM_BAR_SIZE_FOR_MMIO as u64);
        let region = Region::init_container_region(bar_size, "Msix_region");
        Msix::register_memory_region(
            msix.clone(),
            &region,
            dev_id,
            u64::from(table_offset),
            u64::from(pba_offset),
        )?;
        config.register_bar(bar_id, region, RegionType::Mem32Bit, false, bar_size)?;
    }

    config.msix = Some(msix.clone());

    #[cfg(not(test))]
    MigrationManager::register_device_instance(MsixState::descriptor(), msix, &pcidev_base.base.id);

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicBool;

    use super::*;
    use crate::pci::config::{PciConfig, PCI_CONFIG_SPACE_SIZE};
    use crate::pci::host::tests::create_pci_host;
    use crate::{Device, DeviceBase};

    #[test]
    fn test_init_msix() {
        let pci_host = create_pci_host();
        let locked_pci_host = pci_host.lock().unwrap();
        let root_bus = Arc::downgrade(&locked_pci_host.child_bus().unwrap());
        let mut base = PciDevBase {
            base: DeviceBase::new("msix".to_string(), false, Some(root_bus)),
            config: PciConfig::new(1, PCI_CONFIG_SPACE_SIZE, 2),
            devfn: 1,
            bme: Arc::new(AtomicBool::new(false)),
        };
        // Too many vectors.
        assert!(init_msix(
            &mut base,
            0,
            u32::from(MSIX_TABLE_SIZE_MAX) + 2,
            Arc::new(AtomicU16::new(0)),
            None,
            None,
        )
        .is_err());

        // No vector.
        assert!(init_msix(&mut base, 0, 0, Arc::new(AtomicU16::new(0)), None, None,).is_err());

        init_msix(&mut base, 1, 2, Arc::new(AtomicU16::new(0)), None, None).unwrap();
        let pci_config = base.config;
        let msix_cap_start = 64_u8;
        assert_eq!(pci_config.last_cap_end, 64 + u16::from(MSIX_CAP_SIZE));
        // Capabilities pointer
        assert_eq!(pci_config.config[0x34], msix_cap_start);
        assert_eq!(
            pci_config.config[msix_cap_start as usize],
            CapId::Msix as u8
        );
        // Capabilities list in Status Register.
        assert!(pci_config.config[0x06] & 0x10 > 0);
        // Message control register.
        assert_eq!(
            le_read_u16(&pci_config.config, msix_cap_start as usize + 2).unwrap(),
            1
        );
        // Table BIR.
        assert_eq!(pci_config.config[msix_cap_start as usize + 4] & 0x7, 1);
        // PBA BIR.
        assert_eq!(pci_config.config[msix_cap_start as usize + 8] & 0x7, 1);
    }

    #[test]
    fn test_mask_vectors() {
        let nr_vector = 2_u32;
        let mut msix = Msix::new(
            nr_vector * u32::from(MSIX_TABLE_ENTRY_SIZE),
            64,
            64,
            Arc::new(AtomicU16::new(0)),
            None,
        );

        assert!(msix.table[MSIX_TABLE_VEC_CTL as usize] & MSIX_TABLE_MASK_BIT > 0);
        assert!(
            msix.table[(MSIX_TABLE_ENTRY_SIZE + MSIX_TABLE_VEC_CTL) as usize] & MSIX_TABLE_MASK_BIT
                > 0
        );
        assert!(msix.is_vector_masked(0));
        msix.func_masked = false;
        assert!(msix.is_vector_masked(1));
        msix.table[(MSIX_TABLE_ENTRY_SIZE + MSIX_TABLE_VEC_CTL) as usize] &= !MSIX_TABLE_MASK_BIT;
        assert!(!msix.is_vector_masked(1));
    }

    #[test]
    fn test_restore_rejects_invalid_table_or_pba() {
        let mut msix = Msix::new(32, 8, 64, Arc::new(AtomicU16::new(0)), None);
        let state = |table_len: usize, pba_len: usize| MsixState {
            table: vec![0; table_len],
            pba: vec![0; pba_len],
            func_masked: true,
            enabled: true,
            msix_cap_offset: 64,
            dev_id: 0,
        };

        // Table and PBA must match this device's vector count.
        let short_table = serde_json::to_vec(&state(16, 8)).unwrap();
        assert!(msix.set_state_mut(&short_table, 0).is_err());

        let short_pba = serde_json::to_vec(&state(32, 7)).unwrap();
        assert!(msix.set_state_mut(&short_pba, 0).is_err());

        let valid = serde_json::to_vec(&state(32, 8)).unwrap();
        assert!(msix.set_state_mut(&valid, 0).is_ok());

        // Vectors past the table must be rejected before indexing it.
        let call_fd = Arc::new(EventFd::new(0).unwrap());
        assert!(msix.register_irqfd(2, call_fd).is_err());
    }

    #[test]
    fn test_pending_vectors() {
        let mut msix = Msix::new(
            u32::from(MSIX_TABLE_ENTRY_SIZE),
            64,
            64,
            Arc::new(AtomicU16::new(0)),
            None,
        );

        msix.set_pending_vector(0);
        assert!(msix.is_vector_pending(0));
        msix.clear_pending_vector(0);
        assert!(!msix.is_vector_pending(0));
    }

    #[test]
    fn test_get_message() {
        let mut msix = Msix::new(
            u32::from(MSIX_TABLE_ENTRY_SIZE),
            64,
            64,
            Arc::new(AtomicU16::new(0)),
            None,
        );
        le_write_u32(&mut msix.table, 0, 0x1000_0000).unwrap();
        le_write_u32(&mut msix.table, 4, 0x2000_0000).unwrap();
        le_write_u32(&mut msix.table, 8, 0x3000_0000).unwrap();

        let msg = msix.get_message(0);
        assert_eq!(msg.address_lo, 0x1000_0000);
        assert_eq!(msg.address_hi, 0x2000_0000);
        assert_eq!(msg.data, 0x3000_0000);
    }

    #[test]
    fn test_write_config() {
        let pci_host = create_pci_host();
        let locked_pci_host = pci_host.lock().unwrap();
        let root_bus = Arc::downgrade(&locked_pci_host.child_bus().unwrap());
        let mut base = PciDevBase {
            base: DeviceBase::new("msix".to_string(), false, Some(root_bus)),
            config: PciConfig::new(1, PCI_CONFIG_SPACE_SIZE, 2),
            devfn: 1,
            bme: Arc::new(AtomicBool::new(false)),
        };
        init_msix(&mut base, 0, 2, Arc::new(AtomicU16::new(0)), None, None).unwrap();
        let msix = base.config.msix.as_ref().unwrap();
        let mut locked_msix = msix.lock().unwrap();
        locked_msix.enabled = false;
        let offset = locked_msix.msix_cap_offset as usize + MSIX_CAP_CONTROL as usize;
        let val = le_read_u16(&base.config.config, offset).unwrap();
        le_write_u16(&mut base.config.config, offset, val | MSIX_CAP_ENABLE).unwrap();
        locked_msix.set_pending_vector(0);
        locked_msix.write_config(
            &base.config.config,
            0,
            offset,
            &[0, val as u8 | MSIX_CAP_ENABLE as u8],
        );

        assert!(!locked_msix.func_masked);
        assert!(locked_msix.enabled);
    }
}

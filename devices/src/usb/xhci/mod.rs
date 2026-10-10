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

pub mod xhci_async;
pub mod xhci_base_device;
pub mod xhci_controller;
#[cfg(target_arch = "aarch64")]
pub mod xhci_mmio;
pub mod xhci_pci;
pub mod xhci_regs;
pub mod xhci_trb;

mod xhci_ring;

use std::sync::Arc;

use anyhow::{Context, Result};
use byteorder::{ByteOrder, LittleEndian};

use address_space::{AddressAttr, AddressSpace, GuestAddress};

// DMA read/write helpers.
pub fn dma_read_bytes(
    addr_space: &Arc<AddressSpace>,
    addr: GuestAddress,
    mut buf: &mut [u8],
) -> Result<()> {
    let len = buf.len() as u64;
    addr_space
        .read(&mut buf, addr, len, AddressAttr::Ram)
        .with_context(|| {
            format!(
                "Failed to read dma memory at gpa=0x{:x} len=0x{:x}",
                addr.0, len
            )
        })?;
    Ok(())
}

pub fn dma_write_bytes(
    addr_space: &Arc<AddressSpace>,
    addr: GuestAddress,
    buf: &[u8],
) -> Result<()> {
    addr_space
        .write_bytes(buf, addr, AddressAttr::Ram)
        .with_context(|| {
            format!(
                "Failed to write dma memory at gpa=0x{:x} len=0x{:x}",
                addr.0,
                buf.len()
            )
        })?;
    Ok(())
}

fn dma_read_u64(addr_space: &Arc<AddressSpace>, addr: GuestAddress, data: &mut u64) -> Result<()> {
    let mut tmp = [0_u8; 8];
    dma_read_bytes(addr_space, addr, &mut tmp)?;
    *data = LittleEndian::read_u64(&tmp);
    Ok(())
}

pub fn dma_read_u32(
    addr_space: &Arc<AddressSpace>,
    addr: GuestAddress,
    buf: &mut [u32],
) -> Result<()> {
    dma_read_bytes(addr_space, addr, bytemuck::cast_slice_mut(buf))?;
    #[cfg(target_endian = "big")]
    for v in buf.iter_mut() {
        *v = u32::from_le(*v);
    }
    Ok(())
}

pub fn dma_write_u32(
    addr_space: &Arc<AddressSpace>,
    addr: GuestAddress,
    buf: &[u32],
) -> Result<()> {
    if buf.is_empty() {
        return Ok(());
    }

    #[cfg(target_endian = "little")]
    {
        dma_write_bytes(addr_space, addr, bytemuck::cast_slice(buf))
    }

    #[cfg(target_endian = "big")]
    {
        let mut tmp = vec![0_u8; std::mem::size_of_val(buf)];
        LittleEndian::write_u32_into(buf, &mut tmp);
        dma_write_bytes(addr_space, addr, &tmp)
    }
}

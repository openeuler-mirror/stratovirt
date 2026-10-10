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

use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use acpi::{
    AmlActiveLevel, AmlAddressSpaceDecode, AmlBuilder, AmlCacheable, AmlDevice, AmlEdgeLevel,
    AmlExtendedInterrupt, AmlIntShare, AmlInteger, AmlNameDecl, AmlQWordDesc, AmlReadAndWrite,
    AmlResTemplate, AmlResourceUsage, AmlScopeBuilder, AmlString,
};
use anyhow::{bail, Context, Result};
use clap::Parser;
use serde::{Deserialize, Serialize};

use super::xhci_base_device::{XhciBaseDevice, XhciConfig, XHCI_REGION_SIZE};
use super::xhci_controller::{XhciController, XhciDevState};
use crate::sysbus::{SysBus, SysBusDevBase, SysBusDevOps, SysBusDevType};
use crate::{convert_bus_mut, Device, DeviceBase, MUT_SYS_BUS};
use address_space::{AddressSpace, GuestAddress};
use migration::{DeviceStateDesc, MigrationHook, MigrationManager, StateTransfer};
use migration_derive::DescSerde;
use util::gen_base_func;

/// MMIO-specific configuration; controller options are shared with PCI.
#[derive(Parser, Clone, Debug)]
#[command(no_binary_name(true))]
pub struct XhciMmioConfig {
    #[arg(long)]
    pub classtype: String,
    #[command(flatten)]
    pub controller: XhciConfig,
}

/// XHCI mmio device which can be attached to system bus.
pub struct XhciMmioDevice {
    base: SysBusDevBase,
    xhci_base: XhciBaseDevice,
}

#[derive(Clone, DescSerde, Serialize, Deserialize)]
#[desc_version(current_version = "0.1.0")]
struct XhciMmioState {
    dev_state: XhciDevState,
}

impl XhciMmioDevice {
    pub fn new(
        config: &XhciMmioConfig,
        mem: &Arc<AddressSpace>,
        sysbus: &Arc<Mutex<SysBus>>,
    ) -> Result<Self> {
        let mut dev = Self {
            base: SysBusDevBase {
                base: DeviceBase::new(config.controller.id.clone(), false, None),
                dev_type: SysBusDevType::Xhci,
                ..Default::default()
            },
            xhci_base: XhciBaseDevice::new(
                &config.controller,
                mem,
                &Arc::new(AtomicBool::new(true)),
            )?,
        };

        let region_base = sysbus
            .lock()
            .unwrap()
            .allocate_region_base(XHCI_REGION_SIZE)?;
        dev.set_sys_resource(sysbus, region_base, XHCI_REGION_SIZE, "XhciMmio")?;
        dev.set_parent_bus(sysbus.clone());

        Ok(dev)
    }

    #[inline]
    pub fn controller(&self) -> &Arc<Mutex<XhciController>> {
        &self.xhci_base.controller
    }
}

impl Device for XhciMmioDevice {
    gen_base_func!(device_base, device_base_mut, DeviceBase, base.base);

    fn realize(mut self) -> Result<Arc<Mutex<Self>>> {
        let irq = self.base.irq_state.clone();
        self.controller()
            .lock()
            .unwrap()
            .set_interrupt_ops(Arc::new(move |_, level| {
                let result = if level != 0 {
                    irq.raise_irq()
                } else {
                    irq.lower_irq()
                };
                if let Err(e) = result {
                    log::error!("Failed to update XHCI MMIO interrupt: {:?}", e);
                }
                // Keep IMAN.IP pending until the guest acknowledges the level interrupt.
                false
            }));
        self.xhci_base.realize()?;
        let region = self.xhci_base.mem_region.clone();
        let bus = self
            .parent_bus()
            .unwrap()
            .upgrade()
            .context("XHCI system bus is gone")?;
        let name = self.name();
        let dev = Arc::new(Mutex::new(self));
        {
            MUT_SYS_BUS!(bus, locked_bus, sysbus);
            sysbus.attach_device_with_region(&dev, region)?;
        }
        MigrationManager::register_device_instance(XhciMmioState::descriptor(), dev.clone(), &name);
        Ok(dev)
    }

    fn reset(&mut self, _reset_child_device: bool) -> Result<()> {
        self.controller().lock().unwrap().reset();
        self.base.irq_state.lower_irq()
    }

    fn unrealize(&mut self) -> Result<()> {
        self.xhci_base.unrealize()?;
        self.base.irq_state.lower_irq()?;
        let bus = self
            .parent_bus()
            .unwrap()
            .upgrade()
            .context("XHCI system bus is gone")?;
        {
            MUT_SYS_BUS!(bus, locked_bus, sysbus);
            sysbus
                .sys_mem()
                .root()
                .delete_subregion(&self.xhci_base.mem_region)?;
        }
        MigrationManager::unregister_device_instance(XhciMmioState::descriptor(), &self.name());
        Ok(())
    }
}

impl SysBusDevOps for XhciMmioDevice {
    gen_base_func!(sysbusdev_base, sysbusdev_base_mut, SysBusDevBase, base);

    fn read(&mut self, _data: &mut [u8], _base: GuestAddress, _offset: u64) -> bool {
        false
    }

    fn write(&mut self, _data: &[u8], _base: GuestAddress, _offset: u64) -> bool {
        false
    }
}

impl AmlBuilder for XhciMmioDevice {
    fn aml_bytes(&self) -> Vec<u8> {
        let res = &self.base.res;
        let mut dev = AmlDevice::new(&format!("X{:03X}", res.irq));
        dev.append_child(AmlNameDecl::new("_HID", AmlString("PNP0D10".to_string())));
        dev.append_child(AmlNameDecl::new("_UID", AmlInteger(res.region_base)));
        dev.append_child(AmlNameDecl::new("_CCA", AmlInteger(1)));
        let mut crs = AmlResTemplate::new();
        crs.append_child(AmlQWordDesc::new_memory(
            AmlAddressSpaceDecode::Positive,
            AmlCacheable::NonCacheable,
            AmlReadAndWrite::ReadWrite,
            0,
            res.region_base,
            res.region_base + res.region_size - 1,
            0,
            res.region_size,
        ));
        let irq = res.irq as u32 + acpi::INTERRUPT_PPIS_COUNT + acpi::INTERRUPT_SGIS_COUNT;
        crs.append_child(AmlExtendedInterrupt::new(
            AmlResourceUsage::Consumer,
            AmlEdgeLevel::Level,
            AmlActiveLevel::High,
            AmlIntShare::Exclusive,
            vec![irq],
        ));
        dev.append_child(AmlNameDecl::new("_CRS", crs));
        dev.aml_bytes()
    }
}

impl StateTransfer for XhciMmioDevice {
    fn get_state_vec(&self) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(&XhciMmioState {
            dev_state: self.controller().lock().unwrap().get_snapshot_state(),
        })?)
    }

    fn set_state_mut(&mut self, state: &[u8], version: u32) -> Result<()> {
        if version > XhciMmioState::descriptor().current_version {
            bail!("Unsupported XHCI MMIO snapshot version {}", version);
        }
        let state: XhciMmioState = serde_json::from_slice(state)?;
        self.controller()
            .lock()
            .unwrap()
            .set_snapshot_state(&state.dev_state);
        Ok(())
    }

    fn get_device_alias(&self) -> u64 {
        MigrationManager::get_desc_alias(&XhciMmioState::descriptor().name).unwrap_or(!0)
    }
}

impl MigrationHook for XhciMmioDevice {
    fn resume(&mut self) -> Result<()> {
        self.xhci_base.resume()?;
        self.controller().lock().unwrap().update_intr();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sysbus::sysbus_init;
    use crate::LineIrqManager;
    use address_space::{AddressAttr, HostMemMapping, Region};
    use machine_manager::event_loop::EventLoop;

    #[derive(Default)]
    struct TestIrq(Mutex<Vec<(u32, bool)>>);

    impl LineIrqManager for TestIrq {
        fn irqfd_enable(&self) -> bool {
            false
        }
        fn set_level_irq(&self, irq: u32, level: bool) -> Result<()> {
            self.0.lock().unwrap().push((irq, level));
            Ok(())
        }
    }

    fn config(id: &str) -> XhciMmioConfig {
        XhciMmioConfig::try_parse_from([
            "--classtype",
            "xhci-mmio",
            "--id",
            id,
            "--p2",
            "2",
            "--p3",
            "2",
        ])
        .unwrap()
    }

    fn write32(mem: &AddressSpace, addr: u64, value: u32) {
        mem.write(
            &mut value.to_le_bytes().as_slice(),
            GuestAddress(addr),
            4,
            if addr < 0x10000 {
                AddressAttr::Ram
            } else {
                AddressAttr::MMIO
            },
        )
        .unwrap();
    }

    fn read32(mem: &AddressSpace, addr: u64) -> u32 {
        let mut bytes = [0; 4];
        mem.read(
            &mut bytes.as_mut_slice(),
            GuestAddress(addr),
            4,
            if addr < 0x10000 {
                AddressAttr::Ram
            } else {
                AddressAttr::MMIO
            },
        )
        .unwrap();
        u32::from_le_bytes(bytes)
    }

    #[test]
    fn test_mmio_command_interrupt_reset_and_restore() {
        EventLoop::object_init(&None).unwrap();
        let bus = sysbus_init();
        let irq = Arc::new(TestIrq::default());
        bus.lock().unwrap().set_irq_manager(Some(irq.clone()));
        let mem = bus.lock().unwrap().sys_mem().clone();
        let ram = Arc::new(
            HostMemMapping::new(GuestAddress(0), None, 0x10000, None, false, false, false).unwrap(),
        );
        mem.root()
            .add_subregion(Region::init_ram_region(ram, "xhci-test-ram"), 0)
            .unwrap();
        let dev = XhciMmioDevice::new(&config("mmio-test"), &mem, &bus)
            .unwrap()
            .realize()
            .unwrap();
        let base = dev.lock().unwrap().base.res.region_base;
        let irq_num = dev.lock().unwrap().base.res.irq as u32;

        assert_eq!(read32(&mem, base) & 0xff, 0x40);
        assert_eq!(read32(&mem, base + 4) >> 24, 4);
        assert_eq!(read32(&mem, base + 0x14), 0x2000);
        assert_eq!(read32(&mem, base + 0x18), 0x1000);

        // One NOOP command and a 16-entry event ring, accessed through guest MMIO.
        write32(&mem, 0x100c, (23 << 10) | 1);
        write32(&mem, 0x2000, 0x3000);
        write32(&mem, 0x2008, 16);
        write32(&mem, base + 0x58, 0x1001);
        write32(&mem, base + 0x5c, 0);
        write32(&mem, base + 0x1028, 1);
        write32(&mem, base + 0x1038, 0x3000);
        write32(&mem, base + 0x103c, 0);
        write32(&mem, base + 0x1030, 0x2000);
        write32(&mem, base + 0x1034, 0);
        write32(&mem, base + 0x1020, 2);
        write32(&mem, base + 0x40, 5);
        write32(&mem, base + 0x2000, 0);
        EventLoop::get_ctx(None).unwrap().run().unwrap();

        assert_eq!(read32(&mem, 0x3000), 0x1000);
        assert_eq!(read32(&mem, 0x3008) >> 24, 1); // Success.
        assert_eq!((read32(&mem, 0x300c) >> 10) & 0x3f, 33); // Command completion.
        assert_eq!(read32(&mem, base + 0x1020) & 3, 3);
        assert_eq!(irq.0.lock().unwrap().last(), Some(&(irq_num, true)));

        // Masking preserves pending state; unmasking reasserts the level.
        write32(&mem, base + 0x1020, 0);
        assert_eq!(read32(&mem, base + 0x1020) & 3, 1);
        assert_eq!(irq.0.lock().unwrap().last(), Some(&(irq_num, false)));
        write32(&mem, base + 0x1020, 2);
        assert_eq!(irq.0.lock().unwrap().last(), Some(&(irq_num, true)));
        let snapshot = dev.lock().unwrap().get_state_vec().unwrap();
        write32(&mem, base + 0x1020, 3);
        assert_eq!(irq.0.lock().unwrap().last(), Some(&(irq_num, false)));

        dev.lock().unwrap().set_state_mut(&snapshot, 0).unwrap();
        dev.lock().unwrap().resume().unwrap();
        assert_eq!(irq.0.lock().unwrap().last(), Some(&(irq_num, true)));
        write32(&mem, base + 0x40, 2); // HCRST must lower the interrupt.
        assert_eq!(read32(&mem, base + 0x1020), 0);
        assert_eq!(irq.0.lock().unwrap().last(), Some(&(irq_num, false)));

        // A second controller shares the async worker but has distinct resources.
        let other = XhciMmioDevice::new(&config("mmio-test-2"), &mem, &bus)
            .unwrap()
            .realize()
            .unwrap();
        assert_ne!(other.lock().unwrap().base.res.region_base, base);
        assert_ne!(other.lock().unwrap().base.res.irq as u32, irq_num);
        other.lock().unwrap().unrealize().unwrap();
        dev.lock().unwrap().unrealize().unwrap();
        assert!(mem
            .read(
                &mut [0; 4].as_mut_slice(),
                GuestAddress(base),
                4,
                AddressAttr::MMIO
            )
            .is_err());
    }

    #[test]
    fn test_mmio_config_and_resource_limits() {
        assert!(XhciMmioConfig::try_parse_from(["--classtype", "xhci-mmio"]).is_err());
        assert!(XhciMmioConfig::try_parse_from([
            "--classtype",
            "xhci-mmio",
            "--id",
            "xhci",
            "--bus",
            "pcie.0"
        ])
        .is_err());
        let bus = sysbus_init();
        let mem = bus.lock().unwrap().sys_mem().clone();
        bus.lock().unwrap().set_min_free_base(u64::MAX);
        assert!(XhciMmioDevice::new(&config("overflow"), &mem, &bus).is_err());
        bus.lock().unwrap().set_min_free_base(0x1000_0000 - 0x1000);
        assert!(XhciMmioDevice::new(&config("no-space"), &mem, &bus).is_err());
        bus.lock().unwrap().set_min_free_base(0x0a00_0000);
        bus.lock().unwrap().set_min_free_irq(i32::MAX);
        assert!(XhciMmioDevice::new(&config("no-irq"), &mem, &bus).is_err());
    }
}

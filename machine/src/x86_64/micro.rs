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

use std::sync::{Arc, Mutex};

use anyhow::{bail, Context, Result};

use crate::micro_common::syscall::syscall_whitelist;
use crate::{register_shutdown_event, LightMachine, MachineBase, MachineOps};
use address_space::{AddressSpace, AliasRegionState, Region};
use cpu::CPUTopology;
use devices::legacy::{Serial, SERIAL_ADDR};
use devices::Device;
use hypervisor::kvm::x86_64::*;
use hypervisor::kvm::*;
use machine_manager::config::{MachineMemConfig, SerialConfig, VmConfig};
use migration::{MigrationManager, MigrationStatus};
use util::gen_base_func;
use util::seccomp::{BpfRule, SeccompCmpOpt};
use virtio::{VirtioDevice, VirtioMmioDevice};

#[repr(usize)]
pub enum LayoutEntryType {
    MemBelow4g = 0_usize,
    Mmio,
    IoApic,
    LocalApic,
    IdentTss,
    MemAbove4g,
}

pub const MEM_LAYOUT: &[(u64, u64)] = &[
    (0, 0xC000_0000),                // MemBelow4g
    (0xF010_0000, 0x200),            // Mmio
    (0xFEC0_0000, 0x10_0000),        // IoApic
    (0xFEE0_0000, 0x10_0000),        // LocalApic
    (0xFEF0_C000, 0x4000),           // Identity map address and TSS
    (0x1_0000_0000, 0x80_0000_0000), // MemAbove4g
];

impl MachineOps for LightMachine {
    gen_base_func!(machine_base, machine_base_mut, MachineBase, base);

    fn init_machine_ram(
        &self,
        sys_mem: &Arc<AddressSpace>,
        mem_config: &MachineMemConfig,
    ) -> Result<()> {
        let vm_ram = self.get_vm_ram();
        let below4g_size = MEM_LAYOUT[LayoutEntryType::MemBelow4g as usize].1;
        let below4g_ram = Region::init_alias_region(
            vm_ram.clone(),
            0,
            std::cmp::min(below4g_size, mem_config.mem_size),
            "below4g_ram",
        );
        sys_mem.root().add_subregion(
            below4g_ram,
            MEM_LAYOUT[LayoutEntryType::MemBelow4g as usize].0,
        )?;

        if mem_config.mem_size > below4g_size {
            let above4g_ram = Region::init_alias_region(
                vm_ram.clone(),
                below4g_size,
                mem_config.mem_size - below4g_size,
                "above4g_ram",
            );
            let above4g_start = MEM_LAYOUT[LayoutEntryType::MemAbove4g as usize].0;
            sys_mem.root().add_subregion(above4g_ram, above4g_start)?;
        }
        Ok(())
    }

    fn expected_alias_region_states(&self, mem_config: &MachineMemConfig) -> Vec<AliasRegionState> {
        let mut alias_states = Vec::new();
        let below4g_size = MEM_LAYOUT[LayoutEntryType::MemBelow4g as usize].1;
        alias_states.push(AliasRegionState {
            name: "below4g_ram".to_string(),
            alias_offset: 0,
            offset: MEM_LAYOUT[LayoutEntryType::MemBelow4g as usize].0,
            size: std::cmp::min(below4g_size, mem_config.mem_size),
        });

        if mem_config.mem_size > below4g_size {
            alias_states.push(AliasRegionState {
                name: "above4g_ram".to_string(),
                alias_offset: below4g_size,
                offset: MEM_LAYOUT[LayoutEntryType::MemAbove4g as usize].0,
                size: mem_config.mem_size - below4g_size,
            });
        }

        alias_states
    }

    fn get_plug_addr_base(&self, mem_config: &MachineMemConfig) -> u64 {
        let mut plug_base = MEM_LAYOUT[LayoutEntryType::MemAbove4g as usize].0;
        let below4g_size = MEM_LAYOUT[LayoutEntryType::MemBelow4g as usize].1;
        if mem_config.mem_size > below4g_size {
            let above4g_size = mem_config.mem_size - below4g_size;
            plug_base = plug_base.checked_add(above4g_size).unwrap();
        }
        plug_base
    }

    fn init_interrupt_controller(&mut self, _vcpu_count: u64) -> Result<()> {
        let hypervisor = self.get_hypervisor();
        let mut locked_hypervisor = hypervisor.lock().unwrap();
        locked_hypervisor.create_interrupt_controller()?;

        let irq_manager = locked_hypervisor.create_irq_manager()?;
        self.base
            .sysbus
            .lock()
            .unwrap()
            .set_irq_manager(irq_manager.line_irq_manager);

        Ok(())
    }

    fn add_serial_device(&mut self, config: &SerialConfig) -> Result<()> {
        let region_base: u64 = SERIAL_ADDR;
        let region_size: u64 = 8;
        let serial = Serial::new(config.clone(), &self.base.sysbus, region_base, region_size)?;
        serial
            .realize()
            .with_context(|| "Failed to realize serial device.")?;
        Ok(())
    }

    fn realize(vm: &Arc<Mutex<Self>>, vm_config: &mut VmConfig) -> Result<()> {
        let mut locked_vm = vm.lock().unwrap();

        trace::sysbus(&locked_vm.base.sysbus);
        trace::vm_state(locked_vm.get_vm_state());

        let topology = CPUTopology::new().set_topology((
            vm_config.machine_config.nr_threads,
            vm_config.machine_config.nr_cores,
            vm_config.machine_config.nr_dies,
        ));
        trace::cpu_topo(&topology);
        locked_vm.base.numa_nodes = locked_vm.add_numa_nodes(vm_config)?;
        locked_vm.init_interrupt_controller(u64::from(vm_config.machine_config.nr_cpus))?;
        let locked_hypervisor = locked_vm.base.hypervisor.lock().unwrap();
        locked_hypervisor.init_machine(&locked_vm.base.sys_io, &locked_vm.base.sys_mem)?;
        drop(locked_hypervisor);
        locked_vm.init_memory(
            &vm_config.machine_config.mem_config,
            &locked_vm.base.sys_mem,
            vm_config.machine_config.nr_cpus,
        )?;

        // Add mmio devices
        locked_vm
            .create_replaceable_devices()
            .with_context(|| "Failed to create replaceable devices.")?;
        locked_vm.add_devices(vm_config)?;
        trace::replaceable_info(&locked_vm.replaceable_info);

        let boot_config = {
            // MEM_LAYOUT is defined statically, will not overflow.
            let gap_start = MEM_LAYOUT[LayoutEntryType::MemBelow4g as usize].0
                + MEM_LAYOUT[LayoutEntryType::MemBelow4g as usize].1;
            let gap_end = MEM_LAYOUT[LayoutEntryType::MemAbove4g as usize].0;
            // gap_end is bigger than gap_start, as MEM_LAYOUT is defined statically.
            let gap_range = (gap_start, gap_end - gap_start);
            let ioapic_addr = MEM_LAYOUT[LayoutEntryType::IoApic as usize].0 as u32;
            let lapic_addr = MEM_LAYOUT[LayoutEntryType::LocalApic as usize].0 as u32;
            Some(locked_vm.load_boot_source(
                None,
                // No ACPI for LightMachine.
                false,
                gap_range,
                ioapic_addr,
                lapic_addr,
                None,
            )?)
        };
        let hypervisor = locked_vm.base.hypervisor.clone();
        locked_vm.base.cpus.extend(<Self as MachineOps>::init_vcpu(
            vm.clone(),
            hypervisor,
            vm_config.machine_config.nr_cpus,
            vm_config.machine_config.max_cpus,
            &topology,
            &boot_config,
        )?);
        register_shutdown_event(locked_vm.shutdown_req.clone(), vm.clone())
            .with_context(|| "Failed to register shutdown event")?;

        MigrationManager::register_vm_instance(vm.clone());
        let migration_hyp = locked_vm.base.migration_hypervisor.clone();
        migration_hyp.lock().unwrap().register_instance()?;
        MigrationManager::register_migration_instance(migration_hyp);
        if let Err(e) = MigrationManager::set_status(MigrationStatus::Setup) {
            bail!("Failed to set migration status {}", e);
        }

        Ok(())
    }

    fn add_virtio_mmio_net(&mut self, vm_config: &mut VmConfig, cfg_args: &str) -> Result<()> {
        self.add_virtio_mmio_net(vm_config, cfg_args)
    }

    fn add_virtio_mmio_block(&mut self, vm_config: &mut VmConfig, cfg_args: &str) -> Result<()> {
        self.add_virtio_mmio_block(vm_config, cfg_args)
    }

    fn add_virtio_mmio_device(
        &mut self,
        name: String,
        device: Arc<Mutex<dyn VirtioDevice>>,
    ) -> Result<Arc<Mutex<VirtioMmioDevice>>> {
        self.add_virtio_mmio_device(name, device)
    }

    fn syscall_whitelist(&self) -> Vec<BpfRule> {
        syscall_whitelist()
    }
}

pub(crate) fn arch_ioctl_allow_list(bpf_rule: BpfRule) -> BpfRule {
    bpf_rule
        .add_constraint(SeccompCmpOpt::Eq, 1, KVM_GET_PIT2() as u32)
        .add_constraint(SeccompCmpOpt::Eq, 1, KVM_SET_PIT2() as u32)
        .add_constraint(SeccompCmpOpt::Eq, 1, KVM_GET_CLOCK() as u32)
        .add_constraint(SeccompCmpOpt::Eq, 1, KVM_SET_CLOCK() as u32)
        .add_constraint(SeccompCmpOpt::Eq, 1, KVM_GET_IRQCHIP() as u32)
        .add_constraint(SeccompCmpOpt::Eq, 1, KVM_SET_IRQCHIP() as u32)
        .add_constraint(SeccompCmpOpt::Eq, 1, KVM_GET_REGS() as u32)
        .add_constraint(SeccompCmpOpt::Eq, 1, KVM_GET_SREGS() as u32)
        .add_constraint(SeccompCmpOpt::Eq, 1, KVM_GET_XSAVE() as u32)
        .add_constraint(SeccompCmpOpt::Eq, 1, KVM_GET_SREGS() as u32)
        .add_constraint(SeccompCmpOpt::Eq, 1, KVM_SET_REGS() as u32)
        .add_constraint(SeccompCmpOpt::Eq, 1, KVM_SET_SREGS() as u32)
        .add_constraint(SeccompCmpOpt::Eq, 1, KVM_SET_XSAVE() as u32)
        .add_constraint(SeccompCmpOpt::Eq, 1, KVM_SET_FPU() as u32)
        .add_constraint(SeccompCmpOpt::Eq, 1, KVM_GET_SUPPORTED_CPUID() as u32)
        .add_constraint(SeccompCmpOpt::Eq, 1, KVM_GET_DEBUGREGS() as u32)
        .add_constraint(SeccompCmpOpt::Eq, 1, KVM_SET_DEBUGREGS() as u32)
        .add_constraint(SeccompCmpOpt::Eq, 1, KVM_GET_XCRS() as u32)
        .add_constraint(SeccompCmpOpt::Eq, 1, KVM_SET_XCRS() as u32)
        .add_constraint(SeccompCmpOpt::Eq, 1, KVM_GET_LAPIC() as u32)
        .add_constraint(SeccompCmpOpt::Eq, 1, KVM_SET_LAPIC() as u32)
        .add_constraint(SeccompCmpOpt::Eq, 1, KVM_GET_MSRS() as u32)
        .add_constraint(SeccompCmpOpt::Eq, 1, KVM_SET_MSRS() as u32)
        .add_constraint(SeccompCmpOpt::Eq, 1, KVM_SET_CPUID2() as u32)
        .add_constraint(SeccompCmpOpt::Eq, 1, KVM_GET_ONE_REG() as u32)
        .add_constraint(SeccompCmpOpt::Eq, 1, KVM_SET_ONE_REG() as u32)
}

pub(crate) fn arch_syscall_whitelist() -> Vec<BpfRule> {
    vec![
        #[cfg(not(target_env = "gnu"))]
        BpfRule::new(libc::SYS_epoll_pwait),
        #[cfg(target_env = "gnu")]
        BpfRule::new(libc::SYS_epoll_wait),
        BpfRule::new(libc::SYS_open),
        #[cfg(target_env = "musl")]
        BpfRule::new(libc::SYS_stat),
        #[cfg(target_env = "gnu")]
        BpfRule::new(libc::SYS_newfstatat),
        BpfRule::new(libc::SYS_unlink),
        BpfRule::new(libc::SYS_mkdir),
        #[cfg(target_env = "gnu")]
        BpfRule::new(libc::SYS_readlink),
    ]
}

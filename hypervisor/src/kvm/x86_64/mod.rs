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

pub mod cpu_caps;

use std::sync::{Arc, Mutex};

use anyhow::{bail, Context, Result};
use kvm_bindings::*;
use vmm_sys_util::{
    ioctl::{ioctl_with_mut_ref, ioctl_with_ref},
    ioctl_ioc_nr, ioctl_ior_nr, ioctl_iow_nr, ioctl_iowr_nr,
};

use crate::kvm::listener::KvmIoListener;
use crate::kvm::{KvmCpu, KvmHypervisor};
use crate::HypervisorError;
use address_space::Listener;
use cpu::{ArchCPU, CPUBootConfig, RegsIndex, CPU};
use migration::MigrationError;
use util::byte_code::ByteCode;

// See: https://elixir.bootlin.com/linux/v4.19.123/source/include/uapi/linux/kvm.h
ioctl_iowr_nr!(KVM_GET_SUPPORTED_CPUID, KVMIO, 0x05, kvm_cpuid2);
ioctl_iow_nr!(KVM_SET_CPUID2, KVMIO, 0x90, kvm_cpuid2);
ioctl_iow_nr!(KVM_SET_SREGS, KVMIO, 0x84, kvm_sregs);
ioctl_iow_nr!(KVM_SET_REGS, KVMIO, 0x82, kvm_regs);
ioctl_iow_nr!(KVM_SET_XSAVE, KVMIO, 0xa5, kvm_xsave);
ioctl_iow_nr!(KVM_SET_XCRS, KVMIO, 0xa7, kvm_xcrs);
ioctl_iow_nr!(KVM_SET_FPU, KVMIO, 0x8d, kvm_fpu);
ioctl_iow_nr!(KVM_SET_DEBUGREGS, KVMIO, 0xa2, kvm_debugregs);
ioctl_iow_nr!(KVM_SET_LAPIC, KVMIO, 0x8f, kvm_lapic_state);
ioctl_iow_nr!(KVM_SET_MSRS, KVMIO, 0x89, kvm_msrs);
ioctl_ior_nr!(KVM_GET_PIT2, KVMIO, 0x9f, kvm_pit_state2);
ioctl_iow_nr!(KVM_SET_PIT2, KVMIO, 0xa0, kvm_pit_state2);
ioctl_ior_nr!(KVM_GET_XSAVE, KVMIO, 0xa4, kvm_xsave);
ioctl_ior_nr!(KVM_GET_XCRS, KVMIO, 0xa6, kvm_xcrs);
ioctl_ior_nr!(KVM_GET_DEBUGREGS, KVMIO, 0xa1, kvm_debugregs);
ioctl_ior_nr!(KVM_GET_LAPIC, KVMIO, 0x8e, kvm_lapic_state);
ioctl_iowr_nr!(KVM_GET_MSRS, KVMIO, 0x88, kvm_msrs);
ioctl_iow_nr!(KVM_GET_ONE_REG, KVMIO, 0xab, kvm_one_reg);
ioctl_iow_nr!(KVM_SET_ONE_REG, KVMIO, 0xac, kvm_one_reg);

/// KVM-defined register index for the guest Shadow Stack Pointer.
/// See: arch/x86/include/uapi/asm/kvm.h
const KVM_REG_GUEST_SSP: u64 = 0;
const KVM_X86_REG_TYPE_KVM: u64 = 3;
const KVM_REG_GUEST_SSP_ID: u64 =
    KVM_REG_X86 | (KVM_X86_REG_TYPE_KVM << 32) | KVM_REG_SIZE_U64 | KVM_REG_GUEST_SSP;

impl KvmHypervisor {
    pub fn arch_init(&self) -> Result<()> {
        // The identity_addr is set in the memory layout of x86 machine.
        let identity_addr: u64 = 0xFEF0_C000;
        let vm_fd = &self.vm_fd;

        vm_fd
            .set_identity_map_address(identity_addr)
            .with_context(|| HypervisorError::SetIdentityMapAddr)?;

        // Page table takes 1 page, TSS takes the following 3 pages.
        vm_fd
            .set_tss_address((identity_addr + 0x1000) as usize)
            .with_context(|| HypervisorError::SetTssErr)?;

        let pit_config = kvm_pit_config {
            flags: KVM_PIT_SPEAKER_DUMMY,
            pad: Default::default(),
        };
        vm_fd
            .create_pit2(pit_config)
            .with_context(|| HypervisorError::CrtPitErr)
    }

    pub fn create_io_listener(&self) -> Arc<Mutex<dyn Listener>> {
        Arc::new(Mutex::new(KvmIoListener::new(self.vm_fd.clone())))
    }
}

impl KvmCpu {
    fn get_guest_ssp(&self) -> Result<u64> {
        let mut ssp: u64 = 0;
        let mut reg = kvm_one_reg {
            id: KVM_REG_GUEST_SSP_ID,
            addr: &mut ssp as *mut u64 as u64,
        };
        // SAFETY: `reg` and the buffer it points to are valid for the
        // duration of the ioctl, which only writes the register value.
        let ret = unsafe { ioctl_with_mut_ref(&*self.fd, KVM_GET_ONE_REG(), &mut reg) };
        if ret < 0 {
            bail!(
                "Failed to get guest ssp for CPU {}: {}",
                self.id,
                std::io::Error::last_os_error()
            );
        }
        Ok(ssp)
    }

    fn set_guest_ssp(&self, ssp: u64) -> Result<()> {
        let reg = kvm_one_reg {
            id: KVM_REG_GUEST_SSP_ID,
            addr: &ssp as *const u64 as u64,
        };
        // SAFETY: `reg` points to a valid `u64` for the duration of the
        // ioctl, which only reads the register value.
        let ret = unsafe { ioctl_with_ref(&*self.fd, KVM_SET_ONE_REG(), &reg) };
        if ret < 0 {
            bail!(
                "Failed to set guest ssp for CPU {}: {}",
                self.id,
                std::io::Error::last_os_error()
            );
        }
        Ok(())
    }

    pub fn arch_init_pmu(&self) -> Result<()> {
        Ok(())
    }

    pub fn arch_set_pvtime_gpa(&self, _base_ipa: u64) -> Result<()> {
        bail!("X86 don't support pvsteal time now.");
    }

    pub fn arch_vcpu_init(&self) -> Result<()> {
        Ok(())
    }

    pub fn arch_set_boot_config(
        &self,
        arch_cpu: Arc<Mutex<ArchCPU>>,
        boot_config: &Option<CPUBootConfig>,
    ) -> Result<()> {
        let mut locked_arch_cpu = arch_cpu.lock().unwrap();
        let apic_id = locked_arch_cpu.apic_id;
        let lapic = self
            .fd
            .get_lapic()
            .with_context(|| format!("Failed to get lapic for CPU {}/KVM", apic_id))?;
        locked_arch_cpu.setup_lapic(lapic)?;
        let sregs = self
            .fd
            .get_sregs()
            .with_context(|| format!("Failed to get sregs for CPU {}/KVM", apic_id))?;
        if let Some(cfg) = boot_config {
            locked_arch_cpu.setup_regs(cfg);
            locked_arch_cpu.setup_sregs(sregs, cfg)?;
        }
        locked_arch_cpu.setup_fpu();
        locked_arch_cpu.setup_msrs();

        Ok(())
    }

    pub fn arch_get_one_reg(&self, _reg_id: u64) -> Result<u128> {
        Ok(0)
    }

    pub fn arch_get_regs(
        &self,
        arch_cpu: Arc<Mutex<ArchCPU>>,
        regs_index: RegsIndex,
    ) -> Result<()> {
        let mut msr_entries = self.caps.create_msr_entries()?;
        let mut locked_arch_cpu = arch_cpu.lock().unwrap();
        match regs_index {
            RegsIndex::Regs => {
                locked_arch_cpu.regs = self.fd.get_regs()?;
                trace::kvm_get_regs(self.id, &locked_arch_cpu.regs);
            }
            RegsIndex::Sregs => {
                locked_arch_cpu.sregs = self.fd.get_sregs()?;
                trace::kvm_get_sregs(self.id, &locked_arch_cpu.sregs);
            }
            RegsIndex::Fpu => {
                if !self.caps.has_xsave {
                    locked_arch_cpu.fpu = self.fd.get_fpu()?;
                    trace::kvm_get_fpu(self.id, &locked_arch_cpu.fpu);
                }
            }
            RegsIndex::MpState => {
                locked_arch_cpu.mp_state = self.fd.get_mp_state()?;
                trace::kvm_get_mp_state(self.id, &locked_arch_cpu.mp_state);
            }
            RegsIndex::LapicState => {
                locked_arch_cpu.lapic = self.fd.get_lapic()?;
                trace::kvm_get_lapic(self.id, &locked_arch_cpu.lapic);
            }
            RegsIndex::MsrEntry => {
                locked_arch_cpu.msr_len = self.fd.get_msrs(&mut msr_entries)?;
                for (i, entry) in msr_entries.as_slice().iter().enumerate() {
                    locked_arch_cpu.msr_list[i] = *entry;
                }
                trace::kvm_get_msrs(
                    self.id,
                    &&locked_arch_cpu.msr_list[0..locked_arch_cpu.msr_len],
                );
            }
            RegsIndex::VcpuEvents => {
                locked_arch_cpu.cpu_events = self.fd.get_vcpu_events()?;
                trace::kvm_get_vcpu_events(self.id, &locked_arch_cpu.cpu_events);
            }
            RegsIndex::Xsave => {
                if self.caps.has_xsave {
                    locked_arch_cpu.xsave = self.fd.get_xsave()?;
                    trace::kvm_get_xsave(self.id, &locked_arch_cpu.xsave);
                }
            }
            RegsIndex::Xcrs => {
                if self.caps.has_xcrs {
                    locked_arch_cpu.xcrs = self.fd.get_xcrs()?;
                    trace::kvm_get_xcrs(self.id, &locked_arch_cpu.xcrs);
                }
            }
            RegsIndex::DebugRegs => {
                locked_arch_cpu.debugregs = self.fd.get_debug_regs()?;
                trace::kvm_get_debug_regs(self.id, &locked_arch_cpu.debugregs);
            }
            RegsIndex::GuestSsp => {
                if self.caps.has_cet_ss() {
                    locked_arch_cpu.guest_ssp = self.get_guest_ssp()?;
                }
            }
        }

        Ok(())
    }

    pub fn arch_set_regs(
        &self,
        arch_cpu: Arc<Mutex<ArchCPU>>,
        regs_index: RegsIndex,
    ) -> Result<()> {
        let locked_arch_cpu = arch_cpu.lock().unwrap();
        let apic_id = locked_arch_cpu.apic_id;
        match regs_index {
            RegsIndex::Regs => {
                trace::kvm_set_regs(self.id, &locked_arch_cpu.regs);
                self.fd
                    .set_regs(&locked_arch_cpu.regs)
                    .with_context(|| format!("Failed to set regs for CPU {}", apic_id))?;
            }
            RegsIndex::Sregs => {
                trace::kvm_set_sregs(self.id, &locked_arch_cpu.sregs);
                self.fd
                    .set_sregs(&locked_arch_cpu.sregs)
                    .with_context(|| format!("Failed to set sregs for CPU {}", apic_id))?;
            }
            RegsIndex::Fpu => {
                trace::kvm_set_fpu(self.id, &locked_arch_cpu.fpu);
                self.fd
                    .set_fpu(&locked_arch_cpu.fpu)
                    .with_context(|| format!("Failed to set fpu for CPU {}", apic_id))?;
            }
            RegsIndex::MpState => {
                trace::kvm_set_mp_state(self.id, &locked_arch_cpu.mp_state);
                self.fd
                    .set_mp_state(locked_arch_cpu.mp_state)
                    .with_context(|| format!("Failed to set mpstate for CPU {}", apic_id))?;
            }
            RegsIndex::LapicState => {
                trace::kvm_set_lapic(self.id, &locked_arch_cpu.lapic);
                self.fd
                    .set_lapic(&locked_arch_cpu.lapic)
                    .with_context(|| format!("Failed to set lapic for CPU {}", apic_id))?;
            }
            RegsIndex::MsrEntry => {
                trace::kvm_set_msrs(
                    self.id,
                    &&locked_arch_cpu.msr_list[0..locked_arch_cpu.msr_len],
                );
                self.fd
                    .set_msrs(&Msrs::from_entries(
                        &locked_arch_cpu.msr_list[0..locked_arch_cpu.msr_len],
                    )?)
                    .with_context(|| format!("Failed to set msrs for CPU {}", apic_id))?;
            }
            RegsIndex::VcpuEvents => {
                trace::kvm_set_vcpu_events(self.id, &locked_arch_cpu.cpu_events);
                self.fd
                    .set_vcpu_events(&locked_arch_cpu.cpu_events)
                    .with_context(|| format!("Failed to set vcpu events for CPU {}", apic_id))?;
            }
            RegsIndex::Xsave => {
                trace::kvm_set_xsave(self.id, &locked_arch_cpu.xsave);
                self.fd
                    .set_xsave(&locked_arch_cpu.xsave)
                    .with_context(|| format!("Failed to set xsave for CPU {}", apic_id))?;
            }
            RegsIndex::Xcrs => {
                trace::kvm_set_xcrs(self.id, &locked_arch_cpu.xcrs);
                self.fd
                    .set_xcrs(&locked_arch_cpu.xcrs)
                    .with_context(|| format!("Failed to set xcrs for CPU {}", apic_id))?;
            }
            RegsIndex::DebugRegs => {
                trace::kvm_set_debug_regs(self.id, &locked_arch_cpu.debugregs);
                self.fd
                    .set_debug_regs(&locked_arch_cpu.debugregs)
                    .with_context(|| format!("Failed to set debug register for CPU {}", apic_id))?;
            }
            RegsIndex::GuestSsp => {
                if self.caps.has_cet_ss() {
                    self.set_guest_ssp(locked_arch_cpu.guest_ssp)?;
                }
            }
        }

        Ok(())
    }

    pub fn arch_put_register(&self, cpu: Arc<CPU>) -> Result<()> {
        let locked_arch_cpu = cpu.arch_cpu.lock().unwrap();
        let apic_id = locked_arch_cpu.apic_id;

        let mut cpuid = self.caps.supported_cpuid();

        locked_arch_cpu
            .setup_cpuid(&mut cpuid)
            .with_context(|| format!("Failed to set cpuid for CPU {}", apic_id))?;
        trace::kvm_setup_cpuid(self.id, &cpuid);

        self.fd
            .set_cpuid2(&cpuid)
            .with_context(|| format!("Failed to set cpuid for CPU {}/KVM", apic_id))?;
        trace::kvm_set_cpuid2(self.id, &cpuid);

        self.fd
            .set_mp_state(locked_arch_cpu.mp_state)
            .with_context(|| format!("Failed to set mpstate for CPU {}", apic_id))?;
        trace::kvm_set_mp_state(self.id, &locked_arch_cpu.mp_state);

        self.fd
            .set_sregs(&locked_arch_cpu.sregs)
            .with_context(|| format!("Failed to set sregs for CPU {}", apic_id))?;
        trace::kvm_set_sregs(self.id, &locked_arch_cpu.sregs);

        self.fd
            .set_regs(&locked_arch_cpu.regs)
            .with_context(|| format!("Failed to set regs for CPU {}", apic_id))?;
        trace::kvm_set_regs(self.id, &locked_arch_cpu.regs);

        if self.caps.has_cet_ss() {
            self.set_guest_ssp(locked_arch_cpu.guest_ssp)?;
        }

        if self.caps.has_xsave {
            self.fd
                .set_xsave(&locked_arch_cpu.xsave)
                .with_context(|| format!("Failed to set xsave for CPU {}", apic_id))?;
            trace::kvm_set_xsave(self.id, &locked_arch_cpu.xsave);
        } else {
            self.fd
                .set_fpu(&locked_arch_cpu.fpu)
                .with_context(|| format!("Failed to set fpu for CPU {}", apic_id))?;
            trace::kvm_set_fpu(self.id, &locked_arch_cpu.fpu);
        }
        if self.caps.has_xcrs {
            self.fd
                .set_xcrs(&locked_arch_cpu.xcrs)
                .with_context(|| format!("Failed to set xcrs for CPU {}", apic_id))?;
            trace::kvm_set_xcrs(self.id, &locked_arch_cpu.xcrs);
        }
        self.fd
            .set_debug_regs(&locked_arch_cpu.debugregs)
            .with_context(|| format!("Failed to set debug register for CPU {}", apic_id))?;
        trace::kvm_set_debug_regs(self.id, &locked_arch_cpu.debugregs);

        self.fd
            .set_lapic(&locked_arch_cpu.lapic)
            .with_context(|| format!("Failed to set lapic for CPU {}", apic_id))?;
        trace::kvm_set_lapic(self.id, &locked_arch_cpu.lapic);

        self.fd
            .set_msrs(&Msrs::from_entries(
                &locked_arch_cpu.msr_list[0..locked_arch_cpu.msr_len],
            )?)
            .with_context(|| format!("Failed to set msrs for CPU {}", apic_id))?;
        trace::kvm_set_msrs(
            self.id,
            &&locked_arch_cpu.msr_list[0..locked_arch_cpu.msr_len],
        );

        self.fd
            .set_vcpu_events(&locked_arch_cpu.cpu_events)
            .with_context(|| format!("Failed to set vcpu events for CPU {}", apic_id))?;
        trace::kvm_set_vcpu_events(self.id, &locked_arch_cpu.cpu_events);

        Ok(())
    }

    pub fn arch_reset_vcpu(&self, cpu: Arc<CPU>) -> Result<()> {
        cpu.arch_cpu.lock().unwrap().set(&cpu.boot_state());
        self.arch_put_register(cpu)
    }

    pub fn arch_get_state_vec(&self, arch_cpu: Arc<Mutex<ArchCPU>>) -> Result<Vec<u8>> {
        self.arch_get_regs(arch_cpu.clone(), RegsIndex::MpState)?;
        self.arch_get_regs(arch_cpu.clone(), RegsIndex::Regs)?;
        self.arch_get_regs(arch_cpu.clone(), RegsIndex::Sregs)?;
        self.arch_get_regs(arch_cpu.clone(), RegsIndex::Xsave)?;
        self.arch_get_regs(arch_cpu.clone(), RegsIndex::Fpu)?;
        self.arch_get_regs(arch_cpu.clone(), RegsIndex::Xcrs)?;
        self.arch_get_regs(arch_cpu.clone(), RegsIndex::DebugRegs)?;
        self.arch_get_regs(arch_cpu.clone(), RegsIndex::LapicState)?;
        self.arch_get_regs(arch_cpu.clone(), RegsIndex::MsrEntry)?;
        self.arch_get_regs(arch_cpu.clone(), RegsIndex::VcpuEvents)?;
        self.arch_get_regs(arch_cpu.clone(), RegsIndex::GuestSsp)?;

        Ok(arch_cpu.lock().unwrap().as_bytes().to_vec())
    }

    pub fn arch_set_state(&self, state: &[u8], arch_cpu: Arc<Mutex<ArchCPU>>) -> Result<()> {
        let cpu_state =
            ArchCPU::from_bytes(state).with_context(|| MigrationError::FromBytesError("CPU"))?;

        // msr_len comes from the migration stream; it bounds msr_list.
        if cpu_state.msr_len > cpu_state.msr_list.len() {
            bail!(
                "Invalid msr length {}, expected at most {}",
                cpu_state.msr_len,
                cpu_state.msr_list.len()
            );
        }

        let mut cpu_state_locked = arch_cpu.lock().unwrap();
        *cpu_state_locked = cpu_state.clone();
        drop(cpu_state_locked);
        Ok(())
    }
}

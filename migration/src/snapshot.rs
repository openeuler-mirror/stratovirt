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

use std::collections::HashMap;
use std::fs::{create_dir, File};
use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;

use anyhow::{anyhow, bail, Context, Result};
use log::error;
use machine_manager::config::SnapshotMemoryMode;

use crate::general::{translate_id, Lifecycle};
use crate::manager::{MigrationManager, MIGRATION_MANAGER};
use crate::protocol::{DeviceStateDesc, FileFormat, MigrationStatus};
use crate::MigrationError;

pub const SERIAL_SNAPSHOT_ID: &str = "serial";
pub const KVM_SNAPSHOT_ID: &str = "kvm";
pub const GICV3_SNAPSHOT_ID: &str = "gicv3";
pub const GICV3_ITS_SNAPSHOT_ID: &str = "gicv3_its";
pub const PL011_SNAPSHOT_ID: &str = "pl011";
pub const PL031_SNAPSHOT_ID: &str = "pl031";
pub const RAMFB_SNAPSHOT_ID: &str = "ramfb";
pub const FWCFG_SNAPSHOT_ID: &str = "fwcfg";
pub const GED_SNAPSHOT_ID: &str = "ged";
pub const OHUI_SNAPSHOT_ID: &str = "ohui";
pub const POWER_SNAPSHOT_ID: &str = "power";
pub const TPMTIS_SNAPSHOT_ID: &str = "tpmtis";

/// The suffix used for snapshot memory storage.
pub const MEMORY_PATH_SUFFIX: &str = "memory";
/// The suffix used for snapshot device state storage.
const DEVICE_PATH_SUFFIX: &str = "state";

/// How guest memory is provided during snapshot restore.
pub enum RestoreMode {
    /// Directly mmap the memory snapshot file as the RAM backend.
    Mapped,
    /// Read/copy memory from the snapshot file into pre-allocated RAM.
    Copy,
    /// Guest RAM pages are served on demand by the external uffd daemon
    /// listening on `socket_path`. Memory outside guest RAM (the ram list
    /// section) is restored separately from the snapshot memory file.
    Uffd {
        socket_path: String,
        memory: SnapshotMemoryMode,
    },
}

fn memory_file_format(memory: SnapshotMemoryMode) -> Result<FileFormat> {
    match memory {
        SnapshotMemoryMode::Full => Ok(FileFormat::MemoryFull),
        SnapshotMemoryMode::External => Ok(FileFormat::MemoryExternal),
    }
}

fn memory_mode_from_format(format: FileFormat) -> Result<SnapshotMemoryMode> {
    match format {
        FileFormat::MemoryFull => Ok(SnapshotMemoryMode::Full),
        FileFormat::MemoryExternal => Ok(SnapshotMemoryMode::External),
        FileFormat::Device => bail!("Invalid memory snapshot file"),
    }
}

impl MigrationManager {
    /// Save snapshot for `VM`.
    ///
    /// # Notes
    ///
    /// Offers a interface for snapshot functions. This function will make a snapshot dir
    /// for input path. It will create two file in snapshot dir - device state file `state`
    /// and memory file `memory`.
    ///
    /// # Argument
    ///
    /// * `path` - snapshot dir path. If path dir not exists, will create it.
    pub fn save_snapshot(path: &str, memory: SnapshotMemoryMode) -> Result<()> {
        // Set status to `Active`
        MigrationManager::set_status(MigrationStatus::Active)?;
        MigrationManager::notify_status(true, MigrationStatus::Active)?;

        // Create snapshot dir.
        if let Err(e) = create_dir(path) {
            if e.kind() != std::io::ErrorKind::AlreadyExists {
                bail!("Failed to create snapshot dir: {}", e);
            }
        }

        // Save device state, exclude GPU.
        let mut vm_state_path = PathBuf::from(path);
        vm_state_path.push(DEVICE_PATH_SUFFIX);
        match File::create(vm_state_path) {
            Ok(mut state_file) => {
                Self::save_vmstate(Some(FileFormat::Device), &mut state_file)?;
            }
            Err(e) => {
                bail!("Failed to create snapshot state file: {}", e);
            }
        }

        let ret = Arc::new(AtomicBool::new(true));
        let gpu_ret = ret.clone();
        let gpu_path = path.to_string();
        let handle = thread::Builder::new()
            .name("save-gpu".to_string())
            .spawn(move || {
                // Save GPU device state
                Self::save_gpu(gpu_path.as_str()).unwrap_or_else(|e| {
                    gpu_ret.store(false, Ordering::SeqCst);
                    error!("Failed to save gpu state: {:?}", e);
                });
            })?;

        // Save memory data
        let mut vm_memory_path = PathBuf::from(path);
        vm_memory_path.push(MEMORY_PATH_SUFFIX);
        match File::create(vm_memory_path) {
            Ok(mut memory_file) => {
                Self::save_memory(&mut memory_file, memory)?;
            }
            Err(e) => {
                bail!("Failed to create snapshot memory file: {}", e);
            }
        }
        if handle.join().is_err() {
            error!("Save gpu thread join failed");
        }
        if !ret.load(Ordering::Acquire) {
            bail!("Failed to save gpu state");
        }

        // Set status to `Completed`
        MigrationManager::set_status(MigrationStatus::Completed)?;
        MigrationManager::notify_status(true, MigrationStatus::Completed)?;

        Ok(())
    }

    /// Restore snapshot for `VM`.
    ///
    /// # Notes
    ///
    /// Offers a interface for restore snapshot functions. This function will make VM
    /// back to the state restored in snapshot file including both device and memory.
    ///
    /// # Argument
    ///
    /// * `path` - snapshot dir path.
    /// * `mode` - how guest memory is provided (see [`RestoreMode`]).
    pub fn restore_snapshot(path: &str, mode: RestoreMode) -> Result<()> {
        let mut snapshot_path = PathBuf::from(path);
        if !snapshot_path.is_dir() {
            return Err(anyhow!(MigrationError::InvalidSnapshotPath));
        }

        // The memory snapshot file is needed in every mode: even in `Uffd`
        // mode, where guest RAM is served lazily by the external daemon, the
        // ram list section is still restored from this file.
        snapshot_path.push(MEMORY_PATH_SUFFIX);
        let mut memory_file =
            File::open(&snapshot_path).with_context(|| "Failed to open memory snapshot file")?;
        let memory_header = Self::restore_header(&mut memory_file)?;
        memory_header.check_header()?;
        let snapshot_memory = memory_mode_from_format(memory_header.format)?;
        // Header checks must stay on the restore path because they validate
        // the actual snapshot file, not only the user-provided incoming URI.
        match mode {
            RestoreMode::Mapped | RestoreMode::Copy
                if snapshot_memory == SnapshotMemoryMode::External =>
            {
                bail!("memory=external requires UFFD restore")
            }
            RestoreMode::Uffd { memory, .. } if memory != snapshot_memory => {
                bail!("Incoming memory mode does not match snapshot memory file")
            }
            _ => {}
        }
        snapshot_path.pop();
        snapshot_path.push(DEVICE_PATH_SUFFIX);
        let mut device_state_file = File::open(&snapshot_path)
            .with_context(|| "Failed to open device state snapshot file")?;
        let device_state_header = Self::restore_header(&mut device_state_file)?;
        device_state_header.check_header()?;
        if device_state_header.format != FileFormat::Device {
            bail!("Invalid device state snapshot file");
        }

        let ret = Arc::new(AtomicBool::new(true));
        let gpu_ret = ret.clone();
        let gpu_path = path.to_string();
        // GPU state must be restored in all modes, including `Uffd` where guest
        // memory is provided lazily and `load_memory` is false.
        let handle = thread::Builder::new()
            .name("restore-gpu".to_string())
            .spawn(move || {
                // Restore GPU device state
                Self::restore_gpu(gpu_path.as_str()).unwrap_or_else(|e| {
                    gpu_ret.store(false, Ordering::SeqCst);
                    error!("Failed to restore gpu state: {:?}", e);
                });
            })?;

        Self::restore_memory(&mut memory_file, &mode)
            .with_context(|| "Failed to load snapshot memory")?;
        let snapshot_desc_db =
            Self::restore_desc_db(&mut device_state_file, device_state_header.desc_len)
                .with_context(|| "Failed to load device descriptor db")?;
        Self::restore_vmstate(snapshot_desc_db, &mut device_state_file)
            .with_context(|| "Failed to load snapshot device state")?;

        if handle.join().is_err() {
            error!("Restore gpu thread join failed");
        }
        if !ret.load(Ordering::Acquire) {
            bail!("Failed to restore gpu state");
        }

        Self::resume()?;

        Ok(())
    }

    /// Save memory state and data to the memory file.
    ///
    /// # Arguments
    ///
    /// * `file` - The memory file to save memory data.
    fn save_memory(file: &mut File, memory: SnapshotMemoryMode) -> Result<()> {
        Self::save_header(Some(memory_file_format(memory)?), file)?;

        let locked_vmm = MIGRATION_MANAGER.vmm.read().unwrap();
        locked_vmm
            .memory
            .as_ref()
            .unwrap()
            .save_memory(file, memory)?;

        locked_vmm
            .ram_list
            .as_ref()
            .unwrap()
            .lock()
            .unwrap()
            .save_memory(file, SnapshotMemoryMode::Full)?;

        Ok(())
    }

    /// Load and restore memory from snapshot memory file.
    ///
    /// # Arguments
    ///
    /// * `file` - snapshot memory file.
    /// * `mode` - how guest memory is provided (see [`RestoreMode`]).
    fn restore_memory(file: &mut File, mode: &RestoreMode) -> Result<()> {
        // Restore memory managed by address space.
        let locked_vmm = MIGRATION_MANAGER.vmm.read().unwrap();
        locked_vmm
            .memory
            .as_ref()
            .unwrap()
            .restore_memory(file, mode)?;

        // Restore memory managed by ram list independently of guest RAM mode.
        // Eligible anonymous pflash uses a private snapshot mapping.
        locked_vmm
            .ram_list
            .as_ref()
            .unwrap()
            .lock()
            .unwrap()
            .restore_memory(file, mode)?;

        Ok(())
    }

    /// Save vm state to `Write` trait object as bytes..
    ///
    /// # Arguments
    ///
    /// * fd - The `Write` trait object to save VM data.
    pub fn save_vmstate(file_format: Option<FileFormat>, fd: &mut dyn Write) -> Result<()> {
        Self::save_header(file_format, fd)?;
        Self::save_desc_db(fd)?;

        let locked_vmm = MIGRATION_MANAGER.vmm.read().unwrap();
        // Save transports state.
        for (id, transport) in locked_vmm.transports.iter() {
            transport
                .lock()
                .unwrap()
                .save_device(*id, fd)
                .with_context(|| "Failed to save transport state")?;
        }

        // Save devices state.
        for (id, device) in locked_vmm.devices.iter() {
            device
                .lock()
                .unwrap()
                .save_device(*id, fd)
                .with_context(|| "Failed to save device state")?;
        }

        // Save CPUs state.
        for (id, cpu) in locked_vmm.cpus.iter() {
            cpu.save_device(*id, fd)
                .with_context(|| "Failed to save cpu state")?;
        }

        #[cfg(target_arch = "x86_64")]
        {
            // KVM is absent with the test accelerator, same as on restore.
            if let Some(kvm) = &locked_vmm.kvm {
                kvm.save_device(translate_id(KVM_SNAPSHOT_ID), fd)
                    .with_context(|| "Failed to save kvm state")?;
            }
        }

        #[cfg(target_arch = "aarch64")]
        {
            // Save GICv3 device state.
            let gic_id = translate_id(GICV3_SNAPSHOT_ID);
            if let Some(gic) = locked_vmm.gic_group.get(&gic_id) {
                gic.save_device(gic_id, fd)
                    .with_context(|| "Failed to save gic state")?;
            } else {
                bail!("GICv2 migration is not supported");
            }

            // Save GICv3 ITS device state.
            let its_id = translate_id(GICV3_ITS_SNAPSHOT_ID);
            if let Some(its) = locked_vmm.gic_group.get(&its_id) {
                its.save_device(its_id, fd)
                    .with_context(|| "Failed to save gic its state")?;
            }
        }

        Ok(())
    }

    /// Restore vm state from `Read` trait object as bytes..
    ///
    /// # Arguments
    ///
    /// * snap_desc_db - snapshot state descriptor.
    /// * fd - The `Read` trait object to restore VM data.
    pub fn restore_vmstate(
        snap_desc_db: HashMap<u64, DeviceStateDesc>,
        fd: &mut dyn Read,
    ) -> Result<()> {
        let locked_vmm = MIGRATION_MANAGER.vmm.read().unwrap();
        // Restore transports state.
        for _ in 0..locked_vmm.transports.len() {
            let instance = Self::read_instance(fd)?;
            let transport = locked_vmm
                .transports
                .get(&instance.name)
                .with_context(|| format!("Transport '{}' not found", instance.name))?;
            let (alias, max_state_size) = {
                let transport = transport.lock().unwrap();
                (transport.get_device_alias(), transport.max_state_size())
            };
            // Note: instance.object is get_device_alias() from save_device(); keep in sync.
            if alias != instance.object {
                bail!(
                    "Transport '{}' type does not match its state",
                    instance.name
                );
            }
            let (transport_data, old_version) =
                Self::check_vm_state(fd, &snap_desc_db, &instance, max_state_size)?;
            transport
                .lock()
                .unwrap()
                .restore_mut_device(&transport_data, old_version)
                .with_context(|| {
                    format!("Failed to restore transport '{}' state", instance.name)
                })?;
        }

        // Restore devices state.
        for _ in 0..locked_vmm.devices.len() {
            let instance = Self::read_instance(fd)?;
            let device = locked_vmm
                .devices
                .get(&instance.name)
                .with_context(|| format!("Device '{}' not found", instance.name))?;
            let (alias, max_state_size) = {
                let device = device.lock().unwrap();
                (device.get_device_alias(), device.max_state_size())
            };
            // Note: instance.object is get_device_alias() from save_device(); keep in sync.
            if alias != instance.object {
                bail!("Device '{}' type does not match its state", instance.name);
            }
            let (device_data, old_version) =
                Self::check_vm_state(fd, &snap_desc_db, &instance, max_state_size)?;
            device
                .lock()
                .unwrap()
                .restore_mut_device(&device_data, old_version)
                .with_context(|| format!("Failed to restore device '{}' state", instance.name))?;
        }

        // Restore CPUs state.
        for _ in 0..locked_vmm.cpus.len() {
            let instance = Self::read_instance(fd)?;
            let cpu = locked_vmm
                .cpus
                .get(&instance.name)
                .with_context(|| format!("Cpu '{}' not found", instance.name))?;
            // Note: instance.object is get_device_alias() from save_device(); keep in sync.
            if cpu.get_device_alias() != instance.object {
                bail!("Cpu '{}' type does not match its state", instance.name);
            }
            let (cpu_data, old_version) =
                Self::check_vm_state(fd, &snap_desc_db, &instance, cpu.max_state_size())?;
            cpu.restore_device(&cpu_data, old_version)
                .with_context(|| format!("Failed to restore cpu '{}' state", instance.name))?;
        }

        #[cfg(target_arch = "x86_64")]
        {
            // Restore kvm device state.
            if let Some(kvm) = &locked_vmm.kvm {
                let instance = Self::read_instance(fd)?;
                // Note: instance.object is get_device_alias() from save_device(); keep in sync.
                if kvm.get_device_alias() != instance.object {
                    bail!("Kvm type does not match its state");
                }
                let (kvm_data, old_version) =
                    Self::check_vm_state(fd, &snap_desc_db, &instance, kvm.max_state_size())?;
                kvm.restore_device(&kvm_data, old_version)
                    .with_context(|| format!("Failed to restore kvm '{}' state", instance.name))?;
            }
        }

        #[cfg(target_arch = "aarch64")]
        {
            // Restore GIC group state.
            for _ in 0..locked_vmm.gic_group.len() {
                let instance = Self::read_instance(fd)?;
                let gic = locked_vmm
                    .gic_group
                    .get(&instance.name)
                    .with_context(|| format!("Gic '{}' not found", instance.name))?;
                // Note: instance.object is get_device_alias() from save_device(); keep in sync.
                if gic.get_device_alias() != instance.object {
                    bail!("Gic '{}' type does not match its state", instance.name);
                }
                let (gic_data, old_version) =
                    Self::check_vm_state(fd, &snap_desc_db, &instance, gic.max_state_size())?;
                gic.restore_device(&gic_data, old_version)
                    .with_context(|| format!("Failed to restore gic '{}' state", instance.name))?;
            }
        }

        Ok(())
    }

    /// Save GPU state and data to the file.
    ///
    /// # Arguments
    ///
    /// * `path` - The path to save GPU data.
    pub fn save_gpu(path: &str) -> Result<()> {
        let locked_vmm = MIGRATION_MANAGER.vmm.read().unwrap();
        for gpu in locked_vmm.gpus.values() {
            gpu.lock().unwrap().save_gpu(path)?;
        }

        Ok(())
    }

    /// Load and restore GPU from snapshot file.
    ///
    /// # Arguments
    ///
    /// * `path` - snapshot GPU data file path.
    pub fn restore_gpu(path: &str) -> Result<()> {
        let locked_vmm = MIGRATION_MANAGER.vmm.read().unwrap();
        for gpu in locked_vmm.gpus.values() {
            gpu.lock().unwrap().restore_gpu(path)?;
        }

        Ok(())
    }

    /// Notify current migrate status to device. Allow the device do some special
    /// operation.
    ///
    /// # Arguments
    ///
    /// * `save` - current process doing save/restore operation.
    /// * `status` - current status in save/restore process.
    pub fn notify_status(save: bool, status: MigrationStatus) -> Result<()> {
        let locked_vmm = MIGRATION_MANAGER.vmm.read().unwrap();
        for (_, transport) in locked_vmm.transports.iter() {
            transport
                .lock()
                .unwrap()
                .notify_status(save, status)
                .with_context(|| "Failed to notify status to transport")?;
        }

        for (_, device) in locked_vmm.devices.iter() {
            device
                .lock()
                .unwrap()
                .notify_status(save, status)
                .with_context(|| "Failed to notify status to device")?;
        }

        for (_, cpu) in locked_vmm.cpus.iter() {
            cpu.notify_status(save, status)
                .with_context(|| "Failed to notify status to cpu")?;
        }

        #[cfg(target_arch = "x86_64")]
        {
            if let Some(kvm) = &locked_vmm.kvm {
                kvm.notify_status(save, status)
                    .with_context(|| "Failed to notify status to kvm")?;
            }
        }

        #[cfg(target_arch = "aarch64")]
        {
            let gic_id = translate_id(GICV3_SNAPSHOT_ID);
            if let Some(gic) = locked_vmm.gic_group.get(&gic_id) {
                gic.notify_status(save, status)
                    .with_context(|| "Failed to notify status to gic")?;
            }

            let its_id = translate_id(GICV3_ITS_SNAPSHOT_ID);
            if let Some(its) = locked_vmm.gic_group.get(&its_id) {
                its.notify_status(save, status)
                    .with_context(|| "Failed to notify status to gic its")?;
            }
        }

        Ok(())
    }
}

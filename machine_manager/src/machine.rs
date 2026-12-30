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

use std::os::unix::io::RawFd;
use std::str::FromStr;
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use anyhow::anyhow;
use once_cell::sync::Lazy;
use serde::{Deserialize, Serialize};
use strum::VariantNames;

use crate::config::ShutdownAction;
use crate::qmp::qmp_response::{Response, Version};
use crate::qmp::qmp_schema::{
    BlockDevAddArgument, BlockdevSnapshotInternalArgument, CameraDevAddArgument,
    CharDevAddArgument, ChardevInfo, Cmd, CmdLine, CmdParameter, DeviceAddArgument, DeviceProps,
    Events, GetViomemArgument, GicCap, HumanMonitorCmdArgument, IothreadInfo, KvmInfo, MachineInfo,
    MigrateCapabilities, NetDevAddArgument, NetDevReplaceArgument, NetLinkSetArgument, PropList,
    QmpCommand, QmpErrorClass, QmpEvent, QueryMemGpaArgument, QueryVcpuRegArgument,
    SchemaInfoCommand, SetViomemArgument, Target, TpmReconnectArg, TypeLists, UpdateRegionArgument,
};

#[derive(Clone)]
pub struct PathInfo {
    pub path: String,
    pub label: String,
}

/// State for VM.
#[derive(PartialEq, Eq, Copy, Clone, Debug)]
pub enum VmState {
    Created = 1,
    Running = 2,
    InMigrating = 3,
    Migrated = 4,
    Paused = 5,
    Shutdown = 6,
}

/// Type for Hypervisor.
#[derive(Default, Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum HypervisorType {
    #[default]
    Kvm,
    Test,
}

impl FromStr for HypervisorType {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s {
            // Note: "kvm:tcg" is a configuration compatible with libvirt.
            "kvm" | "kvm:tcg" => Ok(HypervisorType::Kvm),
            "test" => Ok(HypervisorType::Test),
            _ => Err(anyhow!("Not supported or invalid hypervisor type {}.", s)),
        }
    }
}

/// Trait to handle virtual machine lifecycle.
///
/// # Notes
///
/// VM or Device Life State graph:
///
/// `None` --`(new)`--> `Created`
/// `Created` --`(start)`--> `Running`
/// `Running` --`(pause)`--> `Paused`
/// `Paused` --`(resume)`--> `Running`
/// `VMSTATE_*` --`(destroy)`--> `None`
///
/// **Notice**:
///    1. Migrate state(`Migrated` and `InMigrating`),
///       not include in Life cycle, both migrate state should deal like `PAUSED`
///       state.
///
///    2. Snapshot state deal with `PAUSED` state.
///
///    3. every one concern with VM or Device state need to implement this trait,
///       will be notified when VM state changed through `lifecycle_notify` hook.
pub trait MachineLifecycle {
    /// Start VM or Device, VM or Device enter running state after this call return.
    fn start(&self) -> bool {
        self.notify_lifecycle(VmState::Paused)
    }

    /// Pause VM or Device, VM or Device will temporarily stored in memory until it resumed
    /// or destroyed.
    fn pause(&self) -> bool {
        self.notify_lifecycle(VmState::Paused)
    }

    /// Resume VM or Device, resume VM state to running state after this call return.
    fn resume(&self) -> bool {
        self.notify_lifecycle(VmState::Running)
    }

    /// Close VM or Device, stop running.
    fn destroy(&self) -> bool {
        self.notify_lifecycle(VmState::Shutdown)
    }

    /// Close VM by power_button.
    fn powerdown(&self) -> bool {
        self.notify_lifecycle(VmState::Shutdown)
    }

    /// Reset VM, stop running and restart a new VM.
    fn reset(&mut self) -> bool {
        self.notify_lifecycle(VmState::Shutdown)
    }

    /// When VM or Device life state changed, notify concerned entry.
    ///
    /// # Arguments
    ///
    /// * `new` - The new `VmState` expected to transform.
    fn notify_lifecycle(&self, new: VmState) -> bool;

    /// Get shutdown_action to determine the poweroff operation.
    fn get_shutdown_action(&self) -> ShutdownAction {
        ShutdownAction::ShutdownActionPoweroff
    }
}

/// `AddressSpace` access interface of `Machine`.
///
/// # Notes
/// RAM and peripheral mapping to the memory address space,
/// the CPU or other device can use the memory address to access the
/// certain RAM range or a certain device.
///
/// Memory-mapped I/O(MMIO) peripheral refers to transfers using an
/// address space inside of normal memory.
///
/// In x86 architecture, there is a special address space outside of
/// normal memory, the peripheral in the address space use port-mapped
/// I/O(PIO) mode.
pub trait MachineAddressInterface {
    #[cfg(target_arch = "x86_64")]
    fn pio_in(&self, port: u64, data: &mut [u8]) -> bool;

    #[cfg(target_arch = "x86_64")]
    fn pio_out(&self, port: u64, data: &[u8]) -> bool;

    fn mmio_read(&self, addr: u64, data: &mut [u8]) -> bool;

    fn mmio_write(&self, addr: u64, data: &[u8]) -> bool;
}

/// Device external api
///
/// # Notes
///
/// Some external api for device, which can be exposed to outer.
/// Including some query, setting and operation.
pub trait DeviceInterface {
    /// Query vm running state.
    fn query_status(&self) -> Response;

    /// Query each cpu's the topology info.
    fn query_cpus(&self) -> Response;

    /// Query each cpu's the fast topology info.
    fn query_cpus_fast(&self) -> Response;

    /// Query each `hotpluggable_cpus`'s topology info and hotplug message.
    fn query_hotpluggable_cpus(&self) -> Response;

    /// Add a device with configuration.
    fn device_add(&mut self, args: Box<DeviceAddArgument>) -> Response;

    /// Delete a device with device id.
    fn device_del(&mut self, device_id: String) -> Response;

    /// Creates a new block device.
    fn blockdev_add(&self, args: Box<BlockDevAddArgument>) -> Response;

    /// Delete a block device.
    fn blockdev_del(&self, node_name: String) -> Response;

    /// Create a new network device.
    fn netdev_add(&mut self, args: Box<NetDevAddArgument>) -> Response;

    fn netdev_del(&mut self, id: String) -> Response;

    fn netdev_replace(&mut self, _args: NetDevReplaceArgument) -> Response {
        Response::create_response(
            serde_json::to_value("netdev_replace not supported for VM".to_string()).unwrap(),
            None,
        )
    }

    fn netlink_set(&self, _args: NetLinkSetArgument) -> Response {
        Response::create_response(
            serde_json::to_value("netlink_set not supported for VM".to_string()).unwrap(),
            None,
        )
    }

    /// Create a new chardev device.
    fn chardev_add(&mut self, _args: CharDevAddArgument) -> Response;

    /// Remove a chardev device.
    fn chardev_remove(&mut self, _id: String) -> Response;

    /// Creates a new camera device.
    fn cameradev_add(&mut self, _args: CameraDevAddArgument) -> Response {
        Response::create_response(
            serde_json::to_value("cameradev_add not supported for VM".to_string()).unwrap(),
            None,
        )
    }

    /// Delete a camera device.
    fn cameradev_del(&mut self, _id: String) -> Response {
        Response::create_response(
            serde_json::to_value("cameradev_del not supported for VM".to_string()).unwrap(),
            None,
        )
    }

    /// Query ohui status.
    fn query_ohui_status(&self) -> Response {
        Response::create_error_response(
            QmpErrorClass::GenericError("query_ohui_status not supported for VM".to_string()),
            None,
        )
    }

    /// Control OH audio's control authority.
    fn switch_audio_record(&self, _authorized: String) -> Response {
        Response::create_response(
            serde_json::to_value("switch_audio_record not supported for VM".to_string()).unwrap(),
            None,
        )
    }

    /// Receive a file descriptor via SCM rights and assign it a name.
    fn getfd(&self, fd_name: String, if_fd: Option<RawFd>) -> Response;

    /// Query balloon's size.
    fn query_balloon(&self) -> Response;

    /// Query machine mem size.
    fn query_mem(&self) -> Response;

    /// Query stable memory mappings used by external memory export.
    fn query_mem_mappings(&self) -> Response {
        Response::create_error_response(
            QmpErrorClass::GenericError("query-mem-mappings not implemented".to_string()),
            None,
        )
    }

    /// Query resident and zero page bitmaps for cold snapshot export.
    /// Swapped guest RAM pages are treated as resident and read back in before
    /// zero-page classification.
    fn query_mem_page_state(&self) -> Response {
        Response::create_error_response(
            QmpErrorClass::GenericError("query-mem-page-state not implemented".to_string()),
            None,
        )
    }

    /// Query dirty bitmap after state restore (UFFD-WP or resident fallback).
    fn query_mem_dirty_bitmap(&self) -> Response {
        Response::create_error_response(
            QmpErrorClass::GenericError("query-mem-dirty-bitmap not implemented".to_string()),
            None,
        )
    }

    /// Query the info of vnc server.
    fn query_vnc(&self) -> Response;

    /// Query display of stratovirt.
    fn query_display_image(&self) -> Response;

    /// Set requested-size of a virtio-mem device.
    fn set_viomem(&mut self, args: Box<SetViomemArgument>) -> Response;

    /// Get information of a virtio-mem device.
    fn get_viomem(&self, args: Box<GetViomemArgument>) -> Response;

    /// Set balloon's size.
    fn balloon(&self, size: u64) -> Response;

    /// Query the version of StratoVirt.
    fn query_version(&self) -> Response {
        let version = Version::new(1, 0, 5);
        Response::create_response(serde_json::to_value(version).unwrap(), None)
    }

    /// Query all commands of StratoVirt.
    fn query_commands(&self) -> Response {
        let mut vec_cmd = Vec::new();
        for qmp_cmd in QmpCommand::VARIANTS {
            let cmd = Cmd {
                name: String::from(*qmp_cmd),
            };
            vec_cmd.push(cmd);
        }
        Response::create_response(serde_json::to_value(&vec_cmd).unwrap(), None)
    }

    /// Query the target platform where the StratoVirt is running.
    fn query_target(&self) -> Response {
        #[cfg(target_arch = "x86_64")]
        let target = Target {
            arch: "x86_64".to_string(),
        };
        #[cfg(target_arch = "aarch64")]
        let target = Target {
            arch: "aarch64".to_string(),
        };
        Response::create_response(serde_json::to_value(target).unwrap(), None)
    }

    /// Query all events of StratoVirt.
    fn query_events(&self) -> Response {
        let mut vec_events = Vec::new();
        for event in QmpEvent::VARIANTS {
            let cmd = Events {
                name: String::from(*event),
            };
            vec_events.push(cmd);
        }
        Response::create_response(serde_json::to_value(&vec_events).unwrap(), None)
    }

    /// Query if kvm is used.
    fn query_kvm(&self) -> Response {
        let kvm = KvmInfo {
            enabled: true,
            present: true,
        };
        Response::create_response(serde_json::to_value(kvm).unwrap(), None)
    }

    /// Query machine types supported by StratoVirt.
    fn query_machines(&self) -> Response {
        let mut vec_machine = Vec::new();
        let machine_info = MachineInfo {
            hotplug: false,
            name: "none".to_string(),
            numa_mem_support: false,
            cpu_max: 255,
            deprecated: false,
        };
        vec_machine.push(machine_info);
        let machine_info = MachineInfo {
            hotplug: false,
            name: "microvm".to_string(),
            numa_mem_support: false,
            cpu_max: 255,
            deprecated: false,
        };
        vec_machine.push(machine_info);
        #[cfg(target_arch = "x86_64")]
        let machine_info = MachineInfo {
            hotplug: false,
            name: "q35".to_string(),
            numa_mem_support: false,
            cpu_max: 255,
            deprecated: false,
        };
        #[cfg(target_arch = "x86_64")]
        vec_machine.push(machine_info);
        #[cfg(target_arch = "aarch64")]
        let machine_info = MachineInfo {
            hotplug: false,
            name: "virt".to_string(),
            numa_mem_support: false,
            cpu_max: 255,
            deprecated: false,
        };
        #[cfg(target_arch = "aarch64")]
        vec_machine.push(machine_info);
        Response::create_response(serde_json::to_value(&vec_machine).unwrap(), None)
    }

    /// Get the list type
    fn list_type(&self) -> Response {
        let mut vec_types = Vec::new();
        // These devices are used to interconnect with libvirt, but not been implemented yet.
        let list_types: Vec<(&str, &str)> = vec![
            ("ioh3420", "pcie-root-port-base"),
            ("pcie-root-port", "pcie-root-port-base"),
            ("pcie-pci-bridge", "base-pci-bridge"),
            ("pci-bridge", "base-pci-bridge"),
            ("virtio-blk-pci-transitional", "virtio-blk-pci-base"),
            ("memory-backend-file", "memory-backend"),
            ("virtio-rng-device", "virtio-device"),
            ("rng-random", "rng-backend"),
            ("vfio-pci", "pci-device"),
            ("vhost-vsock-device", "virtio-device"),
            ("iothread", "object"),
            #[cfg(target_arch = "aarch64")]
            ("gpex-pcihost", "pcie-host-bridge"),
            #[cfg(feature = "usb_base")]
            ("nec-usb-xhci", "base-xhci"),
            #[cfg(all(feature = "usb_base", target_arch = "aarch64"))]
            ("xhci-mmio", "base-xhci"),
            #[cfg(feature = "usb_base")]
            ("usb-tablet", "usb-hid"),
            #[cfg(feature = "usb_base")]
            ("usb-kbd", "usb-hid"),
            #[cfg(feature = "usb_consumer")]
            ("usb-consumer", "usb-hid"),
            #[cfg(feature = "usb_storage")]
            ("usb-storage", "usb-storage-dev"),
            ("virtio-gpu-pci", "virtio-gpu"),
            ("pl011", "sys-bus-device"),
        ];

        for list in list_types {
            let re = TypeLists::new(String::from(list.0), String::from(list.1));
            vec_types.push(re);
        }
        Response::create_response(serde_json::to_value(&vec_types).unwrap(), None)
    }

    fn qom_list_properties(&self, _typename: String) -> Response {
        let types = Vec::<String>::new();
        Response::create_response(serde_json::to_value(types).unwrap(), None)
    }

    fn device_list_properties(&self, typename: String) -> Response {
        let mut vec_props = Vec::<DeviceProps>::new();
        let prop = DeviceProps {
            name: "disable-legacy".to_string(),
            prop_type: "OnOffAuto".to_string(),
        };
        vec_props.push(prop);
        if typename.contains("virtio-balloon") {
            let prop = DeviceProps {
                name: "deflate-on-oom".to_string(),
                prop_type: "bool".to_string(),
            };
            vec_props.push(prop);
        }
        if typename.contains("virtio-blk") {
            let prop = DeviceProps {
                name: "num-queues".to_string(),
                prop_type: "uint16".to_string(),
            };
            vec_props.push(prop);
        }
        Response::create_response(serde_json::to_value(&vec_props).unwrap(), None)
    }

    fn query_tpm_models(&self) -> Response {
        let tpm_models = Vec::<String>::new();
        Response::create_response(serde_json::to_value(tpm_models).unwrap(), None)
    }

    fn query_tpm_types(&self) -> Response {
        let tpm_types = Vec::<String>::new();
        Response::create_response(serde_json::to_value(tpm_types).unwrap(), None)
    }

    fn query_command_line_options(&self) -> Response {
        let parameters = vec![
            CmdParameter {
                name: "discard".to_string(),
                help: "discard operation (unmap|ignore)".to_string(),
                parameter_type: "string".to_string(),
            },
            CmdParameter {
                name: "detect-zeroes".to_string(),
                help: "optimize zero writes (unmap|on|off)".to_string(),
                parameter_type: "string".to_string(),
            },
        ];
        let cmd_lines = vec![CmdLine {
            parameters,
            option: "drive".to_string(),
        }];
        Response::create_response(serde_json::to_value(cmd_lines).unwrap(), None)
    }

    fn query_migrate_capabilities(&self) -> Response {
        let caps = Vec::<MigrateCapabilities>::new();
        Response::create_response(serde_json::to_value(caps).unwrap(), None)
    }

    fn query_qmp_schema(&self) -> Response {
        let mut vec_types = Vec::new();
        for qmp_cmd in QmpCommand::VARIANTS {
            let command_info = SchemaInfoCommand {
                name: String::from(*qmp_cmd),
                meta_type: String::from("command"),
                arg_type: String::from("0"),
                ret_type: String::from("1"),
            };
            vec_types.push(command_info);
        }
        Response::create_response(serde_json::to_value(&vec_types).unwrap(), None)
    }

    fn query_sev_capabilities(&self) -> Response {
        Response::create_empty_response()
    }

    fn query_chardev(&self) -> Response {
        let mut vec_chardev_info: Vec<ChardevInfo> = Vec::new();
        let locked_paths = PTY_PATH.lock().unwrap().clone();
        for path in locked_paths.iter() {
            let chardev_path = &path.path;
            let chardev_label = &path.label;
            let info = ChardevInfo {
                open: true,
                filename: chardev_path.to_string().replace('\"', ""),
                label: chardev_label.to_string().replace('\"', ""),
            };
            vec_chardev_info.push(info);
        }
        Response::create_response(serde_json::to_value(&vec_chardev_info).unwrap(), None)
    }

    fn qom_list(&self) -> Response {
        let vec_cmd: Vec<PropList> = Vec::new();
        Response::create_response(serde_json::to_value(vec_cmd).unwrap(), None)
    }

    fn qom_get(&self) -> Response {
        let vec_cmd: Vec<ChardevInfo> = Vec::new();
        Response::create_response(serde_json::to_value(vec_cmd).unwrap(), None)
    }

    fn query_block(&self) -> Response {
        let vec_cmd: Vec<ChardevInfo> = Vec::new();
        Response::create_response(serde_json::to_value(vec_cmd).unwrap(), None)
    }

    fn query_named_block_nodes(&self) -> Response {
        let vec_cmd: Vec<ChardevInfo> = Vec::new();
        Response::create_response(serde_json::to_value(vec_cmd).unwrap(), None)
    }

    fn query_blockstats(&self) -> Response {
        let vec_cmd: Vec<ChardevInfo> = Vec::new();
        Response::create_response(serde_json::to_value(vec_cmd).unwrap(), None)
    }

    fn query_block_jobs(&self) -> Response {
        // Fix me: qmp command call, return none temporarily.
        let vec_cmd: Vec<ChardevInfo> = Vec::new();
        Response::create_response(serde_json::to_value(vec_cmd).unwrap(), None)
    }

    fn query_gic_capabilities(&self) -> Response {
        let vec_gic: Vec<GicCap> = Vec::new();
        Response::create_response(serde_json::to_value(vec_gic).unwrap(), None)
    }

    fn query_iothreads(&self) -> Response {
        let mut vec_iothreads: Vec<IothreadInfo> = Vec::new();
        let locked_threads = IOTHREADS.lock().unwrap();
        for thread in locked_threads.iter() {
            vec_iothreads.push(thread.clone());
        }
        Response::create_response(serde_json::to_value(&vec_iothreads).unwrap(), None)
    }

    fn update_region(&mut self, args: UpdateRegionArgument) -> Response;

    // Send event to input device for testing only.
    fn input_event(&self, _k: String, _v: String) -> Response {
        Response::create_empty_response()
    }

    fn human_monitor_command(&self, _args: HumanMonitorCmdArgument) -> Response {
        Response::create_error_response(
            QmpErrorClass::GenericError("human-monitor-command is not supported yet".to_string()),
            None,
        )
    }

    fn blockdev_snapshot_internal_sync(&self, _args: BlockdevSnapshotInternalArgument) -> Response {
        Response::create_empty_response()
    }

    fn blockdev_snapshot_delete_internal_sync(
        &self,
        _args: BlockdevSnapshotInternalArgument,
    ) -> Response {
        Response::create_empty_response()
    }

    fn query_vcpu_reg(&self, _args: QueryVcpuRegArgument) -> Response {
        Response::create_error_response(
            QmpErrorClass::GenericError("query_vcpu_reg is not supported yet".to_string()),
            None,
        )
    }

    fn query_mem_gpa(&self, _args: QueryMemGpaArgument) -> Response {
        Response::create_error_response(
            QmpErrorClass::GenericError("query_mem_gpa is not supported yet".to_string()),
            None,
        )
    }

    /// Write the entire MMDS data store (put-mmds).
    fn mmds_put(&self, _args: crate::qmp::qmp_schema::MmdsPutArgs) -> Response {
        Response::create_error_response(
            QmpErrorClass::GenericError("put-mmds not supported for this VM type".to_string()),
            None,
        )
    }

    /// Merge partial fields into the MMDS data store (patch-mmds).
    fn mmds_patch(&self, _args: crate::qmp::qmp_schema::MmdsPatchArgs) -> Response {
        Response::create_error_response(
            QmpErrorClass::GenericError("patch-mmds not supported for this VM type".to_string()),
            None,
        )
    }

    /// Read the entire MMDS data store (get-mmds).
    fn mmds_get(&self) -> Response {
        Response::create_error_response(
            QmpErrorClass::GenericError("get-mmds not supported for this VM type".to_string()),
            None,
        )
    }

    /// Configure the MMDS endpoint (put-mmds-config).
    fn mmds_config(&self, _args: crate::qmp::qmp_schema::MmdsConfigArgs) -> Response {
        Response::create_error_response(
            QmpErrorClass::GenericError(
                "put-mmds-config not supported for this VM type".to_string(),
            ),
            None,
        )
    }

    fn tpm_reconnect(&mut self, _args: TpmReconnectArg) -> Response {
        Response::create_error_response(
            QmpErrorClass::GenericError("tpm_reconnect is not supported yet".to_string()),
            None,
        )
    }
}

/// Migrate external api
///
/// # Notes
///
/// Some external api for migration.
pub trait MigrateInterface {
    /// Migrates the current running guest to another VM or file.
    fn migrate(&self, _uri: String) -> Response {
        Response::create_empty_response()
    }

    /// Returns information about current migration.
    fn query_migrate(&self) -> Response {
        Response::create_empty_response()
    }

    fn cancel_migrate(&self) -> Response {
        Response::create_empty_response()
    }
}

/// Machine interface which is exposed to inner hypervisor.
pub trait MachineInterface: MachineLifecycle + MachineAddressInterface {}

/// Machine interface which is exposed to outer hypervisor.
pub trait MachineExternalInterface: MachineLifecycle + DeviceInterface + MigrateInterface {}

/// Machine interface which is exposed to test server.
pub trait MachineTestInterface: MachineAddressInterface {}

/// Delay between VM lifecycle retries after releasing the VM lock.
pub const VM_LIFECYCLE_RETRY_INTERVAL: Duration = Duration::from_millis(5);

/// Overall timeout for pausing the VM.
const PAUSE_RETRY_TIMEOUT: Duration = Duration::from_secs(2);

/// Pause the VM, retrying until it succeeds or `PAUSE_RETRY_TIMEOUT` elapses.
///
/// Failed attempts leave vCPUs armed in the Paused state so a retry only
/// checks for their acknowledgement; on timeout, notifying the VM as
/// `Running` restores them. The VM mutex is released between attempts so a
/// vCPU blocked in device emulation can make progress.
///
/// # Returns
///
/// `true` if paused, `false` if the pause timed out and was rolled back.
pub fn pause_vm_with_retry<M>(vm: &Mutex<M>) -> bool
where
    M: MachineLifecycle + ?Sized,
{
    let now = Instant::now();
    loop {
        if vm.lock().unwrap().pause() {
            return true;
        }
        thread::sleep(VM_LIFECYCLE_RETRY_INTERVAL);
        if now.elapsed() > PAUSE_RETRY_TIMEOUT {
            // Not use resume() to avoid unnecessary qmp event.
            if !vm.lock().unwrap().notify_lifecycle(VmState::Running) {
                log::error!("Failed to restore vCPUs after failed pause");
            }
            return false;
        }
    }
}

pub static PTY_PATH: Lazy<Mutex<Vec<PathInfo>>> = Lazy::new(|| Mutex::new(Vec::new()));
pub static IOTHREADS: Lazy<Mutex<Vec<IothreadInfo>>> = Lazy::new(|| Mutex::new(Vec::new()));

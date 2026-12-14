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

use std::fmt::Display;
use std::net::IpAddr;
use std::os::unix::io::{AsRawFd, RawFd};
use std::rc::Rc;
use std::str::FromStr;
use std::sync::{Arc, Mutex};

use anyhow::{bail, Context, Result};
use log::{error, info, warn};
use serde_json::json;
use vmm_sys_util::epoll::EventSet;

use super::qmp_schema;
use super::qmp_schema::QmpCommand;
use super::{qmp_channel::QmpChannel, qmp_response::QmpGreeting, qmp_response::Response};
use crate::config::{parse_migrate_uri, MigrateMode};
use crate::event;
use crate::event_loop::EventLoop;
use crate::machine::{pause_vm_with_retry, MachineExternalInterface, VmState};
use crate::socket::SocketHandler;
use crate::socket::SocketRWHandler;
use crate::state_query::{detect_silent_audio, query_workloads};
use util::leak_bucket::LeakBucket;
use util::loop_context::{
    gen_delete_notifiers, read_fd, EventNotifier, EventNotifierHelper, NotifierCallback,
    NotifierOperation,
};
use util::socket::{SocketListener, SocketStream};
use util::unix::parse_unix_uri;

const LEAK_BUCKET_LIMIT: u64 = 100;

pub enum QmpSocketPath {
    Unix { path: String },
    Tcp { host: String, port: u16 },
}

impl QmpSocketPath {
    pub fn new(path: String) -> Result<Self> {
        if path.starts_with('u') {
            Ok(QmpSocketPath::Unix {
                path: parse_unix_uri(&path)?,
            })
        } else if path.starts_with('t') {
            let (host, port) = parse_tcp_uri(&path)?;
            Ok(QmpSocketPath::Tcp { host, port })
        } else {
            bail!("invalid socket type: {}", path)
        }
    }
}

impl Display for QmpSocketPath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            QmpSocketPath::Tcp { host, port } => {
                write!(f, "{}:{}", &host, &port)
            }
            QmpSocketPath::Unix { path } => write!(f, "{}", path),
        }
    }
}

/// The wrapper over socket and socket handler.
///
/// # Example
///
/// ```no_run
/// use std::io::prelude::*;
/// use std::os::unix::io::AsRawFd;
/// use std::os::unix::net::UnixStream;
///
/// use machine_manager::qmp::qmp_socket::Socket;
/// use util::socket::SocketListener;
///
/// fn main() -> std::io::Result<()> {
///     let listener = SocketListener::bind_by_uds("/path/to/my/socket").unwrap();
///     let mut socket = Socket::from_listener(listener, None);
///     assert!(!socket.is_connected());
///
///     let client_stream = UnixStream::connect("/path/to/my/socket")?;
///     socket.accept();
///     assert!(socket.is_connected());
///     Ok(())
/// }
/// ```
pub struct Socket {
    /// Socket listener tuple
    listener: SocketListener,
    /// Socket stream with RwLock
    stream: Option<SocketStream>,
    /// Perform socket command
    performer: Option<Arc<Mutex<dyn MachineExternalInterface>>>,
}

// SAFETY: Implementing Send and Sync is safe for Socket
// because only locked access(r/w) is permitted
unsafe impl Sync for Socket {}
// SAFETY: Same as above
unsafe impl Send for Socket {}

impl Socket {
    /// Allocates a new `Socket` with `SocketListener`.
    ///
    /// # Arguments
    ///
    /// * `listener` - The `SocketListener` bind to `Socket`.
    /// * `performer` - The `VM` to perform socket command.
    pub fn from_listener(
        listener: SocketListener,
        performer: Option<Arc<Mutex<dyn MachineExternalInterface>>>,
    ) -> Self {
        Socket {
            listener,
            stream: None,
            performer,
        }
    }

    /// Get listener's fd from `Socket`.
    fn get_listener_fd(&self) -> RawFd {
        self.listener.as_raw_fd()
    }

    /// Accept stream and bind to Socket.
    pub fn accept(&mut self) -> Result<()> {
        let stream = self
            .listener
            .accept()
            .with_context(|| "Failed to accept QMP connection")?;
        self.bind_stream(stream);
        Ok(())
    }

    /// Bind `Socket` with a `SocketStream`.
    ///
    /// # Arguments
    ///
    /// * `sock_stream` - The `SocketStream` bind to `Socket`.
    pub fn bind_stream(&mut self, stream: SocketStream) {
        self.stream = Some(stream);
    }

    /// Unbind stream from `Socket`, reset the state.
    #[allow(unused)]
    fn drop_stream(&mut self) {
        self.stream = None;
    }

    /// Confirm whether socket stream bind to `Socket` or not.
    pub fn is_connected(&self) -> bool {
        self.stream.is_some()
    }

    /// Get socket fd from `Socket`, it a private function.
    fn get_stream_fd(&self) -> RawFd {
        if self.is_connected() {
            self.stream.as_ref().unwrap().as_raw_fd()
        } else {
            panic!("Failed to get socket fd!");
        }
    }

    /// Get a `SocketHandler` from `Socket`.
    fn get_socket_handler(&self) -> SocketHandler {
        SocketHandler::new(self.get_stream_fd())
    }

    /// In qmp feature, send empty or greeting response to client.
    ///
    /// # Arguments
    ///
    /// * `is_greeting` - Whether sending greeting response or not.
    fn send_response(&self, is_greeting: bool) -> std::io::Result<()> {
        if self.is_connected() {
            let mut handler = self.get_socket_handler();
            let resp = if is_greeting {
                serde_json::to_string(&QmpGreeting::create_greeting(1, 0, 5)).unwrap()
            } else {
                serde_json::to_string(&Response::create_empty_response()).unwrap()
            };
            handler.send_str(&resp)?;
            info!("QMP: <-- {:?}", resp);
        }
        Ok(())
    }

    /// Create socket's accepted stream to `event_notifier`.
    fn create_event_notifier(&mut self, shared_socket: Arc<Mutex<Self>>) -> Vec<EventNotifier> {
        let mut notifiers = Vec::new();

        let leak_bucket = LeakBucket::new(LEAK_BUCKET_LIMIT);
        if let Err(e) = leak_bucket {
            error!("Failed to create leak bucket, {:?}", e);
            return notifiers;
        }
        let leak_bucket = Arc::new(Mutex::new(leak_bucket.unwrap()));
        let shared_leak_bucket = leak_bucket.clone();
        let leak_bucket_fd = leak_bucket.lock().unwrap().as_raw_fd();

        if let Err(e) = self.accept() {
            error!("Failed to accept QMP connection: {:?}", e);
            return notifiers;
        }
        QmpChannel::bind_writer(SocketRWHandler::new(self.get_stream_fd()));
        if let Err(e) = self.send_response(true) {
            error!("{:?}", e);
            QmpChannel::unbind();
            return notifiers;
        }
        let handler: Rc<NotifierCallback> = Rc::new(move |event, _| {
            if event == EventSet::IN {
                let socket_mutexed = shared_socket.lock().unwrap();
                let stream_fd = socket_mutexed.get_stream_fd();

                let performer = &socket_mutexed.performer.as_ref().unwrap();
                if let Err(e) = handle_qmp(
                    stream_fd,
                    performer,
                    &mut shared_leak_bucket.lock().unwrap(),
                ) {
                    error!("{:?}", e);
                }
            }
            if event & EventSet::HANG_UP == EventSet::HANG_UP {
                let socket_mutexed = shared_socket.lock().unwrap();
                let stream_fd = socket_mutexed.get_stream_fd();

                QmpChannel::unbind();
                Some(gen_delete_notifiers(&[stream_fd, leak_bucket_fd]))
            } else {
                None
            }
        });
        let qmp_notifier = EventNotifier::new(
            NotifierOperation::AddShared,
            self.get_stream_fd(),
            Some(self.get_listener_fd()),
            EventSet::IN | EventSet::HANG_UP,
            vec![handler],
        );
        notifiers.push(qmp_notifier);

        let leak_bucket_notifier = EventNotifier::new(
            NotifierOperation::AddShared,
            leak_bucket_fd,
            None,
            EventSet::IN,
            vec![Rc::new(move |_, fd| {
                read_fd(fd);
                leak_bucket.lock().unwrap().clear_timer();
                None
            })],
        );
        notifiers.push(leak_bucket_notifier);

        notifiers
    }
}

impl EventNotifierHelper for Socket {
    fn internal_notifiers(shared_socket: Arc<Mutex<Self>>) -> Vec<EventNotifier> {
        let mut notifiers = Vec::new();

        let evtfd_handler: Rc<NotifierCallback> = Rc::new(|_, fd| {
            read_fd(fd);
            QmpChannel::send_event();
            if QmpChannel::is_connected() {
                None
            } else {
                Some(gen_delete_notifiers(&[fd]))
            }
        });
        let evtfd_notifier = EventNotifier::new(
            NotifierOperation::AddShared,
            QmpChannel::get_event_fd(),
            None,
            EventSet::IN,
            vec![evtfd_handler],
        );
        notifiers.push(evtfd_notifier);

        let socket = shared_socket.clone();
        let handler: Rc<NotifierCallback> =
            Rc::new(move |_, _| Some(socket.lock().unwrap().create_event_notifier(socket.clone())));
        let notifier = EventNotifier::new(
            NotifierOperation::AddShared,
            shared_socket.lock().unwrap().get_listener_fd(),
            None,
            EventSet::IN,
            vec![handler],
        );
        notifiers.push(notifier);

        notifiers
    }
}

/// Macro: to execute handle func with every arguments.
macro_rules! qmp_command_match {
    ( $func:tt, $executor:expr, $ret:expr ) => {
        $ret = $executor.$func().into();
    };
    ( $func:tt, $executor:expr, $cmd:expr, $ret:expr, $($arg:tt),* ) => {
        $ret = $executor.$func(
            $($cmd.$arg),*
        ).into();
    };
}

/// Macro: to execute handle func with all arguments.
macro_rules! qmp_command_match_with_argument {
    ( $func:tt, $executor:expr, $cmd:expr, $ret:expr ) => {
        $ret = $executor.$func($cmd).into();
    };
}

/// Macro `create_command_matches!`: Generate a match statement for qmp_command
/// , which is combined with its handle func.
///
/// # Arguments
///
/// `cmd_type_1` - The qmp command with no arguments.
/// `cmd_type_2` - The qmp command with arguments.
macro_rules! create_command_matches {
    ( $command:expr; $executor:expr; $ret:expr;
      $(($cmd_type_1:tt, $func_1:tt)),*;
      $(($cmd_type_2:tt, $func_2:tt, $($arg:tt),*)),*;
      $(($cmd_type_3:tt, $func_3:tt)),*
    ) => {
        match $command {
            $(
                $crate::qmp::qmp_schema::QmpCommand::$cmd_type_1{ id, ..} => {
                    qmp_command_match!($func_1, $executor, $ret);
                    id
                },
            )*
            $(
                $crate::qmp::qmp_schema::QmpCommand::$cmd_type_2{ arguments, id } => {
                    qmp_command_match!($func_2, $executor, arguments, $ret, $($arg),*);
                    id
                },
            )*
            $(
                $crate::qmp::qmp_schema::QmpCommand::$cmd_type_3{ arguments, id } => {
                    qmp_command_match_with_argument!($func_3, $executor, arguments, $ret);
                    id
                },
            )*
            _ => None,
        }
    };
}

/// Parse tcp uri to ip:port.
///
/// # Notions
///
/// tcp uri is the string as `tcp:ip:port`.
fn parse_tcp_uri(uri: &str) -> Result<(String, u16)> {
    let parse_vec: Vec<&str> = uri.splitn(3, ':').collect();
    if parse_vec.len() == 3 && parse_vec[0] == "tcp" {
        if let Ok(host) = IpAddr::from_str(parse_vec[1]) {
            if let Ok(port) = parse_vec[2].parse::<u16>() {
                Ok((host.to_string(), port))
            } else {
                bail!("Invalid port used by tcp socket: {}", parse_vec[2])
            }
        } else {
            bail!("Invalid host used by tcp socket: {}", parse_vec[1])
        }
    } else {
        bail!("Invalid tcp uri: {}", uri)
    }
}

/// Accept qmp command, analyze and exec it.
///
/// # Arguments
///
/// * `stream_fd` - The input stream file description.
/// * `controller` - The controller which execute actual qmp command.
/// * `leak_bucket` - The LeakBucket flow controller for qmp command.
///
/// # Errors
///
/// This function will fail when json parser failed or socket file description broke.
fn handle_qmp(
    stream_fd: RawFd,
    controller: &Arc<Mutex<dyn MachineExternalInterface>>,
    leak_bucket: &mut LeakBucket,
) -> Result<()> {
    let mut qmp_service = crate::socket::SocketHandler::new(stream_fd);

    // If flow over `LEAK_BUCKET_LIMIT` per seconds, discard the request and return
    // a `OperationThrottled` error.
    if leak_bucket.throttled(EventLoop::get_ctx(None).unwrap(), 1_u32) {
        qmp_service.discard()?;
        let err_resp = qmp_schema::QmpErrorClass::OperationThrottled(LEAK_BUCKET_LIMIT);
        qmp_service
            .send_str(&serde_json::to_string(&Response::create_error_response(
                err_resp, None,
            ))?)
            .with_context(|| "Failed to send message to qmp client.")?;
        return Ok(());
    }

    match qmp_service.decode_line() {
        (Ok(None), _) => Ok(()),
        (Ok(Some(qmp_command)), if_fd) => {
            info!("QMP: --> {:?}", qmp_command);
            let (return_msg, shutdown_flag) = qmp_command_exec(qmp_command, controller, if_fd);
            info!("QMP: <-- {:?}", return_msg);
            qmp_service.send_str(&return_msg)?;

            // handle shutdown command
            if shutdown_flag {
                let shutdown_msg = qmp_schema::Shutdown {
                    guest: false,
                    reason: "host-qmp-quit".to_string(),
                };
                event!(Shutdown; shutdown_msg);
            }

            Ok(())
        }
        (Err(e), _) => {
            let err_resp = qmp_schema::QmpErrorClass::GenericError(format!("{}", &e));
            warn!("Qmp json parser made an error: {:?}", e);
            qmp_service.send_str(&serde_json::to_string(&Response::create_error_response(
                err_resp, None,
            ))?)?;
            Ok(())
        }
    }
}

fn stop(controller: &Arc<Mutex<dyn MachineExternalInterface>>) -> Response {
    let mut qmp_response = Response::create_empty_response();
    if !pause_vm_with_retry(controller.as_ref()) {
        qmp_response = Response::create_error_response(
            qmp_schema::QmpErrorClass::GenericError("Failed to pause VM".to_string()),
            None,
        );
    }

    qmp_response
}

fn is_snapshot(qmp_command: &QmpCommand, snapshot_id: &mut Option<String>) -> bool {
    if let QmpCommand::migrate {
        ref arguments,
        ref id,
    } = qmp_command
    {
        if let Ok(incoming) = parse_migrate_uri(&arguments.uri) {
            if incoming.mode == MigrateMode::File {
                *snapshot_id = id.clone();
                return true;
            }
        }
    }
    false
}

fn is_vm_running(controller: &Arc<Mutex<dyn MachineExternalInterface>>) -> bool {
    let response = controller.lock().unwrap().query_status();
    let value = response.get_value().unwrap();
    let s_info = serde_json::from_value::<qmp_schema::StatusInfo>(value).unwrap();
    s_info.running
}

/// Create a match , where `qmp_command` and its arguments matching by handle
/// function, and exec this qmp command.
fn qmp_command_exec(
    qmp_command: QmpCommand,
    controller: &Arc<Mutex<dyn MachineExternalInterface>>,
    if_fd: Option<RawFd>,
) -> (String, bool) {
    let mut qmp_response = Response::create_empty_response();
    let mut shutdown_flag = false;

    // For snapshot, it needs to stop vcpu.
    let mut stop_flag = false;
    let mut snapshot_id: Option<String> = None;
    if is_snapshot(&qmp_command, &mut snapshot_id) && is_vm_running(controller) {
        let mut response = stop(controller);
        if response.is_error_response() {
            info!("Failed to stop vcpus for snapshot");
            response.change_id(snapshot_id.clone());
            return (serde_json::to_string(&response).unwrap(), shutdown_flag);
        }
        stop_flag = true;
    }

    // Use macro create match to cover most Qmp command
    let mut id = create_command_matches!(
        qmp_command.clone(); controller.lock().unwrap(); qmp_response;
        (cont, resume),
        (system_powerdown, powerdown),
        (system_reset, reset),
        (query_status, query_status),
        (query_version, query_version),
        (query_commands, query_commands),
        (query_target, query_target),
        (query_kvm, query_kvm),
        (query_events, query_events),
        (query_machines, query_machines),
        (query_tpm_models, query_tpm_models),
        (query_tpm_types, query_tpm_types),
        (query_command_line_options, query_command_line_options),
        (query_migrate_capabilities, query_migrate_capabilities),
        (query_qmp_schema, query_qmp_schema),
        (query_sev_capabilities, query_sev_capabilities),
        (query_chardev, query_chardev),
        (qom_list, qom_list),
        (qom_get, qom_get),
        (query_block, query_block),
        (query_named_block_nodes, query_named_block_nodes),
        (query_blockstats, query_blockstats),
        (query_block_jobs, query_block_jobs),
        (query_gic_capabilities, query_gic_capabilities),
        (query_iothreads, query_iothreads),
        (query_migrate, query_migrate),
        (cancel_migrate, cancel_migrate),
        (query_cpus, query_cpus),
        (query_cpus_fast, query_cpus_fast),
        (query_balloon, query_balloon),
        (query_mem, query_mem),
        (query_mem_mappings, query_mem_mappings),
        (query_mem_page_state, query_mem_page_state),
        (query_mem_dirty_bitmap, query_mem_dirty_bitmap),
        (query_vnc, query_vnc),
        (query_display_image, query_display_image),
        (query_ohui_status, query_ohui_status),
        (list_type, list_type),
        (query_hotpluggable_cpus, query_hotpluggable_cpus);
        (input_event, input_event, key, value),
        (qom_list_properties, qom_list_properties, typename),
        (device_list_properties, device_list_properties, typename),
        (device_del, device_del, id),
        (switch_audio_record, switch_audio_record, authorized),
        (blockdev_del, blockdev_del, node_name),
        (netdev_del, netdev_del, id),
        (chardev_remove, chardev_remove, id),
        (cameradev_del, cameradev_del, id),
        (balloon, balloon, value),
        (migrate, migrate, uri);
        (device_add, device_add),
        (blockdev_add, blockdev_add),
        (netdev_add, netdev_add),
        (chardev_add, chardev_add),
        (cameradev_add, cameradev_add),
        (netdev_replace, netdev_replace),
        (netlink_set, netlink_set),
        (set_viomem, set_viomem),
        (get_viomem, get_viomem),
        (update_region, update_region),
        (human_monitor_command, human_monitor_command),
        (blockdev_snapshot_internal_sync, blockdev_snapshot_internal_sync),
        (blockdev_snapshot_delete_internal_sync, blockdev_snapshot_delete_internal_sync),
        (query_mem_gpa, query_mem_gpa),
        (tpm_reconnect, tpm_reconnect)
    );

    // Handle query_vcpu_reg outside the macro: pausing vCPUs must wait
    // without holding the VM lock, and the VM is resumed afterwards.
    if let QmpCommand::query_vcpu_reg { arguments, id } = &qmp_command {
        let mut response = Response::create_empty_response();
        let mut paused = false;
        if cfg!(target_arch = "aarch64") && is_vm_running(controller) {
            response = stop(controller);
            if response.is_error_response() {
                info!("Failed to stop vcpus for query-vcpu-reg");
            } else {
                paused = true;
            }
        }
        if !response.is_error_response() {
            response = controller.lock().unwrap().query_vcpu_reg(arguments.clone());
        }
        if paused && !controller.lock().unwrap().resume() {
            warn!("Failed to resume VM after query-vcpu-reg");
        }
        response.change_id(id.clone());
        return (serde_json::to_string(&response).unwrap(), shutdown_flag);
    }

    // Handle the Qmp command which macro can't cover
    if id.is_none() {
        id = match qmp_command {
            QmpCommand::stop { arguments: _, id } => {
                qmp_response = stop(controller);
                id
            }
            QmpCommand::quit { id, .. } => {
                controller.lock().unwrap().destroy();
                shutdown_flag = true;
                id
            }
            QmpCommand::getfd { arguments, id } => {
                qmp_response = controller.lock().unwrap().getfd(arguments.fd_name, if_fd);
                id
            }
            #[cfg(feature = "trace")]
            QmpCommand::trace_get_state { arguments, id } => {
                match trace::get_state_by_pattern(arguments.pattern) {
                    Ok(events) => {
                        let mut ret = Vec::new();
                        for (name, state) in events {
                            ret.push(qmp_schema::TraceInfo { name, state });
                        }
                        qmp_response =
                            Response::create_response(serde_json::to_value(ret).unwrap(), None);
                    }
                    Err(_) => {
                        qmp_response = Response::create_error_response(
                            qmp_schema::QmpErrorClass::GenericError(
                                "Failed to get trace state".to_string(),
                            ),
                            None,
                        )
                    }
                }
                id
            }
            #[cfg(feature = "trace")]
            QmpCommand::trace_set_state { arguments, id } => {
                if trace::set_state_by_pattern(arguments.pattern, arguments.enable).is_err() {
                    qmp_response = Response::create_error_response(
                        qmp_schema::QmpErrorClass::GenericError(
                            "Failed to set trace state".to_string(),
                        ),
                        None,
                    )
                }
                id
            }
            QmpCommand::query_workloads { arguments: _, id } => {
                let workloads = query_workloads();
                qmp_response = if !workloads.is_empty() {
                    let status = workloads
                        .iter()
                        .map(|(module, state)| json!({ "module": module, "state": state }))
                        .collect();

                    Response::create_response(serde_json::Value::Array(status), None)
                } else {
                    Response::create_empty_response()
                };

                id
            }
            QmpCommand::detect_silent_audio { arguments: _, id } => {
                qmp_response = Response::create_response(
                    serde_json::to_value(detect_silent_audio()).unwrap(),
                    None,
                );
                id
            }
            QmpCommand::mmds_put { arguments, id } => {
                qmp_response = controller.lock().unwrap().mmds_put(arguments);
                id
            }
            QmpCommand::mmds_patch { arguments, id } => {
                qmp_response = controller.lock().unwrap().mmds_patch(arguments);
                id
            }
            QmpCommand::mmds_get { arguments: _, id } => {
                qmp_response = controller.lock().unwrap().mmds_get();
                id
            }
            QmpCommand::mmds_config { arguments, id } => {
                qmp_response = controller.lock().unwrap().mmds_config(arguments);
                id
            }
            _ => None,
        }
    }

    if stop_flag && qmp_response.is_error_response() {
        controller
            .lock()
            .unwrap()
            .notify_lifecycle(VmState::Running);
    }
    // Change response id with input qmp message
    qmp_response.change_id(id);
    (serde_json::to_string(&qmp_response).unwrap(), shutdown_flag)
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    use super::*;
    use serde_json;

    // Environment Preparation for UnixSocket
    fn prepare_unix_socket_environment(
        socket_id: &str,
    ) -> (SocketListener, UnixStream, SocketStream) {
        let socket_name: String = format!("test_{}.sock", socket_id);
        let _ = std::fs::remove_file(&socket_name);

        let listener = SocketListener::bind_by_uds(&socket_name).unwrap();

        std::thread::sleep(Duration::from_millis(100));
        let client = UnixStream::connect(&socket_name).unwrap();
        let server = listener.accept().unwrap();
        (listener, client, server)
    }

    // Environment Recovery for UnixSocket
    fn recover_unix_socket_environment(socket_id: &str) {
        let socket_name: String = format!("test_{}.sock", socket_id);
        std::fs::remove_file(socket_name).unwrap();
    }

    #[test]
    fn test_is_snapshot_uses_save_side_migrate_uri_rules() {
        let command = QmpCommand::migrate {
            arguments: qmp_schema::migrate {
                uri: "file:/tmp/snap,memory=external".to_string(),
            },
            id: Some("snapshot-id".to_string()),
        };
        let mut snapshot_id = None;

        assert!(is_snapshot(&command, &mut snapshot_id));
        assert_eq!(snapshot_id, Some("snapshot-id".to_string()));

        let command = QmpCommand::migrate {
            arguments: qmp_schema::migrate {
                uri: "file:/tmp/snap,mapped=false".to_string(),
            },
            id: Some("snapshot-id".to_string()),
        };
        let mut snapshot_id = None;

        assert!(is_snapshot(&command, &mut snapshot_id));
        assert_eq!(snapshot_id, Some("snapshot-id".to_string()));

        let command = QmpCommand::migrate {
            arguments: qmp_schema::migrate {
                uri: "tcp:127.0.0.1:2022".to_string(),
            },
            id: None,
        };
        let mut snapshot_id = None;

        assert!(!is_snapshot(&command, &mut snapshot_id));
        assert_eq!(snapshot_id, None);
    }

    #[test]
    fn test_socket_lifecycle() {
        // Pre test. Environment Preparation
        let (listener, _, server) = prepare_unix_socket_environment("04");
        let mut socket = Socket::from_listener(listener, None);

        // life cycle test
        // 1.Unconnected
        assert!(!socket.is_connected());

        // 2.Connected
        socket.bind_stream(server);
        assert!(socket.is_connected());

        // 3.Unbind SocketStream, reset state
        socket.drop_stream();
        assert!(!socket.is_connected());

        // 4.Accept and reconnect a new UnixStream
        let _new_client = UnixStream::connect("test_04.sock");
        socket.accept().unwrap();
        assert!(socket.is_connected());

        // After test. Environment Recover
        recover_unix_socket_environment("04");
    }

    #[test]
    fn test_qmp_event_macro() {
        use std::io::Read;

        use crate::socket::SocketRWHandler;

        // Pre test. Environment preparation
        QmpChannel::object_init();
        let mut buffer = [0u8; 200];
        let (listener, mut client, server) = prepare_unix_socket_environment("06");

        // Use event! macro to send event msg to client
        let mut socket = Socket::from_listener(listener, None);
        socket.bind_stream(server);
        QmpChannel::bind_writer(SocketRWHandler::new(socket.get_stream_fd()));

        // 1.send no-content event
        event!(Stop);
        while read_fd(QmpChannel::get_event_fd()) != 1 {}
        QmpChannel::send_event();
        let length = client.read(&mut buffer).unwrap();
        let qmp_event: qmp_schema::QmpEvent =
            serde_json::from_str(&(String::from_utf8_lossy(&buffer[..length]))).unwrap();
        match qmp_event {
            qmp_schema::QmpEvent::Stop {
                data: _,
                timestamp: _,
            } => {
                assert!(true);
            }
            _ => assert!(false),
        }

        // 2.send with-content event
        let shutdown_event = qmp_schema::Shutdown {
            guest: true,
            reason: "guest-shutdown".to_string(),
        };
        event!(Shutdown; shutdown_event);
        while read_fd(QmpChannel::get_event_fd()) != 1 {}
        QmpChannel::send_event();
        let length = client.read(&mut buffer).unwrap();
        let qmp_event: qmp_schema::QmpEvent =
            serde_json::from_str(&(String::from_utf8_lossy(&buffer[..length]))).unwrap();
        match qmp_event {
            qmp_schema::QmpEvent::Shutdown { data, timestamp: _ } => {
                assert!(data.guest);
                assert_eq!(data.reason, "guest-shutdown".to_string());
            }
            _ => assert!(false),
        }

        // After test. Environment Recover
        recover_unix_socket_environment("06");
    }

    #[test]
    fn test_qmp_send_response() {
        use std::io::Read;

        // Pre test. Environment preparation
        let mut buffer = [0u8; 300];
        let (listener, mut client, server) = prepare_unix_socket_environment("07");

        // Use event! macro to send event msg to client
        let mut socket = Socket::from_listener(listener, None);
        socket.bind_stream(server);

        // 1.send greeting response
        let res = socket.send_response(true);
        let length = client.read(&mut buffer).unwrap();
        let qmp_response: QmpGreeting =
            serde_json::from_str(&(String::from_utf8_lossy(&buffer[..length]))).unwrap();
        let qmp_greeting = QmpGreeting::create_greeting(1, 0, 5);
        assert_eq!(qmp_greeting, qmp_response);
        assert!(res.is_ok());

        // 2.send empty response
        let res = socket.send_response(false);
        let length = client.read(&mut buffer).unwrap();
        let qmp_response: Response =
            serde_json::from_str(&(String::from_utf8_lossy(&buffer[..length]))).unwrap();
        let qmp_empty_response = Response::create_empty_response();
        assert_eq!(qmp_empty_response, qmp_response);
        assert!(res.is_ok());

        // After test. Environment Recover
        recover_unix_socket_environment("07");
        drop(socket);
    }
}

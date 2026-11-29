//! Windows service: `openvnc-server --config <file> service`.

use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::Duration;

use anyhow::{Context, Result};
use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::{define_windows_service, service_dispatcher};

/// Name in the service manager.
const NAME: &str = "OpenVNCManagement";

static CONFIG: OnceLock<PathBuf> = OnceLock::new();

define_windows_service!(ffi_main, service_main);

/// Hands the process to the service manager.
pub fn run(config: PathBuf) -> Result<()> {
    let _ = CONFIG.set(config);
    service_dispatcher::start(NAME, ffi_main).context("not started by the service manager")
}

fn service_main(_arguments: Vec<OsString>) {
    if let Err(e) = serve_as_service() {
        tracing::error!("service: {e:#}");
    }
}

fn status(state: ServiceState, code: u32) -> ServiceStatus {
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: if state == ServiceState::Running {
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
        } else {
            ServiceControlAccept::empty()
        },
        exit_code: ServiceExitCode::Win32(code),
        checkpoint: 0,
        wait_hint: Duration::ZERO,
        process_id: None,
    }
}

fn serve_as_service() -> Result<()> {
    let handle = service_control_handler::register(NAME, |control| match control {
        // the database is written atomically: the process can simply end
        ServiceControl::Stop | ServiceControl::Shutdown => {
            std::thread::spawn(|| {
                std::thread::sleep(Duration::from_millis(200));
                std::process::exit(0);
            });
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    })?;
    handle.set_service_status(status(ServiceState::Running, 0))?;
    let config = CONFIG.get().cloned().context("no configuration file")?;
    let result = crate::serve_file(&config);
    let code = u32::from(result.is_err());
    handle.set_service_status(status(ServiceState::Stopped, code))?;
    result
}

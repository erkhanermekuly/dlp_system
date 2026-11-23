//! The agent as a Windows service (AG-01), and the same program started by hand for tests.
//!
//! Two services run this program: the agent itself and its watchdog (SP-02). Each has one body — a function that
//! works until the [`StopToken`] is raised. The service control manager may ask the agent to stop; it obeys only
//! when the stop was authorised with the password of the DLP administrator or from the console (SP-01, AG-08).
//! Otherwise the request is reported as an attempt to stop the agent (SP-04) and the agent keeps working. The
//! shutdown of the computer always stops it.

use std::ffi::OsString;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use dlp_core::stop::StopToken;

/// What a service does until it is told to stop. It returns the code it ends with: 0 when it stopped as it was
/// told, another number when it could not do its work — the service control manager and the watchdog see it.
pub type Body = Arc<dyn Fn(StopToken) -> u32 + Send + Sync>;

/// The code the body ended with, for the program to end with.
static ENDED_WITH: AtomicU32 = AtomicU32::new(0);

/// Decides whether a stop asked through the service control manager is obeyed. Returning false leaves the service
/// running; the decision reports the attempt itself.
pub type StopDecision = Arc<dyn Fn() -> bool + Send + Sync>;

struct Hosted {
    name: &'static str,
    body: Body,
    may_stop: StopDecision,
}

static HOSTED: OnceLock<Hosted> = OnceLock::new();

/// How the program was started.
#[derive(Debug, PartialEq, Eq)]
pub enum Started {
    /// By the service control manager: the body ran as a service and has ended.
    AsService,
    /// By a person or a test: there is no service control manager to talk to.
    FromConsole,
}

#[cfg(windows)]
mod imp {
    use super::*;
    use windows_service::service::{ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType};
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
    use windows_service::{define_windows_service, service_dispatcher};

    define_windows_service!(ffi_service_main, service_main);

    fn status(state: ServiceState, accepted: ServiceControlAccept, wait: Duration, code: u32) -> ServiceStatus {
        ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: accepted,
            // A failure of the service itself: the watchdog restarts it and reports the end with this code.
            exit_code: if code == 0 { ServiceExitCode::Win32(0) } else { ServiceExitCode::ServiceSpecific(code) },
            checkpoint: 0,
            wait_hint: wait,
            process_id: None,
        }
    }

    fn service_main(_arguments: Vec<OsString>) {
        let Some(hosted) = HOSTED.get() else { return };
        let stop = StopToken::new();
        let handler_stop = stop.clone();
        let may_stop = hosted.may_stop.clone();
        let handler = move |control| match control {
            ServiceControl::Stop => {
                if may_stop() {
                    handler_stop.stop();
                }
                ServiceControlHandlerResult::NoError
            }
            // The computer is going down: finish what is in hand.
            ServiceControl::Shutdown | ServiceControl::Preshutdown => {
                handler_stop.stop();
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        };
        let Ok(handle) = service_control_handler::register(hosted.name, handler) else { return };
        let accepted = ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN;
        let _ = handle.set_service_status(status(ServiceState::Running, accepted, Duration::default(), 0));
        let code = (hosted.body)(stop);
        ENDED_WITH.store(code, Ordering::SeqCst);
        let _ = handle.set_service_status(status(ServiceState::Stopped, ServiceControlAccept::empty(), Duration::default(), code));
    }

    pub fn run() -> Result<Started, String> {
        let name = HOSTED.get().map(|hosted| hosted.name).unwrap_or_default();
        match service_dispatcher::start(name, ffi_service_main) {
            Ok(()) => Ok(Started::AsService),
            // ERROR_FAILED_SERVICE_CONTROLLER_CONNECT: the program was not started by the service control manager.
            Err(windows_service::Error::Winapi(error)) if error.raw_os_error() == Some(1063) => Ok(Started::FromConsole),
            Err(error) => Err(error.to_string()),
        }
    }

    pub fn on_console_break(stop: StopToken) {
        use windows::core::BOOL;
        use windows::Win32::System::Console::SetConsoleCtrlHandler;
        static CONSOLE_STOP: OnceLock<StopToken> = OnceLock::new();
        unsafe extern "system" fn handler(_kind: u32) -> BOOL {
            if let Some(stop) = CONSOLE_STOP.get() {
                stop.stop();
            }
            BOOL(1)
        }
        if CONSOLE_STOP.set(stop).is_ok() {
            // SAFETY: the handler is a plain function that lives as long as the program.
            unsafe {
                let _ = SetConsoleCtrlHandler(Some(handler), true);
            }
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;

    pub fn run() -> Result<Started, String> {
        Ok(Started::FromConsole)
    }

    pub fn on_console_break(_stop: StopToken) {}
}

/// Runs a body as the named service when the program was started by the service control manager, otherwise in
/// the foreground until Ctrl+C. Returns how it ran and the code the body ended with.
pub fn host(name: &'static str, body: Body, may_stop: StopDecision) -> Result<(Started, u32), String> {
    if HOSTED.set(Hosted { name, body: body.clone(), may_stop }).is_err() {
        return Err("a service is hosted already".into());
    }
    let started = imp::run()?;
    if started == Started::FromConsole {
        let stop = StopToken::new();
        imp::on_console_break(stop.clone());
        ENDED_WITH.store(body(stop), Ordering::SeqCst);
    }
    Ok((started, ENDED_WITH.load(Ordering::SeqCst)))
}

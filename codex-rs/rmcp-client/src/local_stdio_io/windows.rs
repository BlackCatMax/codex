//! IOCP-backed MCP pipes with private, preconnected child endpoints.

use std::fs::File;
use std::fs::OpenOptions;
use std::io;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::os::windows::io::FromRawHandle;
use std::os::windows::io::OwnedHandle;
use std::ptr;

use codex_utils_pty::ChildStdin;
use codex_utils_pty::Command;
use tokio::net::windows::named_pipe::NamedPipeServer;
use tokio::net::windows::named_pipe::PipeMode;
use tokio::net::windows::named_pipe::ServerOptions;
use uuid::Uuid;
use windows_sys::Win32::Foundation::ERROR_NO_TOKEN;
use windows_sys::Win32::Foundation::GENERIC_READ;
use windows_sys::Win32::Foundation::GENERIC_WRITE;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
use windows_sys::Win32::Security::Authorization::SDDL_REVISION_1;
use windows_sys::Win32::Security::GetTokenInformation;
use windows_sys::Win32::Security::PSECURITY_DESCRIPTOR;
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Security::TOKEN_APPCONTAINER_INFORMATION;
use windows_sys::Win32::Security::TOKEN_INFORMATION_CLASS;
use windows_sys::Win32::Security::TOKEN_QUERY;
use windows_sys::Win32::Security::SecurityDelegation;
use windows_sys::Win32::Security::SecurityImpersonation;
use windows_sys::Win32::Security::TokenAppContainerSid;
use windows_sys::Win32::Security::TokenImpersonationLevel;
use windows_sys::Win32::Security::TokenIsAppContainer;
use windows_sys::Win32::Storage::FileSystem::FILE_GENERIC_READ;
use windows_sys::Win32::Storage::FileSystem::FILE_READ_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::FILE_WRITE_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::FILE_WRITE_DATA;
use windows_sys::Win32::Storage::FileSystem::SECURITY_IDENTIFICATION;
use windows_sys::Win32::Storage::FileSystem::SECURITY_SQOS_PRESENT;
use windows_sys::Win32::Storage::FileSystem::SYNCHRONIZE;
use windows_sys::Win32::System::Threading::GetCurrentProcess;
use windows_sys::Win32::System::Threading::GetCurrentThread;
use windows_sys::Win32::System::Threading::OpenProcessToken;
use windows_sys::Win32::System::Threading::OpenThreadToken;

const DEFAULT_OUTPUT_ACCESS: u32 = GENERIC_WRITE | FILE_READ_ATTRIBUTES;
// GENERIC_WRITE includes FILE_CREATE_PIPE_INSTANCE on named pipes. Request
// data writes, synchronous I/O and pipe mode attributes individually.
const APP_CONTAINER_OUTPUT_ACCESS: u32 =
    FILE_WRITE_DATA | SYNCHRONIZE | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES;
// SECURITY_MAX_SID_SIZE: an eight-byte header and up to 15 DWORDs.
const MAX_SID_SIZE: usize = 8 + 15 * size_of::<u32>();

pub(super) struct Stdio {
    pub(super) stdin: NamedPipeServer,
    pub(super) stdout: NamedPipeServer,
    pub(super) stderr: NamedPipeServer,
}

impl Stdio {
    pub(super) fn configure(command: &mut Command) -> io::Result<Self> {
        // Token lookup and both ends of each pipe are opened on this blocking thread.
        let token = open_effective_token()?;
        let sid = app_container_sid(token.as_raw_handle())?;
        let namespace = PipeNamespace::for_app_container(sid.is_some());
        let stdin_security = PipeSecurity::new(sid.as_deref().map(|sid| (sid, FILE_GENERIC_READ)))?;
        let output_security = sid
            .as_deref()
            .map(|sid| PipeSecurity::new(Some((sid, APP_CONTAINER_OUTPUT_ACCESS))))
            .transpose()?;
        let (output_security, output_access) = match &output_security {
            Some(security) => (security, APP_CONTAINER_OUTPUT_ACCESS),
            None => (&stdin_security, DEFAULT_OUTPUT_ACCESS),
        };
        let (stdin, child_stdin) = connected_pipe(
            namespace,
            Direction::ChildReads,
            &stdin_security,
            GENERIC_READ,
        )?;
        let (stdout, child_stdout) = connected_pipe(
            namespace,
            Direction::ChildWrites,
            output_security,
            output_access,
        )?;
        let (stderr, child_stderr) = connected_pipe(
            namespace,
            Direction::ChildWrites,
            output_security,
            output_access,
        )?;
        command
            .stdin(ChildStdin::File(child_stdin.into()))
            .stdout_handle(child_stdout.into())
            .stderr_handle(child_stderr.into());
        Ok(Self {
            stdin,
            stdout,
            stderr,
        })
    }
}

enum Direction {
    ChildReads,
    ChildWrites,
}

#[derive(Clone, Copy)]
enum PipeNamespace {
    Default,
    AppContainer,
}

impl PipeNamespace {
    fn for_app_container(is_app_container: bool) -> Self {
        if is_app_container {
            Self::AppContainer
        } else {
            Self::Default
        }
    }

    fn private_name(self) -> String {
        // Windows documents the LOCAL prefix for named pipes in an AppContainer.
        let prefix = match self {
            Self::Default => r"\\.\pipe\codex-mcp-",
            Self::AppContainer => r"\\.\pipe\LOCAL\codex-mcp-",
        };
        format!("{prefix}{}", Uuid::new_v4().simple())
    }
}

fn connected_pipe(
    namespace: PipeNamespace,
    direction: Direction,
    security: &PipeSecurity,
    client_access: u32,
) -> io::Result<(NamedPipeServer, File)> {
    let name = namespace.private_name();
    let mut options = ServerOptions::new();
    options
        .pipe_mode(PipeMode::Byte)
        .first_pipe_instance(true)
        .max_instances(1)
        .reject_remote_clients(true);
    let mut client = OpenOptions::new();
    client
        .access_mode(client_access)
        .security_qos_flags(SECURITY_IDENTIFICATION | SECURITY_SQOS_PRESENT);
    match direction {
        Direction::ChildReads => {
            options.access_inbound(false).access_outbound(true);
        }
        Direction::ChildWrites => {
            options.access_inbound(true).access_outbound(false);
        }
    }
    let mut attributes = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).map_err(io::Error::other)?,
        lpSecurityDescriptor: security.0,
        bInheritHandle: 0,
    };
    // SAFETY: attributes and its owned descriptor stay live through CreateNamedPipeW.
    // The kernel copies the descriptor; the returned pipe owns its separate handle.
    let server = unsafe {
        options.create_with_security_attributes_raw(&name, ptr::from_mut(&mut attributes).cast())
    }?;
    let child = client.open(&name)?;
    // The child endpoint is already connected. Complete registration on the
    // launcher's blocking thread before the child is allowed to execute.
    tokio::runtime::Handle::current().block_on(server.connect())?;
    Ok((server, child))
}

fn open_effective_token() -> io::Result<OwnedHandle> {
    let mut thread_token = ptr::null_mut();
    // SAFETY: the current thread pseudo-handle is valid and thread_token is writable.
    let thread_token = if unsafe {
        OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, /*openasself*/ 1, &mut thread_token)
    } != 0
    {
        // SAFETY: a successful call returned a new, owned token handle.
        Ok(unsafe { OwnedHandle::from_raw_handle(thread_token) })
    } else {
        Err(io::Error::last_os_error())
    };
    select_effective_token(
        thread_token,
        |token| token_dword(token.as_raw_handle(), TokenImpersonationLevel),
        open_process_token,
    )
}

fn select_effective_token<T>(
    thread_token: io::Result<T>,
    thread_impersonation_level: impl FnOnce(&T) -> io::Result<u32>,
    open_process_token: impl FnOnce() -> io::Result<T>,
) -> io::Result<T> {
    match thread_token {
        Ok(token) => {
            let level = thread_impersonation_level(&token)?;
            if level != SecurityImpersonation as u32 && level != SecurityDelegation as u32 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "insufficient impersonation level for MCP pipe token",
                ));
            }
            Ok(token)
        }
        Err(error) if error.raw_os_error() == Some(ERROR_NO_TOKEN as i32) => open_process_token(),
        Err(error) => Err(error),
    }
}

fn open_process_token() -> io::Result<OwnedHandle> {
    let mut token = ptr::null_mut();
    // SAFETY: the current process pseudo-handle is valid and token is writable.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a successful call returned a new, owned token handle.
    Ok(unsafe { OwnedHandle::from_raw_handle(token) })
}

fn token_dword(token: HANDLE, class: TOKEN_INFORMATION_CLASS) -> io::Result<u32> {
    let mut value = 0u32;
    let mut size = 0;
    // SAFETY: both out pointers are writable and the token buffer is one DWORD.
    if unsafe {
        GetTokenInformation(
            token,
            class,
            ptr::from_mut(&mut value).cast(),
            size_of::<u32>() as u32,
            &mut size,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    if size as usize != size_of::<u32>() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected MCP pipe token information size",
        ));
    }
    Ok(value)
}

#[repr(C)]
struct AppContainerTokenInformation {
    info: TOKEN_APPCONTAINER_INFORMATION,
    sid: [u8; MAX_SID_SIZE],
}

fn app_container_sid(token: HANDLE) -> io::Result<Option<String>> {
    if token_dword(token, TokenIsAppContainer)? == 0 {
        return Ok(None);
    }

    let mut buffer = AppContainerTokenInformation {
        info: TOKEN_APPCONTAINER_INFORMATION {
            TokenAppContainer: ptr::null_mut(),
        },
        sid: [0; MAX_SID_SIZE],
    };
    let capacity = size_of::<TOKEN_APPCONTAINER_INFORMATION>() + buffer.sid.len();
    let mut size = 0;
    // SAFETY: buffer is aligned and writable for capacity bytes, and size is writable.
    if unsafe {
        GetTokenInformation(
            token,
            TokenAppContainerSid,
            ptr::from_mut(&mut buffer).cast(),
            capacity as u32,
            &mut size,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }

    validated_app_container_sid(&buffer, size as usize).map(Some)
}

fn validated_app_container_sid(
    buffer: &AppContainerTokenInformation,
    size: usize,
) -> io::Result<String> {
    let invalid_sid = || {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "missing or invalid MCP AppContainer token SID",
        )
    };
    let payload_size = size
        .checked_sub(size_of::<TOKEN_APPCONTAINER_INFORMATION>())
        .ok_or_else(invalid_sid)?;
    let sid_offset = buffer
        .info
        .TokenAppContainer
        .addr()
        .checked_sub(buffer.sid.as_ptr().addr())
        .ok_or_else(invalid_sid)?;
    // Verify that the returned pointer and full SID lie inside the returned payload.
    // Use the owning buffer for all reads.
    let sid = buffer
        .sid
        .get(sid_offset..payload_size)
        .ok_or_else(invalid_sid)?;
    // winnt.h defines authority 15, package base RID 2, and 8 or 12 RIDs
    // for a parent or child package SID respectively.
    let [1, count @ (8 | 12), 0, 0, 0, 0, 0, 15, rids @ ..] = sid else {
        return Err(invalid_sid());
    };
    let rids = rids
        .get(..usize::from(*count) * size_of::<u32>())
        .ok_or_else(invalid_sid)?;
    if !rids.starts_with(&2u32.to_le_bytes()) {
        return Err(invalid_sid());
    }

    let mut sid = String::from("S-1-15");
    for rid in rids.as_chunks::<4>().0 {
        sid.push('-');
        sid.push_str(&u32::from_le_bytes(*rid).to_string());
    }
    Ok(sid)
}

struct PipeSecurity(PSECURITY_DESCRIPTOR);

impl PipeSecurity {
    fn new(app_container_grant: Option<(&str, u32)>) -> io::Result<Self> {
        let dacl = "D:P(A;;GA;;;SY)(A;;GA;;;OW)";
        let mut sddl: Vec<u16> = match app_container_grant {
            Some((sid, access)) => format!("{dacl}(A;;0x{access:08x};;;{sid})")
                .encode_utf16()
                .collect(),
            None => dacl.encode_utf16().collect(),
        };
        sddl.push(0);
        let mut descriptor = ptr::null_mut();
        // SAFETY: sddl is NUL-terminated and descriptor is a valid writable out
        // pointer. On success Windows transfers a LocalFree-owned allocation.
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                ptr::null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(descriptor))
    }
}

impl Drop for PipeSecurity {
    fn drop(&mut self) {
        // SAFETY: this is the sole owner of the successful SDDL conversion's
        // allocation; no pipe creation call retains a pointer to it.
        if !unsafe { LocalFree(self.0) }.is_null() {
            tracing::warn!(
                "Failed to release MCP pipe security descriptor: {}",
                io::Error::last_os_error()
            );
        }
    }
}

#[cfg(test)]
#[path = "windows_tests.rs"]
mod tests;

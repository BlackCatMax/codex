//! Checks the MCP pipe token binding, DACL, and synchronous child endpoint rights.

#![cfg(test)]

use std::fs::File;
use std::io;
use std::io::Write;
use std::os::windows::io::AsRawHandle;
use std::ptr;
use std::slice;

use tokio::io::AsyncReadExt;
use windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED;
use windows_sys::Win32::Foundation::ERROR_CANT_OPEN_ANONYMOUS;
use windows_sys::Win32::Foundation::ERROR_INVALID_HANDLE;
use windows_sys::Win32::Foundation::ERROR_NO_TOKEN;
use windows_sys::Win32::Security::ACE_HEADER;
use windows_sys::Win32::Security::GetAce;
use windows_sys::Win32::Security::GetSecurityDescriptorControl;
use windows_sys::Win32::Security::GetSecurityDescriptorDacl;
use windows_sys::Win32::Security::SE_DACL_PROTECTED;
use windows_sys::Win32::Security::SecurityAnonymous;
use windows_sys::Win32::Security::SecurityDelegation;
use windows_sys::Win32::Security::SecurityIdentification;
use windows_sys::Win32::Security::SecurityImpersonation;
use windows_sys::Win32::Security::TOKEN_APPCONTAINER_INFORMATION;
use windows_sys::Win32::Storage::FileSystem::FILE_CREATE_PIPE_INSTANCE;
use windows_sys::Win32::Storage::FileSystem::FILE_GENERIC_READ;
use windows_sys::Win32::System::Pipes::GetNamedPipeHandleStateW;
use windows_sys::Win32::System::Pipes::PIPE_NOWAIT;
use windows_sys::Win32::System::Pipes::SetNamedPipeHandleState;

use super::APP_CONTAINER_OUTPUT_ACCESS;
use super::AppContainerTokenInformation;
use super::DEFAULT_OUTPUT_ACCESS;
use super::Direction;
use super::MAX_SID_SIZE;
use super::PipeNamespace;
use super::PipeSecurity;
use super::app_container_sid;
use super::connected_pipe;
use super::open_effective_token;
use super::select_effective_token;
use super::validated_app_container_sid;

const PACKAGE_SID: &str = "S-1-15-2-11-22-33-44-55-66-77";
// Well-known SIDs encoded independently of PipeSecurity's SDDL.
const SYSTEM_SID: &[u8] = &[1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0]; // S-1-5-18
const OWNER_RIGHTS_SID: &[u8] = &[1, 1, 0, 0, 0, 0, 0, 3, 4, 0, 0, 0]; // S-1-3-4

fn package_sid_bytes() -> [u8; 40] {
    let mut sid = [0; 40];
    sid[..8].copy_from_slice(&[1, 8, 0, 0, 0, 0, 0, 15]);
    for (rid, bytes) in [2u32, 11, 22, 33, 44, 55, 66, 77]
        .into_iter()
        .zip(sid[8..].chunks_exact_mut(4))
    {
        bytes.copy_from_slice(&rid.to_le_bytes());
    }
    sid
}

#[test]
fn app_container_sid_must_be_an_exact_package_sid_inside_the_token_payload() -> io::Result<()> {
    let mut buffer = AppContainerTokenInformation {
        info: TOKEN_APPCONTAINER_INFORMATION {
            TokenAppContainer: ptr::null_mut(),
        },
        sid: [0; MAX_SID_SIZE],
    };
    let sid = package_sid_bytes();
    let size = size_of::<TOKEN_APPCONTAINER_INFORMATION>() + sid.len();
    buffer.sid[..sid.len()].copy_from_slice(&sid);
    assert!(validated_app_container_sid(&buffer, size).is_err());

    buffer.info.TokenAppContainer = buffer.sid.as_mut_ptr().cast();
    assert_eq!(validated_app_container_sid(&buffer, size)?, PACKAGE_SID);
    assert!(validated_app_container_sid(&buffer, size - 1).is_err());

    // Both broad application package groups have two RIDs.
    buffer.sid[1] = 2;
    for group in [1, 2] {
        buffer.sid[12] = group;
        assert!(validated_app_container_sid(&buffer, size).is_err());
    }
    // Capability SID, and unexpected authority or revision.
    for (index, value) in [(8, 3), (7, 5), (0, 2)] {
        buffer.sid[..sid.len()].copy_from_slice(&sid);
        buffer.sid[index] = value;
        assert!(validated_app_container_sid(&buffer, size).is_err());
    }

    buffer.sid[..sid.len()].copy_from_slice(&sid);
    buffer.sid[1] = 12;
    buffer.sid[sid.len()] = 88;
    assert_eq!(
        validated_app_container_sid(&buffer, size + 16)?,
        format!("{PACKAGE_SID}-88-0-0-0")
    );

    buffer.info.TokenAppContainer = buffer.sid[sid.len()..].as_mut_ptr().cast();
    assert!(validated_app_container_sid(&buffer, size).is_err());
    Ok(())
}

#[test]
fn usable_thread_token_takes_precedence_over_the_process_token() -> io::Result<()> {
    for level in [SecurityImpersonation, SecurityDelegation] {
        let token = select_effective_token(
            Ok("thread token"),
            |token| {
                assert_eq!(*token, "thread token");
                Ok(level as u32)
            },
            || panic!("a usable thread token must take precedence"),
        )?;
        assert_eq!(token, "thread token");
    }
    Ok(())
}

#[test]
fn no_thread_token_selects_the_process_token() -> io::Result<()> {
    let token = select_effective_token(
        Err(io::Error::from_raw_os_error(ERROR_NO_TOKEN as i32)),
        |_| panic!("there is no thread token to query"),
        || Ok("process token"),
    )?;
    assert_eq!(token, "process token");
    Ok(())
}

#[test]
fn other_thread_open_errors_do_not_select_the_process_token() {
    for code in [
        ERROR_ACCESS_DENIED,
        ERROR_CANT_OPEN_ANONYMOUS,
        ERROR_INVALID_HANDLE,
    ] {
        let result = select_effective_token::<()>(
            Err(io::Error::from_raw_os_error(code as i32)),
            |_| panic!("an unopened thread token must not be queried"),
            || panic!("a thread token error must be returned"),
        );
        assert_eq!(
            result.err().and_then(|error| error.raw_os_error()),
            Some(code as i32)
        );
    }
}

#[test]
fn unusable_thread_impersonation_does_not_select_the_process_token() {
    for level in [SecurityAnonymous, SecurityIdentification] {
        let result = select_effective_token(
            Ok(()),
            |_| Ok(level as u32),
            || panic!("an unusable thread token must be rejected"),
        );
        assert!(matches!(result, Err(error) if error.kind() == io::ErrorKind::PermissionDenied));
    }
}

#[test]
fn no_token_error_when_querying_an_open_thread_token_does_not_fall_back() {
    let result = select_effective_token(
        Ok(()),
        |_| Err(io::Error::from_raw_os_error(ERROR_NO_TOKEN as i32)),
        || panic!("a thread token query error must be returned"),
    );
    assert_eq!(
        result.err().and_then(|error| error.raw_os_error()),
        Some(ERROR_NO_TOKEN as i32)
    );
}

#[test]
fn process_open_error_after_no_thread_token_is_returned() {
    let result = select_effective_token::<()>(
        Err(io::Error::from_raw_os_error(ERROR_NO_TOKEN as i32)),
        |_| panic!("there is no thread token to query"),
        || Err(io::Error::from_raw_os_error(ERROR_ACCESS_DENIED as i32)),
    );
    assert_eq!(
        result.err().and_then(|error| error.raw_os_error()),
        Some(ERROR_ACCESS_DENIED as i32)
    );
}

#[test]
fn token_query_failure_cannot_select_the_default_dacl() {
    assert!(
        matches!(app_container_sid(ptr::null_mut()), Err(error) if error.raw_os_error().is_some())
    );
}

#[test]
fn protected_pipe_dacl_adds_one_directional_package_ace() -> io::Result<()> {
    // GENERIC_ALL is stored as 0x10000000 in the descriptor before object-specific mapping.
    let base = [(0x1000_0000, SYSTEM_SID), (0x1000_0000, OWNER_RIGHTS_SID)];
    assert_dacl_aces(&PipeSecurity::new(None)?, &base)?;
    assert_eq!(APP_CONTAINER_OUTPUT_ACCESS & FILE_CREATE_PIPE_INSTANCE, 0);
    let sid = package_sid_bytes();
    for (grant, mask) in [
        (FILE_GENERIC_READ, 0x0012_0089u32),
        (APP_CONTAINER_OUTPUT_ACCESS, 0x0010_0182u32),
    ] {
        let expected = [base[0], base[1], (mask, sid.as_slice())];
        assert_dacl_aces(&PipeSecurity::new(Some((PACKAGE_SID, grant)))?, &expected)?;
    }
    Ok(())
}

fn assert_dacl_aces(security: &PipeSecurity, expected: &[(u32, &[u8])]) -> io::Result<()> {
    let (mut control, mut revision) = (0, 0);
    let (mut present, mut acl, mut defaulted) = (0, ptr::null_mut(), 0);
    // SAFETY: security holds a live, Windows-validated descriptor and the output slots are writable.
    if unsafe { GetSecurityDescriptorControl(security.0, &mut control, &mut revision) } == 0
        || unsafe { GetSecurityDescriptorDacl(security.0, &mut present, &mut acl, &mut defaulted) }
            == 0
    {
        return Err(io::Error::last_os_error());
    }
    assert_ne!(control & SE_DACL_PROTECTED, 0);
    assert_ne!(present, 0);
    assert!(!acl.is_null());
    // SAFETY: the ACL is part of the descriptor and remains live throughout this function.
    let count = unsafe { (*acl).AceCount };
    let mut actual = (0..u32::from(count))
        .map(|index| {
            let mut ace = ptr::null_mut();
            // SAFETY: acl is live, index is in range, and ace is writable.
            if unsafe { GetAce(acl, index, &mut ace) } == 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: GetAce returned a complete ACE from the live ACL.
            let bytes = unsafe {
                let size = usize::from((*ace.cast::<ACE_HEADER>()).AceSize);
                slice::from_raw_parts(ace.cast::<u8>(), size)
            };
            assert_eq!(&bytes[..2], &[0, 0]); // ACCESS_ALLOWED_ACE_TYPE, no inheritance flags.
            let mask = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
            Ok((mask, bytes[8..].to_vec()))
        })
        .collect::<io::Result<Vec<_>>>()?;
    let mut expected = expected
        .iter()
        .map(|(mask, sid)| (*mask, sid.to_vec()))
        .collect::<Vec<_>>();
    actual.sort_unstable();
    expected.sort_unstable();
    assert_eq!(actual, expected);
    Ok(())
}

#[test]
fn pipe_names_follow_the_effective_token_namespace() {
    for (is_app_container, prefix) in [
        (false, r"\\.\pipe\codex-mcp-"),
        (true, r"\\.\pipe\LOCAL\codex-mcp-"),
    ] {
        let name = PipeNamespace::for_app_container(is_app_container).private_name();
        let suffix = name.strip_prefix(prefix).expect("pipe namespace");
        assert_eq!(suffix.len(), 32);
        assert!(suffix.bytes().all(|byte| byte.is_ascii_hexdigit()));
    }
}

#[test]
fn non_app_container_child_can_read_output_pipe_mode() -> io::Result<()> {
    let token = open_effective_token()?;
    if app_container_sid(token.as_raw_handle())?.is_some() {
        eprintln!("N/A: the original output DACL is a non-AppContainer control");
        return Ok(());
    }
    let runtime = tokio::runtime::Runtime::new()?;
    let _guard = runtime.enter();
    let (_server, child) = connected_pipe(
        PipeNamespace::Default,
        Direction::ChildWrites,
        &PipeSecurity::new(None)?,
        DEFAULT_OUTPUT_ACCESS,
    )?;
    output_pipe_mode(&child).map(|_| ())
}

#[test]
#[ignore = "same-process NOWAIT diagnostic; run it separately from native stdio coverage"]
fn probe_local_restricted_output_nowait() -> io::Result<()> {
    let runtime = tokio::runtime::Runtime::new()?;
    let _guard = runtime.enter();
    let token = open_effective_token()?;
    let sid = app_container_sid(token.as_raw_handle())?;
    let security = PipeSecurity::new(Some((
        sid.as_deref().unwrap_or(PACKAGE_SID),
        APP_CONTAINER_OUTPUT_ACCESS,
    )))?;
    let (mut server, mut child) = connected_pipe(
        PipeNamespace::for_app_container(sid.is_some()),
        Direction::ChildWrites,
        &security,
        APP_CONTAINER_OUTPUT_ACCESS,
    )?;
    let mode = PIPE_NOWAIT;
    // SAFETY: child is a live pipe handle, mode is readable, and the optional arguments are null.
    if unsafe { SetNamedPipeHandleState(child.as_raw_handle(), &mode, ptr::null(), ptr::null()) }
        == 0
    {
        return Err(io::Error::last_os_error());
    }
    assert_ne!(output_pipe_mode(&child)? & PIPE_NOWAIT, 0);
    child.write_all(b"test")?;
    drop(child);
    let mut actual = [0; 4];
    runtime.block_on(server.read_exact(&mut actual))?;
    assert_eq!(&actual, b"test");
    Ok(())
}

fn output_pipe_mode(child: &File) -> io::Result<u32> {
    let mut mode = 0;
    // SAFETY: the file owns a live pipe handle and mode is writable for the call.
    if unsafe {
        GetNamedPipeHandleStateW(
            child.as_raw_handle(),
            &mut mode,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            /*nmaxusernamesize*/ 0,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(mode)
}

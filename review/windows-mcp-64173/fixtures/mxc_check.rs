use windows_sys::Win32::Storage::FileSystem::FILE_CREATE_PIPE_INSTANCE;
use windows_sys::Win32::System::Pipes::GetNamedPipeInfo;

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtQueryObject(
        handle: HANDLE,
        class: u32,
        buffer: *mut core::ffi::c_void,
        length: u32,
        used: *mut u32,
    ) -> i32;
}

fn read_granted_access(file: &File) -> io::Result<u32> {
    // PUBLIC_OBJECT_BASIC_INFORMATION is 14 ULONGs. GrantedAccess is the second.
    let mut information = [0u32; 14];
    let mut used = 0;
    // SAFETY: file holds an open handle and both output buffers are writable.
    let result = unsafe {
        NtQueryObject(
            file.as_raw_handle(),
            0,
            information.as_mut_ptr().cast(),
            size_of_val(&information) as u32,
            &mut used,
        )
    };
    if result < 0 || used != size_of_val(&information) as u32 {
        return Err(io::Error::other(format!("ObjectBasicInformation failed: {result:#x}/{used}")));
    }
    Ok(information[1])
}

fn read_instance_limit(reader: &impl AsRawHandle) -> io::Result<u32> {
    let mut limit = 0;
    // SAFETY: the live pipe handle and writable out-parameter stay valid for the call.
    let ok = unsafe {
        GetNamedPipeInfo(reader.as_raw_handle(), ptr::null_mut(), ptr::null_mut(),
                         ptr::null_mut(), &mut limit)
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(limit)
}

pub fn check_mxc() -> io::Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .build()?;
    let _guard = runtime.enter();
    let token = open_effective_token()?;
    let sid = app_container_sid(token.as_raw_handle())?
        .ok_or_else(|| io::Error::other("This test requires the real AppContainer token"))?;
    eprintln!("effective_appcontainer=1");
    for (name, policy_mask, ordinary_request) in [
        ("stdin", FILE_GENERIC_READ, GENERIC_READ),
        ("stdout", APP_CONTAINER_OUTPUT_ACCESS, APP_CONTAINER_OUTPUT_ACCESS),
        ("stderr", APP_CONTAINER_OUTPUT_ACCESS, APP_CONTAINER_OUTPUT_ACCESS),
    ] {
        for widened in [false, true] {
            let security = PipeSecurity::new(Some((sid.as_str(), policy_mask)))?;
            let direction = if name == "stdin" {
                Direction::ChildReads
            } else {
                Direction::ChildWrites
            };
            let request = ordinary_request | if widened { FILE_CREATE_PIPE_INSTANCE } else { 0 };
            match connected_pipe(direction, &security, request) {
                Ok((server, client)) => {
                    let granted = read_granted_access(&client)?;
                    let limit = if name == "stdin" {
                        read_instance_limit(&client)
                    } else {
                        read_instance_limit(&server)
                    }.map_err(|error| io::Error::other(format!("{name} max instances: {error}")))?;
                    println!("{name} {widened} {request:08x} 0 {granted:08x} {limit}");
                }
                Err(err) if err.raw_os_error() == Some(5) => {
                    println!("{name} {widened} {request:08x} 5 00000000 0");
                }
                Err(err) => return Err(io::Error::other(format!("{name} {widened}: {err}"))),
            }
        }
    }
    Ok(())
}

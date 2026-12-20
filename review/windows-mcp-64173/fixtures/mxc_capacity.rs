fn check_second_instance(
    options: &mut ServerOptions,
    name: &str,
    attributes: &mut SECURITY_ATTRIBUTES,
) -> io::Result<()> {
    // The pinned factory calls this only for its own fresh channel. Its first
    // connected instance remains held until this function returns.
    // Leave every option unchanged except the flag reserved for the first instance.
    options.first_pipe_instance(false);
    // SAFETY: the original factory owns the descriptor and keeps its attributes live.
    let status = match unsafe {
        options.create_with_security_attributes_raw(name, ptr::from_mut(attributes).cast())
    } {
        Ok(second) => {
            drop(second);
            0
        }
        Err(error) => error.raw_os_error().ok_or(error)?,
    };
    println!("second_instance {status}");
    Ok(())
}

fn check_first_instance_transfer(
    runtime: &tokio::runtime::Runtime,
    server: &mut NamedPipeServer,
    client: &mut File,
    child_reads: bool,
) -> io::Result<()> {
    use std::io::{Read, Write};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let data = b"mxc fixture";
    let mut observation = [0; 11];
    if child_reads {
        runtime.block_on(server.write_all(data))?;
        client.read_exact(&mut observation)?;
    } else {
        client.write_all(data)?;
        runtime.block_on(server.read_exact(&mut observation))?;
    }
    if &observation != data {
        return Err(io::Error::other("The original test channel changed its payload"));
    }
    Ok(())
}

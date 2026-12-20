"""Run the four disposable controls with prebuilt Cargo dependencies inside MXC."""
from pathlib import Path
import tempfile, hashlib, subprocess, sys, json, re
HERE = Path(__file__).resolve().parent
POLICY_MASKS = {"stdin": 0x00120089, "stdout": 0x00100182, "stderr": 0x00100182}

def run(root, source, capacity, control_acl, toolchain):
    extension = (HERE / "mxc_check.rs").read_bytes()
    test_source = source
    if capacity in (1, 2):
        # Instrument a private copy. Channel names never leave the fixture.
        original_return = b"    Ok((server, child))"
        original_limit = b".max_instances(1)"
        if source.count(original_return) != 1 or source.count(original_limit) != 1:
            raise ValueError("The capacity test does not match the pinned factory")
        observed_return = (
            b"    check_second_instance(&mut options, &name, &mut attributes)?;\n"
            + original_return
        )
        test_source = source.replace(original_return, observed_return)
        if capacity == 2:
            test_source = test_source.replace(original_limit, b".max_instances(2)")
        before_record = b'                    println!("{name} {widened} {request:08x} 0 {granted:08x} {limit}");'
        if extension.count(before_record) != 1 or extension.count(b"Ok((server, client))") != 1:
            raise ValueError("The transfer check does not match the test entry point")
        extension = extension.replace(b"Ok((server, client))", b"Ok((mut server, mut client))")
        newline = b"\r\n" if b"\r\n" in extension else b"\n"
        extension = extension.replace(
            before_record,
            b'                    check_first_instance_transfer(&runtime, &mut server, &mut client, name == "stdin")?;'
            + newline + before_record,
        )
        if control_acl:
            grant = b"PipeSecurity::new(Some((sid.as_str(), policy_mask)))?"
            if extension.count(grant) != 1:
                raise ValueError("The positive control does not match the test entry point")
            extension = extension.replace(grant, b"PipeSecurity::new(Some((sid.as_str(), policy_mask | 0x001f01ff)))?")
        extension += b"\n" + (HERE / "mxc_capacity.rs").read_bytes()
    (root / "windows.rs").write_bytes(test_source + b"\n" + extension)
    main = root / "main.rs"
    main.write_text("mod windows;\nfn main() -> std::io::Result<()> { windows::check_mxc() }\n",
                    encoding="utf-8")
    executable = root / "mxc_check.exe"
    subprocess.run([toolchain["rustc"], "--edition=2024", "-A", "dead_code", str(main),
                    "-o", str(executable), *toolchain["args"]], cwd=root, check=True, timeout=90)
    run_result = subprocess.run([str(executable)], cwd=root, capture_output=True,
                                encoding="utf-8", timeout=15)
    if run_result.returncode:
        raise RuntimeError(run_result.stderr.strip())
    if run_result.stderr.strip() != "effective_appcontainer=1":
        raise RuntimeError("The test process did not attest an effective AppContainer SID")
    observations = []
    statuses = {}
    second_open = []
    ordinary_ok = True
    for line in run_result.stdout.splitlines():
        if capacity and (control := re.fullmatch(r"second_instance (\d+)", line)):
            second_open.append(int(control[1]))
            continue
        fields = re.fullmatch(r"(stdin|stdout|stderr) (true|false) ([0-9a-f]{8}) ([05]) ([0-9a-f]{8}) (\d+)", line)
        if not fields:
            raise ValueError("Unexpected output from native check")
        endpoint, widened, request, status, granted, limit = fields.groups()
        widened = widened == "true"
        status = int(status)
        granted = int(granted, 16)
        mask = POLICY_MASKS[endpoint]
        key = endpoint, widened
        if key in statuses:
            raise ValueError("Duplicate observation")
        statuses[key] = status
        if not widened:
            ordinary_ok &= status == 0 and granted == mask and int(limit) == (capacity or 1)
        observations.append({"endpoint": endpoint, "widened": widened, "requested": "0x" + request,
                             "win32": status, "granted": f"0x{granted:08x}",
                             "has_instance_bit": bool(granted & 0x4),
                             "server_instance_limit": int(limit) if status == 0 else None})
    if len(statuses) != 6:
        raise ValueError("Incomplete matrix")
    if capacity:
        # A separate control grants the fixture SID server access on its own pipes.
        # This gives independent observations of the ACL and the capacity limit.
        expected = (0 if capacity == 2 else 231) if control_acl else 5
        capacity_ok = (ordinary_ok and len(second_open) == 6 and
                       all(code == expected for code in second_open))
        if not capacity_ok:
            raise RuntimeError((observations, second_open))
        print(json.dumps(dict(limit=capacity, control=control_acl, codes=second_open, observations=observations)))

if __name__ == "__main__":
    source=Path(sys.argv[1]).read_bytes().replace(b"\\r\\n",b"\\n")
    if hashlib.sha256(source).hexdigest() != "23b9e2380bb201cca73d1c1c1e983690fae0a81eead22adc36724fe8e3489fd3":
        raise ValueError("Expected the patched windows.rs")
    toolchain=json.loads(Path(sys.argv[2]).read_text(encoding="utf-8-sig"))
    for control in (False,True):
        for limit in (1,2):
            with tempfile.TemporaryDirectory(dir=HERE) as tmp:
                run(Path(tmp),source,limit,control,toolchain)

# Detection and Mitigation

## Detection ideas

Useful telemetry can include:

- Unexpected DLL loads from writable application directories.
- A signed or trusted executable loading an unsigned or newly created module.
- New autorun values under the current-user or local-machine Run keys.
- A desktop application initiating an unusual outbound TCP connection.
- Child-process creation from an application that normally does not spawn shells.
- File access patterns involving sensitive directories such as Documents.

Detection should be correlated across process, image-load, registry, network, and file telemetry rather than relying on a single event.

## Mitigation ideas

1. Use absolute trusted paths whenever possible.
2. Use `LoadLibraryEx` with constrained search flags, including `LOAD_LIBRARY_SEARCH_SYSTEM32` where appropriate.
3. Apply code-signing and allowlisting controls.
4. Restrict write permissions on application directories.
5. Monitor and review autorun locations.
6. Segment laboratory networks and block unnecessary egress.
7. Keep applications and operating systems patched.
8. Use EDR rules for suspicious image loads and unexpected child processes.

## Validation checklist

- Confirm the application does not resolve security-sensitive DLLs by bare filename.
- Confirm the expected DLL path and signer.
- Confirm the application directory is not writable by untrusted users.
- Confirm autorun changes generate telemetry.
- Confirm outbound traffic is restricted in the lab.
- Confirm the cleanup procedure removes test artifacts.

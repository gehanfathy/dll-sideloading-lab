# DLL Sideloading Lab

An educational project demonstrating the DLL Sideloading technique in an isolated laboratory environment.

## ⚠️ Disclaimer

This project is intended for educational and defensive security training purposes only.

Use it exclusively in an authorized, isolated laboratory environment. Using these techniques against any system without explicit permission may be illegal.

The authors are not responsible for misuse or unauthorized activity.

## Contents

- `AcmeViewer.c` — A deliberately vulnerable demonstration application that loads a DLL by filename only, illustrating the DLL Sideloading risk.
- `acmehelper.c` — A laboratory DLL used to demonstrate unexpected DLL loading and related defensive monitoring concepts.

## Build

The original laboratory implementation is intended only for an authorized Windows test environment.

## High-Level Lab Workflow

1. Place the demonstration application and the same-named test DLL in an isolated laboratory directory.
2. Run the application inside a disposable Windows virtual machine.
3. Observe the DLL loading behavior using approved defensive telemetry.
4. Review the event logs and identify the unexpected module load.
5. Apply safer DLL-loading controls and repeat the validation.
6. Revert the virtual machine to a clean snapshot after testing.

## Defensive Recommendations

- Use absolute trusted DLL paths whenever possible.
- Use `LoadLibraryEx` with constrained search flags.
- Prefer signed and verified DLLs.
- Restrict write permissions on application directories.
- Monitor unexpected DLL loads with Sysmon or EDR.
- Monitor unusual outbound connections from desktop applications.
- Review Windows autorun locations such as the `Run` registry keys.
- Use application allowlisting where appropriate.

## Lab Safety

- Use disposable virtual machines.
- Use a host-only or internal virtual network.
- Do not use real credentials or personal files.
- Do not connect the lab to production systems.
- Test only systems for which you have explicit authorization.
- Revert the environment to a clean snapshot after testing.

## License

This project is provided for authorized educational and defensive research only.

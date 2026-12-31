# DLL Sideloading Lab

> Educational documentation for understanding DLL search-order hijacking in an isolated Windows laboratory.

## Overview

This project documents a controlled laboratory exercise demonstrating why an application that calls `LoadLibraryA("acmehelper.dll")` by filename only can load a same-named DLL from an unintended directory. The goal is to improve defensive understanding of DLL search order, detection, and secure loading practices.
## MITRE ATT&CK Mapping
See [MITRE_ATT&CK_Mapping_v20.2.md](https://github.com/gehanfathy/dll-sideloading-lab/blob/main/docs/MITRE_ATT&CK_Mapping_v20.2.md) for the full technique mapping.



## Project goals

- Explain the Windows DLL search-order risk caused by loading a library by a bare filename.
- Show how a trusted application can be abused when DLL resolution is not constrained.
- Connect the concept to practical detection and mitigation controls.
- Provide a safe, isolated-lab reference for defenders and students.

## Lab chain at a high level

1. A victim application requests `acmehelper.dll` without an absolute path.
2. Windows resolves the DLL according to its search rules.
3. An unintended same-named DLL in the application directory can be selected.
4. Defensive telemetry can reveal unexpected module loading, persistence attempts, or unusual outbound activity.


## Screenshots

![Lab overview](docs/screenshots/01-lab-overview.png)

![DLL loading demonstration](docs/screenshots/02-dll-loading-demo.png)

![Analysis results](docs/screenshots/03-analysis-results.png)

## Defensive guidance

Prefer an explicit and constrained loading strategy, such as an absolute trusted path or `LoadLibraryEx` with safe search flags such as `LOAD_LIBRARY_SEARCH_SYSTEM32` where appropriate. Additional controls include:

- Code signing and DLL signature validation.
- Application allowlisting.
- Monitoring unexpected DLL loads with Sysmon, EDR, or Windows event telemetry.
- Monitoring `HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run` and similar autorun locations.
- Monitoring unusual outbound connections from desktop applications.
- Using isolated, non-production virtual machines for controlled demonstrations.

See [Detection and Mitigation](docs/detection-and-mitigation.md) for more detail.

## Safe lab principles

- Use an isolated virtual network with no route to production systems.
- Use test accounts and disposable virtual machines.
- Do not use real documents or credentials.
- Do not test against systems without explicit authorization.
- Capture only synthetic data created for the laboratory.

## Disclaimer

This project is for authorized defensive research and education in an isolated laboratory only. Do not use these concepts or techniques against systems or networks without explicit written permission.

## License

Released under the MIT License. See [LICENSE](LICENSE).

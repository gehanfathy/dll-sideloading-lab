# Isolated Lab Setup

This guide is intentionally high-level and defensive. Perform all work only in disposable virtual machines that are isolated from production networks.

## Recommended environment

- A disposable Windows virtual machine.
- A separate analysis virtual machine if network telemetry is required.
- Host-only or internal virtual networking.
- No access to personal files, credentials, or production services.
- Synthetic test data only.

## Before testing

- Create a VM snapshot.
- Disable shared folders and clipboard where practical.
- Record the VM and tool versions.
- Confirm the network route cannot reach production systems.
- Enable appropriate defensive telemetry such as Sysmon or EDR logging.

## Scope

Use this repository to study DLL resolution behavior and defensive telemetry. Do not deploy the lab artifacts outside the isolated environment and do not test against systems without written authorization.

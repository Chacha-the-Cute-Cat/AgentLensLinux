# AgentLensLinux

Linux runtime security architecture for observing, correlating, and controlling AI agent behavior.

## Planned components

- Kprobe-based kernel driver
- Process, file, network, and privilege monitoring
- User-space application service
- Structured log and event output

## Target platform

- Ubuntu 22.04 LTS
- x86_64
- Linux kernel 5.15 or newer

## Project status

AgentLensLinux is currently under active research and development. The first milestone is a reliable communication path between the kernel driver and the user-space application service, followed by event collection, policy controls, and structured log output.

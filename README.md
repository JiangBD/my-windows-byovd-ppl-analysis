# my-windows-byovd-ppl-analysis
Course: NT2oS — Introduction to 🔴 Team
Environment: Windows Server 2025 (VirtualBox VM, isolated lab)
Driver source: LOLDrivers (uploaded ~March 2026, no public PoC at time of research)

What This Is

A proof-of-concept demonstrating how a signed, vulnerable Windows kernel driver can be weaponized to disable Protected Process Light (PPL) — the kernel-level protection that shields critical system processes (like csrss.exe, antimalware services, and wininit.exe) from tampering, even by administrators.

The attack assumes the adversary has already escalated to NT AUTHORITY\SYSTEM through some prior stage. From there, the vulnerable driver's arbitrary kernel-write primitive is used to surgically zero out the protection byte inside the target process's _EPROCESS structure — effectively stripping PPL and exposing the process to full memory inspection.

The Vulnerability

The driver (ATHpEx) exposes IOCTL 0x81000000 — an arbitrary kernel-write primitive that accepts:

Field	Description
TargetAddress	Any kernel virtual address to write to
UserBuffer	User-mode pointer holding the source data
Size	Number of bytes to copy

The driver pins the user-mode page via MmProbeAndLockPages, maps it into kernel space, and copies the bytes to the target kernel address — bypassing all PTE protection flags. No validation is performed on the destination address.

Attack Flow
 [1]  Open the vulnerable device handle  (\\.\ATHpEx)
                    |
 [2]  Call NtQuerySystemInformation (SystemHandleInformation)
      to leak the _EPROCESS kernel VA of the target process
                    |
 [3]  Compute target address:  _EPROCESS + 0x5FA
      (the _PS_PROTECTION field on this Windows Server 2025 build)
                    |
 [4]  Send IOCTL 0x81000000 to overwrite the Protection byte
                    |
 [5]  Verify: OpenProcess() + ReadProcessMemory() now succeed
      on the previously PPL-protected process
Key Technical Details

Locating _EPROCESS in kernel memory — The exploit opens a handle to the target process, then enumerates the system handle table via NtQuerySystemInformation. By matching on our own PID and handle value, the corresponding Object pointer gives us the raw kernel virtual address of the target's _EPROCESS structure.

The _PS_PROTECTION field — Confirmed at offset +0x5FA via WinDbg analysis of a VirtualBox memory dump:

0: kd> dt nt!_EPROCESS
   ...
   +0x5f8 SignatureLevel   : UChar
   +0x5f9 SectionSignatureLevel : UChar
   +0x5fa Protection       : _PS_PROTECTION    <--- target
   +0x5fb HangCount        : Pos 0, 3 Bits

Verification — After the write, OpenProcess() with PROCESS_VM_READ succeeds against a process (PID 860) that was previously shielded by PPL, and ReadProcessMemory() confirms genuine read access to its image base.

Tools & Acknowledgements
Ghidra — static analysis of the vulnerable driver binary
WinDbg — kernel debugging and _EPROCESS structure analysis (from VirtualBox memory dump)
LLM-assisted development — C++ exploit code co-authored with Claude Sonnet 4.6; all output was manually reviewed, understood, and adapted
Disclaimer

This project was conducted in a fully isolated virtual machine for an academic Red Team course. The vulnerable driver is a real signed driver catalogued on LOLDrivers. No production systems were targeted. The goal is to understand Bring Your Own Vulnerable Driver (BYOVD) attack techniques for defensive research.

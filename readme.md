# Undetected Easy+

Undetected Easy+ (UDE+) is a detection scanner for finding Kernel Driver detections before they find you. <br />
UDE was built around reverse-engineered routines primarily from **EasyAntiCheat, BattlEye and Vanguard**. <br />
UDE gives developers a way around **ban waves** and **before anti-cheats can collect any other signatures**. <br />
**ORIGINAL CREDITS -> LeProxy / MicrosoftMacroAssembler / MicrosoftARMAssembler**. <br />

## Table of Contents

- [How does UDE+ work?](#how-does-ude-work)
- [Why use UDE+?](#why-use-ude)
- [What does UDE+ detect?](#what-does-ude-detect)
- [Tutorial](#tutorial)
- [Changelog](#changelog)

## How does UDE+ work?

UDE+ is a **usermode interface** and a **kernel detection driver**. <br />
The usermode client creates an **interface** and **communicates** with the driver to find detections. <br />
The **kernel driver handles the detection scanning logic** while the **usermode displays it**. <br />

The driver creates a detection packet containing the **target, violation, method, address, and size**. <br />
The client displays the detections with the **category, reason and how to fix it** after scanning. <br />
After scanning it writes a raw detection `ude-log.txt` report for review if needed. <br />

## Why use UDE+?

Anti-cheats detect projects through **many small integrity checks** instead of one universal method. <br />
UDE+ helps show which part of your project is detected, why it is detected, and **how you can remove it**. <br />
This makes it **easier to fix detection sources** before testing against a real anti-cheat. <br />

## What does UDE+ detect?

UDE+ includes multiple scan categories based on common anti-cheat integrity routines. <br />
It scans **kernel memory, execution flow, loaded modules, objects, devices, process/thread states, PatchGuard context, the vulnerable driver blocklist, and hypervisor visibility**. <br />
Each scan category contains multiple integrity checks. <br />

<details>
<summary><b>Module Integrity</b></summary>

Module integrity scans loaded kernel modules and compares their live memory against their disk memory. <br />

### What It Detects

* Modified `.text` or executable image sections
* Import Address Table and Export Address Table redirection
* Writable executable code pages
* Executable pages inside non-executable sections
* Code pages backed by suspicious backing
* Private COW image pages replacing trusted memory

### Why It Matters

Anti-cheats **commonly detect kernel drivers** by checking if their code **is inside of backed modules**. <br />
The **only way to get around** this is to **map yourself into a kernel driver**, but there are **multiple integrity checks that can detect it**. <br />
If a driver patches another module, redirects a function table, changes page permissions, or remaps trusted code with different backing memory, module integrity checks can expose it. <br />

</details>

<details>
<summary><b>Execution Integrity</b></summary>

Execution integrity checks where kernel execution is coming from and whether the executing code is suspicious. <br />

### What It Detects

* Execution from non-backed memory
* Execution from non-code image sections
* Return addresses outside executable sections
* Return addresses backed by suspicious backing
* Stack pointers outside kernel stack bounds
* Suspicious call stack
* Hypervisor presence
* Thread start addresses outside trusted code
* Repeated execution from small code caves

### Why It Matters

This detection is likely to happen when using public driver mappers like **KDMapper, GDrv-loader, etc.** that allocate in **non-backed memory**. <br />
When you create a thread or redirect execution to your module, your execution is in **unbacked memory**. <br />
This can also happen because of **messy execution from hook callstacks and bad thread hiding**. <br />

</details>

<details>
<summary><b>Memory Integrity</b></summary>

Memory integrity scans kernel virtual memory and page tables for suspicious mappings and permissions. <br />

### What It Detects

* Writable executable pages outside loaded modules
* Executable anonymous kernel pages
* Executable PE images outside the loaded module list
* Headerless executable images outside the loaded module list
* Kernel pages mapped as user accessible
* Same PFN mapped into both user and kernel ranges
* Same PFN mapped as both writable and executable
* Page-table self-consistency violations
* Suspicious present PML4 slots
* PFNs outside usable or firmware physical memory ranges

### Why It Matters

Many unsigned or hidden drivers **don't have proper backing** that **anti-cheats exploit**. <br />
Anti-cheats can detect these regions by looking for **PE signatures and bad executable memory**. <br />
These are all usually because of a **bad mapper** like **KDMapper, GDrv-loader, etc.** <br />

</details>

<details>
<summary><b>Pool Integrity</b></summary>

Pool integrity scans nonpaged pool allocations for executable memory and code-like contents. <br />

### What It Detects

* Executable nonpaged pool allocations
* Pool allocations containing PE headers
* Pool allocations containing code patterns
* Headerless executable pool regions
* Large executable allocations that resemble mapped images

### Why It Matters

Executable pool is one of the **most common places** for **hidden kernel code** to live. <br />
Even when a payload **removes its PE header** or **avoids the loaded module list**, the allocation can still be found by scanning pools. <br />
This detection is likely to happen when using public driver mappers like **KDMapper, GDrv-loader, etc.** that allocate in pool memory. <br />

</details>

<details>
<summary><b>Process Integrity</b></summary>

Process integrity checks process address spaces, process visibility, thread visibility, and usermode mappings of kernel or physical memory. <br />
I specifically worked on this detection for my driverless bypass, so I would know how to hide it better. <br />

### What It Detects

* Kernel pages mapped into user processes
* Usermode physical memory windows
* Processes missing from normal system queries
* Threads missing from normal system queries
* Orphaned process address spaces
* Suspicious user mappings backed by kernel PFNs

### Why It Matters

Anti-cheats often **validate that processes and threads visible** through one Windows path also appear through others. <br />
If a process, thread, or address space exists in kernel structures but is hidden, it becomes a **strong signal of tampering**. <br />

</details>

<details>
<summary><b>Object Integrity</b></summary>

Object integrity scans named kernel objects, sections, device links, driver objects, and dispatch surfaces. <br />

### What It Detects

* World-writable named sections
* Suspicious device object chains
* Devices owned by hidden or unloaded drivers
* Driver objects that do not match loaded modules
* Broad or memory-control-shaped IOCTL dispatch surfaces
* Dispatch routines outside the owning module
* Dispatch routines pointing to unknown memory
* Dispatch routines backed by suspicious PFNs
* Dispatch routines located in writable executable memory

### Why It Matters

A kernel driver usually **needs some way to communicate** with usermode. <br />
Anti-cheats scan to find drivers that **expose suspicious controls** or **point their handlers into hidden code**. <br />

</details>

<details>
<summary><b>Service Integrity</b></summary>

Service integrity validates important kernel service pointers and service-table state. <br />

### What It Detects

* Service routine targets outside trusted kernel code
* Modified service table entries
* Kernel service pointers redirected into unknown memory
* Service routines backed by suspicious executable regions

### Why It Matters

Service-table modification is a **classic kernel hook** technique. <br />
Even if the hook target works correctly, the **pointer itself can reveal that execution has been redirected away** from the expected kernel image. <br />

</details>

<details>
<summary><b>CPU Integrity</b></summary>

CPU integrity checks processor-level control structures and privileged execution targets. <br />

### What It Detects

* IDT handlers outside trusted code
* Processor MSR targets outside trusted code
* Syscall MSR targets outside kernel code
* CPU-controlled handlers redirected into unknown memory
* Processor entry points backed by suspicious PFNs

### Why It Matters

Some kernel projects **avoid normal hooks and instead modify hardware** structures. <br />
Anti-cheats can validate these targets directly because interrupt handlers, syscall entry points, and model-specific register targets have strict expectations. <br />

</details>

<details>
<summary><b>DPC Integrity</b></summary>

DPC integrity scans Deferred Procedure Call objects and their execution targets. <br />

### What It Detects

* DPC targets outside trusted code
* DPC routines pointing into unknown memory
* DPC routines backed by suspicious PFNs
* Suspicious DPC object flags
* Deferred execution from memory that does not belong to a loaded module

### Why It Matters

DPCs can be used to **run code without creating a normal long-lived thread**. <br />
Anti-cheats can still inspect queued routines and **validate whether their targets belong to legitimate kernel images**. <br />

</details>

<details>
<summary><b>Hypervisor Integrity</b></summary>

Hypervisor integrity runs CPUID and timing probes from usermode and compares the results against bare metal behavior. <br />
The [VMAware](https://github.com/NotRequiem/VMAware) engine is included and runs all 84 of its techniques. <br />

### What It Detects

* Architectural hypervisor present bit
* Hypervisor vendor and interface leaves
* Unknown hypervisor vendor strings
* CPUID exit latency against a FYL2XP1 baseline
* RDTSCP back-to-back latency
* Invalid leaf and highest-low-function behavior
* APIC topology mismatches
* CPUID leaf `0x16` frequency mismatches
* VMAware technique positives

### Why It Matters

Most anti-cheats can run these probes from usermode before they touch the kernel. <br />
If the present bit, vendor leaves, topology, frequency or exit timing do not match bare metal, the hypervisor is already visible. <br />
Ring-0-only probes such as TSC_ADJUST, IA32_DEBUGCTL/LBR, VMCALL and INVD are reported as not evaluated instead of guessed. <br />

</details>

<details>
<summary><b>Vulnerable Driver Blocklist</b></summary>

The client downloads Microsoft's current vulnerable driver blocklist at startup and uploads the parsed rules to the driver. <br />
The driver checks loaded modules and keeps an image-load callback armed for the scan session. <br />

### What It Detects

* Loaded drivers that match a direct-deny file name
* Drivers loaded during the scan that match a direct-deny rule

### Why It Matters

A vulnerable signed driver is enough for a manual mapper to load unsigned code. <br />
Anti-cheats and Windows can flag these drivers by name even after the payload is gone. <br />

</details>

<details>
<summary><b>PatchGuard Integrity</b></summary>

PatchGuard stores its context pointer before a fixed suffix of bugcheck routine pointers inside `ntoskrnl.exe`'s `.data` section. <br />
The check finds that suffix, validates the non-exported routine pointers against the kernel image, and inspects the context pointer. <br />

### What It Detects

* Missing or zero PatchGuard context pointer
* Non-canonical or misaligned PatchGuard context pointer

### Why It Matters

Disabling or patching PatchGuard leaves the context missing or corrupt. <br />
That is a strong sign of a modified kernel, and many anti-cheats check it before trusting the machine. <br />

</details>

## Tutorial

This tutorial shows **how to scan your kernel driver** using UDE+. <br />
The **recommended way** to scan your project is to **scan before mapping your driver**, then scan again after mapping to compare detections. <br />

1. Open `ude.sln` in **Visual Studio 2022 or 2026**. <br />
   Make sure you have the **Windows Driver Kit (WDK)** installed before building the driver. <br />

2. Enable a test certificate for the driver. <br />
   In Visual Studio, right click the `ude-driver` project and open **Properties**. <br />
   Go to **Configuration Properties -> Driver Signing -> General** and set: <br />
   * **Sign Mode:** `Test Sign`
   * **Test Certificate:** create a new test certificate
   * **Configuration:** `Release`
   * **Platform:** `x64`

3. Build both projects in **Release x64**. <br />
   Build `ude-driver` first, then build `ude-usermode`. <br />

4. Open an Administrator terminal in the build folder. <br />
   Run `ude-usermode.exe ude-driver.sys`. <br />

5. Wait for the dashboard to prepare the environment and load the driver. <br />
   If test signing is not enabled, UDE+ will enable it and prompt for a restart. <br />
   After the restart, run UDE+ again as Administrator. <br />

6. Select the checks you want to run on the scan screen, then press `Continue`. <br />
   Run a scan before mapping your own kernel driver. <br />
   This tells you if UDE+ has any false positives before testing your driver. <br />

7. Map your kernel driver, then run the same scans again. <br />
   Any new detections after mapping are likely caused by your driver. <br />
   Review the dashboard and `ude-log.txt` for the target, violation, method, address, and suggested fix. <br />

> **Warning** <br />
> After scanning, disable test signing and restart Windows before playing protected games. <br />

## Changelog

### Added

- Added Vulnerable Driver Blocklist Check. Downloads Microsoft's current blocklist, uploads the parsed rules to the driver, checks loaded modules, and keeps an image-load callback armed for the scan session.
- Added PatchGuard Context Check. Scans `ntoskrnl.exe`'s `.data` section for the context pointer before the bugcheck routine suffix and reports a missing or corrupt context.
- Added Hypervisor Integrity Check. Runs the included [VMAware](https://github.com/NotRequiem/VMAware) engine (84 techniques) plus CPUID present bit, vendor and interface leaves, invalid leaf and highest-low-function probes, CPUID vs FYL2XP1 timing, CPUID exit latency, RDTSCP timing, APIC topology and leaf `0x16` frequency checks.

### Extended

- Extended memory integrity PE validation with section count, `SizeOfHeaders`, `SizeOfImage`, entry point bounds, section bounds, executable section count and entry page NX checks.
- Extended headerless image detection to ignore regions that contain a valid PE header and to keep data-only PE images out of the headerless path.
- Extended page-table reads to mask the PCID bits out of `DirectoryTableBase`, fixing PML4 and PFN reads on systems with `CR4.PCIDE` enabled.
- Extended PFN range validation to treat firmware and loader-reserved ranges as valid while keeping them out of normal RAM checks.
- Extended module ownership, section name and memory overlap lookups with `MappedBase` handling, so manually mapped images resolve to the correct module.
- Extended named section false-positive filtering with exact-name matching and an exact allowlist entry for Steam's `SteamClientService_SharedMemFile` section.
- Extended console output with synchronized printing and transient progress line clearing.
- Extended the dashboard with the new scan categories and the violet accent.

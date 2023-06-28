## LAB Exercise: Dynamically Retrieving SSNs via PEB

In the first bonus chapter we improved our indirect syscall dropper by replacing the hardcoded SSNs with functionality to retrieve them dynamically at runtime from ntdll.dll. So we used ``GetModuleHandle`` to open a handle to ``ntdll.dll`` and ``GetProcAddress`` + offset of ``4 bytes`` to get the SSN of the corresponding native function. 

This was a first improvement, but depending on the EDR it could be that these two functions are hooked by the EDR and our malware would be detected. 
So instead of getting the SSNs dynamically via ``GetModuleHandle`` and ``GetProcAddress``, it is possible to get the SSNs dynamically via a combination of PEB walking and EAT parsing. 

There are several POCs that use PEB walking/EAT parsing to get SSNs dynamically. I think the most important one is [Hell's Gate](https://github.com/am0nsec/HellsGate) by am0nsec and RtlMateusz, which was published in 2020 and was the first public available POC to use direct syscalls in combination with dynamic SSN retrieval via PEB walking/EAT parsing. A few years later, in the context of indirect syscalls, mrd0x released a combination of Hell's Gate and indirect syscalls called [HellHall](https://github.com/Maldev-Academy/HellHall).

In short, Hell's Gate and Hell's Hall use a combination of walking the PEB and EAT parsing to dynamically retrieve system service numbers (SSNs) from ntdll.dll without using `GetModuleHandleA` and `GetProcAddress`. This allows us to avoid getting caught by the EDR in case of `GetModuleHandleA` and `GetProcAddress`. Despite this approach it has its limitations in case of native functions we use e.g. `NtAllocateVirtualMemory` is hooked by the EDR. 

If you want to read more about this, I suggest you take a look at the [Hell's Gater paper](https://github.com/am0nsec/HellsGate/blob/master/hells-gate.pdf) and the [blog post](https://alice.climent-pommeret.red/posts/direct-syscalls-hells-halos-syswhispers2/) by Alice Clemment-Pommeret.

### Prerequisite
- For direct syscalls we can use the [Hell's Gate](https://github.com/am0nsec/HellsGate) POC
- For indirect syscalls we can use the [Hell`s Hall](https://github.com/Maldev-Academy/HellHall) POC

## Exercise Tasks: 
| Task Nr.   | Task Description |
| :---:      | ---              |
|  1         | Download the Hell's Gate POC, get it up and running  |
|  2         | Download the Hell's Hale POC, get it up and running  |

### Analyse Hell's Gate and Hell's Hall
| Task Nr.   | Task Description |
| :---:      | ---              |
| 3          | Use **x64dbg** to debug or analyse the Hell's Gate and the Hell's Hale POC. <ul><li>What differences do you see between your direct- and indirect syscall dropper, which retrieves SSNs via ``GetProcAddress``?</li></ul>                |
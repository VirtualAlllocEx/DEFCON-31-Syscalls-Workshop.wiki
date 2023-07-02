## LAB Exercise: Dynamically Retrieving SSNs via PEB

In the first bonus chapter we improved our indirect syscall dropper by replacing the hardcoded SSNs with functionality to retrieve them dynamically at runtime from ntdll.dll. So we used ``GetModuleHandle`` to open a handle to ``ntdll.dll`` and ``GetProcAddress`` + offset of ``4 bytes`` to get the SSN of the corresponding native function. 

This was a first improvement, but depending on the EDR it could be that these two functions are hooked by the EDR and our malware would be detected. 
So instead of getting the SSNs dynamically via ``GetModuleHandle`` and ``GetProcAddress``, it is possible to get the SSNs dynamically via a combination of PEB walking and EAT parsing. 

There are several POCs that use PEB walking/EAT parsing to get SSNs dynamically. I think the most important one is [**Hell's Gate**](https://github.com/am0nsec/HellsGate) by am0nsec and RtlMateusz, which was published in 2020 and was the first public available POC to use direct syscalls in combination with dynamic SSN retrieval via PEB walking/EAT parsing. A few years later, in the context of indirect syscalls, mrd0x released a combination of Hell's Gate and indirect syscalls called [**Hell's Hall**](https://github.com/Maldev-Academy/HellHall).

In short, Hell's Gate and Hell's Hall go through the Process Environment Block (PEB) to get the base address from ntdll.dll without using the Windows APIs `GetModuleHandleA`. Then, at runtime, they dynamically retrieve the addresses from the native functions in ntdll.dll by parsing them from the Export Address Table (EAT) from ntdll.dll. In detail, the procedures and code is more complicated and needs to dig deeper into PEB etc. If you want to learn more about how Hell's Gate dynamically retrieves SSNs, I highly recommend taking a look at the official [Hell's Gater paper](https://github.com/am0nsec/HellsGate/blob/master/hells-gate.pdf) and also check out the following amazing [blog post](https://alice.climent-pommeret.red/posts/direct-syscalls-hells-halos-syswhispers2/) by Alice Clemment-Pommeret. 

You can also check out my blog post [Exploring Hell's Gate](https://redops.at/en/blog/exploring-hells-gate), which gives an in-depth look at the code of Hell's Gate step-by-step.

### Prerequisite
- For direct syscalls we use the [Hell's Gate](https://github.com/am0nsec/HellsGate) POC
- For indirect syscalls we use the [Hell`s Hall](https://github.com/Maldev-Academy/HellHall) POC

## Exercise Tasks: 
### Build POCs
| Task Nr.   | Task Description |
| :---:      | ---              |
|  1         | Download the Hell's Gate POC, get it up and running  |
|  2         | Download the Hell's Hale POC, get it up and running  |

### Analyse POCs
| Task Nr.   | Task Description |
| :---:      | ---              |
| 3          | Use **x64dbg** to debug or analyse the Hell's Gate and the Hell's Hale POC. <ul><li>What differences do you see between your direct- and indirect syscall dropper?</li></ul>                |

## Limitations
Retrieving SSNs dynamically by combining walking the PEB and EAT parsing helps in the case of the EDR using user mode hooks on `GetModuleHandleA` and `GetProcAddress`, but in the case of the EDR hooks also e.g. `NtAllocateVirtualMemory`, `NtWriteVirtualMemory` etc. it runs into a limitation and the SSNs can't be retrieved any longer using this method. To solve this problem, in the next chapter we will take a look at Halos Gate, which is an evolution of Hell's Gate.

## LAB Exercise: Dynamically Retrieving SSNs via PEB

In the first bonus chapter we improved our indirect syscall dropper by replacing the hardcoded SSNs with functionality to retrieve them dynamically at runtime from ntdll.dll. So we used ``GetModuleHandle`` to open a handle to ``ntdll.dll`` and ``GetProcAddress`` + offset of ``4 bytes`` to get the SSN of the corresponding native function. 

This was a first improvement, but depending on the EDR it could be that these two functions are hooked by the EDR and our malware would be detected. 
So instead of getting the SSNs dynamically via ``GetModuleHandle`` and ``GetProcAddress``, it is possible to get the SSNs dynamically via a combination of PEB walking and EAT parsing (more on this later). 

There are several POCs that use PEB walking/EAT parsing to get SSNs dynamically. I think the most important one is [Hell's Gate](https://github.com/am0nsec/HellsGate) by am0nsec and RtlMateusz, which was published in 2020 and was the first public available POC to use direct syscalls in combination with dynamic SSN retrieval via PEB walking/EAT parsing. A few years later, in the context of indirect syscalls, mrd0x released a combination of Hell's Gate and indirect syscalls called [HellHall](https://github.com/Maldev-Academy/HellHall).

### Prerequisite
- For direct syscalls we can use the [Hell's Gate](https://github.com/am0nsec/HellsGate) POC
- For indirect syscalls we can use the [Hell`s Hall](https://github.com/Maldev-Academy/HellHall)

## Exercise Tasks: 
| Task Nr.   | Task Description |
| :---:      | ---              |
|  1         | Download the Hell's Gate POC and get it up and running  |
|  2         | Download the Hell's Hale POC and get it up and running  |

### Analyse the Dropper
| Task Nr.   | Task Description |
| :---:      | ---              |
| 3          | Use **x64dbg** to debug or analyse the Hell's Gate and the Hell's Hale POC. <ul><li>What differences do you see between your direct- and indirect syscall dropper, which retrieves SSNs via ``GetProcAddress``?</li></ul>                |

## Visual Studio

In this LAB, you don't need to complete the POCs because they're already done. More importantly in this case, we want to understand the main difference between our direct and indirect syscall droppers and Hell's Gate and Hell's Hale. Therefore we take a short look at the Hell's Gate POC and how it does dynamically retrieve the SSNs.  
## LAB Exercise: Dynamically Retrieving SSNs via PEB

In the first bonus chapter we improved our indirect syscall dropper by replacing the hardcoded SSNs with functionality to retrieve them dynamically at runtime from ntdll.dll. So we used ``GetModuleHandle`` to open a handle to ``ntdll.dll`` and ``GetProcAddress`` + offset of ``4 bytes`` to get the SSN of the corresponding native function. 

This was a first improvement, but depending on the EDR it could be that these two functions are dependent on the EDR and our malware would be detected by the EDR. So we want to replace ``GetProcAddress`` by going through the PEB and then getting the SSN dynamically. There are now several POCs that have implemented dynamic SSN retrieval through the PEB. In 2020 and in the context of direct syscalls, am0nsec and RtlMateusz published their great POC [Hell's Gate](https://github.com/am0nsec/HellsGate) . A few years later, in the context of indirect syscalls, mrd0x released a combination of Hell's Gate and indirect syscalls called [HellHall](https://github.com/Maldev-Academy/HellHall).

### Prerequisite
- For this chapter we will use the POC from mrd0x [HellHall](https://github.com/Maldev-Academy/HellHall).

## Exercise Tasks: 
### Improve your indirect syscall dropper to dynamically retrieve SSNs.
| Task Nr.   | Task Description |
| :---:      | ---              |
|  1         | Download and compile the HellHall POC                  |

### Analyse the Dropper
| Task Nr.   | Task Description |
| :---:      | ---              |
| 2          | Use **x64dbg** to debug or analyse the HellHall POC. <ul><li>What differences do you see between your indirect syscall dropper, which retrieves SSNs via ``GetProcAddress``, and the PEB technique used in HellHall?</li></ul>                |

## Visual Studio
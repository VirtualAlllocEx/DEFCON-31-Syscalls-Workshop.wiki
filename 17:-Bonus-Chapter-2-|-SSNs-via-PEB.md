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
|  1         | Use WinDbg to walk the PEB and get the base address from ntdll.dll  |
|  2         | Download the Hell's Gate POC and get it up and running  |
|  3         | Download the Hell's Hale POC and get it up and running  |

### Analyse the Dropper
| Task Nr.   | Task Description |
| :---:      | ---              |
| 4          | Use **x64dbg** to debug or analyse the Hell's Gate and the Hell's Hale POC. <ul><li>What differences do you see between your direct- and indirect syscall dropper, which retrieves SSNs via ``GetProcAddress``?</li></ul>                |

## Hell's Gate 
In this case, we don't want to make any changes to Hell's Gate because it's already done. More importantly in this case, we want to understand how it dynamically retrieves SSNs via PEB walking/EAT parsing. So let us take a look at the Hell's Gate POC and how the code works to dynamically retrieve SSNs via PEB walking/EAT parsing. First, Hell's Gate needs to get the base address from ntdll.dll by performing the following steps. First, it gets the address from the Thread Environment Block (TEB) of the current thread. 

<details>
<summary>Code</summary>
    
```C
PTEB pCurrentTeb = RtlGetThreadEnvironmentBlock();     
```

Based on the step before, retrieve the memory address from the Process Environment Block (PEB) for the process of the current thread from the TEB.

<details>
<summary>Code</summary>
    
```C
PPEB pCurrentPeb = pCurrentTeb->ProcessEnvironmentBlock;     
```
 

In this case you don't need to complete the POCs because they're already done. More importantly in this case, we want to understand the main difference between our direct and indirect syscall droppers and Hell's Gate and Hell's Hale. Therefore, we will take a quick look at the Hell's Gate POC and how it dynamically retrieves SSNs. In the first step, Hell's Gate wants to get the base address from ntdll.dll through the Process Environment Block (PEB). Therfore, it has to go trough different data structures like the Thread Environment Block (TEB) and the PEB. In a nutshell, the following steps are necessary to get the base address of ntdll.dll.

- Get the address from the current Thread Environment Block (TEB) 
- Based on TEB address get the address from the the current Process Environment Block (PEB) for the process of the current thread from the TEB.
- Access the PEB_LDR_DATA structure within PEB
- Access the List Entry InMemoryOrderModuleList within the PEB_LDR_DATA structure
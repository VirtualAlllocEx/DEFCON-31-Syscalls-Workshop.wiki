## LAB Exercise: Dynamically Retrieving SSNs via PEB

Section is still in progress and must be finished.

In the first bonus chapter we improved our indirect syscall dropper by replacing the hardcoded SSNs with functionality to retrieve them dynamically at runtime from ntdll.dll. So we used ``GetModuleHandle`` to open a handle to ``ntdll.dll`` and ``GetProcAddress`` + offset of ``4 bytes`` to get the SSN of the corresponding native function. 

This was a first improvement, but depending on the EDR it could be that these two functions are hooked by the EDR and our malware would be detected. 
So instead of getting the SSNs dynamically via ``GetModuleHandle`` and ``GetProcAddress``, it is possible to get the SSNs dynamically via a combination of PEB walking and EAT parsing. 

There are several POCs that use PEB walking/EAT parsing to get SSNs dynamically. I think the most important one is [**Hell's Gate**](https://github.com/am0nsec/HellsGate) by am0nsec and RtlMateusz, which was published in 2020 and was the first public available POC to use direct syscalls in combination with dynamic SSN retrieval via PEB walking/EAT parsing. A few years later, in the context of indirect syscalls, mrd0x released a combination of Hell's Gate and indirect syscalls called [**Hell's Hall**](https://github.com/Maldev-Academy/HellHall).

In short, Hell's Gate and Hell's Hall go through the Process Environment Block (PEB) to get the base address from ntdll.dll without using the Windows APIs `GetModuleHandleA`. Then, at runtime, they dynamically retrieve the addresses from the native functions in ntdll.dll by parsing them from the Export Address Table (EAT) from ntdll.dll. In detail, the procedures and code is more complicated and needs to dig deeper into PEB etc. If you want to learn more about how Hell's Gate dynamically retrieves SSNs, I highly recommend taking a look at the official [Hell's Gater paper](https://github.com/am0nsec/HellsGate/blob/master/hells-gate.pdf) and also check out the following amazing [blog post](https://alice.climent-pommeret.red/posts/direct-syscalls-hells-halos-syswhispers2/) by Alice Clemment-Pommeret. You can also check out my blog post [Exploring Hell's Gate](https://redops.at/en/blog/exploring-hells-gate), which gives an in-depth look at the code of Hell's Gate step-by-step.

In this tutorial the dynamic retrieval of SSNs will not be done via the Windows APIs `GetModuleHandleA` and `GetProcAddress`, instead we will use a combination of going through the Process Environment Block (PEB) and parsing the function addresses from the export directory of ntdll.dll. The same principle is used in Hell's Gate, but for the execution of direct syscalls, we will stay with indirect syscalls and build or complete the code for our own indirect syscall dropper. 

### Prerequisite
- The code template for this tutorial to be completed by the student can be found here.



## Exercise Tasks: 
### Improve your indirect syscall dropper to dynamically retrieve SSNs via PEB/EAT

| Task Nr.   | Task Description |
| :---:      | ---              |
|  1         | To implement the dynamic SSN retrieval functionality via PEB/EAT, you will need to complete the following tasks: <ul><li>Complete the missing code in the ``main`` code section</li></ul>  |

### Analyse the Dropper
| Task Nr.   | Task Description |
| :---:      | ---              |
| 2          | Use **x64dbg** to debug or analyse the dropper. <ul><li>What differences can you see between a dropper with hardcoded SSNs and a dropper that dynamically retrieves SSNs at runtime?</li></ul>                   |


##Visual Studio
To get a better understanding of the code template, let's go through it step by step. If you need to complete a section of code, it will be marked as a task.

### 



### Walking the PEB and EAT parsing
To dynamically get the (absolute) address of all the native functions we use in this code snippet, we first need to go through the Process Environment Block (PEB) and get the base address from ntdll.dll. This is done by the following code or function `GetModule`, which is already implemented in the code template.
<details>
<summary>Code</summary>
    
```C++
static HMODULE GetModule(DWORD myHash) {
    HMODULE module;
    INT_PTR peb = __readgsqword(0x60);
    auto ldr = 0x18;
    auto flink = 0x10;

    auto Mldr = *(INT_PTR*)(peb + ldr);
    auto M1flink = *(INT_PTR*)(Mldr + flink);
    auto Mdl = (LDR_MODULE*)M1flink;
    do {
        Mdl = (LDR_MODULE*)Mdl->e[0].Flink;
        if (Mdl->base != NULL) {

            if (calcHashModule(Mdl) == myHash) {
                break;
            }
        }
    } while (M1flink != (INT_PTR)Mdl);

    module = (HMODULE)Mdl->base;
    return module;
}     
```
     
</details>

Based on the fact that we now have the base address from ntdll.dll in memory, we need a function called `GetFunctionAddr` which is able to access the export directory from ntdll.dll within the data directory within the optional header from ntdll.dll This function is able to extract the relative virtual address (RVA) of all native functions and by adding the base address from ntdll.dll we get the (absolute) address of the respective native function. Additional information: For faster comparison and to get the correct functions from EAT, all native function names are converted to a hash which is then compared to EAT. In case of a match, the process to dynamically retrieve the SSN from a function could continue. This part of the code is also fully implemented in the code template.
<details>
<summary>Code</summary>
    
```C++

static LPVOID GetFunctionAddr(HMODULE module, DWORD myHash) {

    PIMAGE_DOS_HEADER DOSheader = (PIMAGE_DOS_HEADER)module;
    PIMAGE_NT_HEADERS NTheader = (PIMAGE_NT_HEADERS)((LPBYTE)module + DOSheader->e_lfanew);
    PIMAGE_EXPORT_DIRECTORY EXdir = (PIMAGE_EXPORT_DIRECTORY)(
        (LPBYTE)module + NTheader->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress);
    PDWORD fAddr = (PDWORD)((LPBYTE)module + EXdir->AddressOfFunctions);
    PDWORD fNames = (PDWORD)((LPBYTE)module + EXdir->AddressOfNames);
    PWORD  fOrdinals = (PWORD)((LPBYTE)module + EXdir->AddressOfNameOrdinals);

    for (DWORD i = 0; i < EXdir->AddressOfFunctions; i++) {
        LPSTR pFuncName = (LPSTR)((LPBYTE)module + fNames[i]);
        if (calcHash(pFuncName) == myHash) {
            return (LPVOID)((LPBYTE)module + fAddr[fOrdinals[i]]);
        }
    }
    return NULL;
}

```
     
</details>



## Limitations
Retrieving SSNs dynamically by combining walking the PEB and EAT parsing helps in the case of the EDR using user mode hooks on `GetModuleHandleA` and `GetProcAddress`, but in the case of the EDR hooks also e.g. `NtAllocateVirtualMemory`, `NtWriteVirtualMemory` etc. it runs into a limitation and the SSNs can't be retrieved any longer using this method. To solve this problem, in the next chapter we will take a look at Halos Gate, which is an evolution of Hell's Gate.

## Summary 
This workshop covered the following topics:
 
- Necessary basics of the Windows NT architecture
- What syscalls are in general and why we need them in Windows OS
- What direct syscalls are and why we need them from a red team perspective
- What is user-mode API hooking and why do EDRs use it?
- How to build a shellcode dropper based on Win32 APIs
- How to build a shellcode dropper based on NTAPIs
- How to create a shellcode dropper based on direct syscalls with hardcoded SSNs
- How to create a shellcode dropper based on indirect syscalls with hardcoded SSNs
- How to create a direct or indirect syscall dropper that dynamically retrieves SSNs via `GetModuleHandleA` and `GetProcAddress`.
- Which direct and indirect syscall POCs can be used to dynamically retrieve SSNs via a combination of **walking the PEB** and **EAT parsing** (Hell's Gate and Hell's Hall).
- Which direct and indirect syscall POCs can be used to dynamically retrieve SSNs by combining walking the PEB and EAT parsing, even if the required APIs are hooked by the EDR. (Halo's Gate, Tartarus Gate, and Recyled Gate).

## Limitations
In general, building a shellcode dropper that uses indirect syscalls could definitely help to bypass EDRs in the context of shellcode execution. However, if your shellcode dropper "only" uses indirect syscalls, there are some limitations. 
- Using indirect syscalls puts `ntdll.dll` on top of the stack, and the stack looks much more legitimate compared to a direct syscall dropper. However, this does not help in the case of an EDR that analyzes the entire call stack. So spoofing the whole call stack would be necessary. 

- Indirect syscalls have no impact at all on solving problems with unlegitimate `RWX` regions or `unbacked` memory regions. I think the module stomping technique can help solve this problem. 

- Also, indirect syscalls can help avoid EDR hooks in the context of your shellcode loader, but in the case of the implemented shellcode itself, e.g. Meterpreter shellcode does not use direct sycalls or indirect syscalls, this will not help. Therefore, it may help or make sense to additionally implement user mode unhooking, as this will also have a positive impact on the shellcode execution itself.  

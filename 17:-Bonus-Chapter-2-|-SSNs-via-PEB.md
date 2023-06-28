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

### PEB Walk 
In this case, we don't want to make any changes to Hell's Gate because it's already done. More importantly in this case, we want to understand how it dynamically retrieves SSNs via PEB walking/EAT parsing. So let us take a look at the Hell's Gate POC and how the code works to dynamically retrieve SSNs via PEB walking/EAT parsing. First, Hell's Gate needs to get the base address from ntdll.dll by performing the following steps. 

In the first step, Hell's Gate gets the [Thread Environment Block (TEB)](https://learn.microsoft.com/en-us/windows/win32/api/winternl/ns-winternl-teb) of the current thread. 

<details>
<summary>Code</summary>
    
```C
PTEB pCurrentTeb = RtlGetThreadEnvironmentBlock();     
```
</details>

<details>
<summary>MSDN Syntax</summary>
    
```C
typedef struct _TEB {
  PVOID Reserved1[12];
  PPEB  ProcessEnvironmentBlock;
  PVOID Reserved2[399];
  BYTE  Reserved3[1952];
  PVOID TlsSlots[64];
  BYTE  Reserved4[8];
  PVOID Reserved5[26];
  PVOID ReservedForOle;
  PVOID Reserved6[4];
  PVOID TlsExpansionSlots;
} TEB, *PTEB;     
```
</details>

Based on the previous step, in the next step Hell's Gate gets the [Process Environment Block (PEB)](https://learn.microsoft.com/en-us/windows/win32/api/winternl/ns-winternl-peb) for the current thread's process from the TEB.

<details>
<summary>Code</summary>
    
```C
PPEB pCurrentPeb = pCurrentTeb->ProcessEnvironmentBlock;     
```
</details>

<details>
<summary>MSDN Syntax</summary>
    
```C
typedef struct _PEB {
  BYTE                          Reserved1[2];
  BYTE                          BeingDebugged;
  BYTE                          Reserved2[1];
  PVOID                         Reserved3[2];
  PPEB_LDR_DATA                 Ldr;
  PRTL_USER_PROCESS_PARAMETERS  ProcessParameters;
  PVOID                         Reserved4[3];
  PVOID                         AtlThunkSListPtr;
  PVOID                         Reserved5;
  ULONG                         Reserved6;
  PVOID                         Reserved7;
  ULONG                         Reserved8;
  ULONG                         AtlThunkSListPtr32;
  PVOID                         Reserved9[45];
  BYTE                          Reserved10[96];
  PPS_POST_PROCESS_INIT_ROUTINE PostProcessInitRoutine;
  BYTE                          Reserved11[128];
  PVOID                         Reserved12[1];
  ULONG                         SessionId;
} PEB, *PPEB;     
```
</details>


Additionally, Hell's Gate checks that the PEB and TEB have been successfully retrieved and that the major version of the operating system is 10 (0xA in hexadecimal).

<details>
<summary>Code</summary>
    
```C
if (!pCurrentPeb || !pCurrentTeb || pCurrentPeb->OSMajorVersion != 0xA)
    return 0x1;
``` 
</details>


With the next line of code Hell's Gate gets a pointer `PLDR_DATA_TABLE_ENTRY` to the ```LDR_DATA_TABLE_ENTRY``` structure and holds the address to the second entry ```ntdll.dll``` within ```LDR_DATA_TABLE_ENTRY``` in the variable `pLdrDataEntry`.
 
<details>
<summary>Code</summary>
    
```C
PLDR_DATA_TABLE_ENTRY pLdrDataEntry = (PLDR_DATA_TABLE_ENTRY)((PBYTE)pCurrentPeb->LoaderData->InMemoryOrderModuleList.Flink->Flink - 0x10);
``` 

A bit more detailed.
1. `pCurrentPeb->LoaderData`: This is accessing the `LoaderData` member of the Process Environment Block (PEB) structure. The `LoaderData` member points to a `PEB_LDR_DATA` structure that contains information about the modules (DLLs) that have been loaded into the process.

2. `pCurrentPeb->LoaderData->InMemoryOrderModuleList.Flink`: The `InMemoryOrderModuleList` member is a doubly linked list that holds `LDR_DATA_TABLE_ENTRY` structures for each module, sorted in the order they were loaded into memory. The `Flink` (forward link) member is a pointer to the next entry in the linked list. In this case, it's pointing to the entry for the main executable module of the process. Additional information: A doubly linked list is a type of linked list in which each node contains a reference to both the next node and the previous node in the sequence.

3. `pCurrentPeb->LoaderData->InMemoryOrderModuleList.Flink->Flink`: By following the `Flink` member **twice**, we are now pointing to the **second entry** in the `InMemoryOrderModuleList`, which typically is the `ntdll.dll` module.

4. `(PBYTE)pCurrentPeb->LoaderData->InMemoryOrderModuleList.Flink->Flink - 0x10`: This is doing pointer arithmetic to subtract `0x10` (16 in decimal) from the address of the `ntdll.dll` entry in the `InMemoryOrderModuleList`. This is because the `InMemoryOrderLinks` field (which Flink is part of) is not the first field in the `LDR_DATA_TABLE_ENTRY` structure. This step is necessary because the `InMemoryOrderModuleList` is part of a larger structure (`LDR_DATA_TABLE_ENTRY`), and `Flink` is not the first member of that structure. So, subtracting `0x10` brings us to the start of the `LDR_DATA_TABLE_ENTRY` structure for `ntdll.dll`.

5. `(PLDR_DATA_TABLE_ENTRY)((PBYTE)pCurrentPeb->LoaderData->InMemoryOrderModuleList.Flink->Flink - 0x10)`: Here, we're casting the resulting address to a `PLDR_DATA_TABLE_ENTRY` pointer. This gives us a pointer to the `LDR_DATA_TABLE_ENTRY` structure for `ntdll.dll`.

6. ```PLDR_DATA_TABLE_ENTRY pLdrDataEntry = (PLDR_DATA_TABLE_ENTRY)((PBYTE)pCurrentPeb->LoaderData->InMemoryOrderModuleList.Flink->Flink - 0x10)```: Finally, we are storing this pointer in the `pLdrDataEntry` variable. After this line of code, `pLdrDataEntry` points to the `LDR_DATA_TABLE_ENTRY` structure for `ntdll.dll`.

Again, in a nutshell, this line of code essentially gets the `LDR_DATA_TABLE_ENTRY` for the `ntdll.dll` module.
</details> 

<details>
<summary>MSDN Syntax </summary>
    
```C
typedef struct _PEB_LDR_DATA {
  BYTE       Reserved1[8];
  PVOID      Reserved2[3];
  LIST_ENTRY InMemoryOrderModuleList;
} PEB_LDR_DATA, *PPEB_LDR_DATA;
``` 
</details>

<details>
<summary>MSDN Syntax</summary>
    
```C
typedef struct _LIST_ENTRY {
   struct _LIST_ENTRY *Flink;
   struct _LIST_ENTRY *Blink;
} LIST_ENTRY, *PLIST_ENTRY, *RESTRICTED_POINTER PRLIST_ENTRY;
```
</details>

<details>
<summary>MSDN Syntax</summary>
    
```C
typedef struct _LDR_DATA_TABLE_ENTRY {
    PVOID Reserved1[2];
    LIST_ENTRY InMemoryOrderLinks;
    PVOID Reserved2[2];
    PVOID DllBase;
    PVOID EntryPoint;
    PVOID Reserved3;
    UNICODE_STRING FullDllName;
    BYTE Reserved4[8];
    PVOID Reserved5[3];
    union {
        ULONG CheckSum;
        PVOID Reserved6;
    };
    ULONG TimeDateStamp;
} LDR_DATA_TABLE_ENTRY, *PLDR_DATA_TABLE_ENTRY;
``` 
</details>


### Export Address Table (EAT) parsing 
Finally the `DllBase` address from ntdll.dll can be calculated by adding an offset of ```0x30``` calculated from the  `ntdll.dll` ```LDR_DATA_TABLE_ENTRY```. In case of Hell's Gate the following line of code is used to access or the get the base address from ntdll.dll    



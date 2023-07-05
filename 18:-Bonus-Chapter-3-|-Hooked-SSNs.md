## LAB Exercise: Hooked SSNs

Section is still in progress and must be finished.

In the last bonus chapter we used the POCs Hell's Gate and Hell's Hall and saw how it is possible to get the System Service Numbers (SSNs) dynamically by a combination of walking the PEB and then parsing the functions of EAT from ntdll.dll. Compared to the indirect syscall dropper which uses ``GetProcAddress`` to get the SSNs, the problem is solved when ``GetProcAddress`` is hooked by the EDR. But what if the EDR hooks one of our native functions or all the native functions we use in our indirect syscall dropper POC? In this case we need to rethink our strategy. 

Remember why we use direct or indirect syscalls in the first place? Because if an EDR uses user mode hooks, we want to bypass those hooks. But if we do not hardcode the SSNs in our POC - because we usually do not know which version of Windows is running on our target - we have to retrieve the SSNs dynamically at runtime. But if the EDR hooks some or all of the native functions we use in our POC, we run into a bit of a chicken/egg problem. And why is that? Because if the EDR hooks the native function and we would try to retrieve the SSN dynamically, we would end up running into the hook and not retrieving the SSN. 

Therefore smart people developed new techniques or POCs to solve also that problem. 
- In context of direct syscalls Halos Gate by Reenz0h from @SEKTOR7net
- In context of direct syscalls [TartarusGate](https://github.com/trickster0/TartarusGate) by trickster0
- In context of indirect syscalls [RecycledGate](https://github.com/thefLink/RecycledGate) by thefLink from @codewhitesec

In short, compared to Hell's Gate, Halo's Gate makes it possible to dynamically retrieve SSNs from native functions in ntdll.dll, even if the native functions are hooked by the EDR. Therefore, Halo's Gate first checks if a SSN is hooked or not. If the SSN is hooked, it checks if the up or down neighboring SSNs are also hooked or not. Based on this and the fact that SSNs follow a linear incrementation/decrementation, it is possible to calculate the correct SSN for the needed native function, even if the function is hooked by an EDR. In detail, the code of Halos Gate is a bit more complex. If you want to learn more about Halos Gate, you can take a look at the [short description](https://blog.sektor7.net/#!res/2021/halosgate.md) of Halo's Gate. In addition, I suggest you take a look at the [RED TEAM Operator: Windows Evasion course](https://institute.sektor7.net/rto-win-evasion) from Sector 7, where the approach to Halo's Gate is discussed in detail. 

The Halos Gate POC is currently not freely available, but there are other POCs that use the same concept to dynamically retrieve SSNs from ntdll.dll, even if the native functions are hooked to an EDR. In the context of direct syscalls we can use the **Tartarus Gate** POC by **trickster0**, which is largely the same as the Halos Gate POC, and in the context of indirect syscalls we can use the **Recyled Gate** POC by **theflink**. 

However, for this tutorial, we will create our own indirect syscall dropper that is able to execute indirect syscalls even if the native functions `NtAllocateVirtualMemory`, `NtProtectVirtualMemory`, `NtCreateThreadEx` and `NtWaitForSingleObject` are hooked. The **code template** for this tutorial which must be completed by the student can be found **[here](https://github.com/VirtualAlllocEx/DEFCON-31-Syscalls-Workshop/tree/main/Bonus%20Chapter%203%20-%20POC/IDSC_PEB_EAT_HOOKED_SSN)**.

### Prerequisite
- For a direct syscalls POC [TartarusGate](https://github.com/trickster0/TartarusGate)
- For an indirect syscalls POC [RecycledGate](https://github.com/thefLink/RecycledGate)

## Exercise Tasks: 
### Improve your indirect syscall dropper to dynamically retrieve SSNs via PEB/EAT even if the native functions are hooked by an EDR.

### Build Indirect Syscall Dropper
| Task Nr.   | Task Description |
| :---:      | ---              |
| 1          | Download the indirect syscall dropper poc from the code section of this chapter.                 |
| 2          | Most of the code is already implemented in the poc. However, you have to complete the indirect syscall dropper by performing the following tasks: <ul><li>Create a new header file ``syscalls.h`` and use the supplied code for syscalls.h, which follows in this playbook. Also include syscalls.h in the main code as header syscalls.h.</li><li>Import the ``syscalls.asm`` file as a resource and complete the assembly code by adding the missing assembler code for the remaining three native APIs following the scheme of the already implemented code for NtAllocateVirtualMemory. </li><li>Enable Microsoft Macro Assembler (MASM) in the direct syscall poc in Visual Studio.</li><li>Use the python script hash.py in the code folder of this section and calculate the hash for `NtAllocateVirtualMemory`, `NtProtectVirtualMemory`, `NtCreateThreadEx` and `NtWaitForSingleObject`. Then add the calculated hashes on the correct places in the main function of this code</li><li>Complete the missing bytes for pattern matching in the `GetsyscallNum` and `GetsyscallInstr` function. </li><li>Fill in the correct byth length for the `UP` and `DOWN` definitions at the top of the code.</ul>                |
| 3          | Create a staged x64 meterpreter shellcode with msfvenom, copy it to the poc and compile the poc.                |
| 4          | Create and run a staged x64 meterpreter listener using msfconsole.                 |
| 5          | Run your compiled .exe and check that a stable command and control channel opens.                 |

### Analyse the Dropper
| Task Nr.   | Task Description |
| :---:      | ---              |
| 6          | Use **x64dbg** to debug or analyse the dropper. <ul><li>What differences can you see between this dropper which dynamicall retrieves the addresses from the native functions via walking the PEB and parsing the EAT compared to the dropper from the chapter before which uses `GetModuleHandleA` and `GetProcAddress` ?</li></ul>                   |



## Visual Studio
To get a better understanding of the code template, let's go through it step by step. If you need to complete a section of code, it will be marked as a task.


### Header File
Again, we **no longer ask ntdll.dll** for the function definition of the native APIs we are using. Therefore, as we already know, we need to define or **directly implement** the structure for all four native functions in a header file. Again, the header file should be named **syscalls.h**. If you look at the code for `syscalls.h` from this Indirect Syscall POC and compare it with the Indirect Syscall POCs from the previous chapters, you will see that an additional structure is defined for `LDR_MODULE`, which is needed for the PEB walk.  

#### Task
The code for **syscalls.h** is already complete and can be found in this code section, but the **file does not currently exist** in the syscall poc folder, your **task** is to add a new header file called syscalls.h and implement the required code. The code for the syscalls.h file can be found in the code section below. You will also need to include the `syscalls.h` header file in the main code. 

<details>
<summary>Code</summary>

```C++

#ifndef _SYSCALLS_H  // If _SYSCALLS_H is not defined then define it and the contents below. This is to prevent double inclusion.
#define _SYSCALLS_H  // Define _SYSCALLS_H

#include <windows.h>  // Include the Windows API header

#ifdef __cplusplus   // If this header file is included in a C++ file, then this section will be true
extern "C" {         // This is to ensure that the names of the functions are not mangled by the C++ compiler and are in C linkage format
#endif

    EXTERN_C VOID PrepareSSN(DWORD SSN);

    EXTERN_C NTSTATUS NtAllocateVirtualMemory(
        HANDLE    ProcessHandle,
        PVOID* BaseAddress,
        ULONG_PTR ZeroBits,
        PSIZE_T   RegionSize,
        ULONG     AllocationType,
        ULONG     Protect
    );

    EXTERN_C NTSTATUS NtProtectVirtualMemory(
        IN HANDLE ProcessHandle,
        IN OUT PVOID* BaseAddress,
        IN OUT PSIZE_T RegionSize,
        IN ULONG NewProtect,
        OUT PULONG OldProtect);

    EXTERN_C NTSTATUS NtCreateThreadEx(
        OUT PHANDLE hThread,
        IN ACCESS_MASK DesiredAccess,
        IN PVOID ObjectAttributes,
        IN HANDLE ProcessHandle,
        IN PVOID lpStartAddress,
        IN PVOID lpParameter,
        IN ULONG Flags,
        IN SIZE_T StackZeroBits,
        IN SIZE_T SizeOfStackCommit,
        IN SIZE_T SizeOfStackReserve,
        OUT PVOID lpBytesBuffer
    );

    EXTERN_C NTSTATUS NtWaitForSingleObject(
        IN HANDLE         Handle,
        IN BOOLEAN        Alertable,
        IN PLARGE_INTEGER Timeout
    );


    struct LDR_MODULE {
        LIST_ENTRY e[3];
        HMODULE base;
        void* entry;
        UINT size;
        UNICODE_STRING dllPath;
        UNICODE_STRING dllname;
    };

    EXTERN_C VOID PrepareSSN(DWORD SSN);
    EXTERN_C VOID PrepareSyscallInst(INT_PTR syscallInstr);

    EXTERN_C NTSTATUS NtCreateFile(
        PHANDLE            FileHandle,
        ACCESS_MASK        DesiredAccess,
        POBJECT_ATTRIBUTES ObjectAttributes,
        PIO_STATUS_BLOCK   IoStatusBlock,
        PLARGE_INTEGER     AllocationSize,
        ULONG              FileAttributes,
        ULONG              ShareAccess,
        ULONG              CreateDisposition,
        ULONG              CreateOptions,
        PVOID              EaBuffer,
        ULONG              EaLength
    );

#ifdef __cplusplus  // End of the 'extern "C"' block if __cplusplus was defined
}
#endif

#endif // _SYSCALLS_H  // End of the _SYSCALLS_H definition
```

</details> 




<details>
<summary>Solution</summary>   
    <p align="center">
<img width="500" src="https://github.com/VirtualAlllocEx/DEFCON-31-Syscalls-Workshop/assets/50073731/f64aaed2-aea6-4999-88ce-875520f435dc"> 
    </p>
    <p align="center">   
    <img width="800" src="https://github.com/VirtualAlllocEx/DEFCON-31-Syscalls-Workshop/assets/50073731/b519f980-1b34-4a89-8baf-acafdd45a776">
    </p>
    <p align="center">
    <img width="800" alt="image" src="https://github.com/VirtualAlllocEx/DEFCON-31-Syscalls-Workshop/assets/50073731/6dd8919f-6594-453c-a9d0-e530df79606f">
    </p>
</details> 





## Limitations
I think Halos Gate's concept of using direct or indirect syscalls to execute shellcode is still the way to go at this point. 
Although it solves the problem in case the EDR would hook all or some of the native functions we use in our POC, using only indirect syscalls to bypass user mode hooks of EDRs could or might lead to some limitations. I use the term "might" because it depends a lot on the shellcode you use in combination with your direct or indirect syscall loader. For example, if you were using the Halos Gate technique to run brute-rate shellcode (BRc4), everything would be perfect, because the brute-rate shellcode itself also uses several evasion techniques to get around EDRs. But if you were to use an indirect syscall loader based on Halos Gate's concept (to dynamically retrieve SSNs) to run meterpreter shellcode, you will still get caught with a high probability. Why is that? Because using indirect syscalls in the loader itself has no effect on the evasion capabilities of the meterpreter shellcode. In other words, the meterpreter shellcode itself does not have evasion capabilities like direct syscalls, indirect syscalls, etc. implemented, and in this case builds the restriction. 

If you want to get rid of this problem as well, you need to implement code in your loader that is able to unhook functions that are hooked by the EDR. Compared to using direct or indirect syscalls to bypass the EDR, unhooking has a positive workaround effect on the loader and the shellcode. In other words, if you additionally unhook the hooked functions, it may be possible to use meterpreter shellcode. In detail, it is more complicated because you have to think about other defenses of EDRs like Etw, EtwTi, etc. But that is beyond the scope of this workshop.
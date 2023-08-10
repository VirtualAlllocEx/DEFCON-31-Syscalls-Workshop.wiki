## LAB Exercise: Warm-Up
In this exercise we will get a feel for user mode, kernel mode, native functions, syscalls, syscall stub, etc. To do this, the student must complete the following tasks.

## Exercise tasks:
### Debug Syscall IDs
| Task Nr. | Task Description |
| :---:    | ---              |
| 1        | Use WindDbg on your DEV/LAB machine and open or attach to a process like x64 **notepad.exe**.                  |
| 2        | Debug the syscall IDs (System Service Numbers SSNs) for the following four native APIs that we will need later in the Direct Syscalls and Indirect Syscalls chapters: ``NtAllocateVirtualMemory``, ``NtWriteVirtualMemory``, ``NtCreateThreadEx``, ``NtWaitForSingleObject``  |
| 3        | Make a note of the debugged syscall IDs, we will need them later. |

### Analyse privilege mode switching
| Task Nr. | Task Description |
| :---:    | ---              |
| 4        | Open Procmon and open a new instance of notepad.exe                 |
| 5        | Type some text into notepad.exe and save the file to disk.                 |
| 6        | Using Procmon, search for the operation WriteFile and analyse the call stack for: <ul><li>Win32-API CreateFile in user mode</li><li>Privilege mode switching by going from user mode to kernel via syscall</li><li>Native API NtCreateFile in kernel mode</li></ul>                 |


## WinDbg
#### `Task`
In the first step we will use WinDbg and want to debug the syscall ID's for ``NtAllocateVirtualMemory``, ``NtWriteVirtualMemory``, ``NtCreateThreadEx`` and ``NtWaitForSingleObject``. So we have to use the ``x`` command to extract the memory address from the native API and then use the ``u`` command to unassemble or disassemble the address to get the contents of the syscall stub from the native function. In this case, **Windows 10 Enterprise 22H2** was used.
<details>

To begin debugging, run notepad.exe, open WindDbg, and attach to the notepad.exe process.

![image](https://github.com/VirtualAlllocEx/DEFCON-31-Syscalls-Workshop/assets/50073731/039c6c6d-939c-4f7e-9b1b-d131fd6e7a6f)

Then we can start debugging the SSN for the first API, e.g. ``NtAllocateVirtualMemory``. First we need to extract the necessary information for the API from ``ntdll.dll``. Why ``ntdll.dll``? Remember that many or most native APIs are located in ``ntdll.dll``. 

```
x ntdll!NtAPI

```

```

x ntdll!NtAllocateVirtualMemory

```

![image](https://github.com/VirtualAlllocEx/DEFCON-31-Syscalls-Workshop/assets/50073731/e0d942f9-407d-49e7-95b9-2426064ccbca)

Then, in the second step, we use the memory address from the respective native API, e.g. ``NtAllocateMemory``, to unassemble or disassemble the memory and thereby show the assembly instructions for the syscall stub, which also includes the System Service Number (SSN). 


```
u memory address 

```

```

u 00007ff8`c318d350

```

![image](https://github.com/VirtualAlllocEx/DEFCON-31-Syscalls-Workshop/assets/50073731/463be0b7-b6fd-46d7-9d99-d4d119fa0842)



</details>
    
<details>
    <summary>Solution</summary>  
<p align="center">
  <img src="https://github.com/VirtualAlllocEx/DEFCON-31-Syscalls-Workshop/assets/50073731/a9418df2-123a-4725-9782-bf2cff226ce0" width="800">
</p>
<p align="center">
  <img src="https://github.com/VirtualAlllocEx/DEFCON-31-Syscalls-Workshop/assets/50073731/2576b339-b62e-4812-b0d1-8f9197d355b3" width="800">
</p>
<p align="center">
  <img src="https://github.com/VirtualAlllocEx/DEFCON-31-Syscalls-Workshop/assets/50073731/1a8ac64d-bfe7-401f-a40e-5f5b5416bba6" width="800">
</p>
<p align="center">
  <img src="https://github.com/VirtualAlllocEx/DEFCON-31-Syscalls-Workshop/assets/50073731/e2319f82-19b3-4ef1-a40d-5e8c5107ad70" width="800">
</p>

</details>


## Procmon
#### `Task`
The second step is to use Procmon to analyse the **privileged mode switch** in the context of the notepad.exe process from user mode to kernel mode. To do this, we open notepad.exe, write the file to disk by saving it, and then use Procmon to look for the ``WriteFile`` operation in the context of notepad.exe. 
<details>
We can use two filters in procmon to make our lives easier:
     
- Process Name is notepad.exe
- Operation is WriteFile

<p align="center">
  <img src="https://github.com/VirtualAlllocEx/DEFCON-31-Syscalls-Workshop/assets/50073731/59232d19-3ab7-4476-a87c-2d90c355fe38" width="750">
</p>


<p align="center">
  <img src="https://github.com/VirtualAlllocEx/DEFCON-31-Syscalls-Workshop/assets/50073731/8e92cad2-c2cd-4045-850c-bb35228e8fd9="600">
</p>

 
![05](https://github.com/VirtualAlllocEx/DEFCON-31-Syscalls-Workshop/assets/50073731/4fe25366-b4a4-4619-b0b7-48c4c2eb94a5)

</details>

<details>
<summary>Solution</summary>  

In the following diagram we can clearly see the transition from user mode to kernel mode in the context of saving the file to disk using notepad.exe. First the **Win32 API** ``WriteFile`` is called, then the **native function** ``NtWriteFile`` is called, which includes the syscall stub consisting of syscall ID, syscall etc, and finally the ``syscall`` command itself is executed. The kernel, in turn, needs to interact with the appropriate device driver to do the writing to the disc. This is where ``IofCallDriver`` is called and is also shown in the figure.

![06](https://github.com/VirtualAlllocEx/DEFCON-31-Syscalls-Workshop/assets/50073731/720a3e0a-0850-4c59-9bf5-d7ab9cbe92e5)
</details>

    
## Summary: Warm Up Exercise
- We can use a debugger such as WinDbg or x64 to debug the System Service Numbers (SSN) of Native APIs.
- First we need to extract the memory address of a Native API in ntdll.dll. 
- Second, we need to disassemble the memory address to get the contents of the syscall stub, which includes the SSN. 
- We can use Procmon to visualize the privilege mode switch from user mode to kernel mode.
## LAB Exercise: Call Stack Analysis
In this exercise we will focus on call stack analysis and compare the call stacks of all the loaders. We will compare the techniques of direct and indirect syscalls in the context of EDR evasion. We will look at why direct syscalls can be detected by EDRs (depending on the EDR), how indirect syscalls can help in this case, and the limitations of indirect syscalls. 

The main part of this exercise is about how EDRs can use or **analyse** the callstack of a loader, or more precisely a function, to check whether the return address appears to be legitimate or not. In this chapter we will analyse the callstack of each loader (Win32, Native, Direct Syscalls and Indirect Syscalls). You can use **Process Hacker** to analyse the callstack. 

### Prerequisite
- The tasks in this chapter require you to have completed all the previous chapters, and to use the shellcode loaders you have created. 

## Exercise Tasks: 
### Analyse and Compare Loaders
| Task Nr.    | Task Description |
| :---:       | ---              |
| 1           | Run a standard application such as ``cmd.exe`` and analyse the call stack.                 |
| 2           | Run your win32, native, direct syscall and indirect syscall loaders. Compare their call stacks with each other, and also with cmd.exe's stack. Which do you think has the most legitimate call stack?                  |
| 3           | Based on your call stack analysis, why might indirect syscalls help bypass ``syscall`` and ``return`` address checking EDRs compared to direct syscall loaders?                 |
| 4           | Compare the callstack between the native loader and the indirect syscall loader. Could the native loader also be used to bypass EDRs?                  |

### Reference IOCs
Before we start the call stack analysis exercises, what are the Indicators of Compromise (IOCs) that might help us identify malware in memory, or that might be used by EDR vendors to identify malware? You can use these IOCs as a guide to identify IOCs in your loaders.

- The ``syscall`` and ``return`` instruction should always be executed from a memory region in ``ntdll.dll``, so that when the shellcode execution is complete, ``ntdll.dll`` is placed on top of the stack as the last element with the lowest memory address.

- If a native function, for example ``ZwWaitForSingleObject``, is executed outside of a memory region in ``ntdll.dll``. Native functions are part of ``ntdll.dll`` and should always be executed from memory in ``ntdll.dll``.


As additional information, not directly an IOC in the context of the call stack itself, but in the context of not legitimate memory regions, also look for unbacked memory regions in the context of the meterpreter payload. For additional information, an unbacked memory region, sometimes referred to as "anonymous memory", is a region of memory that is not associated with a file on disk. This means that it's not backed up by a specific file, such as an executable (.exe) or dynamic link library (.dll) file. For example, if you look at legitimate memory areas with Process Hacker, you will see that they are of the type 'image' and also point to the associated image. If you look at a meterpreter payload in memory, you will see that there are also some memory areas of type "private" that do not point to an image. For example, the ``4kB`` meterpreter stager can be identified. These types of memory areas are called "unbacked executable sections" and are usually classified as malicious by EDRs. Similarly, from an EDR's point of view, it is rather unusual for a thread to have, for example, memory areas in the .text (code) section marked as read (R), write (W) and executable (X) at the same time. By default, the .text section is a read-only section in the PE structure. When using a Meterpreter payload, this is not entirely true, because by using the Windows API VirtualAlloc, certain areas are additionally marked as write (W) and executable (X), or the affected memory area is marked as ``RWX`` in its entirety (``PAGE_EXECUTE_READWRITE``). See the following section for more details.

<details>

![01](https://github.com/VirtualAlllocEx/DEFCON-31-Syscalls-Workshop/assets/50073731/3928a0ac-416a-4f67-9328-067678a734b2)

</details>



## Default Application Call Stack
#### `Task`
As a first step, we want to compare the call stack of a standard application like cmd.exe with the call stack of the Win32 loader. So we need to run an instance of ``cmd.exe`` and the win32 loader and take a look at the call stack, more specifically we want to take a look at the stack frames from the main function. As mentioned earlier, we want to use Process Hacker to analyse the call stack. To see how Process Hacker can be used for call stack analysis, check out the detail section below. 

<details>
<p align="center">
<img width="450" alt="02" src="https://github.com/VirtualAlllocEx/DEFCON-31-Syscalls-Workshop/assets/50073731/ef4ab142-7548-4c52-a5a5-5ffbc10b04f9">
</p>
  
You can double-click ``cmd.exe`` or right-click and select Properties.
<p align="center"> 
<img width="500" alt="03" src="https://github.com/VirtualAlllocEx/DEFCON-31-Syscalls-Workshop/assets/50073731/4ef059c0-71c0-437e-b9ec-6845d7213d58">
</p>
  
Then we select a thread, again we can double click or right click and select Inspect.
<p align="center">
<img width="500" alt="04" src="https://github.com/VirtualAlllocEx/DEFCON-31-Syscalls-Workshop/assets/50073731/bd4280cb-9517-41cc-8583-6577da4e18e0">
</p>
Next we can see the stack frames of the thread. At the top of the stack we can see the last element, and at the bottom the first element. When we say that the stack "grows down", it's important to understand that we're talking about the direction in memory addresses, not a physical direction. On most systems, including Windows, the stack grows from higher to lower memory addresses. This is often described as "down" because if you think of memory addresses laid out from lowest to highest (as in a memory map), then the stack grows from the bottom of this diagram to the top.To be clear, the stack in Windows grows from higher to lower memory addresses. This can be described as the stack growing "down" in memory. However, the "top" of the stack is the current end where operations are taking place, which is at a lower memory address than the "bottom" of the stack.

### Default Application Results
When analysing the win32 loader with Process Hacker, we were **unable to identify any IOCs**. This sounds logical, but let's write down our findings anyway. 
- No native functions executed outside of ``ntdll.dll`` memory
- The ``ntdll.dll`` is on top of the call stack and is an indicator of a legitimate stack.
- No unbacked memory regions 
- No ``RWX`` regions in the ``.text`` section   
  
These results from analysing the default application can be used as a **reference or guide** when analysing your shellcode loaders.  
</details>

## Win32-API Loader Analysis
#### `Task` 
In this step we want to analyse the call stack from the Win32-API loader and compare it with the call stack from cmd.exe in the previous step. Remember that in the Win32-API loader the control flow is ``loader.exe`` -> ``kernel32.dll`` -> ``kernelbase.dll`` -> ``ntdll.dll`` -> ``syscall``, based on that what to expect or how the order of the stack frames should look like? In case of the Win32-API loader we want to analyse the main thread ``mainCRTStartup``. By analysing the Win32-API loader and comparing it to ``cmd.exe``, the following results can be observed. 

<details>
<summary>Results</summary>
<p align="center">  
  <img src="https://github.com/VirtualAlllocEx/DEFCON-31-Syscalls-Workshop/assets/50073731/3d3c2856-472e-4911-a477-88864c2a003f" width="45%"/>
  <img src="https://github.com/VirtualAlllocEx/DEFCON-31-Syscalls-Workshop/assets/50073731/30c4524d-115d-45a3-8123-bc310d7a08ca" width="45%"/>
</p>
  
Due to the technical principle of the Win32-API loader, the call stack or the order of the stack frames looks legitimate. The ``ntdll.dll`` is placed on top of the stack and is an indicator that the ``return`` instruction is being executed from memory of the ``ntdll.dll``. Also, the Win32 API is executed from memory of ``kernel32.dll`` or ``kernelbase.dll`` and the native function ``ZwWaitForSingleObject`` is executed from memory of ``ntdll.dll``. Both of these observations are indicators of non-malicious behaviour. 
  
From this point of view we could say that this is a stack with high legitimacy and should be good to go to bypass an EDR in the context of the ``return`` address check in the call stack. But don't forget that as soon as an EDR uses use mode hooking or a similar mechanism to analyse executed code in the context of APIs - and this is more or less always the case today - your Win32-API loader will normally be detected by the EDR.
  
![07](https://github.com/VirtualAlllocEx/DEFCON-31-Syscalls-Workshop/assets/50073731/ee90fc4e-d814-4fbc-b71f-07755409febd) 
  
Looking at the memory regions of the Win32-API loader, things get more interesting. Perhaps not a strong indicator, but still useful, we can identify the meterpreter payload in memory. The default meterpreter stage is about ``4kb`` and the stage loaded afterwards is about ``200kb``. By analysing these in-memory regions, we will see that we could identify two clear IOCs that lead to two malicious in-memory behaviours.
- Unbacked memory regions
- ``RWX`` commited private memory in ``.text`` section
</details>

  
  
## NTAPI-Loader Analysis
#### `Task`
In this step we want to analyse the call stack from the NTAPI-Loader and compare it with the call stack from the Win32-API loader in the previous step. Remember that in the NTAPI-Loader the control flow is ``loader.exe`` -> ``ntdll.dll`` -> ``syscall``, based on that what to expect or how the order of the stack frames should look like? Also in this case we want to analyse the main thread ``mainCRTStartup``. When analysing the NTAPI-Loader, the following results can be observed.  
<details>
<summary>Results</summary>
<p align="center">  
  <img src="https://github.com/VirtualAlllocEx/DEFCON-31-Syscalls-Workshop/assets/50073731/7afd3dd4-94a5-45ec-bef5-25fd2a71ba0e" width="45%"/>
  <img src="https://github.com/VirtualAlllocEx/DEFCON-31-Syscalls-Workshop/assets/50073731/2a623df0-0cb0-47b8-ac6d-7078a6c1e2f4" width="45%"/>
</p>
  
Comparing the call stack from the NTAPI-Loader with the stack from the Win32-API loader or the default application, the call stack doesn't look totally weird in this case either. In my opinion a possible IOC could be that ``ZwWaitForSingleObject`` is executed directly without or before using the corresponding Win32 API ``WaitForSingleObject``. In the context of ``ZwWaitForSingleObject`` I would say it could be a possible IOC. But in general, it's not uncommon for some native Windows function to be executed directly from ``ntdll.dll`` memory.
  
From this point of view we could say that this is a stack with high legitimacy and should be good to go to bypass an EDR in the context of the ``return`` address check in the call stack. But also in this case, don't forget that as soon as an EDR uses use mode hooking your NTAPI-Loader will normally be detected by the EDR.  
       
![10](https://github.com/VirtualAlllocEx/DEFCON-31-Syscalls-Workshop/assets/50073731/dd2a84cd-8af1-434d-96fb-6cab97389a0e)
  
Also in case of the NTAPI-Loader, in context of the memory regions we could identify the same IOCs as with the Win32-API loader.The default meterpreter stage is about ``4kb`` and the stage loaded afterwards is about ``200kb``. By analysing these in-memory regions, we will see that we could identify two clear IOCs that lead to two malicious in-memory behaviours.
- Unbacked memory regions
- ``RWX`` commited private memory in ``.text`` section
</details>  




## Direct Syscall Loader Analysis
#### `Task`
In this step we want to analyse the call stack from the direct syscall loader and compare it. Remember that in the direct syscall loader the whole syscall stub from the used native function is directly implemented in to the loader itself and because of this the control flow is ``loader.exe`` -> ``syscall``. Based on that what to expect or how the order of the stack frames should look like? Also in this case we want to analyse the main thread ``mainCRTStartup``. When analysing the direct syscall loader, the following results can be observed.  

<details>
<summary>Results</summary>
<p align="center">  
  <img src="https://github.com/VirtualAlllocEx/DEFCON-31-Syscalls-Workshop/assets/50073731/dced45bc-47b6-48d8-be23-969b558855e8" width="45%"/>
  <img src="https://github.com/VirtualAlllocEx/DEFCON-31-Syscalls-Workshop/assets/50073731/788e5b62-0c81-4006-acd8-74daa8b32d10" width="45%"/>
</p>
<p align="center">  
  <img src="https://github.com/VirtualAlllocEx/DEFCON-31-Syscalls-Workshop/assets/50073731/edd64415-d130-4771-99e4-7ebefc6bd9cb" width="45%"/>
  <img src="https://github.com/VirtualAlllocEx/DEFCON-31-Syscalls-Workshop/assets/50073731/8f80cb87-3396-42d3-9969-06e9d98a5fc1" width="45%"/>
</p>  
  
Comparing the call stack from the direct syscall loader with the call stack from the Win32-API loader or the NTAPI-Loader, we could observe that the call stack from the direct syscall loader looks totally weird. The following clear IOCs can be observed.
  
- The ``return`` from the native function ``ZwWaitForSingleObject`` is not executed in the memory of ``ntdll.dll``, otherwise we would find ``ntdll.dll`` at the top of the stack, or more precisely we would find the stack frame ``ntdll.dll!ZwWaitForSingleObject`` at the top of the call stack. Instead, the ``return`` comes from a memory region in the assembly (.exe), which is a 100% IOC for illegitimate behaviour.
  
- Furthermore in context of ``ZwWaitForSingleObject`` we are not able to identify the usage from corresponding Win32 API ``WaitForSingleObject`` before the native function is ``ZwWaitForSingleObject`` is executed. 
  
Based on these IOCs, and depending on the EDR you are facing, your payload will be detected in memory with a very high probability.  
As we also use the same x64 staged meterpreter payload for the direct syscall loader, we have the same IOCs in the context of analysing the memory regions. 
- Unbacked memory regions
- ``RWX`` commited private memory in ``.text`` section
</details>  



## Indirect Syscall Loader Analysis
#### `Task`
In this step we want to analyse and compare the call stack from the indirect syscall loader. Remember that in the indirect syscall loader only part of the syscall stub from a native function is implemented directly into the loader itself. The ``syscall`` instruction is replaced by ``jmp qwrd ptr``, so we jump into memory from ``ntdll.dll`` and execute the syscall and return instruction from that memory region. Based on this, what should we expect or how should the order of the stack frames look like? Again, we want to analyse the main thread ``mainCRTStartup``. When analysing the direct syscall loader, the following results can be observed.

<details>
<summary>Results</summary>
  <img src="https://github.com/VirtualAlllocEx/DEFCON-31-Syscalls-Workshop/assets/50073731/9f2d912a-ddbe-4c8e-af00-f007fc1d202a" width="45%"/>
  <img src="https://github.com/VirtualAlllocEx/DEFCON-31-Syscalls-Workshop/assets/50073731/53a8d581-4ae0-41df-ac78-7c88d09aa753" width="45%"/>
</p>
<p align="center">  
  <img src="https://github.com/VirtualAlllocEx/DEFCON-31-Syscalls-Workshop/assets/50073731/42ae6500-00ec-48da-92b6-8f1b60cd5567" width="45%"/>
  <img src="https://github.com/VirtualAlllocEx/DEFCON-31-Syscalls-Workshop/assets/50073731/bec55311-557e-4ac6-b5e9-079167543c33" width="45%"/>
</p>  
  
If we compare the call stack from the indirect syscall loader with the call stack from the direct syscall loader, we can see that the call stack looks completely different. Furthermore, if we compare the indirect syscall call stack with the legitimate stack from ``cmd.exe``, we can see that the stack from the indirect syscall loader has a good level of legitimacy. Compared to the direct syscall loader we got rid of the following IOCs. 

  - The ``return`` from the native function ``ZwWaitForSingleObject`` is executed in the memory of ``ntdll.dll``, so this puts ``ntdll.dll`` at the top of the stack and leads to legitimate behaviour compared to the legitimate stack of ``cmd.exe``.

This means that by replacing direct syscalls with indirect syscalls, we can successfully spoof the ``return`` address of a native function that we use in our indirect syscall loader, and based on that, and depending on the EDR, we can bypass the ``return`` address check of an EDR.

- The ``syscall`` instruction is executed in memory of ``ntdll.dll``, so if an EDR checks from which memory region the ``syscall`` instruction is executed, the EDR could be successfully bypassed.
 
Don`t forget in the context of the meterpreter payload used you will still be using a high proabality detected by the EDR, based on the memory region IOCs from before. 
- Unbacked memory regions
- ``RWX`` commited private memory in ``.text`` section
</details>  


## Indirect Syscalls Limitations
Based on the results of our analysis, we could say that indirect syscalls are a good improvement over direct syscalls. However, even indirect syscalls are not a silver bullet for EDR evasion and have their limitations. 

- The first limitation is that we are able to spoof the ``return`` address of a native function, but despite this if an EDR uses full stack analysis the EDR would probably be able to identify malicious behaviour. 

- Furthermore, by looking at the stack frame order, we should be able to see that the native function ``ZwWaitForSingleObject`` was executed directly without using the corresponding Win32 API ``WaitForSingleObject``. Depending on the API this may not be an IOC, but in the context of e.g. ``ZwWaitForSingleObject`` it is.

So indirect syscalls might help to make the call stack a bit more logical or legitimate, but regardless we still have the problem of unbacked memory regions and ``RWX`` committing memory pages. The latter is more a problem of the meterpreter payload itself, in this case it might help to switch the memory pages from ``RWX`` to ``RW`` or ``RX`` using the ``VirtualProtectAPI``. The unbacked memory problem is a bit more complicated and cannot be solved directly by using indirect syscalls. To get rid of these unbacked regions you need to use a technique like module stomping, thanks to [@NinjaParanoid](https://twitter.com/NinjaParanoid/status/1665457580817395717) and [@KlezVirus](https://twitter.com/KlezVirus) and [@ShitSecure](https://twitter.com/ShitSecure) for the great [discussion](https://twitter.com/VirtualAllocEx/status/1665363389906923524) about this and teaching me about this.
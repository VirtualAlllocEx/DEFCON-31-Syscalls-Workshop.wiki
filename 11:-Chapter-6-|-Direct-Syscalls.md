## What is a Direct System Call?
This is a technique that allows an attacker (red team) to execute malicious code, e.g. shell code, in such a way that the **system call or syscall stub** is not obtained via ``ntdll.dll``, but is **implemented directly** as an assembly instruction, e.g. in the .text region of the malware or shellcode loader. Hence the name direct system calls. There are now several tools and POCs such as SysWhispers, SysWhispers2, SysWhispers3, Hell's Gate, Halo's Gate etc. that can be used to implement or exploit the capabilities of direct system calls in your own malware.

You can see that the user mode process ``malware.exe`` does not get the system call, or more precisely the instructions from the sycall stub, from the native API ``NtCreateFile`` via ``ntdll.dll``, as would normally be the case, but instead has implemented the necessary instructions for the system call itself.

![01](https://github.com/VirtualAlllocEx/DEFCON-31-Syscalls-Workshop/assets/50073731/42b8df96-218e-4d2c-9b85-cf5f5d635ea5)

For more information, see [**Chapter 3**](https://github.com/VirtualAlllocEx/DEFCON-31-Syscalls-Workshop/wiki/06:-Chapter-3-%7C-Concept-of-Direct-Syscalls), which explains the concept of direct syscalls in more detail. 
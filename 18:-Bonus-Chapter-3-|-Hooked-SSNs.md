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

### Prerequisite
- For a direct syscalls POC [TartarusGate](https://github.com/trickster0/TartarusGate)
- For an indirect syscalls POC [RecycledGate](https://github.com/thefLink/RecycledGate)

## Exercise Tasks: 
### Build POCs
| Task Nr.   | Task Description |
| :---:      | ---              |
|  1         | Download and compile the Tartarus Gate POC                  |
|  2         | Download and compile the Recycled Gate POC                  |


### Analyse POCs
| Task Nr.   | Task Description |
| :---:      | ---              |
| 3          | Use **x64dbg** to debug or analyse the RecycledGate POC. <ul><li>What differences do you see between your dropper from Bonus Chapter 1, Bonus Chapter 3 and RecycledGate?</li></ul>                |

## Limitations
I think Halos Gate's concept of using direct or indirect syscalls to execute shellcode is still the way to go at this point. 
Although it solves the problem in case the EDR would hook all or some of the native functions we use in our POC, using only indirect syscalls to bypass user mode hooks of EDRs could or might lead to some limitations. I use the term "might" because it depends a lot on the shellcode you use in combination with your direct or indirect syscall loader. For example, if you were using the Halos Gate technique to run brute-rate shellcode (BRc4), everything would be perfect, because the brute-rate shellcode itself also uses several evasion techniques to get around EDRs. But if you were to use an indirect syscall loader based on Halos Gate's concept (to dynamically retrieve SSNs) to run meterpreter shellcode, you will still get caught with a high probability. Why is that? Because using indirect syscalls in the loader itself has no effect on the evasion capabilities of the meterpreter shellcode. In other words, the meterpreter shellcode itself does not have evasion capabilities like direct syscalls, indirect syscalls, etc. implemented, and in this case builds the restriction. 

If you want to get rid of this problem as well, you need to implement code in your loader that is able to unhook functions that are hooked by the EDR. Compared to using direct or indirect syscalls to bypass the EDR, unhooking has a positive workaround effect on the loader and the shellcode. In other words, if you additionally unhook the hooked functions, it may be possible to use meterpreter shellcode. In detail, it is more complicated because you have to think about other defenses of EDRs like Etw, EtwTi, etc. But that is beyond the scope of this workshop.
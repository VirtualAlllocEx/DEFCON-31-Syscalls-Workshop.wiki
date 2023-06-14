## LAB Exercise: Hooked SSNs

In the last bonus chapter we used the POC HellHall and saw how it is possible to get the System Service Numbers (SSN) dynamically via the PEB. Compared to the indirect syscall dropper which uses ``GetProcAddress`` to get the SSNs, the problem is solved when ``GetProcAddress`` is hooked by the EDR. But what if the EDR hooks one of our native functions or all the native functions we use in our indirect syscall dropper POC? In this case we need to rethink our strategy. Remember why we use direct or indirect syscalls in the first place? Because if an EDR uses user mode hooks, we want to bypass those hooks. But if we do not hardcode the SSNs in our POC - because we usually do not know which version of Windows is running on our target - we have to retrieve the SSNs dynamically at runtime. But if the EDR hooks some or all of the native functions we use in our POC, we run into a bit of a chicken/egg problem. And why is that? Because if the EDR hooks the native function and we would try to retrieve the SSN dynamically, we would end up running into the hook and not retrieving the SSN. 

Therefore smart people developed new techniques or POCs to solve also that problem. 
- In context of direct syscalls HalosGate by Reenz0h from @SEKTOR7net
- In context of direct syscalls TartarusGate by trickster0
- In context of indirect syscalls RecycledGate by thefLink https://github.com/codewhitesec

To stay by using indirect syscalls we will use the RecycledGate in this bonus chapter
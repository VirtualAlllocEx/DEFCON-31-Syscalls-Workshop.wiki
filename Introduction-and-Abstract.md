## Introduction
In recent years, more and more **EDR vendors** have implemented the technique of **user-mode hooking**, which, simply put, allows an EDR to redirect code executed in the context of Windows APIs to its own hooking.dll for analysis. If the code executed does not appear to be malicious to the EDR, the affected system call will be executed correctly, otherwise the EDR will prevent execution. User-mode hooking makes malware execution more difficult, so attackers (red teams) use various techniques such as API unhooking, direct system calls or indirect system calls to bypass EDRs.

## Abstract 
This workshop is designed for new community members or members who want to understand and learn about **system calls** in general and the Red Teaming techniques of **direct system calls** and **indirect system calls** on **Windows OS**. All the content for this workshop, slides, exercises, playbooks etc. can be found in this repository. I hope you enjoy it and it can help you get a basic understanding of syscalls and the red teaming techniques of direct syscalls and indirect syscalls. 

**Important note!** This workshop **only covers syscalls** in the **context of x64**, x86 syscalls work a bit differently and are not covered here.

![image](https://github.com/VirtualAlllocEx/DEFCON-31-Syscalls-Workshop/assets/50073731/a6e3ae49-d466-4a8c-ba24-3dc1c5ebfec3)

| Chapter Nr.       |Chapter Name                | Chapter Description | 
| :---:             | :---:                      |   :---:             |
| **Chapter 1**     | Windows NT Basics          | We take a look at the basics of Windows NT architecture that are necessary for this workshop. |
| **Chapter 2**     | Windows OS System Calls    |                      |
| **Chapter 3**     | Concept of Direct Syscalls                        |                      |
| **Chapter 4**     | Win32-APIs                                        |                      |
| **Chapter 5**     | Native-APIs                                       |                      |
| **Chapter 6**     | Direct Syscalls                                   |                      |
| **Chapter 7**     | Indirect Syscalls                                 |                      |
| **Chapter 8**     | Call Stack Analysis                               |                      |
| **Chapter 9**     | Summary                                           |                      |
| **Bonus Chapter 10**    | Dynamically Retrieving SSN GetProcAddress         |                      |
| **Bonus Chapter 11**    | Dynamically Retrieving SSN PEB     |                      |
| **Bonus Chapter 12**    |  Indirect Syscalls and EDR Hooks |                      |







# memory-forensics-hex-analyzer
A COAL semester project that lets users view, search, edit and analyze a memory buffer in hexadecimal and ASCII. Features include memory dump, byte and pattern search, byte editing, range fill, byte swap, memory statistics, printable string detection and restore to original, all through a centered, menu-driven console interface.
# Memory Forensics & Hexadecimal Analyzer

A menu-driven console tool written in **MASM x86 Assembly** with the **Irvine32** library.
It lets you view, search, edit and analyze a 32-byte memory buffer in hexadecimal and ASCII.

> Semester project for **Computer Organization and Assembly Language (COAL)**.

## Features

### Module 1: Inspection & Search
| Feature | What it does |
|---|---|
| View Memory Dump | Shows the buffer as hex and ASCII, 16 bytes per row |
| Read Byte at Offset | Shows one byte in hex, decimal and ASCII |
| Find First Match | Finds the first offset of a byte value |
| Find All Occurrences | Lists every offset of a byte and the total count |
| Search Multi-Byte Pattern | Finds a sequence of up to 8 bytes |

### Module 2: Editing & Analysis
| Feature | What it does |
|---|---|
| Edit a Byte | Changes the byte at an offset |
| Fill a Range | Fills a range of offsets with one value |
| Swap Two Bytes | Exchanges the bytes at two offsets |
| Memory Statistics | Maximum, minimum, sum and average of all bytes |
| Find Printable Strings | Detects readable ASCII text hidden in memory |
| Restore Original Memory | Undoes all changes using a backup copy |

## Interface

- Menus are drawn in the center of the console window.
- The screen is cleared after every selection.
- Wrong input (bad offset, bad value, bad menu choice) is checked and rejected.

```
+----------------------------------------+
|    MEMORY FORENSICS & HEX ANALYZER     |
+----------------------------------------+
|                                        |
|   1.  Module 1: Inspection and Search  |
|   2.  Module 2: Editing and Analysis   |
|   3.  Exit                             |
|                                        |
+----------------------------------------+
|   Enter your choice (1-3):             |
+----------------------------------------+
```

## How to Run

1. Set up Visual Studio with the Irvine32 library (the same setup used in the COAL lab).
2. Add `MemoryForensics.asm` to the project.
3. Build and run (`Ctrl + F5`).

**Input format:** offsets and byte values are typed in **hex** (for example `1F` or `A5`).
Menu choices and the pattern length are typed in decimal.

## Concepts Used

- Arrays and indexed addressing (`buffer[esi]`)
- Registers and 8/32-bit operations (`mov`, `movzx`, `add`, `sub`, `div`)
- Loops, nested loops and conditional jumps (`cmp`, `je`, `jb`, `ja`, `jc`)
- Procedures, the stack and `pushad` / `popad`
- String instruction `rep movsb` for backup and restore
- Jump table (array of procedure addresses)
- Irvine32 I/O and Windows console calls

## Team

| Name | Module |
|---|---|
| _Presenter 1_ | Module 1: Inspection & Search |
| _Presenter 2_ | Module 2: Editing & Analysis |

**Course:** COAL  
**University:** _your university_

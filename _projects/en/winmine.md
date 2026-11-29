---
title: "Minesweeper Reverse Engineering - Tracing Mine Placement and Patching It Out"
summary: "Traced the mine-placement code in Windows Minesweeper (winmine.exe) back from its rand calls, then patched a single instruction so no mines are placed"
type: personal
role: "Solo"
period: "2026.07"
tags: ["Reverse Engineering", "IDA Pro", "x32dbg", "Binary Patching"]
list_title: "Minesweeper reverse engineering (binary patch)"
kind: "report"
finding: "Traced mine placement back from rand, then a 3-byte NOP patch left zero mines"
key_num: "3"
key_label: "patched bytes"
cat: re
order: 7
---

## Overview
Found the **mine-placement code** in Windows XP Minesweeper (`winmine.exe`, 32-bit) and patched it so the board contains no mines.

| Item | Detail |
|---|---|
| Target | `winmine.exe` (32-bit PE) |
| Static analysis | IDA Pro |
| Dynamic analysis, patching | x32dbg |
| Key result | A 3-byte patch at `0x010036FA` leaves zero mines |

## 1. Hypothesis: random mines mean rand
Mine positions change every game, so the program likely uses the C runtime's random functions. IDA's Imports tab showed `srand` and `rand` imported from `msvcrt`.

![Figure 1. srand and rand in Imports](/assets/img/winmine/fig1_imports.png)
*Figure 1. srand and rand from msvcrt in IDA's Imports tab*

## 2. Finding the caller of rand
Following xrefs from `rand` leads to a single direct caller, `sub_1003940`. It returns the remainder of `rand()` divided by its argument (`edx` after `idiv`), i.e. a **`rand() % n`** wrapper.

Its own xrefs point to exactly two call sites inside `sub_100367A`.

![Figure 2. xrefs to sub_1003940](/assets/img/winmine/fig2_xref.png)
*Figure 2. sub_1003940 is called from two places in sub_100367A*

## 3. Reading the placement loop
The two calls take the board width and height and **pick x and y coordinates**, so this is the mine-placement loop.

![Figure 3. Mine placement loop](/assets/img/winmine/fig3_place.png)
*Figure 3. Mine placement loop in sub_100367A (loc_10036C7)*

```nasm
push dword_1005334              ; width
call sub_1003940                ; x = rand() % width
push dword_1005338              ; height
mov  esi, eax / inc esi
call sub_1003940                ; y = rand() % height
inc  eax
mov  ecx, eax / shl ecx, 5      ; one row = 32 bytes
test byte_1005340[ecx+esi], 80h ; already a mine?
jnz  short loc_10036C7          ;   pick again
or   byte ptr [eax], 80h        ; ★ set the mine bit (0x80)
dec  dword_1005330              ; mines left to place
jnz  short loc_10036C7          ; repeat until done
```

Board layout recovered from this code:

- The board is a byte array starting at `0x1005340`, 32 bytes per row.
- The top bit `0x80` of a cell marks a mine.
- If a cell is picked twice, the loop draws again until the requested number of mines is placed.

## 4. Patch: never set the mine bit
In x32dbg, the marking instruction `or byte ptr [eax], 80h` (`0x010036FA`, bytes `80 08 80`) was replaced with `90 90 90` (three NOPs). The `dec` counter is untouched, so the loop still ends normally, but no cell keeps a mine bit.

![Figure 4. NOP patch in x32dbg](/assets/img/winmine/fig4_patch.png)
*Figure 4. The 3 bytes at 0x010036FA patched to NOP*

![Figure 5. Result](/assets/img/winmine/fig5_result.png)
*Figure 5. Clicking one cell opens the whole board (zero mines)*

## Takeaways

- **Hypothesis → Imports → xref backtracking**: starting from a behavior ("random placement"), finding an API it must use, and walking callers backward narrows down target code quickly.
- **Read the data structure, not just instructions**: understanding the board layout (32-byte rows, 0x80 bit) made it clear exactly which instruction to change.
- **Minimal patch**: leaving the loop condition (`dec`, `jnz`) intact and changing only the marking instruction kept the rest of the program working.

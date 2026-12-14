TITLE Memory Forensics and Hexadecimal Analyzer

INCLUDE Irvine32.inc

.data
BUF_SIZE    = 32                ; buffer size in bytes
MAX_PAT     = 8                 ; longest pattern for the pattern search
MIN_STR     = 3                 ; shortest printable run counted as a string
BOX_WIDTH   = 42                ; menu box width
LINE_SIZE   = 43                ; box width + zero terminator
PROMPT_COL  = 29                ; column where the user types inside the box

buffer      BYTE 41h,42h,43h,0FFh,10h,20h,30h,0A5h
            BYTE 48h,65h,6Ch,6Ch,6Fh,00h,00h,0FFh
            BYTE 57h,6Fh,72h,6Ch,64h,21h,00h,41h
            BYTE 42h,43h,0FFh,7Fh,80h,00h,0A5h,0FFh
backup      BYTE BUF_SIZE DUP(0)
pattern     BYTE MAX_PAT DUP(0)

patLen      DWORD 0
lastStart   DWORD 0
matchCount  DWORD 0
runStart    DWORD 0
runLen      DWORD 0
sumVal      DWORD 0

; each menu line is exactly LINE_SIZE bytes, so line i starts at menu + i*LINE_SIZE
mainMenu     BYTE "+----------------------------------------+",0
             BYTE "|    MEMORY FORENSICS & HEX ANALYZER     |",0
             BYTE "+----------------------------------------+",0
             BYTE "|                                        |",0
             BYTE "|   1.  Module 1: Inspection and Search  |",0
             BYTE "|   2.  Module 2: Editing and Analysis   |",0
             BYTE "|   3.  Exit                             |",0
             BYTE "|                                        |",0
             BYTE "+----------------------------------------+",0
             BYTE "|   Enter your choice (1-3):             |",0
             BYTE "+----------------------------------------+",0
mainMenuLines = ($ - mainMenu) / LINE_SIZE
module1Menu  BYTE "+----------------------------------------+",0
             BYTE "|     MODULE 1: INSPECTION & SEARCH      |",0
             BYTE "+----------------------------------------+",0
             BYTE "|                                        |",0
             BYTE "|   1.  View Memory Dump                 |",0
             BYTE "|   2.  Read Byte at Offset              |",0
             BYTE "|   3.  Find First Match                 |",0
             BYTE "|   4.  Find All Occurrences             |",0
             BYTE "|   5.  Search Multi-Byte Pattern        |",0
             BYTE "|   6.  Back to Main Menu                |",0
             BYTE "|                                        |",0
             BYTE "+----------------------------------------+",0
             BYTE "|   Enter your choice (1-6):             |",0
             BYTE "+----------------------------------------+",0
module1MenuLines = ($ - module1Menu) / LINE_SIZE
module2Menu  BYTE "+----------------------------------------+",0
             BYTE "|      MODULE 2: EDITING & ANALYSIS      |",0
             BYTE "+----------------------------------------+",0
             BYTE "|                                        |",0
             BYTE "|   1.  Edit a Byte                      |",0
             BYTE "|   2.  Fill a Range                     |",0
             BYTE "|   3.  Swap Two Bytes                   |",0
             BYTE "|   4.  Memory Statistics                |",0
             BYTE "|   5.  Find Printable Strings           |",0
             BYTE "|   6.  Restore Original Memory          |",0
             BYTE "|   7.  Back to Main Menu                |",0
             BYTE "|                                        |",0
             BYTE "+----------------------------------------+",0
             BYTE "|   Enter your choice (1-7):             |",0
             BYTE "+----------------------------------------+",0
module2MenuLines = ($ - module2Menu) / LINE_SIZE

module1Procs DWORD OFFSET DisplayDump, OFFSET ReadByteAtOffset, OFFSET SearchFirst
             DWORD OFFSET FindAll, OFFSET SearchPattern
module2Procs DWORD OFFSET EditByte, OFFSET FillRange, OFFSET SwapBytes
             DWORD OFFSET ShowStats, OFFSET FindStrings, OFFSET UndoChanges

consoleInfo BYTE 22 DUP(0)
consoleCols DWORD 80
consoleRows DWORD 25
menuLeft    DWORD 0
menuTop     DWORD 0
curMenu     DWORD 0
curLines    DWORD 0
curChoices  DWORD 0
errorFlag   DWORD 0
subMenu     DWORD 0
subLines    DWORD 0
subChoices  DWORD 0
subProcs    DWORD 0

msgInvalid    BYTE "Invalid choice! Please try again.",0
msgPause      BYTE "Press any key to return to the menu...",0
msgBye        BYTE "Goodbye!",0Dh,0Ah,0
msgDumpHdr    BYTE "Offset  00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F  | ASCII",0Dh,0Ah
              BYTE "------  ------------------------------------------------  | ----------------",0Dh,0Ah,0
msgColon      BYTE ":  ",0
msgBar        BYTE "| ",0
msgThreeSp    BYTE "   ",0
msgAskOffset  BYTE "Enter offset in hex (00 - 1F): ",0
msgAskStart   BYTE "Enter START offset in hex (00 - 1F): ",0
msgAskEnd     BYTE "Enter END offset in hex (00 - 1F): ",0
msgAskOff1    BYTE "Enter FIRST offset in hex (00 - 1F): ",0
msgAskOff2    BYTE "Enter SECOND offset in hex (00 - 1F): ",0
msgAskByte    BYTE "Enter byte value to search for (hex 00 - FF): ",0
msgAskNewVal  BYTE "Enter new byte value (hex 00 - FF): ",0
msgAskFill    BYTE "Enter fill value (hex 00 - FF): ",0
msgAskPatLen  BYTE "Enter pattern length in bytes (1 - 8): ",0
msgAskPatByte BYTE "  Pattern byte (hex 00 - FF): ",0
msgBadOffset  BYTE "Error: offset must be between 00 and 1F.",0Dh,0Ah,0
msgBadByte    BYTE "Error: value must be between 00 and FF.",0Dh,0Ah,0
msgBadLen     BYTE "Error: pattern length must be between 1 and 8.",0Dh,0Ah,0
msgBadRange   BYTE "Error: END offset must not be smaller than START.",0Dh,0Ah,0
msgOffsetLbl  BYTE "Offset ",0
msgValueIs    BYTE ": value = ",0
msgAsciiIs    BYTE "   ASCII = '",0
msgQuoteEnd   BYTE "'",0Dh,0Ah,0
msgFirstAt    BYTE "First match found at offset ",0
msgNotFound   BYTE "Not found in memory.",0Dh,0Ah,0
msgMatchesAt  BYTE "Match found at offset:",0Dh,0Ah,0
msgTotalOcc   BYTE "Total occurrences: ",0
msgPatFound   BYTE "Pattern found at offset ",0
msgTotalPat   BYTE "Total pattern matches: ",0
msgOldVal     BYTE "  old = ",0
msgNewVal     BYTE "   new = ",0
msgFilled     BYTE "Bytes filled: ",0
msgSwapped    BYTE "Bytes swapped.",0Dh,0Ah,0
msgSwapInfo1  BYTE "  Offset ",0
msgSwapInfo2  BYTE " now holds ",0
msgMax        BYTE "Maximum byte : ",0
msgMin        BYTE "Minimum byte : ",0
msgSum        BYTE "Sum of bytes : ",0
msgAvg        BYTE "Average       : ",0
msgStrHdr     BYTE "Printable strings (3+ characters):",0Dh,0Ah,0
msgStrMid     BYTE "  ->  """,0
msgNoStr      BYTE "No printable strings found.",0Dh,0Ah,0
msgStrCount   BYTE "Strings found: ",0
msgUndone     BYTE "Memory restored to its original values.",0Dh,0Ah,0

.code

main PROC
    call InitBackup

MainLoop:
    mov  esi, OFFSET mainMenu
    mov  ecx, mainMenuLines
    mov  edx, 3
    call GetMenuChoice
    cmp  eax, 1
    je   DoModule1
    cmp  eax, 2
    je   DoModule2
    jmp  ExitProgram

DoModule1:
    mov  esi, OFFSET module1Menu
    mov  ecx, module1MenuLines
    mov  edx, 6                     ; 5 options + Back
    mov  edi, OFFSET module1Procs
    call RunSubMenu
    jmp  MainLoop

DoModule2:
    mov  esi, OFFSET module2Menu
    mov  ecx, module2MenuLines
    mov  edx, 7                     ; 6 options + Back
    mov  edi, OFFSET module2Procs
    call RunSubMenu
    jmp  MainLoop

ExitProgram:
    call Clrscr
    mov  edx, OFFSET msgBye
    call WriteString
    call WaitMsg
    exit
main ENDP


; ---------------------------------------------------------------- menu code

; ESI = menu, ECX = line count, EDX = number of choices. Returns EAX = valid choice.
GetMenuChoice PROC
    mov  curMenu, esi
    mov  curLines, ecx
    mov  curChoices, edx
    mov  errorFlag, 0
GMShow:
    call Clrscr
    call DrawMenu
    call ReadDec
    jc   GMBad
    cmp  eax, 1
    jb   GMBad
    cmp  eax, curChoices
    ja   GMBad
    ret
GMBad:
    mov  errorFlag, 1
    jmp  GMShow
GetMenuChoice ENDP

; Same inputs as GetMenuChoice, plus EDI = table of procedures.
; The last choice is always "Back".
RunSubMenu PROC
    mov  subMenu, esi
    mov  subLines, ecx
    mov  subChoices, edx
    mov  subProcs, edi
SubLoop:
    mov  esi, subMenu
    mov  ecx, subLines
    mov  edx, subChoices
    call GetMenuChoice
    cmp  eax, subChoices
    je   SubBack
    dec  eax
    mov  edi, subProcs
    mov  ebx, [edi + eax*4]
    call Clrscr
    call ebx
    call PauseScreen
    jmp  SubLoop
SubBack:
    ret
RunSubMenu ENDP

PauseScreen PROC
    call Crlf
    mov  edx, OFFSET msgPause
    call WriteString
    call ReadChar
    ret
PauseScreen ENDP

; Reads the visible console size into consoleCols / consoleRows.
GetConsoleSize PROC
    pushad
    INVOKE GetStdHandle, STD_OUTPUT_HANDLE
    INVOKE GetConsoleScreenBufferInfo, eax, OFFSET consoleInfo
    test eax, eax
    jz   GCSExit
    movzx eax, WORD PTR consoleInfo[14]     ; window Right
    movzx ebx, WORD PTR consoleInfo[10]     ; window Left
    sub  eax, ebx
    inc  eax
    mov  consoleCols, eax
    movzx eax, WORD PTR consoleInfo[16]     ; window Bottom
    movzx ebx, WORD PTR consoleInfo[12]     ; window Top
    sub  eax, ebx
    inc  eax
    mov  consoleRows, eax
GCSExit:
    popad
    ret
GetConsoleSize ENDP

; Draws the current menu in the centre of the window and leaves the cursor
; on the prompt line (the 2nd-last line of every menu).
DrawMenu PROC
    pushad
    call GetConsoleSize

    mov  eax, consoleCols           ; left = (width - box width) / 2
    mov  ebx, 0
    cmp  eax, BOX_WIDTH
    jbe  DMLeft
    sub  eax, BOX_WIDTH
    shr  eax, 1
    mov  ebx, eax
DMLeft:
    mov  menuLeft, ebx

    mov  eax, consoleRows           ; top = (height - menu lines) / 2
    mov  ebx, 0
    cmp  eax, curLines
    jbe  DMTop
    sub  eax, curLines
    shr  eax, 1
    mov  ebx, eax
DMTop:
    mov  menuTop, ebx

    mov  edi, 0
DMLine:
    cmp  edi, curLines
    jae  DMLinesDone
    mov  dl, BYTE PTR menuLeft
    mov  eax, menuTop
    add  eax, edi
    mov  dh, al
    call Gotoxy
    imul eax, edi, LINE_SIZE
    mov  edx, curMenu
    add  edx, eax
    call WriteString
    inc  edi
    jmp  DMLine
DMLinesDone:

    cmp  errorFlag, 0
    je   DMCursor
    mov  dl, BYTE PTR menuLeft      ; error message just under the box
    mov  eax, menuTop
    add  eax, curLines
    inc  eax
    mov  dh, al
    call Gotoxy
    mov  eax, lightRed
    call SetTextColor
    mov  edx, OFFSET msgInvalid
    call WriteString
    mov  eax, white
    call SetTextColor
    mov  errorFlag, 0

DMCursor:
    mov  eax, menuLeft
    add  eax, PROMPT_COL
    mov  dl, al
    mov  eax, menuTop
    add  eax, curLines
    sub  eax, 2
    mov  dh, al
    call Gotoxy
    popad
    ret
DrawMenu ENDP


; ------------------------------------------------------------ helper procedures

InitBackup PROC
    pushad
    cld
    mov esi, OFFSET buffer
    mov edi, OFFSET backup
    mov ecx, BUF_SIZE
    rep movsb
    popad
    ret
InitBackup ENDP

; EDX = prompt. Returns EAX = offset, CF = 1 if it is outside the buffer.
ReadOffset PROC
    call WriteString
    call ReadHex
    cmp  eax, BUF_SIZE
    jae  ROBad
    clc
    ret
ROBad:
    mov edx, OFFSET msgBadOffset
    call WriteString
    stc
    ret
ReadOffset ENDP

; EDX = prompt. Returns EAX = value, CF = 1 if it is above FF.
ReadByteVal PROC
    call WriteString
    call ReadHex
    cmp  eax, 0FFh
    ja   RBBad
    clc
    ret
RBBad:
    mov edx, OFFSET msgBadByte
    call WriteString
    stc
    ret
ReadByteVal ENDP

; EAX = offset -> prints "001Fh"
ShowOffset PROC
    pushad
    mov ebx, 2
    call WriteHexB
    mov al, 'h'
    call WriteChar
    popad
    ret
ShowOffset ENDP

; EAX = byte -> prints "A5h (165)"
ShowByteHexDec PROC
    pushad
    mov esi, eax
    mov ebx, 1
    call WriteHexB
    mov al, 'h'
    call WriteChar
    mov al, ' '
    call WriteChar
    mov al, '('
    call WriteChar
    mov eax, esi
    call WriteDec
    mov al, ')'
    call WriteChar
    popad
    ret
ShowByteHexDec ENDP

; AL = byte. CF = 1 if it is a printable ASCII character (20h - 7Eh).
IsPrintable PROC
    cmp al, 20h
    jb  IPNo
    cmp al, 7Eh
    ja  IPNo
    stc
    ret
IPNo:
    clc
    ret
IsPrintable ENDP

; AL = byte. Returns AL unchanged if printable, otherwise '.'
ToPrintable PROC
    call IsPrintable
    jc   TPDone
    mov  al, '.'
TPDone:
    ret
ToPrintable ENDP


; ------------------------------------------------------------------ operations

; View Memory Dump: 16 bytes per row, hex and ASCII
DisplayDump PROC
    pushad
    mov edx, OFFSET msgDumpHdr
    call WriteString
    mov esi, 0
DDRow:
    cmp esi, BUF_SIZE
    jae DDDone
    mov eax, esi
    mov ebx, 2
    call WriteHexB
    mov edx, OFFSET msgColon
    call WriteString

    mov edi, 0
DDHex:
    cmp edi, 16
    jae DDHexEnd
    mov ecx, esi
    add ecx, edi
    cmp ecx, BUF_SIZE
    jae DDPad
    movzx eax, buffer[ecx]
    mov ebx, 1
    call WriteHexB
    mov al, ' '
    call WriteChar
    jmp DDHexNext
DDPad:
    mov edx, OFFSET msgThreeSp
    call WriteString
DDHexNext:
    inc edi
    jmp DDHex
DDHexEnd:
    mov edx, OFFSET msgBar
    call WriteString

    mov edi, 0
DDAscii:
    cmp edi, 16
    jae DDAsciiEnd
    mov ecx, esi
    add ecx, edi
    cmp ecx, BUF_SIZE
    jae DDAsciiEnd
    movzx eax, buffer[ecx]
    call ToPrintable
    call WriteChar
    inc edi
    jmp DDAscii
DDAsciiEnd:
    call Crlf
    add esi, 16
    jmp DDRow
DDDone:
    popad
    ret
DisplayDump ENDP

; Read Byte at Offset
ReadByteAtOffset PROC
    pushad
    mov edx, OFFSET msgAskOffset
    call ReadOffset
    jc   RBOExit
    mov esi, eax
    movzx edi, buffer[esi]

    mov edx, OFFSET msgOffsetLbl
    call WriteString
    mov eax, esi
    call ShowOffset
    mov edx, OFFSET msgValueIs
    call WriteString
    mov eax, edi
    call ShowByteHexDec
    mov edx, OFFSET msgAsciiIs
    call WriteString
    mov eax, edi
    call ToPrintable
    call WriteChar
    mov edx, OFFSET msgQuoteEnd
    call WriteString
RBOExit:
    popad
    ret
ReadByteAtOffset ENDP

; Find First Match of a Byte
SearchFirst PROC
    pushad
    mov edx, OFFSET msgAskByte
    call ReadByteVal
    jc   SFExit
    mov bl, al
    mov esi, 0
SFLoop:
    cmp esi, BUF_SIZE
    jae SFNone
    cmp buffer[esi], bl
    je  SFFound
    inc esi
    jmp SFLoop
SFFound:
    mov edx, OFFSET msgFirstAt
    call WriteString
    mov eax, esi
    call ShowOffset
    call Crlf
    jmp SFExit
SFNone:
    mov edx, OFFSET msgNotFound
    call WriteString
SFExit:
    popad
    ret
SearchFirst ENDP

; Find All Occurrences of a Byte
FindAll PROC
    pushad
    mov edx, OFFSET msgAskByte
    call ReadByteVal
    jc   FAExit
    mov bl, al
    mov matchCount, 0
    mov esi, 0
    mov edx, OFFSET msgMatchesAt
    call WriteString
FALoop:
    cmp esi, BUF_SIZE
    jae FAEnd
    cmp buffer[esi], bl
    jne FANext
    mov eax, esi
    call ShowOffset
    mov al, ' '
    call WriteChar
    mov al, ' '
    call WriteChar
    inc matchCount
FANext:
    inc esi
    jmp FALoop
FAEnd:
    call Crlf
    cmp matchCount, 0
    jne FATotal
    mov edx, OFFSET msgNotFound
    call WriteString
    jmp FAExit
FATotal:
    mov edx, OFFSET msgTotalOcc
    call WriteString
    mov eax, matchCount
    call WriteDec
    call Crlf
FAExit:
    popad
    ret
FindAll ENDP

; Search Multi-Byte Pattern
SearchPattern PROC
    pushad
    mov edx, OFFSET msgAskPatLen
    call WriteString
    call ReadDec
    jc   SPBadLen
    cmp eax, 1
    jb  SPBadLen
    cmp eax, MAX_PAT
    ja  SPBadLen
    mov patLen, eax

    mov esi, 0
SPRead:
    cmp esi, patLen
    jae SPReadDone
    mov edx, OFFSET msgAskPatByte
    call ReadByteVal
    jc  SPExit
    mov pattern[esi], al
    inc esi
    jmp SPRead

SPReadDone:
    mov eax, BUF_SIZE
    sub eax, patLen
    mov lastStart, eax              ; last position where the pattern still fits
    mov matchCount, 0
    mov esi, 0
SPOuter:
    cmp esi, lastStart
    ja  SPEnd
    mov edi, 0
SPInner:
    cmp edi, patLen
    jae SPMatch
    mov ecx, esi
    add ecx, edi
    mov al, buffer[ecx]
    cmp al, pattern[edi]
    jne SPNext
    inc edi
    jmp SPInner
SPMatch:
    mov edx, OFFSET msgPatFound
    call WriteString
    mov eax, esi
    call ShowOffset
    call Crlf
    inc matchCount
SPNext:
    inc esi
    jmp SPOuter

SPEnd:
    cmp matchCount, 0
    jne SPTotal
    mov edx, OFFSET msgNotFound
    call WriteString
    jmp SPExit
SPTotal:
    mov edx, OFFSET msgTotalPat
    call WriteString
    mov eax, matchCount
    call WriteDec
    call Crlf
    jmp SPExit
SPBadLen:
    mov edx, OFFSET msgBadLen
    call WriteString
SPExit:
    popad
    ret
SearchPattern ENDP

; Edit a Byte
EditByte PROC
    pushad
    mov edx, OFFSET msgAskOffset
    call ReadOffset
    jc   EBExit
    mov esi, eax
    mov edx, OFFSET msgAskNewVal
    call ReadByteVal
    jc   EBExit
    mov edi, eax
    movzx ebx, buffer[esi]          ; old value
    mov buffer[esi], al

    mov edx, OFFSET msgOffsetLbl
    call WriteString
    mov eax, esi
    call ShowOffset
    mov edx, OFFSET msgOldVal
    call WriteString
    mov eax, ebx
    call ShowByteHexDec
    mov edx, OFFSET msgNewVal
    call WriteString
    mov eax, edi
    call ShowByteHexDec
    call Crlf
EBExit:
    popad
    ret
EditByte ENDP

; Fill a Range with a Value
FillRange PROC
    pushad
    mov edx, OFFSET msgAskStart
    call ReadOffset
    jc   FRExit
    mov esi, eax
    mov edx, OFFSET msgAskEnd
    call ReadOffset
    jc   FRExit
    mov edi, eax
    cmp edi, esi
    jb  FRBadRange
    mov edx, OFFSET msgAskFill
    call ReadByteVal
    jc   FRExit

    mov ebx, edi
    sub ebx, esi
    inc ebx                         ; number of bytes filled
FRLoop:
    cmp esi, edi
    ja  FRDone
    mov buffer[esi], al
    inc esi
    jmp FRLoop
FRDone:
    mov edx, OFFSET msgFilled
    call WriteString
    mov eax, ebx
    call WriteDec
    call Crlf
    jmp FRExit
FRBadRange:
    mov edx, OFFSET msgBadRange
    call WriteString
FRExit:
    popad
    ret
FillRange ENDP

; Swap Two Bytes
SwapBytes PROC
    pushad
    mov edx, OFFSET msgAskOff1
    call ReadOffset
    jc   SBExit
    mov esi, eax
    mov edx, OFFSET msgAskOff2
    call ReadOffset
    jc   SBExit
    mov edi, eax

    mov al, buffer[esi]
    mov bl, buffer[edi]
    mov buffer[esi], bl
    mov buffer[edi], al

    mov edx, OFFSET msgSwapped
    call WriteString
    mov edx, OFFSET msgSwapInfo1
    call WriteString
    mov eax, esi
    call ShowOffset
    mov edx, OFFSET msgSwapInfo2
    call WriteString
    movzx eax, buffer[esi]
    call ShowByteHexDec
    call Crlf
    mov edx, OFFSET msgSwapInfo1
    call WriteString
    mov eax, edi
    call ShowOffset
    mov edx, OFFSET msgSwapInfo2
    call WriteString
    movzx eax, buffer[edi]
    call ShowByteHexDec
    call Crlf
SBExit:
    popad
    ret
SwapBytes ENDP

; Maximum, Minimum and Sum
ShowStats PROC
    pushad
    mov esi, 0
    mov edi, 0                      ; sum
    mov bl, 0                       ; max
    mov bh, 0FFh                    ; min
SSLoop:
    cmp esi, BUF_SIZE
    jae SSDone
    movzx eax, buffer[esi]
    add edi, eax
    cmp al, bl
    jbe SSNotMax
    mov bl, al
SSNotMax:
    cmp al, bh
    jae SSNotMin
    mov bh, al
SSNotMin:
    inc esi
    jmp SSLoop
SSDone:
    mov sumVal, edi

    mov edx, OFFSET msgMax
    call WriteString
    movzx eax, bl
    call ShowByteHexDec
    call Crlf

    mov edx, OFFSET msgMin
    call WriteString
    movzx eax, bh
    call ShowByteHexDec
    call Crlf

    mov edx, OFFSET msgSum
    call WriteString
    mov eax, sumVal
    call WriteDec
    call Crlf

    mov edx, OFFSET msgAvg
    call WriteString
    mov eax, sumVal
    mov edx, 0
    mov ecx, BUF_SIZE
    div ecx
    call WriteDec
    call Crlf
    popad
    ret
ShowStats ENDP

; Find Printable Strings (runs of MIN_STR or more printable characters)
FindStrings PROC
    pushad
    mov edx, OFFSET msgStrHdr
    call WriteString
    mov matchCount, 0
    mov runLen, 0
    mov esi, 0
FSLoop:
    cmp esi, BUF_SIZE
    jae FSEnd
    movzx eax, buffer[esi]
    call IsPrintable
    jnc  FSNotPrintable
    cmp runLen, 0
    jne FSExtend
    mov runStart, esi
FSExtend:
    inc runLen
    jmp FSNext
FSNotPrintable:
    call FlushRun
FSNext:
    inc esi
    jmp FSLoop
FSEnd:
    call FlushRun                   ; run that reaches the end of the buffer
    cmp matchCount, 0
    jne FSCount
    mov edx, OFFSET msgNoStr
    call WriteString
    jmp FSExit
FSCount:
    mov edx, OFFSET msgStrCount
    call WriteString
    mov eax, matchCount
    call WriteDec
    call Crlf
FSExit:
    popad
    ret
FindStrings ENDP

; Prints the current run if it is long enough, then resets it.
FlushRun PROC
    pushad
    mov eax, runLen
    cmp eax, MIN_STR
    jb  FRResetRun
    inc matchCount
    mov eax, runStart
    call ShowOffset
    mov edx, OFFSET msgStrMid
    call WriteString
    mov esi, runStart
    mov ecx, runLen
FRPrint:
    movzx eax, buffer[esi]
    call WriteChar
    inc esi
    dec ecx
    jnz FRPrint
    mov al, '"'
    call WriteChar
    call Crlf
FRResetRun:
    mov runLen, 0
    popad
    ret
FlushRun ENDP

; Restore Original Memory
UndoChanges PROC
    pushad
    cld
    mov esi, OFFSET backup
    mov edi, OFFSET buffer
    mov ecx, BUF_SIZE
    rep movsb
    mov edx, OFFSET msgUndone
    call WriteString
    popad
    ret
UndoChanges ENDP

END main

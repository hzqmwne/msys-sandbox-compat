        AREA |.text|, CODE, READONLY

        IF :DEF:MSYS_ARM64EC
        IMPORT g_agent_native_calls
        EXPORT |#__chkstk_arm64ec|

; x15 holds the allocation in units of 16 bytes. Touch each intervening
; stack page, including the final address, without changing sp or x15.
|#__chkstk_arm64ec| PROC
        mov x17, sp
        sub x16, x17, x15, lsl #4
probe_next
        sub x17, x17, #4096
        cmp x17, x16
        b.ls probe_final
        ldr xzr, [x17]
        b probe_next
probe_final
        ldr xzr, [x16]
        ret
        ENDP

; The loader has not initialized its dispatch slots. All function pointers
; used here are native ntdll entries or the agent's original-call trampolines.
; The compiler passes the target in x11 and needs its arguments undisturbed.
|#check_agent_call| PROC
        cbz x11, unsupported_transition
        adrp x16, g_agent_native_calls
        add x16, x16, g_agent_native_calls
        ldr x17, [x16]
        subs x9, x11, x17
        b.lo check_api
        tst x9, #63
        b.ne check_api
        ldr x17, [x16, #8]
        cmp x11, x17
        b.lo checked
check_api
        ldr x9, [x16, #16]
        add x16, x16, #24
        cbz x9, unsupported_transition
check_next
        ldr x17, [x16], #8
        cmp x11, x17
        b.eq checked
        subs x9, x9, #1
        b.ne check_next
        b unsupported_transition
checked
        ret
        ENDP

|#unsupported_transition| PROC
unsupported_transition
        mov x0, #7
        brk #0xf003
        ENDP

        AREA |.rdata|, DATA, READONLY, ALIGN=3
        EXPORT __os_arm64x_check_icall
        EXPORT __os_arm64x_check_icall_cfg
        EXPORT __os_arm64x_check_call
        EXPORT __os_arm64x_dispatch_call_no_redirect
        EXPORT __os_arm64x_dispatch_ret
        EXPORT __os_arm64x_x64_jump
__os_arm64x_check_icall
        DCQ |#check_agent_call|
__os_arm64x_check_icall_cfg
        DCQ |#check_agent_call|
__os_arm64x_check_call
        DCQ |#check_agent_call|
__os_arm64x_dispatch_call_no_redirect
        DCQ |#unsupported_transition|
__os_arm64x_dispatch_ret
        DCQ |#unsupported_transition|
__os_arm64x_x64_jump
        DCQ |#unsupported_transition|

        AREA |.text|, CODE, READONLY
        ELSE
        IMPORT g_native_chkstk
        EXPORT __chkstk

; Keep the caller's link register and the page count in x15.
__chkstk PROC
        adrp x16, g_native_chkstk
        ldr x16, [x16, g_native_chkstk]
        br x16
        ENDP
        ENDIF

        MACRO
        ATOMIC_PROC $native, $ec
        IF :DEF:MSYS_ARM64EC
        EXPORT $ec
$ec     PROC
        ELSE
        EXPORT $native
$native PROC
        ENDIF
        MEND

; MSVC may lower these operations to out-of-line calls. The agent
; supplies the full-barrier forms without importing a runtime library.
        ATOMIC_PROC _InterlockedCompareExchange, |#_InterlockedCompareExchange|
        dmb ish
cas32_retry
        ldaxr w3, [x0]
        cmp w3, w2
        b.ne cas32_miss
        stlxr w4, w1, [x0]
        cbnz w4, cas32_retry
        b cas32_done
cas32_miss
        clrex
cas32_done
        dmb ish
        mov w0, w3
        ret
        ENDP

        ATOMIC_PROC _InterlockedCompareExchangePointer, |#_InterlockedCompareExchangePointer|
        dmb ish
cas64_retry
        ldaxr x3, [x0]
        cmp x3, x2
        b.ne cas64_miss
        stlxr w4, x1, [x0]
        cbnz w4, cas64_retry
        b cas64_done
cas64_miss
        clrex
cas64_done
        dmb ish
        mov x0, x3
        ret
        ENDP

        ATOMIC_PROC _InterlockedExchange, |#_InterlockedExchange|
        dmb ish
exchange_retry
        ldaxr w2, [x0]
        stlxr w3, w1, [x0]
        cbnz w3, exchange_retry
        dmb ish
        mov w0, w2
        ret
        ENDP

        END

        AREA |.text|, CODE, READONLY
        IMPORT g_native_chkstk
        EXPORT __chkstk
        EXPORT _InterlockedCompareExchange
        EXPORT _InterlockedCompareExchangePointer
        EXPORT _InterlockedExchange

; Keep the caller's link register and the page count in x15.
__chkstk PROC
        adrp x16, g_native_chkstk
        ldr x16, [x16, g_native_chkstk]
        br x16
        ENDP

; MSVC may lower these operations to out-of-line calls. The agent
; supplies the full-barrier forms without importing a runtime library.
_InterlockedCompareExchange PROC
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

_InterlockedCompareExchangePointer PROC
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

_InterlockedExchange PROC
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

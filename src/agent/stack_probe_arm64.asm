        AREA |.text|, CODE, READONLY
        IMPORT g_native_chkstk
        EXPORT __chkstk

; Keep the caller's link register and the page count in x15.
__chkstk PROC
        adrp x16, g_native_chkstk
        ldr x16, [x16, g_native_chkstk]
        br x16
        ENDP

        END


.code
PUBLIC AsmSubRsp100
PUBLIC AsmAddRsp100

AsmSubRsp100 PROC
    pop rax
    sub rsp, 100h
    push rax
    ret
AsmSubRsp100 ENDP

AsmAddRsp100 PROC
    pop rax
    add rsp, 100h
    push rax
    ret
AsmAddRsp100 ENDP

END

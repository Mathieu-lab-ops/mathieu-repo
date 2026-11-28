from pwn import *

elf = ELF("./server_sc4", checksec=False)
rop = ROP(elf)

with open("offsets.txt", "w") as output:
    for address, gadget in rop.gadgets.items():
        output.write(f"{hex(address)}: {'; '.join(gadget.insns)}\n")
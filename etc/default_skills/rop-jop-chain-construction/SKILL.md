---
name: rop-jop-chain-construction
description: Use when building ROP/JOP. Debugger and REDB gadgets.
---

# ROP / JOP chain construction

1. `PWN::RE::REDB.funcs` and `PWN::RE::ROP` gadget search.
2. `PWN::RE::Debugger.cyclic_find` for the overflow offset.
3. Write the chain with `ExploitDev.p64` and verify `regs` after `continue`.

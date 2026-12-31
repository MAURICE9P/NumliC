# Numlic

![Numlic language logo](assets/numlic-logo.jpg)

Numlic is a deterministic, state-machine-oriented programming language with a strict
`ROOT > STATE > !FENCE > SEC > FIELD` containment model and LLVM 18+ compilation.

## Build

```sh
make test
make build SRC=examples/hello_state.nmc OUT=hello_state
./hello_state
```

`clang` and LLVM tools must be available locally. The compiler itself uses Python 3.

## Layout

- `compiler/numlic_cc.py` - lexer, parser, semantic checks, and LLVM IR emitter
- `runtime/libnumlic_rt.c` - native runtime support
- `examples/hello_state.nmc` - Numlic v1.9 example

The current executable subset supports state declarations, nested fence/security/
field blocks, `SHOW`, and `TRANS`. State transitions are compiled through an
iterative dispatcher, so cyclic state machines do not recurse on the C stack.
Other v1.9 statements are not yet implemented by the compiler.

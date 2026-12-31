# Numlic

![Numlic language logo](assets/numlic-logo.jpg)

Numlic is a deterministic, state-machine-oriented programming language with brace-delimited
`STATE` blocks and `N!!`-terminated `!FENCE > SEC > FIELD` scopes.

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

The current executable subset supports state declarations, integer and text state
variables, `MOD`, `SHOW`, and `TRANS`. State transitions are compiled through an
iterative dispatcher, so cyclic state machines do not recurse on the C stack.
Other language statements are not yet implemented by the compiler.

```numlic
ROOT STATE Counter {
    MOD count TO 40
    !FENCE
        SEC CounterAdmin rwt
            FIELD increment
                MOD count TO count + 2
                SHOW count
                TRANS Counter TO Done
            N!! # closes FIELD
        N!!     # closes SEC
    N!!         # closes !FENCE
}

STATE Done {
    !FENCE
        SEC Auditor r
            FIELD report
                SHOW Counter.count
            N!!
        N!!
    N!!
}
```

`MOD` creates or updates a state-owned `INT` or `TEXT` variable. States can
read another state's variables using `StateName.variable`; writes remain scoped
to the active state. `N!!` closes only `FIELD`, `SEC`, or `!FENCE`; `}` closes
each `STATE`.

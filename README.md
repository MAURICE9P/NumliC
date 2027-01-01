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

The executable subset supports typed state variables (`INT`, `FLOAT`, `TEXT`),
mutable local `SET` variables, literal `FIX` constants, `MOD`, `SHOW`, integer
expressions, `SWITCH`/`CASE`/`DEFAULT`/`END`, and `TRANS`. Integer floor division
is available as `\` (and `//` remains accepted). Integer expressions also
provide `ABS`, `MIN`, and `MAX`. State transitions are compiled through an
iterative dispatcher, so cyclic state machines do not recurse on the C stack.

`SOCKET GET "https://..."` performs a runtime HTTP(S) GET and displays a text
response. TLS certificate verification is enabled, redirects are restricted to
HTTPS, and requests have a 30-second timeout and a 16 MiB response limit. The
runtime uses libcurl; `pkg-config` must be able to find `libcurl`.

Native object files and libraries can be added to a build with
`NUMLIC_OBJECTS` and `NUMLIC_LIBS`, for example:

```sh
make build SRC=examples/hello_state.nmc \
  NUMLIC_OBJECTS="build/math_helpers.o" NUMLIC_LIBS="-lm -lgraphics"
```

This links native code into the executable; it does not yet provide a general
C-header or Python-module import/FFI syntax. A C header can be named and a
single-argument `INT`/`FLOAT` C function declared explicitly:

```numlic
IMPORT C "math.h"
IMPORT C LIB "m"
IMPORT C FUNCTION sqrt FLOAT RETURNS FLOAT
```

C `INT` signatures use 64-bit integers and `FLOAT` signatures use C `double`.
`IMPORT C LIB` adds the corresponding `-l` library at link time; object files
are passed via `NUMLIC_OBJECTS`. Header names are recorded as documentation;
the compiler requires explicit C function signatures and does not parse headers.
Binary assets can be embedded at compile time:

```numlic
IMPORT ASSET "../assets/numlic-logo.jpg" AS NumlicLogo
SHOW ASSET_SIZE(NumlicLogo)
```

Remote assets must use HTTPS and include a `SHA256 "..."` pin, so builds do not
silently change when a remote file changes. Assets are limited to 16 MiB and
are emitted as byte arrays in the executable; `ASSET_SIZE(name)` returns their
byte count. Python packages such as NumPy are not directly importable yet.

```numlic
ROOT STATE Counter {
    INT count TO 40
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

`INT`/`FLOAT`/`TEXT` declare initialized, persistent state variables. `MOD`
updates a state-owned value, and `SET name TO expression` creates a mutable
local value. `FIX name TO literal` declares an immutable constant. States can
read another state's variables using `StateName.variable`; writes remain scoped
to the active state. `N!!` closes only `FIELD`, `SEC`, or `!FENCE`; `}` closes
each `STATE`. See `examples/builtins.nmc` for declarations and switch syntax.

## Security model

`SEC` blocks are compile-time capability boundaries. `r`, `rw`, and `rwt`
control read, write, and transition operations; Numlic's runtime validates the
fence permission mask before execution.

SHA-256 hashing is intrinsic and requires no OpenSSL or other hash library:

```numlic
SHOW HASH SHA256 "Numlic"
```

Hex digests are suitable for integrity checks and pinned asset validation.
The runtime's `nmc_hash_equal` primitive performs constant-time comparison for
secret digests. Passwords should use a salted password-hash or HMAC format rather
than a raw unsalted SHA-256 digest.

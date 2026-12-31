#!/usr/bin/env python3
import re
import sys
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import List


class NumlicCompilerError(Exception):
    def __init__(self, code, message, line=1):
        self.code = code
        self.message = message
        self.line = line
        super().__init__(f"[{code}] Line {line}: {message}")


@dataclass(frozen=True)
class Token:
    kind: str
    value: str
    line: int


@dataclass
class ASTNode:
    kind: str
    name: str = ""
    line: int = 1
    perm: str = "rwt"
    args: List[str] = field(default_factory=list)
    children: List["ASTNode"] = field(default_factory=list)


KEYWORDS = {
    "ROOT", "STATE", "FIELD", "MOD", "TRANS", "TO", "FROM", "LOGIC", "LOG",
    "FENCE", "!FENCE", "SEC", "FETCH", "FISH", "EQU", "CALC", "PARSE",
    "FORMAT", "SEND", "SERVE", "QUERY", "HASH", "SHOW", "ASK", "READ",
    "WRITE", "WAIT", "CONVERT", "SORT", "GROUP", "MERGE", "SET", "CONST",
    "IF", "ELIF", "ELSE", "FOR", "EACH", "IN", "WHILE", "REPEAT", "TIMES",
    "MATCH", "CASE", "DEFAULT", "STOP", "SKIP", "RETURN", "END", "INTO",
    "WITH", "WHERE", "BY", "ON", "PORT", "INT", "FLOAT", "DEC", "TEXT",
    "BOOL", "LIST", "MAP", "TABLE", "AS", "TRUE", "FALSE", "NONE", "SWITCH",
    "SOCKET", "PERM", "r", "rw", "rwt", "AND", "OR", "NOT", "DIV",
}

REMOVED = {"IMPORT", "BYTE", "ASIN", "ACOS", "ATAN", "ENDFENCE"}

TOKEN_RE = re.compile(
    r"""
    (?P<COMMENT>\#.*)
  | (?P<NBANG>N!!)
  | (?P<FENCE>!FENCE\b)
  | (?P<FLOORDIV>//)
  | (?P<ARROW>->)
  | (?P<EQ>==)
  | (?P<NEQ>!=)
  | (?P<LTE><=)
  | (?P<GTE>>=)
  | (?P<POW>\*\*)
  | (?P<SCI>\d+(?:\.\d+)?[eE][+-]?\d+)
  | (?P<DEC>\d+\.\d+)
  | (?P<INT>\d+)
  | (?P<STRING>"(?:\\.|[^"\\])*")
  | (?P<RAW>r"(?:\\.|[^"\\])*")
  | (?P<IDENT>[A-Za-z_][A-Za-z0-9_]*)
  | (?P<OP>[+\-*/%<>=!&])
  | (?P<DELIM>[()[\]{},:.])
  | (?P<NEWLINE>\n)
  | (?P<SKIP>[ \t\r]+)
  | (?P<MISMATCH>.)
""",
    re.VERBOSE,
)


def lex(source, filename):
    if not filename.endswith(".nmc") and filename != "<stdin>":
        raise NumlicCompilerError("E1001NC", f"Source file '{filename}' must end with .nmc")
    line = 1
    tokens = []
    for match in TOKEN_RE.finditer(source):
        kind = match.lastgroup
        value = match.group()
        if kind == "NEWLINE":
            line += 1
        elif kind in ("SKIP", "COMMENT"):
            continue
        elif kind == "MISMATCH":
            raise NumlicCompilerError("E1007NC", f"Unexpected character '{value}'", line)
        elif kind == "IDENT":
            if value in REMOVED:
                raise NumlicCompilerError("E1006NC", f"Removed keyword '{value}'", line)
            if value in KEYWORDS:
                kind = "KEYWORD"
        elif kind == "RAW":
            kind = "STRING"
            value = value[1:]
        tokens.append(Token(kind, value, line))
    tokens.append(Token("EOF", "", line))
    return tokens


class Parser:
    def __init__(self, filename, tokens):
        self.filename = filename
        self.tokens = tokens
        self.pos = 0
        self.diagnostics = []
        self.states = {}

    def current(self):
        return self.tokens[self.pos]

    def peek(self, offset=1):
        index = min(self.pos + offset, len(self.tokens) - 1)
        return self.tokens[index]

    def consume_line(self, start):
        end = self.pos + 1
        while end < len(self.tokens) and self.tokens[end].kind != "EOF" and self.tokens[end].line == start.line:
            end += 1
        consumed = self.tokens[self.pos + 1:end]
        self.pos = end
        return consumed

    def accept_keyword(self, word):
        tok = self.current()
        if tok.kind == "KEYWORD" and tok.value == word:
            self.pos += 1
            return tok
        return None

    def error(self, code, message, line=None):
        if line is None:
            line = self.current().line
        self.diagnostics.append((code, message, line))

    def parse(self):
        root = ASTNode("NODE_PROGRAM", self.filename)
        block_stack = [root]
        perm_stack = [3]

        while self.current().kind != "EOF":
            tok = self.current()

            if tok.kind == "KEYWORD" and tok.value == "FETCH":
                path = self.peek(1).value.strip('"') if self.peek(1).kind == "STRING" else ""
                if not path or not path.endswith(".nmc"):
                    self.error("E4030NC", "FETCH target must be a .nmc path", tok.line)
                else:
                    block_stack[-1].children.append(ASTNode("NODE_FETCH", path, tok.line))
                self.pos = min(self.pos + 2, len(self.tokens) - 1)

            elif tok.kind == "KEYWORD" and tok.value == "ROOT":
                if len(block_stack) != 1:
                    self.error("E4001NC", "ROOT must be outermost", tok.line)
                self.pos += 1

            elif tok.kind == "KEYWORD" and tok.value == "STATE":
                if block_stack[-1].kind != "NODE_PROGRAM":
                    self.error("E2004NC", "STATE must be declared directly inside ROOT", tok.line)
                name = self.peek(1).value if self.peek(1).kind in ("IDENT", "KEYWORD") else ""
                if not name:
                    self.error("E4035NC", "STATE requires an identifier", tok.line)
                    self.pos += 1
                    continue
                if name in self.states:
                    self.error("E4017NC", f"Duplicate STATE '{name}'", tok.line)
                node = ASTNode("NODE_STATE_DECL", name, tok.line)
                block_stack[-1].children.append(node)
                block_stack.append(node)
                perm_stack.append(3)
                self.states[name] = node
                self.pos += 2

            elif tok.kind == "FENCE":
                if block_stack[-1].kind != "NODE_STATE_DECL":
                    self.error("E2003NC", "!FENCE must reside directly inside STATE", tok.line)
                name = self.peek(1).value if self.peek(1).kind == "IDENT" else "Fence"
                node = ASTNode("NODE_FENCE_BLOCK", name, tok.line)
                block_stack[-1].children.append(node)
                block_stack.append(node)
                perm_stack.append(perm_stack[-1])
                self.pos += 2

            elif tok.kind == "KEYWORD" and tok.value == "SEC":
                if block_stack[-1].kind != "NODE_FENCE_BLOCK":
                    self.error("E2002NC", "SEC must reside directly inside !FENCE", tok.line)
                name = self.peek(1).value if self.peek(1).kind in ("IDENT", "KEYWORD") else ""
                perm = "r"
                if self.peek(2).kind == "KEYWORD" and self.peek(2).value == "PERM":
                    perm = self.peek(3).value
                elif self.peek(2).value in ("r", "rw", "rwt"):
                    perm = self.peek(2).value
                if perm not in ("r", "rw", "rwt"):
                    self.error("E4031NC", f"Invalid permission mask '{perm}'", tok.line)
                    perm = "r"
                node = ASTNode("NODE_SEC_BLOCK", name, tok.line, perm=perm)
                block_stack[-1].children.append(node)
                block_stack.append(node)
                perm_stack.append({"r": 1, "rw": 2, "rwt": 3}[perm])
                self.pos += 4 if self.peek(2).kind == "KEYWORD" and self.peek(2).value == "PERM" else 3

            elif tok.kind == "KEYWORD" and tok.value == "FIELD":
                if block_stack[-1].kind != "NODE_SEC_BLOCK":
                    self.error("E2001NC", "FIELD must reside directly inside SEC", tok.line)
                name = self.peek(1).value if self.peek(1).kind in ("IDENT", "KEYWORD") else ""
                node = ASTNode("NODE_FIELD_BLOCK", name, tok.line)
                block_stack[-1].children.append(node)
                block_stack.append(node)
                perm_stack.append(perm_stack[-1])
                self.pos += 2

            elif tok.kind == "NBANG":
                if len(block_stack) <= 1:
                    # Numlic v1.9 examples also use N!! as a root/program
                    # terminator. It is accepted outside nested state blocks.
                    pass
                else:
                    block_stack.pop()
                    perm_stack.pop()
                self.pos += 1

            elif tok.kind == "RBRACE" or tok.kind == "DELIM" and tok.value == "}":
                if len(block_stack) > 1 and block_stack[-1].kind == "NODE_STATE_DECL":
                    block_stack.pop()
                    perm_stack.pop()
                self.pos += 1

            elif tok.kind == "KEYWORD" and tok.value == "MOD":
                cur_perm = perm_stack[-1]
                target = self.peek(1).value
                rhs = " ".join(t.value for t in self.tokens[self.pos + 3:self.pos + 6])
                if cur_perm == 1:
                    self.error("E4004NC", "MOD forbidden in read-only r block", tok.line)
                elif cur_perm != 3:
                    self.error("E4005NC", "MOD inside SEC requires rwt", tok.line)
                if re.search(r"(?:/|//)\s*0(?:\b|$)", rhs):
                    self.error("E4022NC", "Static division by zero", tok.line)
                block_stack[-1].children.append(ASTNode("NODE_MOD_STMT", target, tok.line, args=[rhs]))
                self.pos += 4

            elif tok.kind == "KEYWORD" and tok.value == "TRANS":
                cur_perm = perm_stack[-1]
                destination = self.peek(1).value
                if cur_perm != 3:
                    self.error("E4008NC", "TRANS requires rwt permission", tok.line)
                block_stack[-1].children.append(ASTNode("NODE_TRANS_STMT", destination, tok.line))
                self.pos += 2

            elif tok.kind == "KEYWORD" and tok.value == "SHOW":
                arg = " ".join(t.value for t in self.consume_line(tok)).strip()
                block_stack[-1].children.append(ASTNode("NODE_SHOW_STMT", arg, tok.line))

            elif tok.kind == "KEYWORD" and tok.value == "SOCKET":
                cur_perm = perm_stack[-1]
                if cur_perm == 1:
                    self.error("E3007NC", "SOCKET prohibited inside read-only r block", tok.line)
                endpoint = self.peek(1).value
                block_stack[-1].children.append(ASTNode("NODE_SOCKET_STMT", endpoint, tok.line))
                self.pos += 2

            elif tok.kind == "KEYWORD" and tok.value == "SWITCH":
                target = self.peek(1).value
                node = ASTNode("NODE_SWITCH_STMT", target, tok.line)
                block_stack[-1].children.append(node)
                block_stack.append(node)
                perm_stack.append(perm_stack[-1])
                self.pos += 2

            elif tok.kind == "KEYWORD" and tok.value in ("CASE", "DEFAULT"):
                if block_stack[-1].kind == "NODE_SWITCH_STMT":
                    arm = self.peek(1).value if tok.value == "CASE" else "default"
                    block_stack[-1].children.append(ASTNode("NODE_" + tok.value + "_ARM", arm, tok.line))
                    self.pos += 2 if tok.value == "CASE" else 1
                else:
                    self.error("E2009NC", "CASE or DEFAULT outside SWITCH", tok.line)
                    self.pos += 1

            elif tok.kind == "KEYWORD" and tok.value in ("EQU", "FISH"):
                arg = self.peek(1).value.strip('"')
                if not arg:
                    code = "E4025NC" if tok.value == "EQU" else "E4027NC"
                    self.error(code, f"{tok.value} requires a non-empty argument", tok.line)
                block_stack[-1].children.append(ASTNode("NODE_" + tok.value + "_STMT", arg, tok.line))
                self.pos += 2

            else:
                self.pos += 1

        if len(block_stack) > 1:
            self.error("E4002NC", f"Unclosed block(s) at EOF (depth={len(block_stack) - 1})")

        for state in self.states.values():
            self.verify(state)
        if not self.states:
            self.error("E2004NC", "Program has no STATE declaration")
        if sum(1 for child in root.children if child.kind == "NODE_STATE_DECL") == 0:
            self.error("E2004NC", "Missing top-level STATE")
        return root

    def verify(self, node):
        if node.kind == "NODE_TRANS_STMT" and node.name not in self.states:
            self.error("E4009NC", f"TRANS target STATE '{node.name}' is undefined", node.line)
        for child in node.children:
            self.verify(child)


def llvm_escape(text):
    pieces = []
    for byte in text.encode("utf-8"):
        if 0x20 <= byte <= 0x7e and byte not in (ord('"'), ord('\\')):
            pieces.append(chr(byte))
        elif byte == ord('"'):
            pieces.append(r'\22')
        elif byte == ord('\\'):
            pieces.append(r'\5c')
        else:
            pieces.append(f"\\{byte:02x}")
    return "".join(pieces)


def emit_llvm_ir(root):
    states = [node for node in root.children if node.kind == "NODE_STATE_DECL"]
    ids = {state.name: index + 1 for index, state in enumerate(states)}
    ir = [
        '; ModuleID = "numlic_v1_9_compiled"',
        'source_filename = "main.nmc"',
        'target triple = "x86_64-unknown-linux-gnu"',
        '%struct.nmc_rat = type { i64, i64 }',
        '%struct.nmc_str = type { i64, i8* }',
        '',
        'declare void @nmc_rt_init(i32, i8**)',
        'declare void @nmc_rt_shutdown(i32)',
        'declare void @nmc_rt_panic(i8*, i32)',
        'declare i64 @nmc_fence_enter(i8*, i32)',
        'declare void @nmc_fence_exit(i64)',
        'declare i1 @nmc_sec_verify_cap(i8*, i32)',
        'declare void @nmc_state_transition(i32, i32)',
        'declare void @nmc_show(i8*)',
        '',
    ]

    string_globals = []
    string_counter = 0
    for state in states:
        for node in state.children:
            for show in flatten(node):
                if show.kind == "NODE_SHOW_STMT":
                    string_counter += 1
                    text = show.name.strip()
                    if len(text) >= 2 and text.startswith('"') and text.endswith('"'):
                        try:
                            text = json.loads(text)
                        except json.JSONDecodeError:
                            text = text[1:-1]
                    llvm_text = llvm_escape(text)
                    byte_len = len(text.encode("utf-8"))
                    string_globals.append(
                        f'@.nmc.str.{string_counter} = private unnamed_addr constant '
                        f'[{byte_len + 1} x i8] c"{llvm_text}\\00", align 1'
                    )
                    show.args = [f"@.nmc.str.{string_counter}", str(byte_len)]

    ir.extend(string_globals)
    ir.append("")

    show_register = 0
    for state in states:
        ir.append(f"define i32 @nmc_state_{state.name}(i32 %perm_mask) {{")
        ir.append("entry:")
        ir.append("  %fence = call i64 @nmc_fence_enter(i8* null, i32 %perm_mask)")
        transitioned = False
        for node in flatten(state):
            if node.kind == "NODE_SHOW_STMT":
                if len(node.args) == 2:
                    show_register += 1
                    ir.append(f'  %show{show_register} = bitcast [{int(node.args[1]) + 1} x i8]* {node.args[0]} to i8*')
                    ir.append(f"  call void @nmc_show(i8* %show{show_register})")
            elif node.kind == "NODE_TRANS_STMT" and node.name in ids:
                ir.append(f"  call void @nmc_state_transition(i32 {ids[state.name]}, i32 {ids[node.name]})")
                ir.append("  call void @nmc_fence_exit(i64 %fence)")
                ir.append(f"  ret i32 {ids[node.name]}")
                transitioned = True
                break
        if not transitioned:
            ir.append("  call void @nmc_fence_exit(i64 %fence)")
            ir.append("  ret i32 0")
        ir.append("}")
        ir.append("")

    ir.extend([
        "define i32 @main(i32 %argc, i8** %argv) {",
        "entry:",
        "  call void @nmc_rt_init(i32 %argc, i8** %argv)",
        "  %state_ptr = alloca i32, align 4",
        f"  store i32 {ids[states[0].name] if states else 0}, i32* %state_ptr, align 4",
        "  br label %dispatch",
        "",
        "dispatch:",
        "  %current_state = load i32, i32* %state_ptr, align 4",
        "  switch i32 %current_state, label %halt [",
    ])
    for state in states:
        ir.append(f"    i32 {ids[state.name]}, label %invoke_{ids[state.name]}")
    ir.extend([
        "  ]",
        "",
    ])
    for state in states:
        ir.extend([
            f"invoke_{ids[state.name]}:",
            f"  %next_{ids[state.name]} = call i32 @nmc_state_{state.name}(i32 3)",
            f"  store i32 %next_{ids[state.name]}, i32* %state_ptr, align 4",
            "  br label %dispatch",
            "",
        ])
    ir.extend([
        "halt:",
        "  call void @nmc_rt_shutdown(i32 0)",
        "  ret i32 0",
        "}",
        "",
    ])
    return "\n".join(ir)


def flatten(node):
    yield node
    for child in node.children:
        yield from flatten(child)


def run_self_tests():
    valid = '''
ROOT
  STATE Boot
    !FENCE BootFence
      SEC BootAdmin PERM rwt
        FIELD Run
          MOD x TO 10
          SOCKET "127.0.0.1"
          EQU "2*x + 4 = 10"
          FISH "state:Boot"
          TRANS Halt
        N!!
      N!!
    N!!
  N!!
  STATE Halt
  N!!
'''
    tokens = lex(valid, "clean.nmc")
    parser = Parser("clean.nmc", tokens)
    ast = parser.parse()
    assert not parser.diagnostics, parser.diagnostics
    ir = emit_llvm_ir(ast)
    assert "define i32 @nmc_state_Boot" in ir
    assert "ret i32 2" in ir
    assert "switch i32 %current_state" in ir
    assert "call i32 @nmc_state_Halt" in ir

    readonly = '''
ROOT
  STATE ReadOnly
    !FENCE Fence
      SEC Viewer PERM r
        FIELD Inspect
          MOD status TO 1
        N!!
      N!!
    N!!
  N!!
'''
    parser = Parser("readonly.nmc", lex(readonly, "readonly.nmc"))
    parser.parse()
    assert any(code == "E4004NC" for code, _, _ in parser.diagnostics)
    print("[PASS] Numlic v1.9 compiler self-tests")


def main(argv):
    if len(argv) < 2 or argv[1] == "--self-test":
        run_self_tests()
        return 0
    src = Path(argv[1])
    source = src.read_text(encoding="utf-8")
    tokens = lex(source, str(src))
    parser = Parser(str(src), tokens)
    ast = parser.parse()
    if parser.diagnostics:
        for code, message, line in parser.diagnostics:
            print(f"[{code}] Line {line}: {message}", file=sys.stderr)
        return 1
    output = src.with_suffix(".ll")
    output.write_text(emit_llvm_ir(ast), encoding="utf-8")
    print(f"[OK] Compiled {src} -> {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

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
        saw_root = False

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
                if saw_root or self.states:
                    self.error("E2008NC", "Program may declare ROOT only once", tok.line)
                if len(block_stack) != 1:
                    self.error("E2004NC", "ROOT must be outermost", tok.line)
                saw_root = True
                self.pos += 1

            elif tok.kind == "KEYWORD" and tok.value == "STATE":
                if not saw_root:
                    self.error("E2004NC", "STATE must follow ROOT", tok.line)
                if block_stack[-1].kind != "NODE_PROGRAM":
                    self.error("E2004NC", "STATE must be declared directly inside ROOT", tok.line)
                name = self.peek(1).value if self.peek(1).kind == "IDENT" else ""
                if not name:
                    self.error("E4035NC", "STATE requires an identifier", tok.line)
                    self.pos += 1
                    continue
                if self.peek(2).value != "{":
                    self.error("E2006NC", "STATE declaration must open with '{'", tok.line)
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
                fence_header = self.consume_line(tok)
                name = fence_header[0].value if fence_header and fence_header[0].kind == "IDENT" else "Fence"
                node = ASTNode("NODE_FENCE_BLOCK", name, tok.line)
                block_stack[-1].children.append(node)
                block_stack.append(node)
                perm_stack.append(perm_stack[-1])

            elif tok.kind == "KEYWORD" and tok.value == "SEC":
                if block_stack[-1].kind != "NODE_FENCE_BLOCK":
                    self.error("E2002NC", "SEC must reside directly inside !FENCE", tok.line)
                sec_header = self.consume_line(tok)
                name = sec_header[0].value if sec_header and sec_header[0].kind == "IDENT" else ""
                perm = "r"
                mask_index = 1
                if len(sec_header) > 1 and sec_header[1].value == "PERM":
                    mask_index = 2
                if len(sec_header) > mask_index:
                    perm = sec_header[mask_index].value
                if perm not in ("r", "rw", "rwt"):
                    self.error("E3006NC", f"Invalid permission mask '{perm}'", tok.line)
                    perm = "r"
                node = ASTNode("NODE_SEC_BLOCK", name, tok.line, perm=perm)
                block_stack[-1].children.append(node)
                block_stack.append(node)
                perm_stack.append({"r": 1, "rw": 2, "rwt": 3}[perm])

            elif tok.kind == "KEYWORD" and tok.value == "FIELD":
                if block_stack[-1].kind != "NODE_SEC_BLOCK":
                    self.error("E2001NC", "FIELD must reside directly inside SEC", tok.line)
                field_header = self.consume_line(tok)
                name = field_header[0].value if field_header and field_header[0].kind == "IDENT" else ""
                node = ASTNode("NODE_FIELD_BLOCK", name, tok.line)
                block_stack[-1].children.append(node)
                block_stack.append(node)
                perm_stack.append(perm_stack[-1])

            elif tok.kind == "NBANG":
                if len(block_stack) <= 1 or block_stack[-1].kind not in (
                    "NODE_FENCE_BLOCK", "NODE_SEC_BLOCK", "NODE_FIELD_BLOCK"
                ):
                    self.error("E2005NC", "N!! must close !FENCE, SEC, or FIELD", tok.line)
                else:
                    block_stack.pop()
                    perm_stack.pop()
                self.pos += 1

            elif tok.kind == "DELIM" and tok.value == "}":
                if len(block_stack) > 1 and block_stack[-1].kind == "NODE_STATE_DECL":
                    block_stack.pop()
                    perm_stack.pop()
                else:
                    self.error("E2005NC", "'}' can only close a STATE block", tok.line)
                self.pos += 1

            elif tok.kind == "KEYWORD" and tok.value == "MOD":
                statement = self.consume_line(tok)
                state = next((block for block in reversed(block_stack) if block.kind == "NODE_STATE_DECL"), None)
                if state is None:
                    self.error("E2009NC", "MOD must be inside a STATE", tok.line)
                    continue
                if (
                    len(statement) >= 4
                    and statement[0].kind == "IDENT"
                    and statement[1].value == "."
                    and statement[2].kind == "IDENT"
                    and statement[3].value == "TO"
                ):
                    self.error("E3003NC", "Cross-state mutation is forbidden", tok.line)
                    continue
                if len(statement) < 3 or statement[0].kind != "IDENT" or statement[1].value != "TO":
                    self.error("E2009NC", "Expected MOD identifier TO expression", tok.line)
                    continue
                inside_fence = any(block.kind == "NODE_FENCE_BLOCK" for block in block_stack)
                sec = next((block for block in reversed(block_stack) if block.kind == "NODE_SEC_BLOCK"), None)
                if sec is not None and sec.perm == "r":
                    self.error("E3004NC", "MOD forbidden in read-only SEC", tok.line)
                elif sec is not None and sec.perm != "rwt":
                    self.error("E3001NC", "MOD inside SEC requires rwt permission", tok.line)
                elif inside_fence and sec is None:
                    self.error("E3001NC", "MOD inside !FENCE requires SEC rwt permission", tok.line)
                rhs_tokens = statement[2:]
                if not rhs_tokens:
                    self.error("E2009NC", "MOD requires an expression", tok.line)
                if re.search(r"(?:/|//)\s*0(?:\b|$)", " ".join(t.value for t in rhs_tokens)):
                    self.error("E4001NC", "Division by zero in MOD expression", tok.line)
                block_stack[-1].children.append(
                    ASTNode("NODE_MOD_STMT", statement[0].value, tok.line, args=[t.value for t in rhs_tokens])
                )

            elif tok.kind == "KEYWORD" and tok.value == "TRANS":
                statement = self.consume_line(tok)
                state = next((block for block in reversed(block_stack) if block.kind == "NODE_STATE_DECL"), None)
                destination = statement[-1].value if statement else ""
                if state is None or not destination:
                    self.error("E2009NC", "TRANS requires a target STATE", tok.line)
                if perm_stack[-1] != 3:
                    self.error("E3001NC", "TRANS requires rwt permission", tok.line)
                block_stack[-1].children.append(ASTNode("NODE_TRANS_STMT", destination, tok.line))

            elif tok.kind == "KEYWORD" and tok.value == "SHOW":
                arguments = [t.value for t in self.consume_line(tok)]
                block_stack[-1].children.append(ASTNode("NODE_SHOW_STMT", "", tok.line, args=arguments))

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
            unclosed = block_stack[-1]
            if unclosed.kind == "NODE_STATE_DECL":
                self.error("E2006NC", f"STATE '{unclosed.name}' is missing '}}'", unclosed.line)
            else:
                self.error("E2005NC", f"{unclosed.kind} is missing N!!", unclosed.line)

        for state in self.states.values():
            self.verify(state)
        if not saw_root:
            self.error("E2004NC", "Program must begin with ROOT")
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


def decode_string(token):
    try:
        return json.loads(token)
    except json.JSONDecodeError as error:
        raise NumlicCompilerError("E1005NC", "Invalid string escape sequence") from error


def global_name(state_name, variable_name):
    return f"@nmc.var.{state_name}.{variable_name}"


def variable_reference(tokens, current_state):
    if len(tokens) == 1 and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", tokens[0]):
        return current_state, tokens[0]
    if (
        len(tokens) == 3
        and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", tokens[0])
        and tokens[1] == "."
        and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", tokens[2])
    ):
        return tokens[0], tokens[2]
    return None


class IntegerExpression:
    PRECEDENCE = {"+": 1, "-": 1, "*": 2, "//": 2, "%": 2}

    def __init__(self, tokens, state_name, state_variables, emit, next_temp):
        self.tokens = tokens
        self.state_name = state_name
        self.state_variables = state_variables
        self.emit = emit
        self.next_temp = next_temp
        self.position = 0

    def generate(self):
        if not self.tokens:
            raise NumlicCompilerError("E2009NC", "Expected an integer expression")
        result = self.parse_binary(0)
        if self.position != len(self.tokens):
            raise NumlicCompilerError("E2009NC", f"Unexpected token '{self.tokens[self.position]}' in expression")
        return result

    def parse_binary(self, minimum_precedence):
        left = self.parse_primary()
        while self.position < len(self.tokens):
            operator = self.tokens[self.position]
            precedence = self.PRECEDENCE.get(operator, -1)
            if precedence < minimum_precedence:
                break
            self.position += 1
            right = self.parse_binary(precedence + 1)
            result = self.next_temp()
            if operator == "//":
                self.emit(f"{result} = call i64 @nmc_int_div_floor(i64 {left}, i64 {right})")
            elif operator == "%":
                self.emit(f"{result} = call i64 @nmc_int_rem(i64 {left}, i64 {right})")
            else:
                instruction = {"+": "add", "-": "sub", "*": "mul"}[operator]
                self.emit(f"{result} = {instruction} i64 {left}, {right}")
            left = result
        return left

    def parse_primary(self):
        if self.position >= len(self.tokens):
            raise NumlicCompilerError("E2009NC", "Expected an integer expression")
        token = self.tokens[self.position]
        self.position += 1

        if token in ("+", "-"):
            value = self.parse_primary()
            if token == "+":
                return value
            result = self.next_temp()
            self.emit(f"{result} = sub i64 0, {value}")
            return result

        if token == "(":
            value = self.parse_binary(0)
            if self.position >= len(self.tokens) or self.tokens[self.position] != ")":
                raise NumlicCompilerError("E2009NC", "Missing ')' in integer expression")
            self.position += 1
            return value

        if re.fullmatch(r"\d(?:[\d_]*\d)?|\d", token):
            return token.replace("_", "")

        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", token):
            owner = self.state_name
            variable = token
            if self.position + 1 < len(self.tokens) and self.tokens[self.position] == ".":
                owner = token
                variable = self.tokens[self.position + 1]
                self.position += 2
            var_type = self.state_variables.get(owner, {}).get(variable)
            if var_type is None:
                raise NumlicCompilerError("E4010NC", f"Undefined variable '{owner}.{variable}'")
            if var_type != "INT":
                raise NumlicCompilerError("E4008NC", f"Variable '{owner}.{variable}' is not INT")
            result = self.next_temp()
            self.emit(f"{result} = load i64, i64* {global_name(owner, variable)}")
            return result

        raise NumlicCompilerError("E4008NC", f"Unsupported integer expression token '{token}'")


def collect_state_variables(states):
    assignments = {
        state.name: [node for node in flatten(state) if node.kind == "NODE_MOD_STMT"]
        for state in states
    }
    state_variables = {state.name: {} for state in states}
    for state in states:
        variables = state_variables[state.name]
        for node in assignments[state.name]:
            if len(node.args) == 1 and node.args[0].startswith('"'):
                variables[node.name] = "TEXT"
            elif variable_reference(node.args, state.name) is None:
                variables.setdefault(node.name, "INT")

    changed = True
    while changed:
        changed = False
        for state in states:
            variables = state_variables[state.name]
            for node in assignments[state.name]:
                reference = variable_reference(node.args, state.name)
                if reference is None:
                    continue
                owner, source = reference
                source_type = state_variables.get(owner, {}).get(source)
                if source_type is not None and node.name not in variables:
                    variables[node.name] = source_type
                    changed = True

    for state in states:
        variables = state_variables[state.name]
        for node in assignments[state.name]:
            if not node.args:
                raise NumlicCompilerError("E2009NC", "MOD requires a value", node.line)
            if node.name not in variables:
                variables[node.name] = "INT"
            if len(node.args) == 1 and node.args[0].startswith('"'):
                inferred = "TEXT"
            elif (reference := variable_reference(node.args, state.name)) is not None:
                owner, source = reference
                inferred = state_variables.get(owner, {}).get(source, variables.get(source, "INT"))
            else:
                inferred = "INT"
            if variables[node.name] != inferred:
                raise NumlicCompilerError("E4008NC", f"Variable '{state.name}.{node.name}' changes type", node.line)
    return state_variables


def emit_llvm_ir(root):
    states = [node for node in root.children if node.kind == "NODE_STATE_DECL"]
    ids = {state.name: index + 1 for index, state in enumerate(states)}
    state_variables = collect_state_variables(states)
    string_pool = {}

    def intern_string(text):
        if text not in string_pool:
            string_pool[text] = f"@.nmc.str.{len(string_pool) + 1}"
        return string_pool[text]

    for state in states:
        for node in flatten(state):
            if node.kind == "NODE_MOD_STMT" and node.args and node.args[0].startswith('"'):
                intern_string(decode_string(node.args[0]))
            elif node.kind == "NODE_SHOW_STMT" and len(node.args) == 1 and node.args[0].startswith('"'):
                intern_string(decode_string(node.args[0]))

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
        'declare void @nmc_show_i64(i64)',
        'declare i64 @nmc_int_div_floor(i64, i64)',
        'declare i64 @nmc_int_rem(i64, i64)',
        '',
    ]

    for state_name, variables in state_variables.items():
        for variable_name, var_type in variables.items():
            if var_type == "INT":
                ir.append(f"{global_name(state_name, variable_name)} = internal global i64 0, align 8")
            else:
                ir.append(f"{global_name(state_name, variable_name)} = internal global i8* null, align 8")
    for text, symbol in string_pool.items():
        encoded = text.encode("utf-8")
        escaped = llvm_escape(text)
        ir.append(
            f'{symbol} = private unnamed_addr constant [{len(encoded) + 1} x i8] '
            f'c"{escaped}\\00", align 1'
        )
    ir.append("")

    for state in states:
        ir.append(f"define i32 @nmc_state_{state.name}(i32 %perm_mask) {{")
        ir.append("entry:")
        ir.append("  %fence = call i64 @nmc_fence_enter(i8* null, i32 %perm_mask)")
        temp_counter = 0

        def next_temp():
            nonlocal temp_counter
            temp_counter += 1
            return f"%t{temp_counter}"

        def emit(line):
            ir.append("  " + line)

        transitioned = False
        for node in flatten(state):
            if node.kind == "NODE_MOD_STMT":
                var_type = state_variables[state.name][node.name]
                target = global_name(state.name, node.name)
                if var_type == "TEXT":
                    if len(node.args) == 1 and node.args[0].startswith('"'):
                        text = decode_string(node.args[0])
                        symbol = intern_string(text)
                        byte_len = len(text.encode("utf-8")) + 1
                        emit(f"store i8* bitcast ([{byte_len} x i8]* {symbol} to i8*), i8** {target}")
                    elif (reference := variable_reference(node.args, state.name)) is not None:
                        owner, variable = reference
                        if state_variables.get(owner, {}).get(variable) != "TEXT":
                            raise NumlicCompilerError("E4008NC", f"Cannot assign non-TEXT value to '{node.name}'", node.line)
                        value = next_temp()
                        emit(f"{value} = load i8*, i8** {global_name(owner, variable)}")
                        emit(f"store i8* {value}, i8** {target}")
                    else:
                        raise NumlicCompilerError("E4008NC", f"Unsupported TEXT value for '{node.name}'", node.line)
                else:
                    expression = IntegerExpression(node.args, state.name, state_variables, emit, next_temp)
                    value = expression.generate()
                    emit(f"store i64 {value}, i64* {target}")
            if node.kind == "NODE_SHOW_STMT":
                if len(node.args) == 1 and node.args[0].startswith('"'):
                    text = decode_string(node.args[0])
                    symbol = intern_string(text)
                    byte_len = len(text.encode("utf-8")) + 1
                    pointer = next_temp()
                    emit(f"{pointer} = bitcast [{byte_len} x i8]* {symbol} to i8*")
                    emit(f"call void @nmc_show(i8* {pointer})")
                elif (reference := variable_reference(node.args, state.name)) is not None:
                    owner, variable = reference
                    var_type = state_variables.get(owner, {}).get(variable)
                    if var_type is None:
                        raise NumlicCompilerError("E4010NC", f"Undefined variable '{owner}.{variable}'", node.line)
                    pointer = next_temp()
                    if var_type == "TEXT":
                        emit(f"{pointer} = load i8*, i8** {global_name(owner, variable)}")
                        emit(f"call void @nmc_show(i8* {pointer})")
                    else:
                        emit(f"{pointer} = load i64, i64* {global_name(owner, variable)}")
                        emit(f"call void @nmc_show_i64(i64 {pointer})")
                else:
                    expression = IntegerExpression(node.args, state.name, state_variables, emit, next_temp)
                    value = expression.generate()
                    emit(f"call void @nmc_show_i64(i64 {value})")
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
ROOT STATE Boot {
  MOD x TO 10
  !FENCE
      SEC BootAdmin rwt
        FIELD Run
          MOD x TO x + 1
          SHOW x
          SOCKET "127.0.0.1"
          EQU "2*x + 4 = 10"
          FISH "state:Boot"
          TRANS Boot TO Halt
        N!!
      N!!
    N!!
}
STATE Halt {
  !FENCE
    SEC Observer r
      FIELD ReadBoot
        SHOW Boot.x
      N!!
    N!!
  N!!
}
'''
    tokens = lex(valid, "clean.nmc")
    parser = Parser("clean.nmc", tokens)
    ast = parser.parse()
    assert not parser.diagnostics, parser.diagnostics
    ir = emit_llvm_ir(ast)
    assert "define i32 @nmc_state_Boot" in ir
    assert "@nmc.var.Boot.x = internal global i64 0" in ir
    assert "load i64, i64* @nmc.var.Boot.x" in ir
    assert "add i64" in ir
    assert "call void @nmc_show_i64" in ir
    assert "ret i32 2" in ir
    assert "switch i32 %current_state" in ir
    assert "call i32 @nmc_state_Halt" in ir

    readonly = '''
ROOT STATE ReadOnly {
    !FENCE
      SEC Viewer r
        FIELD Inspect
          MOD status TO 1
        N!!
      N!!
    N!!
}
'''
    parser = Parser("readonly.nmc", lex(readonly, "readonly.nmc"))
    parser.parse()
    assert any(code == "E3004NC" for code, _, _ in parser.diagnostics)

    mismatched = 'ROOT STATE Bad { N!! }'
    parser = Parser("mismatch.nmc", lex(mismatched, "mismatch.nmc"))
    parser.parse()
    assert any(code == "E2005NC" for code, _, _ in parser.diagnostics)

    cross_state_write = '''
ROOT STATE A {
  MOD x TO 1
}
STATE B {
  MOD A.x TO 2
}
'''
    parser = Parser("cross-state.nmc", lex(cross_state_write, "cross-state.nmc"))
    parser.parse()
    assert any(code == "E3003NC" for code, _, _ in parser.diagnostics)
    print("[PASS] Numlic brace syntax and state-variable self-tests")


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
    try:
        ir = emit_llvm_ir(ast)
    except NumlicCompilerError as error:
        print(str(error), file=sys.stderr)
        return 1
    output = src.with_suffix(".ll")
    output.write_text(ir, encoding="utf-8")
    print(f"[OK] Compiled {src} -> {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

#!/usr/bin/env python3
import re
import sys
import json
import hashlib
import urllib.request
from urllib.parse import urlparse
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
    "WRITE", "WAIT", "CONVERT", "SORT", "GROUP", "MERGE", "SET", "FIX",
    "IF", "ELIF", "ELSE", "FOR", "EACH", "IN", "WHILE", "REPEAT", "TIMES",
    "MATCH", "CASE", "DEFAULT", "STOP", "SKIP", "RETURN", "END", "INTO",
    "WITH", "WHERE", "BY", "ON", "PORT", "INT", "FLOAT", "DEC", "TEXT",
    "BOOL", "LIST", "MAP", "TABLE", "AS", "TRUE", "FALSE", "NONE", "SWITCH",
    "SOCKET", "PERM", "r", "rw", "rwt", "AND", "OR", "NOT", "DIV",
    "C", "LIB", "HEADER", "FUNCTION", "RETURNS", "GET", "AS", "IMPORT",
    "ASSET", "SHA256",
}

REMOVED = {"BYTE", "ASIN", "ACOS", "ATAN", "ENDFENCE", "CONST"}

TOKEN_RE = re.compile(
    r"""
    (?P<COMMENT>\#.*)
  | (?P<NBANG>N!!)
  | (?P<FENCE>!FENCE\b)
  | (?P<FLOORDIV>//)
  | (?P<INTDIV>\\)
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

            if tok.kind == "KEYWORD" and tok.value == "IMPORT":
                statement = self.consume_line(tok)
                if block_stack[-1].kind != "NODE_PROGRAM":
                    self.error("E2004NC", "IMPORT declarations must be at program scope", tok.line)
                    continue
                if (
                    len(statement) in (4, 6)
                    and statement[0].value == "ASSET"
                    and statement[1].kind == "STRING"
                    and statement[2].value == "AS"
                    and statement[3].kind == "IDENT"
                    and (
                        len(statement) == 4
                        or statement[4].value == "SHA256" and statement[5].kind == "STRING"
                    )
                ):
                    digest = statement[5].value[1:-1] if len(statement) == 6 else ""
                    if digest and not re.fullmatch(r"[0-9a-fA-F]{64}", digest):
                        self.error("E2009NC", "SHA256 must be a 64-digit hexadecimal digest", tok.line)
                    else:
                        root.children.append(
                            ASTNode("NODE_ASSET_IMPORT", statement[3].value, tok.line,
                                    args=[statement[1].value, digest])
                        )
                elif len(statement) == 2 and statement[0].value == "C" and statement[1].kind == "STRING":
                    root.children.append(ASTNode("NODE_C_HEADER", "", tok.line, args=[statement[1].value]))
                elif (
                    len(statement) == 3
                    and statement[0].value == "C"
                    and statement[1].value == "LIB"
                    and statement[2].kind == "STRING"
                ):
                    library = statement[2].value[1:-1]
                    if not re.fullmatch(r"[A-Za-z0-9_+-]+", library):
                        self.error("E2009NC", "C library name must contain only letters, digits, _, +, or -", tok.line)
                    else:
                        root.children.append(ASTNode("NODE_C_LIBRARY", library, tok.line))
                elif (
                    len(statement) == 5
                    and statement[0].value == "C"
                    and statement[1].value == "FUNCTION"
                    and statement[2].kind == "IDENT"
                    and statement[3].value in ("INT", "FLOAT", "ASSET")
                    and statement[4].value == "RETURNS"
                ):
                    self.error("E2009NC", "C function import requires a return type", tok.line)
                elif (
                    len(statement) == 6
                    and statement[0].value == "C"
                    and statement[1].value == "FUNCTION"
                    and statement[2].kind == "IDENT"
                    and statement[3].value in ("INT", "FLOAT", "ASSET")
                    and statement[4].value == "RETURNS"
                    and statement[5].value in ("INT", "FLOAT")
                ):
                    root.children.append(
                        ASTNode("NODE_C_FUNCTION", statement[2].value, tok.line,
                                args=[statement[3].value, statement[5].value])
                    )
                else:
                    self.error("E2009NC", 'Expected IMPORT C "header.h", IMPORT C LIB "name", or IMPORT C FUNCTION name TYPE RETURNS TYPE', tok.line)
                continue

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
                if re.search(r"(?:/|//|\\)\s*0(?:\b|$)", " ".join(t.value for t in rhs_tokens)):
                    self.error("E4001NC", "Division by zero in MOD expression", tok.line)
                block_stack[-1].children.append(
                    ASTNode("NODE_MOD_STMT", statement[0].value, tok.line, args=[t.value for t in rhs_tokens])
                )

            elif tok.kind == "KEYWORD" and tok.value in ("FIX", "SET"):
                statement = self.consume_line(tok)
                if len(statement) < 3 or statement[0].kind != "IDENT" or statement[1].value != "TO":
                    self.error("E2009NC", f"Expected {tok.value} identifier TO expression", tok.line)
                    continue
                if tok.value == "FIX":
                    if len(statement) != 3 or statement[2].kind not in ("INT", "DEC", "SCI", "STRING"):
                        self.error("E2009NC", "FIX requires one literal constant value", tok.line)
                        continue
                    block_stack[-1].children.append(
                        ASTNode("NODE_FIX_STMT", statement[0].value, tok.line, args=[statement[2].value])
                    )
                else:
                    if perm_stack[-1] == 1:
                        self.error("E3004NC", "SET forbidden in read-only SEC", tok.line)
                    block_stack[-1].children.append(
                        ASTNode("NODE_SET_STMT", statement[0].value, tok.line, args=[t.value for t in statement[2:]])
                    )

            elif tok.kind == "KEYWORD" and tok.value in ("INT", "FLOAT", "TEXT"):
                statement = self.consume_line(tok)
                state = next((block for block in reversed(block_stack) if block.kind == "NODE_STATE_DECL"), None)
                if state is None or block_stack[-1] != state:
                    self.error("E2009NC", f"{tok.value} declaration must be directly inside STATE", tok.line)
                    continue
                if (
                    len(statement) < 3
                    or statement[0].kind != "IDENT"
                    or statement[1].value != "TO"
                    or statement[2].kind not in ("INT", "DEC", "SCI", "STRING")
                    or len(statement) != 3
                ):
                    self.error("E2009NC", f"Expected {tok.value} name TO literal", tok.line)
                    continue
                block_stack[-1].children.append(
                    ASTNode("NODE_TYPED_DECL", statement[0].value, tok.line, args=[tok.value, statement[2].value])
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

            elif tok.kind == "KEYWORD" and tok.value == "HASH":
                arguments = [t.value for t in self.consume_line(tok)]
                if len(arguments) != 2 or arguments[0] != "SHA256":
                    self.error("E2009NC", 'Expected HASH SHA256 "text"', tok.line)
                elif not arguments[1].startswith('"'):
                    self.error("E2009NC", "SHA256 accepts a TEXT literal", tok.line)
                else:
                    block_stack[-1].children.append(ASTNode("NODE_HASH_STMT", "", tok.line, args=arguments))

            elif tok.kind == "KEYWORD" and tok.value == "SOCKET":
                cur_perm = perm_stack[-1]
                if cur_perm == 1:
                    self.error("E3007NC", "SOCKET prohibited inside read-only r block", tok.line)
                statement = self.consume_line(tok)
                if len(statement) != 2 or statement[0].value != "GET" or statement[1].kind != "STRING":
                    self.error("E2009NC", 'Expected SOCKET GET "https://..."', tok.line)
                    continue
                endpoint = statement[1].value
                if not endpoint.startswith('"https://') and not endpoint.startswith('"http://'):
                    self.error("E4030NC", "SOCKET GET URL must use HTTPS or HTTP", tok.line)
                    continue
                block_stack[-1].children.append(ASTNode("NODE_SOCKET_STMT", "", tok.line, args=[endpoint]))

            elif tok.kind == "KEYWORD" and tok.value == "SWITCH":
                expression = [t.value for t in self.consume_line(tok)]
                if not expression:
                    self.error("E2009NC", "SWITCH requires an expression", tok.line)
                node = ASTNode("NODE_SWITCH_STMT", "", tok.line, args=expression)
                block_stack[-1].children.append(node)
                block_stack.append(node)
                perm_stack.append(perm_stack[-1])

            elif tok.kind == "KEYWORD" and tok.value in ("CASE", "DEFAULT"):
                statement = self.consume_line(tok)
                if block_stack[-1].kind in ("NODE_CASE_ARM", "NODE_DEFAULT_ARM"):
                    block_stack.pop()
                    perm_stack.pop()
                if block_stack[-1].kind != "NODE_SWITCH_STMT":
                    self.error("E2009NC", "CASE or DEFAULT outside SWITCH", tok.line)
                    continue
                switch = block_stack[-1]
                arm_kind = "NODE_" + tok.value + "_ARM"
                if tok.value == "DEFAULT":
                    if statement or any(child.kind == "NODE_DEFAULT_ARM" for child in switch.children):
                        self.error("E2009NC", "DEFAULT appears more than once or has a value", tok.line)
                        continue
                elif not (
                    len(statement) == 1 and statement[0].kind in ("INT", "IDENT")
                    or len(statement) == 2 and statement[0].value == "-" and statement[1].kind == "INT"
                ):
                    self.error("E2009NC", "CASE requires an integer literal or FIX constant", tok.line)
                    continue
                arm = ASTNode(arm_kind, "", tok.line, args=[t.value for t in statement])
                switch.children.append(arm)
                block_stack.append(arm)
                perm_stack.append(perm_stack[-1])

            elif tok.kind == "KEYWORD" and tok.value == "END":
                if block_stack[-1].kind in ("NODE_CASE_ARM", "NODE_DEFAULT_ARM"):
                    block_stack.pop()
                    perm_stack.pop()
                if block_stack[-1].kind == "NODE_SWITCH_STMT":
                    block_stack.pop()
                    perm_stack.pop()
                else:
                    self.error("E2007NC", "END must close SWITCH", tok.line)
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
            elif unclosed.kind in ("NODE_SWITCH_STMT", "NODE_CASE_ARM", "NODE_DEFAULT_ARM"):
                self.error("E2007NC", "SWITCH is missing END", unclosed.line)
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


def llvm_escape_bytes(data):
    pieces = []
    for byte in data:
        if 0x20 <= byte <= 0x7e and byte not in (ord('"'), ord('\\')):
            pieces.append(chr(byte))
        elif byte == ord('"'):
            pieces.append(r'\22')
        elif byte == ord('\\'):
            pieces.append(r'\5c')
        else:
            pieces.append(f"\\{byte:02x}")
    return "".join(pieces)


class HttpsOnlyRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urlparse(newurl).scheme != "https":
            raise NumlicCompilerError("E4030NC", "Asset redirects must remain HTTPS")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def load_asset_imports(root):
    assets = {}
    source_dir = Path(root.name).resolve().parent
    for node in root.children:
        if node.kind != "NODE_ASSET_IMPORT":
            continue
        if node.name in assets:
            raise NumlicCompilerError("E3005NC", f"Asset '{node.name}' is imported more than once", node.line)
        location = decode_string(node.args[0])
        digest = node.args[1].lower()
        parsed = urlparse(location)
        if parsed.scheme:
            if parsed.scheme != "https":
                raise NumlicCompilerError("E4030NC", "Remote assets must use HTTPS", node.line)
            if not digest:
                raise NumlicCompilerError("E4030NC", "Remote assets require a SHA256 pin", node.line)
            request = urllib.request.Request(location, headers={"User-Agent": "Numlic-compiler/1"})
            opener = urllib.request.build_opener(HttpsOnlyRedirect())
            try:
                with opener.open(request, timeout=20) as response:
                    data = response.read(16 * 1024 * 1024 + 1)
            except (OSError, urllib.error.URLError) as error:
                raise NumlicCompilerError("E4030NC", f"Unable to fetch asset: {error}", node.line) from error
        else:
            asset_path = (source_dir / location).resolve()
            try:
                data = asset_path.read_bytes()
            except OSError as error:
                raise NumlicCompilerError("E4030NC", f"Unable to read asset '{location}': {error}", node.line) from error
        if len(data) > 16 * 1024 * 1024:
            raise NumlicCompilerError("E4030NC", "Assets are limited to 16 MiB", node.line)
        actual_digest = hashlib.sha256(data).hexdigest()
        if digest and digest != actual_digest:
            raise NumlicCompilerError("E4030NC", f"SHA256 mismatch for asset '{node.name}'", node.line)
        assets[node.name] = data
    return assets


def decode_string(token):
    try:
        return json.loads(token)
    except json.JSONDecodeError as error:
        raise NumlicCompilerError("E1005NC", "Invalid string escape sequence") from error


def global_name(state_name, variable_name):
    return f"@nmc.var.{state_name}.{variable_name}"


def constant_name(variable_name):
    return f"@nmc.fix.{variable_name}"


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


def local_slot(state_name, variable_name):
    return f"%local_{state_name}_{variable_name}"


def literal_type(token):
    if token.startswith('"'):
        return "TEXT"
    if re.fullmatch(r"\d+(?:\.\d+)?[eE][+-]?\d+|\d+\.\d+", token):
        return "FLOAT"
    if re.fullmatch(r"\d[\d_]*", token):
        return "INT"
    return None


def collect_fixed_constants(states):
    constants = {}
    for state in states:
        for node in flatten(state):
            if node.kind != "NODE_FIX_STMT":
                continue
            if node.name in constants:
                raise NumlicCompilerError("E3005NC", f"FIX '{node.name}' is already defined", node.line)
            kind = literal_type(node.args[0])
            if kind is None:
                raise NumlicCompilerError("E2009NC", f"FIX '{node.name}' requires a literal", node.line)
            constants[node.name] = {"type": kind, "value": node.args[0], "line": node.line}
    return constants


def collect_local_variables(states, state_variables, constants):
    local_variables = {}
    for state in states:
        assignments = [node for node in flatten(state) if node.kind == "NODE_SET_STMT"]
        variables = {}
        for node in assignments:
            if node.name in constants:
                raise NumlicCompilerError("E3005NC", f"FIX '{node.name}' cannot be reassigned with SET", node.line)
            if node.name in state_variables[state.name]:
                raise NumlicCompilerError("E4008NC", f"SET '{node.name}' conflicts with a state variable", node.line)
            if len(node.args) == 1 and literal_type(node.args[0]) is not None:
                variables[node.name] = literal_type(node.args[0])
            else:
                variables.setdefault(node.name, "INT")
        for node in assignments:
            if len(node.args) == 1:
                reference = variable_reference(node.args, state.name)
                if reference is not None:
                    owner, variable = reference
                    source_type = variables.get(variable) if owner == state.name else state_variables.get(owner, {}).get(variable)
                    if source_type is None and owner not in (state.name,):
                        source_type = state_variables.get(owner, {}).get(variable)
                    if source_type is None:
                        source_type = constants.get(variable, {}).get("type")
                    if source_type is not None and variables[node.name] != source_type:
                        if node.name not in variables or variables[node.name] == "INT":
                            variables[node.name] = source_type
                        else:
                            raise NumlicCompilerError("E4008NC", f"SET '{node.name}' changes type", node.line)
            inferred = "INT"
            if len(node.args) == 1 and literal_type(node.args[0]) is not None:
                inferred = literal_type(node.args[0])
            elif len(node.args) == 1:
                reference = variable_reference(node.args, state.name)
                if reference is not None:
                    owner, variable = reference
                    inferred = (
                        variables.get(variable)
                        if owner == state.name
                        else state_variables.get(owner, {}).get(variable)
                    ) or constants.get(variable, {}).get("type", "INT")
            if variables[node.name] != inferred:
                raise NumlicCompilerError("E4008NC", f"SET '{node.name}' changes type", node.line)
        local_variables[state.name] = variables
    return local_variables


class IntegerExpression:
    PRECEDENCE = {"+": 1, "-": 1, "*": 2, "//": 2, "\\": 2, "%": 2}

    def __init__(
        self, tokens, state_name, state_variables, emit, next_temp,
        local_variables=None, constants=None, external_functions=None, assets=None
    ):
        self.tokens = tokens
        self.state_name = state_name
        self.state_variables = state_variables
        self.local_variables = local_variables or {}
        self.constants = constants or {}
        self.external_functions = external_functions or {}
        self.assets = assets or {}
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
            if operator in ("//", "\\"):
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
            if self.position < len(self.tokens) and self.tokens[self.position] == "(":
                self.position += 1
                if token == "ASSET_SIZE":
                    if self.position >= len(self.tokens):
                        raise NumlicCompilerError("E2009NC", "ASSET_SIZE requires an asset name")
                    asset_name = self.tokens[self.position]
                    self.position += 1
                    if self.position >= len(self.tokens) or self.tokens[self.position] != ")":
                        raise NumlicCompilerError("E2009NC", "ASSET_SIZE accepts one asset name")
                    self.position += 1
                    if asset_name not in self.assets:
                        raise NumlicCompilerError("E4010NC", f"Unknown asset '{asset_name}'")
                    return str(len(self.assets[asset_name]))
                arguments = [self.parse_binary(0)]
                if self.position < len(self.tokens) and self.tokens[self.position] == ",":
                    self.position += 1
                    arguments.append(self.parse_binary(0))
                if self.position >= len(self.tokens) or self.tokens[self.position] != ")":
                    raise NumlicCompilerError("E2009NC", f"Malformed call to built-in '{token}'")
                self.position += 1
                if token in self.external_functions:
                    signature = self.external_functions[token]
                    if len(arguments) != 1 or signature["argument"] != "INT" or signature["result"] != "INT":
                        raise NumlicCompilerError("E4008NC", f"'{token}' is not an INT-to-INT C function")
                    result = self.next_temp()
                    self.emit(f"{result} = call i64 @{token}(i64 {arguments[0]})")
                    return result
                if token == "ABS" and len(arguments) == 1:
                    result = self.next_temp()
                    self.emit(f"{result} = call i64 @nmc_int_abs(i64 {arguments[0]})")
                    return result
                if token in ("MIN", "MAX") and len(arguments) == 2:
                    comparison = self.next_temp()
                    result = self.next_temp()
                    predicate = "slt" if token == "MIN" else "sgt"
                    self.emit(f"{comparison} = icmp {predicate} i64 {arguments[0]}, {arguments[1]}")
                    self.emit(f"{result} = select i1 {comparison}, i64 {arguments[0]}, i64 {arguments[1]}")
                    return result
                raise NumlicCompilerError(
                    "E2009NC", f"Built-in '{token}' expects " +
                    ("one integer argument" if token == "ABS" else "two integer arguments")
                )
            owner = self.state_name
            variable = token
            if self.position + 1 < len(self.tokens) and self.tokens[self.position] == ".":
                owner = token
                variable = self.tokens[self.position + 1]
                self.position += 2
            var_type = self.state_variables.get(owner, {}).get(variable)
            if owner == self.state_name and variable in self.local_variables:
                var_type = self.local_variables[variable]
                if var_type != "INT":
                    raise NumlicCompilerError("E4008NC", f"Variable '{variable}' is not INT")
                result = self.next_temp()
                self.emit(f"{result} = load i64, i64* {local_slot(owner, variable)}")
                return result
            if var_type == "INT":
                result = self.next_temp()
                self.emit(f"{result} = load i64, i64* {global_name(owner, variable)}")
                return result
            if owner == self.state_name and variable in self.constants:
                constant = self.constants[variable]
                if constant["type"] == "INT":
                    return constant["value"].replace("_", "")
                raise NumlicCompilerError("E4008NC", f"Constant '{variable}' is not INT")
            if var_type is None:
                raise NumlicCompilerError("E4010NC", f"Undefined variable '{owner}.{variable}'")
            raise NumlicCompilerError("E4008NC", f"Variable '{owner}.{variable}' is not INT")

        raise NumlicCompilerError("E4008NC", f"Unsupported integer expression token '{token}'")


def collect_state_variables(states):
    assignments = {
        state.name: [
            node for node in flatten(state)
            if node.kind in ("NODE_MOD_STMT", "NODE_TYPED_DECL")
        ]
        for state in states
    }
    state_variables = {state.name: {} for state in states}
    for state in states:
        variables = state_variables[state.name]
        declared = set()
        for node in assignments[state.name]:
            if node.kind == "NODE_TYPED_DECL":
                declared_type, literal = node.args
                actual_type = literal_type(literal)
                if declared_type != actual_type:
                    raise NumlicCompilerError(
                        "E4008NC", f"{declared_type} declaration for '{node.name}' has a {actual_type or 'invalid'} value",
                        node.line
                    )
                if node.name in declared:
                    raise NumlicCompilerError("E4008NC", f"Variable '{node.name}' is declared more than once", node.line)
                if node.name in variables and variables[node.name] != declared_type:
                    raise NumlicCompilerError("E4008NC", f"Variable '{node.name}' changes type", node.line)
                variables[node.name] = declared_type
                declared.add(node.name)
            elif len(node.args) == 1 and node.args[0].startswith('"'):
                if node.name in variables and variables[node.name] != "TEXT":
                    raise NumlicCompilerError("E4008NC", f"Variable '{node.name}' changes type", node.line)
                variables[node.name] = "TEXT"
            elif variable_reference(node.args, state.name) is None:
                variables.setdefault(node.name, "INT")

    changed = True
    while changed:
        changed = False
        for state in states:
            variables = state_variables[state.name]
            for node in assignments[state.name]:
                if node.kind == "NODE_TYPED_DECL":
                    continue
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
            if node.kind == "NODE_TYPED_DECL":
                continue
            if not node.args:
                raise NumlicCompilerError("E2009NC", "MOD requires a value", node.line)
            if node.name not in variables:
                variables[node.name] = "INT"
            if len(node.args) == 1 and node.args[0].startswith('"'):
                inferred = "TEXT"
            elif len(node.args) == 1 and literal_type(node.args[0]) is not None:
                inferred = literal_type(node.args[0])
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
    constants = collect_fixed_constants(states)
    assets = load_asset_imports(root)
    external_functions = {}
    for node in root.children:
        if node.kind == "NODE_C_FUNCTION":
            if node.name in external_functions:
                raise NumlicCompilerError("E3005NC", f"C function '{node.name}' is imported more than once", node.line)
            external_functions[node.name] = {"argument": node.args[0], "result": node.args[1], "line": node.line}
    external_libraries = list(dict.fromkeys(node.name for node in root.children if node.kind == "NODE_C_LIBRARY"))
    for state_name, variables in state_variables.items():
        for variable_name in variables:
            if variable_name in constants:
                raise NumlicCompilerError(
                    "E3005NC", f"State variable '{variable_name}' conflicts with a FIX constant",
                    constants[variable_name]["line"]
                )
    local_variables = collect_local_variables(states, state_variables, constants)
    string_pool = {}

    def intern_string(text):
        if text not in string_pool:
            string_pool[text] = f"@.nmc.str.{len(string_pool) + 1}"
        return string_pool[text]

    for state in states:
        for node in flatten(state):
            if node.kind in ("NODE_MOD_STMT", "NODE_SET_STMT", "NODE_SHOW_STMT", "NODE_SOCKET_STMT") and node.args:
                value = node.args[-1] if node.kind in ("NODE_TYPED_DECL", "NODE_SOCKET_STMT") else node.args[0]
                candidates = [value]
                if node.kind == "NODE_SHOW_STMT":
                    candidates = [argument for argument in node.args if argument.startswith('"')]
                for candidate in candidates:
                    if candidate.startswith('"'):
                        intern_string(decode_string(candidate))
            elif node.kind == "NODE_TYPED_DECL" and node.args[1].startswith('"'):
                intern_string(decode_string(node.args[1]))
    for constant in constants.values():
        if constant["type"] == "TEXT":
            intern_string(decode_string(constant["value"]))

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
        'declare void @nmc_show_f64(double)',
        'declare i8* @nmc_http_get(i8*)',
        'declare void @nmc_http_free(i8*)',
        'declare i8* @nmc_sha256_hex(i8*)',
        'declare i64 @nmc_hash_equal(i8*, i8*)',
        'declare i64 @nmc_int_div_floor(i64, i64)',
        'declare i64 @nmc_int_rem(i64, i64)',
        'declare i64 @nmc_int_abs(i64)',
        '',
    ]
    for node in root.children:
        if node.kind == "NODE_C_HEADER":
            ir.append(f"; nmc-import-header: {json.dumps(decode_string(node.args[0]))}")
    for library in external_libraries:
        ir.append(f"; nmc-link-lib: {library}")
    for name, signature in external_functions.items():
        llvm_argument = {"INT": "i64", "FLOAT": "double", "ASSET": "i8*"}[signature["argument"]]
        llvm_result = "i64" if signature["result"] == "INT" else "double"
        ir.append(f"declare {llvm_result} @{name}({llvm_argument})")
    if external_functions or external_libraries:
        ir.append("")

    for state_name, variables in state_variables.items():
        declarations = {
            node.name: node.args[1]
            for node in flatten(next(state for state in states if state.name == state_name))
            if node.kind == "NODE_TYPED_DECL"
        }
        for variable_name, var_type in variables.items():
            if var_type == "INT":
                initializer = declarations.get(variable_name, "0").replace("_", "")
                ir.append(f"{global_name(state_name, variable_name)} = internal global i64 {initializer}, align 8")
            elif var_type == "FLOAT":
                initializer = declarations.get(variable_name)
                initializer = f"{float(initializer):.17e}" if initializer else "0.0"
                ir.append(f"{global_name(state_name, variable_name)} = internal global double {initializer}, align 8")
            else:
                initializer = declarations.get(variable_name)
                if initializer and initializer.startswith('"'):
                    text = decode_string(initializer)
                    symbol = intern_string(text)
                    byte_len = len(text.encode("utf-8")) + 1
                    pointer = f"bitcast ([{byte_len} x i8]* {symbol} to i8*)"
                else:
                    pointer = "null"
                ir.append(f"{global_name(state_name, variable_name)} = internal global i8* {pointer}, align 8")

    for asset_name, data in assets.items():
        asset_symbol = f"@nmc_asset_{asset_name}"
        size_symbol = f"@nmc_asset_size_{asset_name}"
        ir.append(
            f"{asset_symbol} = constant [{len(data)} x i8] c\"{llvm_escape_bytes(data)}\", align 1"
        )
        ir.append(f"{size_symbol} = constant i64 {len(data)}, align 8")

    for variable_name, constant in constants.items():
        value = constant["value"]
        if constant["type"] == "INT":
            ir.append(f"{constant_name(variable_name)} = internal constant i64 {value.replace('_', '')}, align 8")
        elif constant["type"] == "FLOAT":
            llvm_value = f"{float(value):.17e}"
            ir.append(f"{constant_name(variable_name)} = internal constant double {llvm_value}, align 8")
        else:
            text = decode_string(value)
            symbol = intern_string(text)
            byte_len = len(text.encode("utf-8")) + 1
            ir.append(
                f"{constant_name(variable_name)} = internal constant i8* "
                f"bitcast ([{byte_len} x i8]* {symbol} to i8*), align 8"
            )

    for text, symbol in string_pool.items():
        encoded = text.encode("utf-8")
        escaped = llvm_escape(text)
        ir.append(
            f'{symbol} = private unnamed_addr constant [{len(encoded) + 1} x i8] '
            f'c"{escaped}\\00", align 1'
        )
    ir.append("")

    for state in states:
        state_name = state.name
        state_locals = local_variables[state_name]
        ir.append(f"define i32 @nmc_state_{state_name}(i32 %perm_mask) {{")
        ir.append("entry:")
        for variable_name, var_type in state_locals.items():
            slot = local_slot(state_name, variable_name)
            if var_type == "INT":
                ir.append(f"  {slot} = alloca i64, align 8")
                ir.append(f"  store i64 0, i64* {slot}, align 8")
            elif var_type == "FLOAT":
                ir.append(f"  {slot} = alloca double, align 8")
                ir.append(f"  store double 0.0, double* {slot}, align 8")
            else:
                ir.append(f"  {slot} = alloca i8*, align 8")
                ir.append(f"  store i8* null, i8** {slot}, align 8")
        ir.append("  %fence = call i64 @nmc_fence_enter(i8* null, i32 %perm_mask)")
        temp_counter = 0
        label_counter = 0

        def next_temp():
            nonlocal temp_counter
            temp_counter += 1
            return f"%t{temp_counter}"

        def next_label(prefix):
            nonlocal label_counter
            label_counter += 1
            return f"{prefix}_{label_counter}"

        def emit(line):
            ir.append("  " + line)

        def reference_type(owner, variable):
            if owner == state_name and variable in state_locals:
                return state_locals[variable]
            if variable in state_variables.get(owner, {}):
                return state_variables[owner][variable]
            if owner == state_name and variable in constants:
                return constants[variable]["type"]
            return None

        def reference_pointer(owner, variable, var_type):
            if owner == state_name and variable in state_locals:
                return local_slot(owner, variable)
            if owner == state_name and variable in constants:
                return constant_name(variable)
            return global_name(owner, variable)

        def load_reference(owner, variable, var_type):
            llvm_type = {"INT": "i64", "FLOAT": "double", "TEXT": "i8*"}[var_type]
            pointer_type = {"INT": "i64*", "FLOAT": "double*", "TEXT": "i8**"}[var_type]
            result = next_temp()
            emit(f"{result} = load {llvm_type}, {pointer_type} {reference_pointer(owner, variable, var_type)}")
            return result

        def make_integer_expression(tokens, line):
            try:
                return IntegerExpression(
                    tokens, state_name, state_variables, emit, next_temp,
                    state_locals, constants, external_functions, assets
                ).generate()
            except NumlicCompilerError as error:
                if error.line == 1:
                    error.line = line
                raise

        def text_value(tokens, line):
            if len(tokens) == 3 and tokens[0] == "HASH" and tokens[1] == "SHA256" and tokens[2].startswith('"'):
                text = decode_string(tokens[2])
                symbol = intern_string(text)
                byte_len = len(text.encode("utf-8")) + 1
                pointer = next_temp()
                emit(f"{pointer} = bitcast [{byte_len} x i8]* {symbol} to i8*")
                result = next_temp()
                emit(f"{result} = call i8* @nmc_sha256_hex(i8* {pointer})")
                return result
            if len(tokens) == 2 and tokens[0] == "SHA256" and tokens[1].startswith('"'):
                text = decode_string(tokens[1])
                symbol = intern_string(text)
                byte_len = len(text.encode("utf-8")) + 1
                pointer = next_temp()
                emit(f"{pointer} = bitcast [{byte_len} x i8]* {symbol} to i8*")
                result = next_temp()
                emit(f"{result} = call i8* @nmc_sha256_hex(i8* {pointer})")
                return result
            if len(tokens) == 1 and tokens[0].startswith('"'):
                text = decode_string(tokens[0])
                symbol = intern_string(text)
                byte_len = len(text.encode("utf-8")) + 1
                result = next_temp()
                emit(f"{result} = bitcast [{byte_len} x i8]* {symbol} to i8*")
                return result
            reference = variable_reference(tokens, state_name)
            if reference is None:
                raise NumlicCompilerError("E4008NC", "Expected a TEXT literal or variable", line)
            owner, variable = reference
            if reference_type(owner, variable) != "TEXT":
                raise NumlicCompilerError("E4008NC", f"'{variable}' is not TEXT", line)
            return load_reference(owner, variable, "TEXT")

        def emit_set(node):
            var_type = state_locals.get(node.name)
            if var_type is None:
                raise NumlicCompilerError("E4010NC", f"Undefined local variable '{node.name}'", node.line)
            slot = local_slot(state_name, node.name)
            if var_type == "INT":
                value = make_integer_expression(node.args, node.line)
                emit(f"store i64 {value}, i64* {slot}, align 8")
            elif var_type == "TEXT":
                value = text_value(node.args, node.line)
                emit(f"store i8* {value}, i8** {slot}, align 8")
            elif len(node.args) == 1 and literal_type(node.args[0]) == "FLOAT":
                emit(f"store double {float(node.args[0]):.17e}, double* {slot}, align 8")
            else:
                reference = variable_reference(node.args, state_name)
                if reference is None:
                    raise NumlicCompilerError("E4008NC", f"Unsupported FLOAT value for '{node.name}'", node.line)
                owner, variable = reference
                if reference_type(owner, variable) != "FLOAT":
                    raise NumlicCompilerError("E4008NC", f"'{variable}' is not FLOAT", node.line)
                value = load_reference(owner, variable, "FLOAT")
                emit(f"store double {value}, double* {slot}, align 8")

        def emit_show(node):
            if len(node.args) == 3 and node.args[0] == "HASH" and node.args[1] == "SHA256" and node.args[2].startswith('"'):
                text = decode_string(node.args[2])
                symbol = intern_string(text)
                byte_len = len(text.encode("utf-8")) + 1
                pointer = next_temp()
                emit(f"{pointer} = bitcast [{byte_len} x i8]* {symbol} to i8*")
                digest = next_temp()
                emit(f"{digest} = call i8* @nmc_sha256_hex(i8* {pointer})")
                emit(f"call void @nmc_show(i8* {digest})")
                emit(f"call void @nmc_http_free(i8* {digest})")
                return
            if len(node.args) == 2 and node.args[0] == "SHA256" and node.args[1].startswith('"'):
                text = decode_string(node.args[1])
                symbol = intern_string(text)
                byte_len = len(text.encode("utf-8")) + 1
                pointer = next_temp()
                emit(f"{pointer} = bitcast [{byte_len} x i8]* {symbol} to i8*")
                digest = next_temp()
                emit(f"{digest} = call i8* @nmc_sha256_hex(i8* {pointer})")
                emit(f"call void @nmc_show(i8* {digest})")
                emit(f"call void @nmc_http_free(i8* {digest})")
                return
            if len(node.args) == 1 and node.args[0].startswith('"'):
                text = decode_string(node.args[0])
                symbol = intern_string(text)
                byte_len = len(text.encode("utf-8")) + 1
                pointer = next_temp()
                emit(f"{pointer} = bitcast [{byte_len} x i8]* {symbol} to i8*")
                emit(f"call void @nmc_show(i8* {pointer})")
                return
            if (
                len(node.args) == 4
                and node.args[0] in external_functions
                and node.args[1] == "("
                and node.args[3] == ")"
            ):
                signature = external_functions[node.args[0]]
                function_name = node.args[0]
                if signature["argument"] == "INT":
                    argument = make_integer_expression([node.args[2]], node.line)
                    argument_type = "i64"
                elif signature["argument"] == "ASSET":
                    asset_name = node.args[2]
                    if asset_name not in assets:
                        raise NumlicCompilerError("E4010NC", f"Unknown asset '{asset_name}'", node.line)
                    byte_length = len(assets[asset_name])
                    argument = next_temp()
                    emit(
                        f"{argument} = getelementptr inbounds [{byte_length} x i8], "
                        f"[{byte_length} x i8]* @nmc_asset_{asset_name}, i64 0, i64 0"
                    )
                    argument_type = "i8*"
                else:
                    token = node.args[2]
                    if literal_type(token) == "FLOAT":
                        argument = f"{float(token):.17e}"
                    else:
                        reference = variable_reference([token], state_name)
                        if reference is None:
                            raise NumlicCompilerError("E4008NC", f"Expected FLOAT argument for '{function_name}'", node.line)
                        owner, variable = reference
                        source_type = reference_type(owner, variable)
                        if source_type == "FLOAT":
                            argument = load_reference(owner, variable, "FLOAT")
                        elif source_type == "INT":
                            integer = load_reference(owner, variable, "INT")
                            argument = next_temp()
                            emit(f"{argument} = sitofp i64 {integer} to double")
                        else:
                            raise NumlicCompilerError("E4008NC", f"Expected numeric argument for '{function_name}'", node.line)
                    argument_type = "double"
                result = next_temp()
                return_type = "i64" if signature["result"] == "INT" else "double"
                emit(f"{result} = call {return_type} @{function_name}({argument_type} {argument})")
                if signature["result"] == "INT":
                    emit(f"call void @nmc_show_i64(i64 {result})")
                else:
                    emit(f"call void @nmc_show_f64(double {result})")
                return
            reference = variable_reference(node.args, state_name)
            if reference is not None:
                owner, variable = reference
                var_type = reference_type(owner, variable)
                if var_type is None:
                    raise NumlicCompilerError("E4010NC", f"Undefined variable or FIX '{variable}'", node.line)
                value = load_reference(owner, variable, var_type)
                if var_type == "TEXT":
                    emit(f"call void @nmc_show(i8* {value})")
                elif var_type == "FLOAT":
                    emit(f"call void @nmc_show_f64(double {value})")
                else:
                    emit(f"call void @nmc_show_i64(i64 {value})")
                return
            if len(node.args) == 1 and literal_type(node.args[0]) == "FLOAT":
                emit(f"call void @nmc_show_f64(double {float(node.args[0]):.17e})")
                return
            value = make_integer_expression(node.args, node.line)
            emit(f"call void @nmc_show_i64(i64 {value})")

        def case_value(arm):
            values = arm.args
            negative = len(values) == 2 and values[0] == "-"
            if negative:
                literal = values[1]
                sign = -1
            elif len(values) == 1:
                literal = values[0]
                sign = 1
            else:
                raise NumlicCompilerError("E2009NC", "CASE requires one integer value", arm.line)
            if re.fullmatch(r"\d[\d_]*", literal):
                value = sign * int(literal.replace("_", ""))
            elif sign == 1 and literal in constants and constants[literal]["type"] == "INT":
                value = int(constants[literal]["value"].replace("_", ""))
            else:
                raise NumlicCompilerError("E4008NC", "CASE value must be an INT literal or FIX constant", arm.line)
            if value < -(2**63) or value > 2**63 - 1:
                raise NumlicCompilerError("E4008NC", "CASE value is outside the INT range", arm.line)
            return value

        def emit_nodes(nodes):
            for node in nodes:
                if node.kind in ("NODE_FENCE_BLOCK", "NODE_SEC_BLOCK", "NODE_FIELD_BLOCK"):
                    if emit_nodes(node.children):
                        return True
                elif node.kind == "NODE_FIX_STMT":
                    continue
                elif node.kind == "NODE_SET_STMT":
                    emit_set(node)
                elif node.kind == "NODE_MOD_STMT":
                    var_type = state_variables[state_name][node.name]
                    target = global_name(state_name, node.name)
                    if var_type == "TEXT":
                        value = text_value(node.args, node.line)
                        emit(f"store i8* {value}, i8** {target}")
                    elif var_type == "FLOAT":
                        if len(node.args) == 1 and literal_type(node.args[0]) == "FLOAT":
                            value = f"{float(node.args[0]):.17e}"
                        else:
                            reference = variable_reference(node.args, state_name)
                            if reference is None:
                                raise NumlicCompilerError("E4008NC", f"Unsupported FLOAT value for '{node.name}'", node.line)
                            owner, variable = reference
                            if reference_type(owner, variable) != "FLOAT":
                                raise NumlicCompilerError("E4008NC", f"'{variable}' is not FLOAT", node.line)
                            value = load_reference(owner, variable, "FLOAT")
                        emit(f"store double {value}, double* {target}")
                    else:
                        value = make_integer_expression(node.args, node.line)
                        emit(f"store i64 {value}, i64* {target}")
                elif node.kind == "NODE_SHOW_STMT":
                    emit_show(node)
                elif node.kind == "NODE_TYPED_DECL":
                    continue
                elif node.kind == "NODE_SOCKET_STMT":
                    url = decode_string(node.args[0])
                    symbol = intern_string(url)
                    byte_len = len(url.encode("utf-8")) + 1
                    pointer = next_temp()
                    response = next_temp()
                    emit(f"{pointer} = bitcast [{byte_len} x i8]* {symbol} to i8*")
                    emit(f"{response} = call i8* @nmc_http_get(i8* {pointer})")
                    emit(f"call void @nmc_show(i8* {response})")
                    emit(f"call void @nmc_http_free(i8* {response})")
                elif node.kind == "NODE_SWITCH_STMT":
                    arms = [child for child in node.children if child.kind in ("NODE_CASE_ARM", "NODE_DEFAULT_ARM")]
                    cases = [(arm, case_value(arm)) for arm in arms if arm.kind == "NODE_CASE_ARM"]
                    if not cases:
                        raise NumlicCompilerError("E2009NC", "SWITCH requires at least one CASE", node.line)
                    values = [value for _, value in cases]
                    if len(values) != len(set(values)):
                        raise NumlicCompilerError("E2009NC", "Duplicate CASE value in SWITCH", node.line)
                    default_arm = next((arm for arm in arms if arm.kind == "NODE_DEFAULT_ARM"), None)
                    end_label = next_label("switch_end")
                    default_label = next_label("switch_default") if default_arm else end_label
                    case_labels = [(arm, value, next_label("switch_case")) for arm, value in cases]
                    switch_value = make_integer_expression(node.args, node.line)
                    emit(f"switch i64 {switch_value}, label %{default_label} [")
                    for _, value, label in case_labels:
                        emit(f"i64 {value}, label %{label}")
                    emit("]")
                    all_terminate = default_arm is not None
                    for arm, _, label in case_labels:
                        ir.append(f"{label}:")
                        terminated = emit_nodes(arm.children)
                        if not terminated:
                            emit(f"br label %{end_label}")
                        else:
                            all_terminate = all_terminate and terminated
                    if default_arm is not None:
                        ir.append(f"{default_label}:")
                        terminated = emit_nodes(default_arm.children)
                        all_terminate = all_terminate and terminated
                        if not terminated:
                            emit(f"br label %{end_label}")
                    if all_terminate:
                        return True
                    ir.append(f"{end_label}:")
                elif node.kind == "NODE_TRANS_STMT" and node.name in ids:
                    emit(f"call void @nmc_state_transition(i32 {ids[state_name]}, i32 {ids[node.name]})")
                    emit("call void @nmc_fence_exit(i64 %fence)")
                    emit(f"ret i32 {ids[node.name]}")
                    return True
            return False

        transitioned = emit_nodes(state.children)
        if not transitioned:
            emit("call void @nmc_fence_exit(i64 %fence)")
            emit("ret i32 0")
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
          SOCKET GET "https://example.com"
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
    assert "call i8* @nmc_http_get" in ir

    builtins = '''
ROOT STATE Builtins {
  INT count TO 5
  FLOAT ratio TO 3.25
  TEXT label TO "ready"
  FIX Pi TO 3.14159
  SET answer TO -7 \\ 3
  !FENCE
    SEC BuiltinOps rwt
      FIELD Run
        SWITCH count
          CASE 4
            SHOW "wrong"
          CASE 5
            SHOW ABS(-7) + MIN(3, 4) * MAX(1, 2)
          DEFAULT
            SHOW "default"
        END
        SHOW answer
        SHOW ratio
        SHOW Pi
        SHOW label
      N!!
    N!!
  N!!
}
'''
    parser = Parser("builtins.nmc", lex(builtins, "builtins.nmc"))
    builtins_ast = parser.parse()
    assert not parser.diagnostics, parser.diagnostics
    builtins_ir = emit_llvm_ir(builtins_ast)
    assert "switch i64 %t" in builtins_ir
    assert "call i64 @nmc_int_div_floor" in builtins_ir
    assert "call i64 @nmc_int_abs" in builtins_ir
    assert "@nmc.fix.Pi = internal constant double" in builtins_ir
    assert "@nmc.var.Builtins.ratio = internal global double 3.25000000000000000e+00" in builtins_ir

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

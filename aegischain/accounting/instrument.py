"""P3: AST instrumentation of skill / agent code.

Every `def` gets `_aegis_hit("<name>")` as its first statement and its body wrapped in
`try: ... finally: _aegis_exit("<name>")`. Both are host functions the sandbox loop answers
itself (never forwarded to the gateway), so the run knows which skill function is active
when a tool call happens, and how often each function ran.
"""
from __future__ import annotations

import ast

HIT, EXIT = "_aegis_hit", "_aegis_exit"


class _Counter(ast.NodeTransformer):
    def _wrap(self, node):
        self.generic_visit(node)
        name = node.name
        body = list(node.body)
        doc = []
        if body and isinstance(body[0], ast.Expr) and isinstance(getattr(body[0], "value", None), ast.Constant) \
                and isinstance(body[0].value.value, str):
            doc, body = [body[0]], body[1:]
        hit = ast.Expr(ast.Call(ast.Name(HIT, ast.Load()), [ast.Constant(name)], []))
        exit_ = ast.Expr(ast.Call(ast.Name(EXIT, ast.Load()), [ast.Constant(name)], []))
        node.body = doc + [ast.Try(body=[hit] + (body or [ast.Pass()]), handlers=[], orelse=[], finalbody=[exit_])]
        return node

    visit_FunctionDef = _wrap
    visit_AsyncFunctionDef = _wrap


def instrument(code: str) -> str:
    tree = ast.parse(code)
    tree = _Counter().visit(tree)
    return ast.unparse(ast.fix_missing_locations(tree))

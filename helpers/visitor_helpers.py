def handles(*kinds):
    """Decorator that registers a visitor handler method for the given pyslang node kinds."""
    def decorator(fn):
        fn._handles = kinds
        return fn
    return decorator


def build_lookup_table(visitor):
    """Build a {kind: handler_method} dispatch table from all @handles-decorated methods."""
    table = {}
    for name in dir(type(visitor)):
        method = getattr(type(visitor), name, None)
        if method is None:
            continue
        for kind in getattr(method, '_handles', ()):
            table[kind] = getattr(visitor, name)
    return table


def visit_with_table(symbol, lookup_table):
    """Adapter: calls symbol.visit(f) dispatching by node.kind via lookup_table dict."""
    import pyslang.ast as ps_ast

    def dispatcher(node):
        kind = getattr(node, 'kind', None)
        handler = lookup_table.get(kind)
        if handler is not None:
            return handler(node)
        return ps_ast.VisitAction.Advance

    symbol.visit(dispatcher)

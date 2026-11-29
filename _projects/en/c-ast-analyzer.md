---
title: "C AST Analyzer - Analyzing C Code Structure from JSON"
summary: "A C program that walks a pycparser-generated C AST (JSON) to extract function count, return types, parameters and if-counts, handling type chains and nested blocks with recursion"
type: other
role: "Solo"
period: "2026"
tags: ["C", "AST", "Recursion", "Parser"]
cat: re
order: 11
list_title: "C AST analyzer (JSON walk)"
kind: "tool"
finding: "Resolved TypeDecl→PtrDecl→IdentifierType type chains and nested blocks with recursion to extract function info"
key_num: "36"
key_label: "functions detected"
---

| Item | Detail |
|---|---|
| Language | C (using only the `json_c.h` API) |
| Input | AST (JSON) of C source produced by pycparser |
| Output | Function count; per function: return type, parameters, if-count |

## Overview
Parsing C source with pycparser yields an **AST as a JSON tree**. This program walks that JSON in C to extract how the compiler structures the code, using only the three functions `json_c.h` provides: `json_get`, `json_len`, `json_to_string`.

Every node carries its kind in `_nodetype`, so each function checks that type first.

## 1. Counting functions — the base traversal pattern
Iterate the top-level array `ext` and count nodes whose `_nodetype` is `FuncDef`. Every other function builds on this **iterate array → fetch node → stringify → compare** pattern.

```c
int count_functions(json_value ext) {
    int count = 0;
    for (int i = 0; i < json_len(ext); i++) {
        json_value node = json_get(ext, (void*)(long)i);
        const char* nt = json_to_string(json_get(node, "_nodetype"));
        if (nt && strcmp(nt, "FuncDef") == 0) count++;
    }
    return count;
}
```

Counting only `FuncDef` separates real function definitions from declaration-only `Decl` nodes.

## 2. Return types — recursion over a type chain
In pycparser a C return type is not a single value but a linked list: **`TypeDecl → (several PtrDecl/ArrayDecl) → IdentifierType`**. So it is resolved by recursing one `type` field at a time.

```c
void print_return_type(json_value t) {
    if (t.type != JSON_OBJECT) { printf("void"); return; }  // recursion end
    const char* nt = json_to_string(json_get(t, "_nodetype"));
    if (nt == NULL) { printf("void"); return; }

    if (strcmp(nt, "TypeDecl") == 0)  { print_return_type(json_get(t, "type")); return; }
    if (strcmp(nt, "PtrDecl") == 0)   { print_return_type(json_get(t, "type")); printf("*"); return; }
    if (strcmp(nt, "ArrayDecl") == 0) { print_return_type(json_get(t, "type")); printf("[]"); return; }
    if (strcmp(nt, "IdentifierType") == 0) {              // terminal node
        json_value names = json_get(t, "names");
        for (int i = 0; i < json_len(names); i++)
            printf("%s", json_to_string(json_get(names, (void*)(long)i)));
        return;
    }
    printf("void");
}
```

- `PtrDecl` prints the inner type first, then `*`; `ArrayDecl` appends `[]`.
- `IdentifierType`'s `names` is an array, so types like `["unsigned","int"]` are iterated and printed in order.
- `.type != JSON_OBJECT` uses the fact that `json_get` returns `JSON_UNDEFINED` for a missing field, as a **recursion-terminating guard**.

## 3. Parameters and variable names
Parameter types have the same structure as return types, so `print_return_type` is reused; variable names are a separate recursion that follows `type` until it finds `declname`.

```c
const char* find_declname(json_value t) {
    if (t.type != JSON_OBJECT) return "";
    json_value d = json_get(t, "declname");
    if (d.type == JSON_STRING) return json_to_string(d);   // found: stop
    json_value sub = json_get(t, "type");
    if (sub.type == JSON_UNDEFINED) return "";
    return find_declname(sub);
}
```

A function with no parameters has `args` recorded as `null`, so `json_get` returns `JSON_UNDEFINED`. Without guarding this, `json_len` could return `-1` on the wrong type, so `argsv.type == JSON_OBJECT` is checked first.

## 4. Counting ifs — full tree traversal
The only function that accepts **both arrays and objects** and does a depth-first full traversal, because fields like `block_items` and `stmts` are "arrays of statements".

```c
int count_if(json_value n) {
    if (n.type == JSON_ARRAY) {              // array: recurse each element
        int sum = 0;
        for (int i = 0; i < json_len(n); i++) sum += count_if(json_get(n, (void*)(long)i));
        return sum;
    }
    if (n.type != JSON_OBJECT) return 0;
    const char* nt = json_to_string(json_get(n, "_nodetype"));
    if (nt == NULL) return 0;
    if (strcmp(nt, "If") == 0)
        return 1 + count_if(json_get(n, "iftrue")) + count_if(json_get(n, "iffalse"));
    if (strcmp(nt, "Compound") == 0) return count_if(json_get(n, "block_items"));
    if (strcmp(nt, "While") == 0 || strcmp(nt, "For") == 0 || strcmp(nt, "DoWhile") == 0)
        return count_if(json_get(n, "stmt"));
    if (strcmp(nt, "Switch") == 0) return count_if(json_get(n, "stmt"));
    if (strcmp(nt, "Case") == 0 || strcmp(nt, "Default") == 0) return count_if(json_get(n, "stmts"));
    return 0;
}
```

- An `If` node counts itself as `1` and recurses `iftrue`/`iffalse`. If `iffalse` is an else-if chain, it contains another `If`, so the whole chain is counted correctly.
- Loops (`While`/`For`/`DoWhile`) and `Switch` do not count themselves; they only descend to find **ifs hidden inside**.
- `Case`/`Default` use `stmts` rather than `block_items`, so they are handled separately.

## 5. Result
```bash
gcc -Wall ast3.c -o ast3
./ast3 ast.json
```
On the test AST it detected **36 functions** and printed each one's return type, parameters and if-count.

## Takeaways

- **How a compiler represents code**: resolving a single return type means peeling back `TypeDecl-PtrDecl-ArrayDecl-IdentifierType` layers. C types are structured as a tree in a surprisingly detailed way.
- **Extending one pattern with recursion**: the base array-traversal pattern was extended recursively for nested cases (type chains, declname lookup), and `print_return_type` was reused for parameter types.
- **Defensive termination**: `json_get` returning `JSON_UNDEFINED` for missing fields served as the recursion-terminating condition.

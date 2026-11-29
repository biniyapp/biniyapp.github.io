---
title: "C AST 분석기 - JSON으로 표현된 C 코드 구조 분석"
summary: "pycparser가 만든 C 소스의 AST(JSON)를 C로 순회해 함수 개수·리턴 타입·파라미터·if 개수를 추출. 타입 체인과 중첩 블록을 재귀로 처리"
type: other
role: "개인"
period: "2026"
tags: ["C", "AST", "재귀", "파서"]
cat: re
order: 11
list_title: "C AST 분석기 (JSON 순회)"
kind: "tool"
finding: "TypeDecl→PtrDecl→IdentifierType로 이어지는 타입 체인과 중첩 블록을 재귀로 풀어 함수 정보를 추출"
key_num: "36"
key_label: "검출 함수 수"
---

| 항목 | 내용 |
|---|---|
| 언어 | C (`json_c.h` API만 사용) |
| 입력 | pycparser가 생성한 C 소스의 AST(JSON) |
| 출력 | 함수 개수, 각 함수의 리턴 타입·파라미터·if 개수 |

## 개요
C 소스를 pycparser로 파싱하면 **AST가 JSON 트리**로 나옵니다. 이 JSON을 C로 순회해, 컴파일러가 코드를 어떻게 구조화하는지 추출하는 프로그램입니다. `json_c.h`가 주는 `json_get`, `json_len`, `json_to_string` 세 함수만으로 전체 트리를 다뤘습니다.

모든 노드는 `_nodetype` 필드로 자신의 종류를 갖고 있어, 함수마다 먼저 이 타입을 확인하는 구조입니다.

## 1. 함수 개수 세기 — 기본 순회 패턴
AST 최상위 배열 `ext`를 순회하며 `_nodetype`이 `FuncDef`인 노드만 셉니다. 나머지 함수도 모두 이 **배열 순회 → 노드 꺼내기 → 문자열 변환 → 비교** 패턴을 바탕으로 합니다.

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

`FuncDef`만 세어, 선언만 있는 `Decl`과 실제 함수 정의를 구분합니다.

## 2. 리턴 타입 추출 — 타입 체인 재귀
C의 리턴 타입은 pycparser에서 단일 값이 아니라 **`TypeDecl → (PtrDecl/ArrayDecl 여러 겹) → IdentifierType`**으로 이어지는 연결 리스트 형태입니다. 그래서 `type` 필드를 한 단계씩 내려가는 재귀로 풉니다.

```c
void print_return_type(json_value t) {
    if (t.type != JSON_OBJECT) { printf("void"); return; }  // 재귀 종료
    const char* nt = json_to_string(json_get(t, "_nodetype"));
    if (nt == NULL) { printf("void"); return; }

    if (strcmp(nt, "TypeDecl") == 0)  { print_return_type(json_get(t, "type")); return; }
    if (strcmp(nt, "PtrDecl") == 0)   { print_return_type(json_get(t, "type")); printf("*"); return; }
    if (strcmp(nt, "ArrayDecl") == 0) { print_return_type(json_get(t, "type")); printf("[]"); return; }
    if (strcmp(nt, "IdentifierType") == 0) {              // 재귀 종료 지점
        json_value names = json_get(t, "names");
        for (int i = 0; i < json_len(names); i++)
            printf("%s", json_to_string(json_get(names, (void*)(long)i)));
        return;
    }
    printf("void");
}
```

- `PtrDecl`은 안쪽을 먼저 출력한 뒤 `*`를, `ArrayDecl`은 `[]`를 붙입니다.
- `IdentifierType`의 `names`는 배열이라 `["unsigned","int"]`처럼 여러 토큰이 올 수 있어 순회하며 출력합니다.
- `.type != JSON_OBJECT`는 `json_get`이 필드를 못 찾으면 `JSON_UNDEFINED`를 반환하는 점을 이용한 **무한 재귀 방지 종료 조건**입니다.

## 3. 파라미터와 변수명
파라미터 타입은 리턴 타입과 같은 구조라 `print_return_type`을 재사용하고, 변수명은 `declname`을 찾을 때까지 `type`을 따라 내려가는 별도 재귀로 분리했습니다.

```c
const char* find_declname(json_value t) {
    if (t.type != JSON_OBJECT) return "";
    json_value d = json_get(t, "declname");
    if (d.type == JSON_STRING) return json_to_string(d);   // 찾으면 종료
    json_value sub = json_get(t, "type");
    if (sub.type == JSON_UNDEFINED) return "";
    return find_declname(sub);
}
```

파라미터가 없는 함수는 `args`가 JSON에서 `null`이라 `json_get`이 `JSON_UNDEFINED`를 반환합니다. 이 경우를 분기로 거르지 않으면 `json_len`이 잘못된 타입에 `-1`을 반환할 수 있어, `argsv.type == JSON_OBJECT`를 먼저 확인합니다.

## 4. if 개수 세기 — 트리 완전 탐색
유일하게 **배열과 객체 두 타입을 모두 받아** 트리를 깊이 우선으로 완전 탐색하는 함수입니다. `block_items`, `stmts` 같은 필드가 "문장들의 배열"이기 때문입니다.

```c
int count_if(json_value n) {
    if (n.type == JSON_ARRAY) {              // 배열이면 각 원소 재귀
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

- `If` 노드는 자신을 `1`로 세고 `iftrue`/`iffalse`를 재귀합니다. `iffalse`가 else-if 체인이면 그 안에 또 `If`가 있어 체인 전체가 올바르게 계산됩니다.
- 반복문(`While`/`For`/`DoWhile`)과 `Switch`는 자신을 세지 않고 내부로만 들어가, **그 안에 숨은 if만** 찾습니다.
- `Case`/`Default`는 `Compound`와 달리 `block_items`가 아니라 `stmts`를 쓰므로 따로 처리했습니다.

## 5. 결과
```bash
gcc -Wall ast3.c -o ast3
./ast3 ast.json
```
테스트 AST에서 **총 36개의 함수**를 검출하고, 각 함수의 리턴 타입·파라미터·if 개수를 출력했습니다.

## 배운 점

- **컴파일러의 코드 표현**: 리턴 타입 하나를 알아내려 해도 `TypeDecl-PtrDecl-ArrayDecl-IdentifierType` 여러 겹을 벗겨야 합니다. C의 타입이 트리로 정교하게 구조화돼 있다는 것을 체감했습니다.
- **같은 패턴의 재귀 확장**: 기본 배열 순회 패턴을 여러 겹 중첩(타입 체인, declname 탐색)에 맞춰 재귀로 확장했고, `print_return_type`을 파라미터 타입에 재사용했습니다.
- **방어적 종료 조건**: `json_get`이 없는 필드에 `JSON_UNDEFINED`를 돌려주는 특성을 재귀 종료 조건으로 활용했습니다.

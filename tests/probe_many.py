#!/usr/bin/env python3
"""members.py 의 한도(MAX_SHARED, MAX_WALK)와 깊은 재귀를 보는 probe_many.js 를 만든다.

    python probe_many.py > probe_many.js

모양마다 한도 안의 것(few_...)과 넘는 것(many_...)을 하나씩 둔다. 안의 것은 이어지고 넘는 것은 이어지지 않아야 한다.
자식의 수에는 한도가 없으므로 many_children 은 이어져야 한다.
"""


def lines(text, count):
    """% 는 0부터, @ 는 그다음 번호."""
    return [text.replace("%", str(i)).replace("@", str(i + 1)) for i in range(count)]


def shape(*parts):
    print("(function () {")
    for p in parts:
        print("\n".join(p) if isinstance(p, list) else p)
    print("})();")


print("var createClass = globalThis.createClass, list = globalThis.list = [];")
for kind, count in ("few", 3), ("many", 110):
    # 메서드 표 하나를 여러 클래스에 넘긴다
    shape("var table = [{key: 'run', value: function KIND_table_run() { return this.end(); }},".replace("KIND", kind),
          "{key: 'end', value: function KIND_table_end() { return 1; }}];".replace("KIND", kind),
          lines("createClass(function KIND_T%() {}, table);".replace("KIND", kind), count))
    # 함수 하나를 여러 객체가 메서드로 쓴다. 부르는 메서드는 한 객체에만 있다
    shape("function KIND_shared_run() { return this.end(); }".replace("KIND", kind),
          "list.push({run: KIND_shared_run, end: function KIND_shared_end() { return 2; }});".replace("KIND", kind),
          lines("list.push({run: KIND_shared_run, other: %});".replace("KIND", kind), count))
for kind, count in ("few", 5), ("many", 310):
    # 상속이 길게 이어진다. 부르는 메서드는 맨 위에 있다
    shape("var k0 = {end: function KIND_chain_end() { return 3; }};".replace("KIND", kind),
          lines("var k@ = {a%: 1}; Object.assign(k@, k%);", count),
          "var last = {run: function KIND_chain_run() { return this.end(); }}; Object.assign(last, kCOUNT); list.push(last);"
          .replace("KIND", kind).replace("COUNT", str(count)))
    # 부모가 여럿이다. 부르는 메서드는 그 하나에 있다
    shape("var child = {run: function KIND_parents_run() { return this.end(); }};".replace("KIND", kind),
          "Object.assign(child, {end: function KIND_parents_end() { return 4; }});".replace("KIND", kind),
          lines("Object.assign(child, {b%: 1});", count), "list.push(child);")
    # 자식이 여럿이다. 부르는 메서드는 자식 하나에 있다
    shape("var parent = {run: function KIND_children_run() { return this.end(); }};".replace("KIND", kind),
          "list.push(Object.assign({end: function KIND_children_end() { return 5; }}, parent));".replace("KIND", kind),
          lines("list.push(Object.assign({c%: 1}, parent));", count))
# 다음 함수의 결과를 돌려주는 함수가 길게 이어진다
shape(lines("function f%() { return f@(); }", 400), "function f400() { return {end: function deep_end() { return 6; }}; }",
      "list.push(function deep_run() { return f0().end(); });")

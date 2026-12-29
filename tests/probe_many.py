#!/usr/bin/env python3
"""members.py 의 한도(MAX_SHARED, MAX_WALK), 깊은 재귀, 인자로 받은 부모의 판정을 보는 probe_many.js 를 만든다.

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
# 다음 함수의 결과를 돌려주는 함수가 길게 이어진다. flow.py 의 MAX_NESTED 보다 길어 따라가다 미뤄 두는 곳이 생긴다
DEEP = 1100
shape(lines("function f%() { return f@(); }", DEEP),
      "function fDEEP() { return {end: function deep_end() { return 6; }}; }".replace("DEEP", str(DEEP)),
      "list.push(function deep_run() { return f0().end(); });")

# ---- Object.create(부모) 의 부모가 하나로 정해지는가 (flow.py 의 _varies) ----
ANIMALS = """function Cat() { 'noinline'; this.cat = 1; }
Cat.prototype.KIND = function KIND_cat() { 'noinline'; return 'KIND cat'; };
function Dog() { 'noinline'; this.dog = 1; }
Dog.prototype.KIND = function KIND_dog() { 'noinline'; return 'KIND dog'; };"""
# 한 번만 부르는 함수지만 인자가 둘 중 하나다. 어느 부모인지 모르므로 잇지 않는다
shape("var flag = globalThis.flag;", ANIMALS.replace("KIND", "either"), """var Either = (function (Super) {
  'noinline';
  function Either() { 'noinline'; this.either = 1; }
  Either.prototype = Object.create(Super.prototype);
  return Either;
})(flag ? Cat : Dog);
list.push(function either_run() { return new Either().either(); });""")
# 인자를 안쪽 함수가 변수로 받아 쓴다. 부르는 클래스마다 제 부모로 이어진다
shape(ANIMALS.replace("KIND", "inner"), """function inherit(child, parent) {
  'noinline';
  function apply() { 'noinline'; child.prototype = Object.create(parent.prototype); }
  apply();
}
function Lion() { 'noinline'; this.lion = 1; }
inherit(Lion, Cat);
function Wolf() { 'noinline'; this.wolf = 1; }
inherit(Wolf, Dog);
list.push(function inner_lion_run() { return new Lion().inner(); }, function inner_wolf_run() { return new Wolf().inner(); });""")
# 부모가 든 변수에 함수가 아주 많이 담긴다. 하나로 정해지지 않으므로 잇지 않는다.
# 99개는 flow.py 의 MAX_TARGETS 를 딱 넘는 수다 (Base.prototype 값과 변수까지 세어 101). 98개면 이어진다
shape("var flag = globalThis.flag, Base;",
      "Base = function B0() { 'noinline'; }; Base.prototype.slot = function slot_base() { 'noinline'; return 'slot'; };",
      lines("if (flag === @) Base = function B@() { 'noinline'; };", 98), """var Slot = (function () {
  'noinline';
  function Slot() { 'noinline'; this.slot = 1; }
  Slot.prototype = Object.create(Base.prototype);
  return Slot;
})();
list.push(function slot_run() { return new Slot().slot(); });""")

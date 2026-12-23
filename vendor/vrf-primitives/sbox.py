"""Derives a Boolean circuit for the AES S-box (FIPS 197, 5.1.1). sbox.py rust and sbox.py lean print it, as src/aes.rs and
lean/ties/VrfRefine/Primitives/Proof/AesSbox.lean hold it, and sbox.py alone checks that both files do.

GF(256) has subfields GF(16) and GF(4). Split a byte a into two GF(16) halves, A and B. Its norm
d = a^17 lies in GF(16) and is a multiple of A*B plus a linear term; 1/a = a^16 / d is linear in
A/d and B/d. The same step one level down inverts d through its norm e = d^5 in GF(4), where
1/e = e^2 is linear. A product costs 9 ANDs in GF(16) and 3 in GF(4): 36 in all. Every wire is kept
as its truth table, so each linear layer, changes of basis included, is found by elimination.
"""
import sys
from functools import lru_cache, reduce
from itertools import combinations, product
from operator import xor
from pathlib import Path

EXP = [1]  # powers of the generator 3, modulo x^8 + x^4 + x^3 + x + 1
for _ in range(254):
    EXP.append(EXP[-1] ^ EXP[-1] << 1 ^ (0x11B if EXP[-1] & 0x80 else 0))
LOG = {a: k for k, a in enumerate(EXP)}
INVERSE = [0] + [next(b for b in EXP if (LOG[a] + LOG[b]) % 255 == 0) for a in range(1, 256)]
SBOX = [0x63 ^ sum((sum(b >> (k + j) % 8 & 1 for j in (0, 4, 5, 6, 7)) & 1) << k for k in range(8)) for b in INVERSE]
bits = lambda f: [sum((f[a] >> k & 1) << a for a in range(256)) for k in range(8)]  # 8 truth tables
INPUT, OUTPUT, ONES = bits(range(256)), bits(SBOX), (1 << 256) - 1
LINEAR = bits([v ^ 0x63 for v in SBOX])  # the S-box before its constant is added

@lru_cache(None)
def form(c, power, degree):
    """Truth table of the bit trace(3^c * a^power), the trace taken from GF(2^degree) to GF(2)."""
    trace = lambda k: sum(EXP[(k << j) % 255] & 1 for j in range(degree)) & 1
    return sum(trace(c + LOG[a] * power) << a for a in range(1, 256))

def coordinates(tables):
    """Write each table over the independent tables before it; an independent one is a new unit vector."""
    rows, out = [], []
    for f in tables:
        v = 0
        for row, w in rows:
            if f ^ row < f:
                f, v = f ^ row, v ^ w
        if f:
            rows.append((f, v ^ 1 << len(rows)))
            v = 1 << len(rows) - 1
        out.append(v)
    return out

@lru_cache(None)
def share(have, want):
    """XOR gates (pairs of vectors) reaching every vector wanted, by Boyar and Peralta's heuristic. far[v] is
    the fewest wires that sum to v; each new gate lowers the total distance most, ties going to the most uneven distances."""
    far = [0] + [99] * ((1 << max(have).bit_length()) - 1)
    add = lambda w: [d if d <= far[v ^ w] else far[v ^ w] + 1 for v, d in enumerate(far)]
    for w in have:
        far = add(w)
    have, gates = list(have), []
    def score(w):
        ds = [min(far[v], far[v ^ w] + 1) for v in want]
        return sum(ds), -sum(d * d for d in ds)
    while any(far[v] > 1 for v in want):
        sums = {a ^ b: (a, b) for a, b in combinations(have, 2) if far[a ^ b] == 2}
        w = next((v for v in want if far[v] == 2), 0) or min(sums, key=score)
        far = add(w)
        have.append(w), gates.append(sums[w])
    used = set(want)
    for a, b in reversed(gates):  # drop any gate that later choices made unnecessary
        used |= {a, b} if a ^ b in used else set()
    return [(a, b) for a, b in gates if a ^ b in used]

def build(lines, p, q, r=None, inner=None):
    """The circuit for one choice: A = trace(3^p a) and B = trace(3^q a) into GF(16), Karatsuba over
    three lines of GF(16) over GF(4), 1/d scaled by 3^r. Unchosen stages are left out, for costing."""
    gates, notes = [], {}  # a gate is (stage, operator, table, table); a wire is known by its table
    def gate(stage, op, a, b=ONES):
        gates.append((stage, op, a, b))
        return a & b if op == "&" else a ^ b
    def linear(stage, note, have, want):
        vs = coordinates(have + want)
        wire, notes[stage] = dict(zip(vs, have)), note
        for a, b in share(tuple(vs[:len(have)]), tuple(sorted(vs[len(have):]))):
            wire[a ^ b] = gate(stage, "^", wire[a], wire[b])
        return list(wire.values())
    def ands(stage, note, left, right):
        notes[stage] = note
        return [gate(stage, "&", a, b) for a, b in zip(left, right)]
    cs = [17 * line + 85 * k for line in lines for k in range(3)]
    A, B = [form(c + p, 1, 8) for c in cs], [form(c + q, 1, 8) for c in cs]
    top = linear("u", "Sums of bits of the halves A and B, and the linear part of the norm d.", INPUT, A + B)
    if inner:
        g, h, k, pick = inner  # C = trace(3^g d) and D = trace(3^h d) into GF(4); 1/e scaled by 3^(85k)
        AB = [a & b for a, b in zip(A, B)]
        # Of each bit of d, the part that is linear in the input; four of these span the rest.
        part = coordinates(INPUT + AB + [form(17 * j, 17, 4) for j in range(15)])[17:]
        part = [reduce(xor, (f for k, f in enumerate(INPUT) if part[j] >> k & 1)) for j in pick]
        linear("u", notes["u"], top, part)
        ands("m", "The nine products for A * B.", A, B)
        C, D = ([form(c + 85 * j, 17, 4) for j in range(3)] for c in (g, h))
        linear("d", "Sums of bits of the halves C and D of d.", AB + part, C + D)
        CD = ands("n", "The three products for C * D.", C, D)
        E = [form(85 * (j + k), 170, 2) for j in range(3)]
        linear("e", "Sums of bits of 1/e, where e is the norm of d.", C + D + CD, E)
        linear("v", "Sums of bits of 1/d.", ands("p", "The products for C/e and D/e.", C + D, E + E),
               [form(c + r, 238, 4) for c in cs])
    if r is not None:
        # The last layer maps 18 wires to 8. Share XORs in its transpose (8 to 18), then reverse every
        # wire: each gate there becomes the sum of the terms sent to it, passed on to its two operands.
        last = ands("q", "The products for A/d and B/d.", A + B, [form(c + r, 238, 4) for c in cs] * 2)
        rows = coordinates(last + LINEAR)[18:]
        assert coordinates(last)[17] == 1 << 17 and max(rows) < 1 << 18
        column = [sum((v >> j & 1) << k for k, v in enumerate(rows)) for j in range(18)]
        terms, notes["w"] = {}, "The inverse in the byte's own basis, and the affine map."
        def total(v):
            while len(terms[v]) > 1:
                terms[v].append(gate("w", "^", terms[v].pop(0), terms[v].pop(0)))
            return terms[v][0]
        for v, f in zip(column, last):
            terms.setdefault(v, []).append(f)
        for a, b in reversed(share(tuple(1 << k for k in range(8)), tuple(sorted(column)))):
            for v in (a, b):
                terms.setdefault(v, []).append(total(a ^ b))
        for k in [k for k in range(8) if total(1 << k) != OUTPUT[k]]:
            gate("w", "!", total(1 << k))
    return gates, notes

def search():
    """Fix the choices stage by stage, carrying the cheapest few forward."""
    best = lambda n, choices: sorted(choices, key=lambda c: len(build(*c)[0]))[:n]
    # Up to scaling there are two sets of three lines; p/q must lie outside GF(16), g/h outside GF(4).
    pairs = [(L, p, q) for L in ((0, 1, 2), (0, 1, 3)) for p, q in combinations(range(85), 2) if (p - q) % 17]
    pairs = best(800, pairs)
    ends = best(6, [c + (17 * r,) for c in pairs for r in range(5)])
    bases = [j for j in combinations(range(15), 4) if max(coordinates([form(17 * k, 17, 4) for k in j])) == 8]
    ends = best(4, [(L, p, q + 85 * k, r, (0, 17, 0, j)) for L, p, q, r in ends for k in range(3) for j in bases[::20]])
    splits = list(product(combinations(range(0, 255, 17), 2), range(3)))
    return best(1, [c[:4] + ((g, h, k, c[4][3]),) for c in ends for (g, h), k in splits if g < 85 and (g - h) % 85])[0]

gates, notes = build(*search())
# Name the wires, then run the named gates on all 256 bytes at once and compare with the definition.
name, value, text, count = {f: f"b{k}" for k, f in enumerate(INPUT)}, {f"b{k}": f for k, f in enumerate(INPUT)}, [], {}
for stage, op, a, b in gates:
    f = a & b if op == "&" else a ^ b
    new = f"r{OUTPUT.index(f)}" if f in OUTPUT else f"{stage}{count.setdefault(stage, 0)}"
    count[stage] = count.get(stage, 0) + (f not in OUTPUT)
    assert new not in value and f not in name
    a, b, name[f] = name[a], name.get(b), new
    value[new] = value[a] ^ ONES if op == "!" else value[a] & value[b] if op == "&" else value[a] ^ value[b]
    text.append((stage, new, f"!{a}" if op == "!" else f"{a} {op} {b}"))
assert [value[f"r{k}"] for k in range(8)] == OUTPUT and SBOX[0x53] == 0xED
result = ", ".join(f"r{k}" for k in range(8))
steps = [f"gate ({e.replace('^', '^^').replace('&', '&&')}) fun {w} =>" for _, w, e in text]
lean = ["def circuit (b0 b1 b2 b3 b4 b5 b6 b7 : Bool) : List Bool :="]
lean += ["  " + " ".join(steps[k:k + 3]) for k in range(0, len(steps), 3)] + [f"  [{result}]"]
rust = ["fn sbox(words: &mut [u128; 8]) {"]
rust += [f"    let (b{k}, b{k+1}, b{k+2}, b{k+3}) = (words[{k}], words[{k+1}], words[{k+2}], words[{k+3}]);" for k in (0, 4)]
for stage, w, e in text:
    rust += [f"    // {notes.pop(stage)}"] if stage in notes else []
    rust.append(f"    let {w} = {e};")
rust += [f"    *words = [{result}];", "}"]
if sys.argv[1:]:
    print(*{"rust": rust, "lean": lean}[sys.argv[1]], sep="\n")
else:
    here = Path(__file__).resolve().parent
    for lines, path in (rust, "src/aes.rs"), (lean, "../../lean/ties/VrfRefine/Primitives/Proof/AesSbox.lean"):
        assert "\n".join(lines) in (here / path).read_text(), path
    print("both files hold the circuit:", *(f"{sum(g[1] == op for g in gates)} {name}" for op, name in zip("^&!", ("XOR", "AND", "NOT"))))

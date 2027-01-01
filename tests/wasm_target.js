// Calls every export of tests/wasm_target.grace. `mod` and `assert` come from
// the test. The module may only ask the host for random bytes (hash seeds).
const names = WebAssembly.Module.imports(mod).map(i => i.module + '.' + i.name)
assert.deepEqual(names, ['grace.grace_js_random'])
const e = new WebAssembly.Instance(mod, {grace: {
    grace_js_random(ptr, length) {
        crypto.getRandomValues(new Uint8Array(e.memory.buffer, Number(ptr), Number(length)))
        return length
    }
}}).exports
const exported = Object.keys(e)
for (const name of [
    'private_fn', 'area', 'same', 'start', 'main',
    'str_bool_static', 'str_bool_owned', 'str_bool_branch', 'make_mixed_tuple', 'unit_id', 'id_of', 'make_outer',
]) assert(!exported.includes(name), name)

const range = n => [...Array(n).keys()]
const sum = list => list.reduce((a, b) => a + b, 0)
const joined = n => 'x' + range(n).map(i => i + '--').join('')
// Exports are called again and again on the same instance
for (let round = 0; round < 3; round++) {
    assert.equal(e.sum_vec(1000n), 499500n)
    assert.equal(e.floats(100n), 2475)
    assert.equal(e.structs(100n), 4975)
    assert.equal(e.bytes(1000n), BigInt(sum(range(1000).map(i => i & 255))))
    assert.equal(e.nested(50n), 1225n)
    assert.equal(e.text(50n), BigInt(joined(50).length))
    assert.equal(e.enums(), 30)
    assert.equal(e.closures(3n), 28n)
    assert.equal(e.drops(40n), 41n)
    assert.equal(e.consts(2n), 7259n)
    assert.equal(e.map(500n), 249001n)
    assert.equal(e.half(3), 1.5)
    assert.equal(e.half32(3), 1.5)
    assert.equal(e.flag(4n), 1n)
    assert.equal(e.flag(1n), 0n)
    assert.equal(e.nothing(1n), undefined)
    assert.equal(e.hidden_name(1n), 2n)
    assert.equal(e.tail(1000000n), 1n)
    assert.equal(e.generic(4n), 7n)
    assert.equal(e.tuple_str_bool(0n), 112466n)
    assert.equal(e.tuple_str_bool(1n), 221565n)
    assert.equal(e.tuple_str_bool(12n), 211576n)
    assert.equal(e.tuple_bind(0n), 12122n)
    assert.equal(e.tuple_bind(3n), 12158n)
    assert.equal(e.tuple_var_mut(3n), 11387n)
    assert.equal(e.tuple_var_mut(4n), 1507n)
    assert.equal(e.tuple_nested_wild(3n), 2660n)
    assert.equal(e.tuple_nested_wild(4n), 12871n)
    assert.equal(e.tuple_mixed(3n), 23)
    assert.equal(e.tuple_mixed(4n), 40.5)
    assert.equal(e.tuple_match_repro(0n), 410626n)
    assert.equal(e.tuple_match_repro(1n), 1500605n)
    assert.equal(e.tuple_match_repro(2n), 1510605n)
    assert.equal(e.tuple_match_patterns(0n, 0n), 2001n)
    assert.equal(e.tuple_match_patterns(0n, 7n), 2017n)
    assert.equal(e.tuple_match_patterns(5n, 0n), 1025n)
    assert.equal(e.tuple_match_patterns(4n, 4n), 1104n)
    assert.equal(e.tuple_match_patterns(9n, 3n), 1206n)
    assert.equal(e.tuple_match_patterns(2n, 8n), 1308n)
    assert.equal(e.tuple_for(0n), 0n)
    assert.equal(e.tuple_for(1n), 115n)
    assert.equal(e.tuple_for(4n), 546n)
    assert.equal(e.enum_unit_payload_match(0n), -1n)
    assert.equal(e.enum_unit_payload_match(1n), 10n)
    assert.equal(e.enum_unit_payload_match(2n), 20n)
    assert.equal(e.enum_nested_match(0n), -1n)
    assert.equal(e.enum_nested_match(1n), 11n)
    assert.equal(e.enum_nested_match(2n), 27n)
    assert.equal(e.enum_nested_match(3n), 23n)
    assert.equal(e.enum_nested_match(4n), 105n)
    assert.equal(e.enum_deep_match(0n), 0n)
    assert.equal(e.enum_deep_match(1n), 1n)
    assert.equal(e.enum_deep_match(2n), 17n)
    assert.equal(e.enum_deep_match(3n), 23n)
    assert.equal(e.enum_deep_match(4n), 35n)
    assert.equal(e.enum_in_tuple_match(0n, 1n), 4000n)
    assert.equal(e.enum_in_tuple_match(0n, 0n), 5000n)
    assert.equal(e.enum_in_tuple_match(1n, 1n), 1111n)
    assert.equal(e.enum_in_tuple_match(1n, 0n), 11n)
    assert.equal(e.enum_in_tuple_match(2n, 1n), 1027n)
    assert.equal(e.enum_in_tuple_match(2n, 0n), 27n)
    assert.equal(e.enum_in_tuple_match(3n, 1n), 1023n)
    assert.equal(e.enum_in_tuple_match(3n, 0n), 23n)
    assert.equal(e.enum_in_tuple_match(4n, 1n), 1105n)
    assert.equal(e.enum_in_tuple_match(4n, 0n), 105n)
}

// A failed check is a WebAssembly trap, and the instance stays usable
const traps = f => assert.throws(f, WebAssembly.RuntimeError)
traps(() => e.oob(1n))
traps(() => e.oob(-1n))
traps(() => e.consts(4n))
traps(() => e.div(1n, 0n))
traps(() => e.check(0n))
assert.equal(e.div(7n, 2n), 3n)
assert.equal(e.sum_vec(10n), 45n)

// Large allocations grow the memory, and freed memory is used again
const pages = () => e.memory.buffer.byteLength / 65536
const before = pages()
assert.equal(e.churn(3n, 20000000n), 21n)
const grown = pages()
assert(grown > before)
assert.equal(e.churn(100n, 20000000n), 700n)
assert.equal(e.churn(5000n, 3000n), 35000n)
assert.equal(e.churn(1000n, 300000n), 7000n)
for (let i = 0; i < 5000; i++) {
    e.nested(12n); e.text(10n); e.drops(10n); e.map(9n)
    e.tuple_str_bool(12n); e.tuple_var_mut(4n); e.tuple_nested_wild(4n)
    e.tuple_mixed(4n); e.tuple_match_repro(2n); e.tuple_for(4n)
    e.enum_nested_match(4n); e.enum_in_tuple_match(4n, 1n)
}
assert.equal(pages(), grown)

// Strings are NUL-terminated UTF-8 at an address
const greet = text => {
    const bytes = Buffer.from(text + '\0')
    const ptr = e.grace_alloc(BigInt(bytes.length))
    bytes.copy(Buffer.from(e.memory.buffer), Number(ptr))
    const result = e.greet(ptr)
    const memory = Buffer.from(e.memory.buffer)
    const out = memory.toString('utf8', Number(result), memory.indexOf(0, Number(result)))
    e.grace_free(ptr)
    e.grace_free(result)
    return out
}
for (let i = 0; i < 20000; i++) greet('a'.repeat(i % 300))
assert.equal(greet('w\u00f6rld'), 'hello w\u00f6rld')
assert.equal(pages(), grown)

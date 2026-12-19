#!/usr/bin/env bash
# Checks that FrodoKEM's operations, in both modules (bouncycastle_pqc::frodokem and
# bouncycastle_pqc::frodokem_lowmemory), do nothing that depends on their secrets, on the host,
# under valgrind memcheck, over dev_scripts/frodokem_ct_harness, which runs each operation through
# the public API and `hazmat` with the secrets left undefined. memcheck reports a conditional jump,
# a memory address or a system-call argument that depends on undefined bits. It does not report a
# select the compiler lowers to a conditional move or select instruction (cmov, csel), nor a value
# barrier removed where the compiler emits branch-free code anyway: removing `value_barrier` from
# decapsulation's comparison is not caught on arm64. What it checks is the code this build
# emitted, not that the source keeps it so. One scenario per process, over all eight parameter
# sets:
#
# - keygen, keygen-seed-out: KeyPairFromSeed::from_seed and from_seed_out, 𝑠 and 𝑠𝑒𝑒𝑑𝑆𝐸 of the
#   seed undefined (𝑧 is not: 𝑠𝑒𝑒𝑑A and A are public, so AES, whose key is 𝑠𝑒𝑒𝑑A, is not in the
#   secret path). keygen-rng, keygen-rng-out: KeyPairGenerator::generate and generate_out, the
#   same bytes drawn from an RNG that marks them undefined as it writes them; the -out forms
#   then take the public key through pub_key, after declassifying the key's 𝑝𝑘ℎ, which is
#   SHAKE256 of the public key alone. pub_key's filled-check, is_filled, reads 𝑝𝑘ℎ and nothing
#   else of the key and stops at its first nonzero byte, so its branches depend on public data;
#   the public key itself stays undefined.
# - encaps: hazmat encaps_with_randomness, 𝑢 undefined. encaps-rng, encaps-out:
#   EncapsulatingKey::encaps and encaps_out, 𝑢 drawn undefined from the RNG.
# - decaps, decaps-out: DecapsulatingKey::decaps and decaps_out of the case's ciphertext.
#   reject-c1, reject-c2, reject-salt, key: decaps of the reference witness's rejected
#   ciphertexts with c1, c2 or the salt changed, and (standard form) under its changed S^T. The
#   key's 𝑠 and S^T are undefined, or 𝑠 ‖ 𝑠𝑒𝑒𝑑𝑆𝐸 of the seed key: the sampler, Encode and
#   Decode, the re-encryption's comparison and the selection of 𝑘′ or 𝑠.
# - pub-key (standard form), consistency: pub_key and FrodoKEMTrait::keypair_consistency_check
#   on a key whose secret fields are undefined.
# - from-bytes, from-bytes-out, encode, encode-out, clone, eq, and for the seed key seed, pk,
#   encode-full-sk and encode-full-sk-out, over undefined secret fields.
#
# The entry points not run share a body with one that is: the encapsulator's encaps and
# encaps_out run encaps_pair and
# encaps_with_rng, as EncapsulatingKey::encaps and encaps_out do, and the decapsulator's decaps
# and decaps_out run decaps_pair and decaps_checked, as DecapsulatingKey's do; the seed key's
# pub_key is its pk.
#
# Every scenario must be clean (exit 0, no error context) and give the known answer, the
# shared secret, the public key or the encoding, which the harness declassifies after the
# operation and compares, so that a run down the wrong path fails. The public outputs are
# declassified before anything branches on them; nothing else is. The controls must be reported
# (exit 9), so that a memcheck that reports nothing is noticed: every scenario again with a
# branch on its still-undefined result, except pub-key and consistency, whose results do not
# depend on the secret; a sampler that indexes a table by an undefined value; and a comparison
# that stops at the first difference. A scenario or control missing from the output fails.
#
# Not covered: the verdicts a caller branches on by design (the pkh check of the decoders, and
# FrodoKEMTrait::keygen_from_seed_and_encoded, which is left out); instruction timing that
# depends on operand values, such as a multiply that is not fixed-latency on thumbv6m or
# riscv32i; any target or compiler it is not run on, since a pass on one says nothing of
# another; and a build with debug assertions on.
#
# Needs valgrind on Linux; on macOS, which has none, it prints a skip and exits 3, and on Linux
# a missing valgrind is exit 2. The harness build fetches its dependencies from crates.io
# (serde_json, through core-test-framework): with no network it needs a cargo registry that
# already holds them. It builds into the harness's own target/, whatever CARGO_TARGET_DIR says.
# The vectors are bc-test-data's FrodoKEM .rsp files, beside this repository.
#
#   sudo apt-get install valgrind
#   ./dev_scripts/check_frodokem_ct.sh
#   ./dev_scripts/check_frodokem_ct.sh --profile s   # one set per form at opt-level s, a report
set -uo pipefail

cd "$(dirname "$0")/frodokem_ct_harness"
profile=release
if [ "${1:-}" = --profile ]; then
    profile=${2:?--profile s or z}
fi

if ! command -v valgrind >/dev/null; then
    if [ "$(uname -s)" = Darwin ]; then
        echo "SKIPPED: no valgrind on this host, so nothing was checked"
        exit 3
    fi
    echo "FAIL: valgrind is not installed, so the memcheck run cannot be made"
    exit 2
fi

sets="976aes 976shake 1344aes 1344shake e976aes e976shake e1344aes e1344shake"
std_ops="keygen keygen-seed-out keygen-rng keygen-rng-out encaps encaps-rng encaps-out decaps decaps-out reject-c1 reject-c2 reject-salt key pub-key consistency from-bytes from-bytes-out encode encode-out clone eq"
low_ops="keygen keygen-seed-out keygen-rng keygen-rng-out encaps encaps-rng encaps-out decaps decaps-out reject-c1 reject-c2 reject-salt consistency from-bytes from-bytes-out encode encode-out clone eq seed pk encode-full-sk encode-full-sk-out"
# The standard form's expanded keys, which hold the public matrix A.
xstd_ops="keygen-seed-out keygen-rng-out encaps encaps-rng encaps-out decaps decaps-out reject-c1 reject-c2 reject-salt from-bytes clone"
# Scenarios whose result does not depend on the secret, and so have no control.
no_control="pub-key consistency"
if [ "$profile" != release ]; then
    sets=976shake
fi

scenarios=()
controls=(control.table-lookup control.early-exit)
for set in $sets; do
    for form in std low xstd; do
        case $form in std) ops=$std_ops ;; low) ops=$low_ops ;; xstd) ops=$xstd_ops ;; esac
        for op in $ops; do
            # eFrodoKEM has no salt.
            [ "$op" = reject-salt ] && [ "${set#e}" != "$set" ] && continue
            scenarios+=("$set.$form-$op")
            case " $no_control " in *" $op "*) ;; *) controls+=("control.$set.$form-$op") ;; esac
        done
    done
done

rm -rf target
if [ "$profile" = release ]; then
    cargo build -q --release --bin memcheck --target-dir target || exit 2
else
    CARGO_PROFILE_RELEASE_OPT_LEVEL=$profile cargo build -q --release --bin memcheck --target-dir target || exit 2
fi
mkdir -p target/memcheck

# Runs one name under memcheck, its log and exit status beside it.
one() {
    local rc=0
    valgrind -q --error-exitcode=9 --num-callers=30 --main-stacksize=67000000 \
        target/release/memcheck "$1" >"target/memcheck/$1.log" 2>&1 || rc=$?
    echo "$rc" >"target/memcheck/$1.rc"
}
export -f one
jobs=$(nproc 2>/dev/null || echo 4)
printf '%s\n' "${scenarios[@]}" "${controls[@]}" | xargs -P "$jobs" -I{} bash -c 'one {}'

status=0
contexts() {
    grep -cE '^==[0-9]+== (Conditional jump|Use of uninitialised|Syscall param|Invalid)' "$1" || true
}
for s in "${scenarios[@]}"; do
    log=target/memcheck/$s.log
    rc=$(cat "target/memcheck/$s.rc" 2>/dev/null || echo missing)
    n=$(contexts "$log")
    if [ "$rc" = 0 ] && [ "$n" -eq 0 ] && grep -qx "scenario $s: ok" "$log"; then
        echo "ok   $s"
    else
        echo "FAIL $s: exit $rc, $n error context(s)"
        cat "$log"
        status=1
    fi
done
for c in "${controls[@]}"; do
    log=target/memcheck/$c.log
    rc=$(cat "target/memcheck/$c.rc" 2>/dev/null || echo missing)
    n=$(contexts "$log")
    if [ "$rc" = 9 ] && [ "$n" -gt 0 ] && grep -qx "control $c: ran" "$log"; then
        echo "ok   $c: reported ($n error context(s))"
    else
        echo "FAIL $c: exit $rc, $n error context(s): nothing was reported where something must be, so a clean run proves nothing"
        cat "$log"
        status=1
    fi
done
ran=$(find target/memcheck -name '*.rc' | wc -l)
expected=$((${#scenarios[@]} + ${#controls[@]}))
if [ "$ran" -ne "$expected" ]; then
    echo "FAIL: $ran of $expected scenarios and controls ran"
    status=1
fi
echo "$profile: ${#scenarios[@]} scenarios, ${#controls[@]} controls, $ran run"
if [ "$profile" != release ]; then
    echo "(opt-level $profile: a report, not a check)"
    exit 0
fi
exit $status

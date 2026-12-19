#!/usr/bin/env bash
# Checks that FrodoKEM's sampler, decapsulation's comparison and its selection of 𝑘′ or 𝑠 compile
# to no conditional branch other than a loop's, and to no call, multiply or divide, on
# thumbv6m-none-eabi and riscv32i-unknown-none-elf, the targets where a compare may become a
# branch and a multiply a variable-time routine. It builds dev_scripts/frodokem_ct_asm_harness,
# which holds copies of the three bodies, with the nightly toolchain and -Zbuild-std=core, as
# check_aes_ct_asm.sh does, and reads the assembly.
#
# First a guard, which fails before any assembly is read: each copied statement must appear in the
# library exactly the pinned number of times, after whitespace is normalised (the comparison
# statement over c1 and the one over c2 once each, and the two lines of the selection once each, in
# both forms' frodokem.rs; sample's whole definition in aux_functions.rs and each 𝑇𝜒 table in
# params.rs once), and in the harness; and no other assignment to `diff` may exist in either
# frodokem.rs, so that a comparison site written differently is not missed.
#
# Then, in release (the gate), every checked body must be found and not empty, and hold no call
# (bl, blx, jal, jalr, call, tail, or a branch to another symbol), no multiply or divide, and no
# conditional branch but backward ones, loop back-edges; the comparison at FrodoKEM-976's size,
# whose loops stay loops, must hold exactly the number of conditional branches pinned below for
# the target. If LLVM lays a loop out with a forward exit test this fails, and the pinned number is
# reviewed by a person, not relaxed. The controls must each show a forward conditional branch on
# each target: the sampler as a search that stops early, the comparison with an early exit (with
# strictly more conditional branches than the checked one at FrodoKEM-976's size), and the
# selection as an `if`. The comparison with the barrier removed is reported with its counts and
# required neither way. At opt-levels s and z, as a report, the same rules hold, except that a
# call is followed into its callee, in the harness's assembly or that of bouncycastle_utils or
# core, and the callee judged by them in turn; a callee whose body is not found fails. One part of
# s and z is a check, not a report: there `sample` is out of line, and the sampler's bodies, its
# callees included, must hold exactly the number of forward conditional branches pinned below,
# the loop's test for the end of 𝑇𝜒, which is public; a branch on 𝑡 adds one. At s and z the
# "find" lines for frodo_select_24 and frodo_select_32 are the zip iterator's length test and
# loop exit, on the public 24- or 32-byte length, and, at z, the `memcpy` it calls for the copy
# of a public length. The script ends with the number of failed checks and their lines.
#
# Expected result: exit 0 on both targets. The selection rows read the library's
# `Condition::<u32>::is_zero` and `select` in place, which main's own check
# (dev_scripts/check_ct_asm.sh) does not: it checks the helpers alone, not the code around them.
#
# Limits: it checks the copies' code at a wrapper's call site, not inside decaps_internal_out's
# frame, so a change in the surrounding code that alters how LLVM schedules the inlined loop is not
# seen. Nothing runs, so a secret-dependent memory index would not be seen (none of the three
# bodies has one; check_frodokem_ct.sh covers that kind on arm64 and x86-64 under memcheck). It is
# about the nightly it prints: a pass says nothing of another compiler. It needs nightly with
# rust-src and the network (or a cargo cache) for -Zbuild-std.
#
#   rustup toolchain install nightly --profile minimal --component rust-src
#   ./dev_scripts/check_frodokem_ct_asm.sh                 # thumbv6m-none-eabi riscv32i-unknown-none-elf
#   ./dev_scripts/check_frodokem_ct_asm.sh thumbv6m-none-eabi
set -uo pipefail

repo="$(cd "$(dirname "$0")/.." && pwd)"
cd "$repo/dev_scripts/frodokem_ct_asm_harness"
TARGETS=${*:-"thumbv6m-none-eabi riscv32i-unknown-none-elf"}
status=0
# The lines of the failed checks, printed again at the end.
failed_checks=()
fail() { echo "$1"; failed_checks+=("$1"); }
# A failure at opt-level 3 is a check's; at s and z, a report's, printed as "find" and not
# counted.
report_or_fail() { if [ "$level" = 3 ]; then fail "$1"; else echo "find${1#FAIL}"; fi; }
# Counts the FAIL lines of file $1 as failed checks.
record() { local line; while IFS= read -r line; do failed_checks+=("$line"); done < <(grep -E '^FAIL ' "$1"); }
summary() {
    echo "${#failed_checks[@]} failed check(s)"
    local line
    for line in "${failed_checks[@]+"${failed_checks[@]}"}"; do echo "  $line"; done
}
echo "toolchain: $(rustc +nightly -V); $(rustc +nightly -vV | grep -E '^LLVM version')"

# --- The guard -------------------------------------------------------------------------------

std_rs=$repo/crypto/pqc/src/frodokem/frodokem.rs
low_rs=$repo/crypto/pqc/src/frodokem_lowmemory/frodokem.rs
aux_rs=$repo/crypto/pqc/src/frodokem_common/aux_functions.rs
params_rs=$repo/crypto/pqc/src/frodokem_common/params.rs
harness_rs=src/lib.rs

# A file, or text on stdin, with every run of whitespace made one space.
norm() { tr -s '[:space:]' ' ' <"${1:-/dev/stdin}"; }
# How often the normalised text $2 occurs in file $1, normalised.
occurs() { norm "$1" | grep -oF -- "$(printf '%s' "$2" | norm)" | wc -l | tr -d ' '; }
# Item $2 of file $1, from the line that starts it to the first line at its indentation that closes
# it (a `}` or `];`).
item() {
    awk -v start="$2" 'index($0, start) == 1 { on = 1 } on { print } on && /^(}|.*];)$/ { exit }' "$1"
}
guard() { # file, text, expected count, what
    local n
    n=$(occurs "$1" "$2")
    if [ "$n" -ne "$3" ]; then
        fail "FAIL guard: $4 occurs $n time(s) in ${1#"$repo"/}, not $3"
        status=1
    else
        echo "ok   guard: $4, $3 time(s) in ${1#"$repo"/}"
    fi
}

cmp_c1='diff = value_barrier(diff | (b ^ packed_coeff(c1, idx)) as u32);'
cmp_c2='diff = value_barrier(diff | (c ^ packed_coeff(c2, idx)) as u32);'
sel_mask='let take_k_prime = Condition::<u32>::is_zero(diff);'
sel_byte='let byte = take_k_prime.select(kp as u32, s as u32) as u8;'
for f in "$std_rs" "$low_rs"; do
    guard "$f" "$cmp_c1" 1 "the comparison over c1"
    guard "$f" "$cmp_c2" 1 "the comparison over c2"
    guard "$f" "$sel_mask" 1 "the selection's mask"
    guard "$f" "$sel_byte" 1 "the selection of each byte"
    # Every assignment to `diff`, compound or not, and its one declaration.
    n=$(grep -cE '(^|[^[:alnum:]_.])diff[[:space:]]*([-+*/%&|^]|<<|>>)?=[^=]' "$f" || true)
    d=$(grep -cE 'let mut diff = 0u32;' "$f" || true)
    if [ "$n" -ne 3 ] || [ "$d" -ne 1 ]; then
        fail "FAIL guard: ${f#"$repo"/} assigns diff $n time(s) with $d declaration(s), not the declaration and the two comparison statements"
        status=1
    else
        echo "ok   guard: ${f#"$repo"/} assigns diff only in the two comparison statements"
    fi
done
for s in "$cmp_c1" "$cmp_c2" "$sel_mask" "$sel_byte"; do
    guard "$harness_rs" "$s" 1 "the harness's copy of \`$s\`"
done
for spec in "$aux_rs|pub(crate) fn sample(|sample" "$aux_rs|pub(crate) fn packed_coeff(|packed_coeff" \
    "$params_rs|const T_CHI_976|T_CHI_976" "$params_rs|const T_CHI_1344|T_CHI_1344"; do
    IFS='|' read -r f start what <<<"$spec"
    text=$(item "$f" "$start")
    if [ -z "$text" ]; then
        fail "FAIL guard: $what not found in ${f#"$repo"/}"
        status=1
        continue
    fi
    guard "$f" "$text" 1 "$what's whole definition"
    guard "$harness_rs" "$text" 1 "the harness's copy of $what"
done
if [ "$status" -ne 0 ]; then
    echo "FAIL: the guard failed, so the harness's copies are not the library's code; no assembly was read"
    summary
    exit 1
fi

# --- The assembly ----------------------------------------------------------------------------

checked="frodo_sample_976 frodo_sample_1344 frodo_compare_small frodo_compare_976 frodo_select_24 frodo_select_32"
controls="frodo_sample_976_search frodo_compare_small_early_exit frodo_compare_976_early_exit frodo_select_24_if"
reported="frodo_compare_small_plain frodo_compare_976_plain"
# The conditional branches the comparison at FrodoKEM-976's size holds in release: its two loops'
# back-edges.
pinned_976() {
    case "$1" in
        thumbv6m-none-eabi) echo 2 ;;
        riscv32i-unknown-none-elf) echo 2 ;;
        *) echo none ;;
    esac
}

# The assembly file under $2 that defines symbol $1. A symbol local to its file (the outliner's
# OUTLINED_FUNCTION_<n>, which every crate's file may have) is looked for only in $3, the file of
# the body that names it.
where() {
    local sym=$1 dir=$2 hint=${3:-}
    case "$sym" in
        OUTLINED_FUNCTION_* | .L*) [ -n "$hint" ] && grep -qE "^$sym(:| = )" "$hint" && echo "$hint" ;;
        *) grep -lE "^$sym(:| = )" "$dir"/*.s 2>/dev/null | head -n 1 ;;
    esac
}

# The definition of symbol $1 in file $2, an alias followed: its lines from the label to
# `.Lfunc_end`, labels included, directives and comments dropped.
body_in() {
    local sym=$1 file=$2 target
    target=$(sed -nE "s/^$sym = ([[:alnum:]_.\$]+)$/\1/p" "$file" | head -n 1)
    if [ -n "$target" ]; then
        body_in "$target" "$file"
        return
    fi
    awk -v s="$sym:" '$0 == s { on = 1; next } on && /^\.Lfunc_end/ { exit } on' "$file" |
        grep -vE '^\s*(\.[a-z_]|@|#|//)' | grep -vE '^\s*$'
}

# The definition of symbol $1 in the assembly under $2.
body() {
    local file
    file=$(where "$1" "$2")
    [ -n "$file" ] && body_in "$1" "$file"
}

# Judges a body on stdin for target $1: prints one line per finding, "fwd", "bwd", "mul", "div",
# "call <symbol>", and "ins" for each instruction.
judge() {
    awk -v t="$1" '
    function local(s) { return s ~ /^\.L/ }
    /^[^ \t].*:$/ { l = $0; sub(/:$/, "", l); seen[l] = 1; next }
    {
        op = $1; tgt = $NF; gsub(/,/, "", tgt); print "ins"
        if (t ~ /^thumb/) {
            if (op ~ /^b(eq|ne|cs|hs|cc|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le)(\.[nw])?$/ || op ~ /^cbn?z$/) print ((tgt in seen) ? "bwd" : "fwd")
            else if (op ~ /^(bl|blx)$/) print "call " tgt
            else if (op ~ /^b(\.[nw])?$/ && !local(tgt)) print "call " tgt
            else if (op ~ /^(mul|muls|smull|umull|smlal|umlal|mla|mls)$/) print "mul"
            else if (op ~ /^(sdiv|udiv)$/) print "div"
        } else {
            if (op ~ /^b(eq|ne|lt|ge|ltu|geu|gt|le|gtu|leu|nez|eqz|lez|gez|ltz|gtz)$/) print ((tgt in seen) ? "bwd" : "fwd")
            else if (op ~ /^(call|tail)$/) print "call " tgt
            else if (op ~ /^(jal|jalr)$/) print "call " tgt
            else if (op == "j" && !local(tgt)) print "call " tgt
            else if (op ~ /^(mul|mulh|mulhu|mulhsu)$/) print "mul"
            else if (op ~ /^(div|divu|rem|remu)$/) print "div"
        }
    }'
}

# The forward conditional branches the sampler's bodies hold at opt-level s or z, its callees
# included: the loop's test for the end of 𝑇𝜒.
pinned_sample_fwd() {
    case "$1" in
        thumbv6m-none-eabi | riscv32i-unknown-none-elf) echo 1 ;;
        *) echo none ;;
    esac
}

# The symbol in the assembly under $2 whose name holds the harness item $1.
symbol() { grep -ohE "^_[[:alnum:]_]*[0-9]$1(:| = )" "$2"/*.s 2>/dev/null | head -n 1 | sed -E 's/(:| = )$//'; }

# Checks symbol $1 for target $2 in the assembly under $3; $4 is "ban" (a call fails) or "follow"
# (a call is judged in its callee, and a fault is printed as "find", for the report). Prints a
# verdict line per symbol visited and returns 1 on a fault. Visited symbols are kept in the file
# $5; the forward conditional branches of every body visited are added to FWD_SUM.
check() {
    local bad=FAIL sym=$1 t=$2 dir=$3 mode=$4 seen=$5 name=$6 hint=${7:-} file b j n fwd bwd mul div calls fault=0
    [ "$mode" = follow ] && bad=find
    file=$(where "$sym" "$dir" "$hint")
    grep -qxF "$file $sym" "$seen" && return 0
    echo "$file $sym" >>"$seen"
    b=$([ -n "$file" ] && body_in "$sym" "$file")
    if [ -z "$b" ]; then
        echo "$bad $t $name: no body for $sym in the assembly"
        return 1
    fi
    j=$(printf '%s\n' "$b" | judge "$t")
    n=$(grep -c '^ins' <<<"$j")
    fwd=$(grep -c '^fwd' <<<"$j")
    FWD_SUM=$((FWD_SUM + fwd))
    bwd=$(grep -c '^bwd' <<<"$j")
    mul=$(grep -c '^mul' <<<"$j")
    div=$(grep -c '^div' <<<"$j")
    calls=$(sed -n 's/^call //p' <<<"$j" | sort -u)
    if [ "$n" -le 1 ]; then
        echo "$bad $t $name: found but empty ($n instruction(s))"
        return 1
    fi
    if [ "$fwd" -ne 0 ] || [ "$mul" -ne 0 ] || [ "$div" -ne 0 ]; then
        echo "$bad $t $name: $fwd forward conditional branch(es), $mul multiply, $div divide in $n instructions"
        printf '%s\n' "$b" | grep -nE '^\s*(b(eq|ne|cs|hs|cc|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le|ltu|geu|gtu|leu|nez|eqz|lez|gez|ltz|gtz)(\.[nw])?|cbn?z|mul[a-z]*|[su]div|divu?|remu?)\s' || true
        fault=1
    fi
    if [ -n "$calls" ]; then
        if [ "$mode" = ban ]; then
            echo "$bad $t $name: calls $(tr '\n' ' ' <<<"$calls")"
            fault=1
        else
            echo "     $t $name: calls $(tr '\n' ' ' <<<"$calls")(followed)"
            for c in $calls; do
                check "$c" "$t" "$dir" "$mode" "$seen" "$name -> ${c:0:60}" "$file" || fault=1
            done
        fi
    fi
    [ "$fault" -eq 0 ] && echo "ok   $t $name: no forward branch, call, multiply or divide in $n instructions ($bwd backward)"
    LAST_COUNTS="$fwd $bwd"
    return $fault
}

for t in $TARGETS; do
    case "$t" in
        thumb* | riscv*) ;;
        *) echo "no mnemonic table for $t"; exit 2 ;;
    esac
    for level in 3 s z; do
        rm -rf target
        # Every crate's assembly, the dependencies' included, one file per crate.
        if ! CARGO_PROFILE_RELEASE_OPT_LEVEL=$level CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1 \
            RUSTFLAGS="--emit=asm,link" cargo +nightly build -q --release --target "$t" \
            -Zbuild-std=core --config 'build.build-dir="target"'; then
            fail "FAIL $t opt-level $level: the build failed"
            summary
            exit 2
        fi
        dir=$(dirname "$(find target -name 'frodokem_ct_asm_harness-*.s' -path "*$t*" | head -n 1)")
        if [ ! -d "$dir" ] || [ -z "$(symbol frodo_select_24 "$dir")" ]; then
            fail "FAIL $t opt-level $level: no harness assembly under $(pwd)/target"
            summary
            exit 2
        fi
        if [ "$level" = 3 ]; then mode=ban; tag="$t"; else mode=follow; tag="$t (opt-level $level, report)"; fi
        seen=$(mktemp)
        lines=$(mktemp)
        lvl=0
        for f in $checked; do
            sym=$(symbol "$f" "$dir")
            if [ -z "$sym" ]; then
                report_or_fail "FAIL $tag $f: not found in the assembly (renamed or inlined?), nothing was checked"
                lvl=1
                continue
            fi
            : >"$seen"
            FWD_SUM=0
            check "$sym" "$tag" "$dir" "$mode" "$seen" "$f" >"$lines" || lvl=1
            cat "$lines"
            [ "$level" = 3 ] && record "$lines"
            # At s and z, the sampler's forward branches against the pin: a check, not a report.
            if [ "$level" != 3 ] && [ "${f#frodo_sample_}" != "$f" ]; then
                want=$(pinned_sample_fwd "$t")
                if [ "$FWD_SUM" != "$want" ]; then
                    fail "FAIL $t opt-level $level $f: $FWD_SUM forward conditional branch(es) with its callees, the pinned number is $want: a branch on 𝑡, or a new layout to review by hand"
                    status=1
                else
                    echo "ok   $t opt-level $level $f: $FWD_SUM forward conditional branch(es) with its callees, as pinned (the loop's end test)"
                fi
            fi
            if [ "$f" = frodo_compare_976 ] && [ "$level" = 3 ]; then
                read -r fwd bwd <<<"$LAST_COUNTS"
                want=$(pinned_976 "$t")
                cmp976=$((fwd + bwd))
                if [ "$cmp976" != "$want" ]; then
                    report_or_fail "FAIL $tag $f: $cmp976 conditional branch(es), the pinned number is $want: review the layout by hand"
                    lvl=1
                else
                    echo "ok   $tag $f: $cmp976 conditional branches, as pinned"
                fi
            fi
        done
        # The controls, each on this target: a forward conditional branch, and for the comparison
        # at 976's size strictly more conditional branches than the checked one.
        for f in $controls; do
            sym=$(symbol "$f" "$dir")
            j=$( [ -n "$sym" ] && body "$sym" "$dir" | judge "$t")
            fwd=$(grep -c '^fwd' <<<"$j")
            all=$(grep -cE '^(fwd|bwd)' <<<"$j")
            if [ -z "$sym" ]; then
                report_or_fail "FAIL $tag $f: control not found in the assembly"
                lvl=1
            elif [ "$fwd" -eq 0 ]; then
                report_or_fail "FAIL $tag $f: the control shows no forward conditional branch, so a clean body proves nothing"
                lvl=1
            elif [ "$f" = frodo_compare_976_early_exit ] && [ "$level" = 3 ] && [ "$all" -le "${cmp976:-0}" ]; then
                report_or_fail "FAIL $tag $f: $all conditional branch(es), not more than the checked comparison's $cmp976"
                lvl=1
            else
                echo "ok   $tag $f: control shows $fwd forward conditional branch(es) ($all in all)"
            fi
        done
        for f in $reported; do
            sym=$(symbol "$f" "$dir")
            j=$( [ -n "$sym" ] && body "$sym" "$dir" | judge "$t")
            echo "     $tag $f: barrier removed, $(grep -c '^fwd' <<<"$j") forward and $(grep -c '^bwd' <<<"$j") backward conditional branch(es), $(grep -c '^call' <<<"$j") call(s) (reported, not required)"
        done
        rm -f "$seen" "$lines"
        if [ "$level" = 3 ]; then
            [ "$lvl" -ne 0 ] && status=1
        elif [ "$lvl" -ne 0 ]; then
            echo "     $tag: findings above (a report, not a check)"
        fi
    done
done
summary
exit $status

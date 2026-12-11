#!/usr/bin/env bash
# Checks that the straight-line constant-time helpers of `bouncycastle-utils` (`ct::Condition`'s
# constructors, combining operators and consumers) and `nat`'s carries compile to no
# conditional branch on 32-bit targets with no conditional move, where the compiler otherwise
# turns a mask it recognises as a comparison back into a branch on the secret. Each is checked
# on its own, over arguments the optimiser knows nothing of: not the helpers that loop over a
# list, a slice or an array, and not what a caller's surrounding code compiles to.
# Builds dev_scripts/ct_harness with the nightly toolchain and `-Zbuild-std=core` (the targets
# have no shipped `core`) at each optimisation level, emits the assembly and reads every
# probe of the harness and every function it calls, in `bouncycastle_utils` or among the
# pieces the compiler moves out of them when optimising for size: none may hold a conditional
# branch (a `nat` function built for size may hold its loop's two, which is a count and
# not a proof of what they test), a call may go only to a function that is then checked too
# or to a memory copy or clear (whose lengths are public), every probe of the harness must be
# found, as a body or as another name for an identical one (an empty file would pass
# vacuously), and the `plain_` controls must show the branch, so that a pattern that matches
# nothing is noticed. Targets may be given as arguments.
#
#   rustup toolchain install nightly --profile minimal --component rust-src
#   ./dev_scripts/check_ct_asm.sh                 # thumbv6m-none-eabi riscv32i-unknown-none-elf
#   ./dev_scripts/check_ct_asm.sh thumbv6m-none-eabi
#   OPT_LEVELS="3" ./dev_scripts/check_ct_asm.sh  # default: 3 s z
set -euo pipefail

cd "$(dirname "$0")/ct_harness"
TARGETS=${*:-"thumbv6m-none-eabi riscv32i-unknown-none-elf"}
OPT_LEVELS=${OPT_LEVELS:-"3 s z"}
PROBES=$(sed -nE 's/^pub fn ((ct|nat)_[a-z0-9_]+).*/\1/p' src/lib.rs)
status=0

for t in $TARGETS; do
    case "$t" in
        thumb*|arm*)
            branch='^[ \t]+(b(eq|ne|cs|hs|cc|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le)|cbz|cbnz|it[te]*)[ \t]'
            call='^[ \t]+(bl|blx)[ \t]'
            controls='plain_is_zero_i32 plain_is_zero_i64 plain_sub' ;;
        riscv*)
            branch='^[ \t]+b(eq|ne|lt|ge|ltu|geu|gt|le|gtu|leu|nez|eqz|lez|gez|ltz|gtz)[ \t]'
            call='^[ \t]+(call|jal|jalr|tail)[ \t]'
            controls='plain_is_zero_i32 plain_is_zero_i64 plain_add plain_sub' ;;
        *) echo "no mnemonic table for $t"; exit 2 ;;
    esac

    for opt in $OPT_LEVELS; do
        case "$opt" in [0-9]) level=$opt ;; *) level="\"$opt\"" ;; esac
        rm -rf target
        # `--emit asm` writes beside the intermediate artifacts, which newer cargo keeps in a
        # build directory separate from the target directory; pinning both to `target` keeps
        # the file findable on every cargo.
        # The assembly of both crates: what is not inlined into the harness is a function
        # of `bouncycastle-utils`' own object.
        cargo +nightly build --quiet --release --target "$t" -Zbuild-std=core \
            --config 'build.build-dir="target"' --config "profile.release.opt-level=$level" \
            --config 'build.rustflags=["--emit", "asm"]'
        harness=$(find target -path "*$t*" -name 'ct_harness-*.s' | head -n 1)
        utils=$(find target -path "*$t*" -name 'bouncycastle_utils-*.s' | head -n 1)
        if [ -z "$harness" ] || [ -z "$utils" ]; then
            echo "FAIL $t -O$opt: the assembly of the two crates is not under $(pwd)/target"
            exit 2
        fi

        # One line per function: its symbol, its conditional branches, and the symbols it
        # calls. A function runs from its label to `.Lfunc_end`; one that the compiler found
        # identical to another is `name = other`, and is listed as calling it. The pieces
        # moved out of functions are numbered from zero in each file, so each file's are
        # given its own prefix.
        functions() {
            awk -v branch="$branch" -v call="$call" -v tag="$1" '
                function own(sym) { sub(/^OUTLINED_FUNCTION_/, tag "_OUTLINED_FUNCTION_", sym); return sym }
                /^[_A-Za-z][A-Za-z0-9_.$]* = / && !on { print own($1), 0, own($3); next }
                /^[_A-Za-z][A-Za-z0-9_.$]*:/ && !on { name = $1; sub(/:.*/, "", name); name = own(name); on = 1; b = 0; c = ""; next }
                on && /^\.Lfunc_end/ { print name, b, c; on = 0; next }
                on && $0 ~ branch { b++ }
                on && $0 ~ call { c = c " " own($NF) }
                on && /^[ \t]+\.long[ \t]+_/ { c = c " " $2 }
            ' "$2"
        }
        report=$(functions harness "$harness"; functions utils "$utils")

        # `nat`'s functions loop over the limbs. Unrolled they have no branch; a build for
        # size keeps the loop, with a branch at its foot and on some targets one at its head,
        # both on the count.
        case "$opt" in 3) nat_allowed=0 ;; *) nat_allowed=2 ;; esac

        # What is checked is every probe and whatever it calls, and so on down.
        checked=0
        faults=0
        seen=" "
        queue=$(awk '$1 ~ /ct_harness/ && $1 !~ /plain_/ { print $1 }' <<<"$report")
        while [ -n "$queue" ]; do
            next=""
            for name in $queue; do
                case "$seen" in *" $name "*) continue ;; esac
                seen="$seen$name "
                line=$(grep -m 1 "^$name " <<<"$report" || true)
                if [ -z "$line" ]; then
                    echo "FAIL $t -O$opt: $name is called and has no body here"
                    faults=$((faults + 1))
                    continue
                fi
                read -r _ branches calls <<<"$line"
                checked=$((checked + 1))
                # A `nat` function, or the probe it was inlined into.
                case "$name" in
                    *bouncycastle_utils3nat*|*ct_harness[0-9]*nat_*) allowed=$nat_allowed ;;
                    *) allowed=0 ;;
                esac
                if [ "$branches" -gt "$allowed" ]; then
                    echo "FAIL $t -O$opt $name: $branches conditional branch(es)"
                    faults=$((faults + 1))
                fi
                for callee in $calls; do
                    case "$callee" in
                        *ct_harness*|*bouncycastle_utils*|*OUTLINED_FUNCTION_*) next="$next $callee" ;;
                        *memcpy*|*memclr*|*memset*|*memmove*) ;;
                        # Through a register, to an address from the literal pool, whose
                        # entries are followed as calls are.
                        r[0-9]|r1[0-2]|ip|lr) ;;
                        *)
                            echo "FAIL $t -O$opt $name: calls $callee"
                            faults=$((faults + 1)) ;;
                    esac
                done
            done
            queue=$next
        done

        for probe in $PROBES; do
            # The probe's name is the end of its symbol, after the length of the name.
            if ! grep -qE "[0-9]$probe " <<<"$report"; then
                echo "FAIL $t -O$opt $probe: not found in the assembly, so it was not checked"
                faults=$((faults + 1))
            fi
        done
        if [ "$faults" -ne 0 ]; then
            status=1
        else
            echo "ok   $t -O$opt: no conditional branch in $checked functions"
        fi

        # The controls: the same identities with no barrier must show the branch, or the
        # pattern proves nothing.
        for f in $controls; do
            branches=$(awk -v f="$f" '$1 ~ f { print $2 }' <<<"$report" | head -n 1)
            if [ -z "$branches" ]; then
                echo "FAIL $t -O$opt $f: control not found in the assembly"
                status=1
            elif [ "$branches" -eq 0 ]; then
                echo "FAIL $t -O$opt $f: the unbarriered body shows no branch, so the check proves nothing"
                status=1
            else
                echo "ok   $t -O$opt $f: control shows the branch"
            fi
        done
    done
done

exit $status

#!/usr/bin/env bash
# Checks that the operations of FrodoKEM's two forms (bouncycastle_pqc::frodokem and
# bouncycastle_pqc::frodokem_lowmemory) leave nothing of what they handled on the stack they used,
# over dev_scripts/frodokem_stack_harness: for each operation, over 16 key sets, it paints the
# stack, runs the operation, copies the dead stack out and checks the copy (the zero criterion, a
# comparison of the key sets' copies, and a search for the secrets by name: see the harness's own
# docs).
#
# Everything is built from a fresh scratch copy of the tree under test, whose tree hash is
# printed: FRODOKEM_STACK_TREE (a tree or commit) if it is set, otherwise the working tree as it
# stands (tracked and untracked files, not ignored ones); with the caller's RUSTFLAGS, printed,
# for every build alike. The library has no switch that turns its wipes off: the control is a
# second copy with every wipe size constant of both forms set to zero
# (crypto/pqc/src/frodokem/frodokem.rs and crypto/pqc/src/frodokem_lowmemory/frodokem.rs), by a
# mechanical edit that must find each constant exactly once in its form's file and change the file
# there and nowhere else, and must change at least one constant of each form, or the script stops.
# Every copy, the shipped one included, also has `bouncycastle_utils::stack_wipe::MARGIN_WORDS` set to
# zero by the same kind of edit, so that the wipes are judged at the sizes they state, without the
# margin every wipe adds (the measurement `crypto/utils/src/stack_wipe.rs` describes), and the
# control's wipes clear nothing beyond the guard's own 128 bytes.
# Run in measuring mode, the control build records how deep each operation leaves anything without
# its wipe. On x86-64 that measurement leaves out one word: the return address of the `memcpy`
# call by which a wipe nested inside the operation (Keccak's) writes its frame, which stays below
# that wipe's zeros. It is left out only where it is shown to be that word (the harness's docs
# give the test), each such line is printed with the word, and the depth is then taken above the
# nested wipe's zeros. The exception is the measuring run's alone: it fails off x86-64, and the
# shipped build's check fails if it would ever fire there. The control must then fail the zero
# criterion, by name and with the harness's failure status, on every operation that leaves
# something below the harness's top slice (the others are listed as shallow). The shipped build is then checked against those depths: on every key set each sized
# wipe, shallow or not, must reach the deepest its operation leaves anything below the call, and
# 25% of that depth again, rounded up. The harness prints one record per sized line (`record reach
# R need N slack S line LABEL`, R the least reach over the key sets); the script requires exactly
# one for every sized line and none for any other, and compares it with the control's. A line
# whose wipe has no size is shallow and the comparison decides it. Each word-only constant's least
# slack is printed; the 64 bytes it carries over the requirement are applied when it is set, and
# not enforced here.
#
#   ./dev_scripts/check_frodokem_stack.sh
#   ./dev_scripts/check_frodokem_stack.sh --bisect FORM CONSTANT LINE
#   ./dev_scripts/check_frodokem_stack.sh --profile s|z
#
# Each of the three runs of the harness over the 16 parameter sets (eight in each form) is made
# as 16 runs of one set each (the harness's FRODOKEM_STACK_SETS), FRODOKEM_STACK_JOBS of them at
# a time (by default one for each processor), and their outputs are joined in the order one run
# prints them, so that everything below reads the lines one run would have written, with the
# harness's opening lines, controls and closing lines once for each set. The depths are a
# process's own, as they are between two runs of the harness over everything: a byte of an
# address moves some by one, and the allocation in the control's expanded Clone some by 56. A set's run that fails,
# dies or does not reach its end fails the run it is part of. With FRODOKEM_STACK_JOBS=1 the
# harness is run once over everything.
#
# With --bisect, the positive control for the zero criterion: the tree under test is copied once,
# and CONSTANT (one of the wipe size constants of FORM, std or low, LINE being one of that form's)
# is lowered one step at a time from its shipped value, each step in a fresh copy of that one
# snapshot and a fresh target directory, with the harness run on LINE alone (its exact label),
# until the zero criterion fails. The criterion must pass at the shipped value, or the bisect
# fails; each step must report a smaller reach than the one before; and the bisect succeeds only
# on a step from a pass to a fail, whose value it prints.
#
# With --profile, a report, not a check: both copies are built in release with opt-level s or z
# (through CARGO_PROFILE_RELEASE_OPT_LEVEL), the control is measured and the shipped build run
# against its depths as above, and the script prints each sized line's record and every
# failure, then exits 0 if the harness ran to its end, whatever it found. None of the checks on
# the control is made: the wipes are sized for the release profile's opt-level, and this only
# measures how far that sizing carries to another.
#
# The check is made twice, each time with both copies built again: without and with the harness's
# `fips` feature, under which every operation asks the FIPS 140-3 module-wide gate below its wipe
# and the hashes and AES it runs ask theirs, with every self-test they reach passed before the
# first line. The wipe sizes are the same for both, so each must hold in the deeper of the two.
# --bisect and --profile are of the build without `fips`.
#
# FRODOKEM_STACK_KEEP_DEPTHS names a file to copy the measuring run's depth lines to; the build
# with `fips` writes its own to that name with `.fips` appended.
#
# What a pass shows: that in a release build for the host, by the installed toolchain and these
# flags, the wipes reach as far as the operations write, with that headroom. It says nothing of
# another target, compiler, set of features or flags, nor of an unoptimised build, whose frames
# the wipes are not sized for: rerun it after any change of compiler, features, flags or wipe
# code. It does not look at registers, the heap, or what a caller does with a key it was
# returned; the harness zeroes the registers before each operation, since what the caller's own
# registers held is out of its scope.
set -euo pipefail

report=""
if [ "${1:-}" = "--profile" ]; then
    case "${2:-}" in
        s | z) export CARGO_PROFILE_RELEASE_OPT_LEVEL="$2" ;;
        *) echo "usage: $0 --profile s|z" >&2; exit 2 ;;
    esac
    report="$2"
fi

# A full run takes none of the harness's settings from the caller's environment.
unset FRODOKEM_STACK_ONLY FRODOKEM_STACK_KEYS FRODOKEM_STACK_SEED FRODOKEM_STACK_MEASURE \
    FRODOKEM_STACK_DEPTHS FRODOKEM_STACK_NO_EXCEPTION FRODOKEM_STACK_SETS
jobs="${FRODOKEM_STACK_JOBS:-$(getconf _NPROCESSORS_ONLN)}"
case "$jobs" in
    '' | *[!0-9]* | 0) echo "FRODOKEM_STACK_JOBS=$jobs is not a number of runs, 1 or more" >&2; exit 2 ;;
esac
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/.." && pwd)"
flags="${RUSTFLAGS:-}"
export RUSTFLAGS="$flags"
echo "rustc: $(rustc --version)"
echo "RUSTFLAGS (every build): ${flags:-(none)}"

scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT
# The two forms, each with its file of wipe size constants and the module path its constants'
# visibility names. Constant names repeat across the files, so every use of one names its form.
forms=(std low)
file_of() {
    case "$1" in
        std) echo crypto/pqc/src/frodokem/frodokem.rs ;;
        low) echo crypto/pqc/src/frodokem_lowmemory/frodokem.rs ;;
        *) echo "FAIL: no form $1 (std or low)" >&2; exit 1 ;;
    esac
}
module_of() {
    case "$1" in
        std) echo 'crate::frodokem' ;;
        low) echo 'crate::frodokem_lowmemory' ;;
    esac
}
# The line pattern of form $1's constant $2 (a name, or a pattern of names) at value $3 (a value,
# or a pattern of values).
const_re() {
    printf '^pub\\(in %s\\) const %s: usize = %s;$' "$(module_of "$1")" "$2" "$3"
}
# The operations that, without a sized wipe, leave nothing below the harness's top slice, the
# guard clearing the 128 bytes under its entry point whatever its size: the comparison decides
# them. Any other operation that turns out shallow fails, and so does one of these that leaves
# anything deeper than SHALLOW_BOUND without its wipe: 320 bytes, the most any of them was
# measured to leave (encapsulation with a short RNG, FrodoKEM-1344, aarch64 macOS), and 25% over
# that. It is not the 128 bytes every guard clears, since what these operations leave below
# that lies in the top slice, where the comparison holds them. Decapsulation on an unfilled key
# refuses before it computes; it is shallow on aarch64 and on x86-64 for FrodoKEM-976, and
# deeper on x86-64 for FrodoKEM-1344, where it is held as a wiped operation.
# Each form declares its own: one declared for the standard form does not excuse the low one.
shallow_std=(
    "keygen_out (short rng)"
    "encaps_out (short rng)"
    "from_bytes_out (wrong length)"
    "encode_out"
    "PartialEq::eq (equal)"
    "PartialEq::eq (unequal)"
    "decaps (unfilled key, by value)"
    "expanded generate_out (short rng)"
    "expanded encaps_out (short rng)"
    "expanded decaps (unfilled key, by value)"
)
shallow_low=(
    "keygen_out (short rng)"
    "encaps_out (short rng)"
    "from_bytes_out (wrong length)"
    "from_bytes (wrong length, by value)"
    "pk() (unfilled key, by value)"
    "encode_out"
    "encode (by value)"
    "seed() (by value)"
    "Clone (by value)"
    "PartialEq::eq (equal)"
    "PartialEq::eq (unequal)"
    "decaps (unfilled key, by value)"
)
SHALLOW_BOUND=400
# The operations whose wipe has no size (the harness's ZERO_SIZE_OPS): shallow, with no record.
# Every other wiped operation must have one, whatever its depth.
zero_std=(
    "encode_out"
    "PartialEq::eq (equal)"
    "PartialEq::eq (unequal)"
)
zero_low=(
    "encode_out"
    "PartialEq::eq (equal)"
    "PartialEq::eq (unequal)"
)

# A fresh copy of the tree under test into $1; prints its tree hash. The tree under test is
# FRODOKEM_STACK_TREE, a tree or commit of the repository, when it is set, and otherwise the
# working tree as it stands.
copy_tree() {
    local dest="$1"
    local file dir made
    mkdir -p "$dest"
    if [ -n "${FRODOKEM_STACK_TREE:-}" ]; then
        # Checked out through an index of its own, so that nothing of the repository's changes.
        GIT_INDEX_FILE="$dest.index" git -C "$repo" read-tree "$FRODOKEM_STACK_TREE"
        GIT_INDEX_FILE="$dest.index" git -C "$repo" checkout-index -a --prefix="$dest/"
        rm -f "$dest.index"
    else
        # File by file, a symbolic link as a link; a name that ends in a slash is a directory
        # with a repository of its own, copied whole.
        made=""
        (cd "$repo" && git ls-files -z --cached --others --exclude-standard) \
            | while IFS= read -r -d '' file; do
                file="${file%/}"
                case "$file" in */*) dir="${file%/*}" ;; *) dir=. ;; esac
                if [ "$dir" != "$made" ]; then
                    mkdir -p "$dest/$dir"
                    made="$dir"
                fi
                cp -RPp "$repo/$file" "$dest/$file"
            done
    fi
    (cd "$dest" && git init -q && git add -A && git write-tree)
    rm -rf "$dest/.git"
}

# Sets form $2's constant $3 to $4 in the copy at $1; stops unless the constant is found exactly
# once in that form's file and the file then differs from the original at that one line and
# nowhere else.
set_constant() {
    local dest="$1" form="$2" name="$3" value="$4"
    local rel file module count
    rel="$(file_of "$form")"
    file="$dest/$rel"
    module="$(module_of "$form")"
    count="$(grep -cE "$(const_re "$form" "$name" '[0-9]+')" "$file" || true)"
    if [ "$count" != 1 ]; then
        echo "FAIL mutation: $form $name found $count times in $rel, not once"
        exit 1
    fi
    cp "$file" "$file.orig"
    sed -E -i.bak "s/^(pub\\(in ${module}\\) const ${name}: usize = )[0-9]+;\$/\1${value};/" "$file"
    rm -f "$file.bak"
    local removed added
    removed="$(diff "$file.orig" "$file" | grep -cE '^<' || true)"
    added="$(diff "$file.orig" "$file" | grep -E '^>' || true)"
    if [ "$removed" != 1 ] || [ "$added" != "> pub(in ${module}) const ${name}: usize = ${value};" ]; then
        echo "FAIL mutation: setting $form $name to $value did not change exactly its own line"
        exit 1
    fi
    rm -f "$file.orig"
}

# Sets `MARGIN_WORDS` to zero in the copy at $1; stops unless its line is found exactly once in
# crypto/utils/src/stack_wipe.rs and the file then differs at that one line and nowhere else.
set_margin_zero() {
    local file="$1/crypto/utils/src/stack_wipe.rs" re='^pub const MARGIN_WORDS: usize = [0-9]+;$'
    local count removed added
    count="$(grep -cE "$re" "$file" || true)"
    if [ "$count" != 1 ]; then
        echo "FAIL mutation: MARGIN_WORDS found $count times in crypto/utils/src/stack_wipe.rs, not once"
        exit 1
    fi
    cp "$file" "$file.orig"
    sed -E -i.bak 's/^(pub const MARGIN_WORDS: usize = )[0-9]+;$/\10;/' "$file"
    rm -f "$file.bak"
    removed="$(diff "$file.orig" "$file" | grep -cE '^<' || true)"
    added="$(diff "$file.orig" "$file" | grep -E '^>' || true)"
    if [ "$removed" != 1 ] || [ "$added" != "> pub const MARGIN_WORDS: usize = 0;" ]; then
        echo "FAIL mutation: setting MARGIN_WORDS to 0 did not change exactly its own line"
        exit 1
    fi
    rm -f "$file.orig"
}

# Builds the harness of the copy at $1 with the cargo arguments in `features`, word by word.
features=""
build() {
    (cd "$1/dev_scripts/frodokem_stack_harness" \
        && cargo build -q --release --target-dir "$1/target" $features)
}

harness() {
    "$1/target/release/frodokem_stack_harness"
}

# The parameter sets as the harness names them (FRODOKEM_STACK_SETS), in the order it runs them.
set_names=(FrodoKEM-976-SHAKE FrodoKEM-1344-SHAKE eFrodoKEM-976-SHAKE eFrodoKEM-1344-SHAKE
    FrodoKEM-976-AES FrodoKEM-1344-AES eFrodoKEM-976-AES eFrodoKEM-1344-AES)
sets=()
for form in "${forms[@]}"; do
    for name in "${set_names[@]}"; do sets+=("$form $name"); done
done

# Runs the harness of the copy at $1 over every parameter set, with the environment it is called
# in, writes what it prints to $2 and sets harness_status to its exit status. With more than one
# job that is a run for each set, their outputs joined in the sets' order, and the status is the
# greatest of theirs, where a run that printed no `failures:` line counts as 3, and one that
# exited 2 for being a run of its one set and for nothing else as 0.
harness_all() {
    local copy="$1" out="$2" i status
    if [ "$jobs" = 1 ]; then
        set +e
        harness "$copy" > "$out"
        harness_status=$?
        set -e
        return
    fi
    rm -f "$out".set-*
    set +e
    # Each line is an index, a form and a name, which xargs hands over as three arguments.
    for i in "${!sets[@]}"; do printf '%s %s\n' "$i" "${sets[$i]}"; done \
        | xargs -P "$jobs" -n 3 sh -c '
            FRODOKEM_STACK_SETS="$4 $5" "$1/target/release/frodokem_stack_harness" > "$2.set-$3"
            echo $? > "$2.set-$3.status"' sh "$copy" "$out"
    set -e
    : > "$out"
    harness_status=0
    for i in "${!sets[@]}"; do
        status="$(cat "$out.set-$i.status" 2> /dev/null || echo 3)"
        [ -f "$out.set-$i" ] && cat "$out.set-$i" >> "$out"
        if ! grep -qE '^failures: [0-9]+$' "$out.set-$i" 2> /dev/null; then
            echo "FAIL harness: the run of ${sets[$i]} exited $status without reaching its end"
            [ "$status" -gt 3 ] || status=3
        elif [ "$status" = 2 ] && [ "$(tail -n 1 "$out.set-$i")" \
            = "not a full run: FRODOKEM_STACK_SETS=\"${sets[$i]}\"" ]; then
            status=0
        fi
        [ "$status" -le "$harness_status" ] || harness_status="$status"
    done
    rm -f "$out".set-*
}

if [ "${1:-}" = "--bisect" ]; then
    form="$2"
    name="$3"
    line="$4"
    consts_file="$(file_of "$form")"
    # One snapshot of the tree under test, which every step copies.
    reference_hash="$(copy_tree "$scratch/reference")"
    echo "bisect: tree under test $reference_hash"
    set_margin_zero "$scratch/reference"
    echo "bisect: MARGIN_WORDS set to zero"
    shipped="$(grep -E "$(const_re "$form" "$name" '[0-9]+')" \
        "$scratch/reference/$consts_file" | sed -E 's/.* = ([0-9]+);$/\1/')"
    [ -n "$shipped" ] || { echo "FAIL bisect: no constant $name in $consts_file"; exit 1; }
    case "$line" in
        *" $form "*) ;;
        *) echo "FAIL bisect: $line is not a line of the $form form"; exit 1 ;;
    esac
    echo "bisect: $form $name, shipped $shipped, on: $line"
    previous=""
    value="$shipped"
    while [ "$value" -ge 0 ]; do
        dest="$scratch/bisect-$value"
        mkdir -p "$dest"
        cp -R "$scratch/reference/." "$dest/"
        if [ "$value" != "$shipped" ]; then
            set_constant "$dest" "$form" "$name" "$value"
        fi
        # The hash of what this step builds, the mutation included.
        hash="$(cd "$dest" && git init -q && git add -A && git write-tree)"
        rm -rf "$dest/.git"
        build "$dest"
        set +e
        out="$(FRODOKEM_STACK_ONLY="$line" harness "$dest")"
        status=$?
        set -e
        verdict="$(printf '%s\n' "$out" | grep -F " zero $line:" | head -1 | cut -c1-4)"
        if [ -z "$verdict" ]; then
            echo "FAIL bisect: the harness ran no line called $line"
            exit 1
        fi
        reach="$(FRODOKEM_STACK_ONLY="$line" FRODOKEM_STACK_MEASURE=1 harness "$dest" \
            | sed -nE 's/.* zero-to ([0-9]+) .*/\1/p')"
        echo "  $name = $value (tree $hash): $verdict zero, exit $status, reach $reach bytes"
        if [ -n "$previous" ] && [ "$reach" -ge "$previous" ]; then
            echo "FAIL bisect: $name = $value reaches $reach bytes, not less than $previous"
            exit 1
        fi
        if [ "$verdict" = "FAIL" ] && [ "$value" = "$shipped" ]; then
            echo "FAIL bisect: the zero criterion fails on $line at the shipped value $shipped"
            exit 1
        fi
        if [ "$verdict" != "ok  " ] && [ "$verdict" != "FAIL" ]; then
            echo "FAIL bisect: no verdict on $line for $name = $value"
            exit 1
        fi
        # A pass counts only with the harness's diagnostic status for a one-line run, 2.
        if [ "$verdict" = "ok  " ] && [ "$status" != 2 ]; then
            echo "FAIL bisect: $name = $value passes the zero criterion with exit $status, not 2"
            exit 1
        fi
        if [ "$verdict" = "FAIL" ]; then
            echo "bisect: the zero criterion first fails on $line with $name = $value (shipped $shipped)"
            exit 0
        fi
        previous="$reach"
        rm -rf "$dest"
        value=$((value - 1))
    done
    echo "FAIL bisect: the zero criterion never failed"
    exit 1
fi

shipped_hash="$(copy_tree "$scratch/shipped")"
echo "tree under test: $shipped_hash"
set_margin_zero "$scratch/shipped"
echo "MARGIN_WORDS set to zero in the shipped copy, and so in the control"
# The control is a copy of that one snapshot, before anything is built in it.
cp -R "$scratch/shipped" "$scratch/control"
total=0
for form in "${forms[@]}"; do
    consts_file="$(file_of "$form")"
    names="$(grep -E "$(const_re "$form" '[A-Z_]+_WIPE_(ROWS|WORDS)' '[0-9]+')" \
        "$scratch/shipped/$consts_file" | sed -E 's/^pub\([^)]*\) const ([A-Z_]+): .*/\1/')"
    [ -n "$names" ] || { echo "FAIL mutation: no wipe size constants in $consts_file"; exit 1; }
    changed=0
    for name in $names; do
        if grep -qE "$(const_re "$form" "$name" 0)" "$scratch/shipped/$consts_file"; then
            echo "control: $form $name is zero as shipped"
            continue
        fi
        set_constant "$scratch/control" "$form" "$name" 0
        changed=$((changed + 1))
    done
    [ "$changed" != 0 ] || { echo "FAIL mutation: no $form wipe size constant was changed"; exit 1; }
    echo "control: $changed $form wipe size constants set to zero"
    total=$((total + changed))
done
changed="$total"
echo "control: $changed wipe size constants set to zero in all"

# The whole check of the two copies as `features` builds them; $1 is what the kept depths file's
# name ends in.
check_build() {
    SECONDS=0
    build "$scratch/control"
    build "$scratch/shipped"
    # Every stack wipe this program holds must be one check_stack_wipe.sh checks: see
    # list_stack_wipe_instances.py.
    python3 -I "$scratch/shipped/dev_scripts/list_stack_wipe_instances.py" --check --skip-legacy \
        "$scratch/shipped/target/release"
    echo "time: the two builds took $SECONDS s"
    SECONDS=0

    depths="$scratch/depths"
    FRODOKEM_STACK_MEASURE=1 harness_all "$scratch/control" "$depths"
    status="$harness_status"
    # The measuring run's inner-wipe exception (x86-64 only): each line it excepted, its summary,
    # its controls and any failure of them.
    grep -E '^(excepted |exception off |ok   exception|FAIL )' "$depths" || true
    if [ "$status" != 0 ] || ! grep -qE '^failures: 0$' "$depths"; then
        echo "FAIL control: the measuring run exited $status or did not run to its end"
        exit 1
    fi
    if [ -n "$report" ]; then
        echo "profile: $report (report only)"
        FRODOKEM_STACK_DEPTHS="$depths" harness_all "$scratch/shipped" "$scratch/shipped.out"
        status="$harness_status"
        grep -E '^record reach ' "$scratch/shipped.out" || true
        grep -E '^FAIL ' "$scratch/shipped.out" || true
        records="$(grep -cE '^record reach ' "$scratch/shipped.out" || true)"
        short="$(grep -E '^record reach ' "$scratch/shipped.out" | grep -cE ' slack -' || true)"
        fails="$(grep -cE '^FAIL ' "$scratch/shipped.out" || true)"
        echo "profile $report: $records record lines, $short with negative slack; $fails FAIL lines; harness exit $status"
        if { [ "$status" != 0 ] && [ "$status" != 1 ]; } \
            || ! grep -qE '^failures: ' "$scratch/shipped.out"; then
            echo "profile $report: the harness did not run to its end"
            [ "$status" -gt 1 ] && exit "$status"
            exit 1
        fi
        return 0
    fi
    # Kept before anything is judged, so that a failed run still leaves its depths.
    if [ -n "${FRODOKEM_STACK_KEEP_DEPTHS:-}" ]; then
        cp "$depths" "$FRODOKEM_STACK_KEEP_DEPTHS$1"
    fi
    [ -n "$(sed -nE 's/^depth (.*): used .*/\1/p' "$depths")" ] \
        || { echo "FAIL control: the measuring run reported no depths"; exit 1; }
    twice="$(sed -nE 's/^depth (.*): used .*/\1/p' "$depths" | sort | uniq -d)"
    if [ -n "$twice" ]; then
        echo "FAIL control: the measuring run reported a depth twice for:"
        printf '  %s\n' "$twice"
        exit 1
    fi
    # The operations the control must fail on: those that, without their wipe, leave something
    # below the harness's top slice (1024 bytes). The rest leave nothing there even so, the guard
    # clearing the 128 bytes under its entry point whatever its size; the harness reports them as
    # shallow and the comparison decides them.
    top_slice=1024
    wiped="$(sed -nE 's/^depth (.*): used [0-9]+ residue ([0-9]+) .*/\2 \1/p' "$depths" \
        | awk -v t="$top_slice" '$1 > t { $1 = ""; sub(/^ /, ""); print }')"
    shallow="$(sed -nE 's/^depth (.*): used [0-9]+ residue ([0-9]+) .*/\2 \1/p' "$depths" \
        | awk -v t="$top_slice" '$1 <= t { $1 = ""; sub(/^ /, ""); print }')"
    if [ -n "$shallow" ]; then
        echo "control: shallow, nothing left below the top slice without their wipe:"
        printf '  %s\n' "$shallow"
    fi
    undeclared=0
    while IFS= read -r label; do
        [ -n "$label" ] || continue
        declared=0
        case "$label" in
            *" std "*) op="${label#* std }"; for s in "${shallow_std[@]}"; do [ "$op" = "$s" ] && declared=1; done ;;
            *" low "*) op="${label#* low }"; for s in "${shallow_low[@]}"; do [ "$op" = "$s" ] && declared=1; done ;;
        esac
        if [ "$declared" = 0 ]; then
            echo "FAIL control: $label is shallow but not declared so"
            undeclared=$((undeclared + 1))
        fi
    done <<< "$shallow"
    while IFS=' ' read -r residue label; do
        [ -n "$label" ] || continue
        if [ "$residue" -gt "$SHALLOW_BOUND" ]; then
            echo "FAIL control: $label leaves $residue bytes deep without its wipe, over the $SHALLOW_BOUND bytes a shallow operation may"
            undeclared=$((undeclared + 1))
        fi
    done < <(sed -nE 's/^depth (.*): used [0-9]+ residue ([0-9]+) .*/\2 \1/p' "$depths" \
        | awk -v t="$top_slice" '$1 <= t')
    [ "$undeclared" = 0 ] || exit 1

    echo "control: the harness over the library with its wipe sizes zero, which must fail on every operation that is not shallow"
    harness_all "$scratch/control" "$scratch/control.out"
    status="$harness_status"
    if [ "$status" != 1 ]; then
        echo "FAIL control: exit status $status, not the harness's failure status 1"
        exit 1
    fi
    missed=0
    while IFS= read -r label; do
        if ! grep -qF "FAIL zero $label:" "$scratch/control.out"; then
            echo "FAIL control: $label passed the zero criterion with its wipe zero"
            missed=$((missed + 1))
        fi
    done <<< "$wiped"
    if [ "$missed" != 0 ]; then
        exit 1
    fi
    echo "ok   control: every one of $(echo "$wiped" | wc -l | tr -d ' ') operations that are not shallow failed the zero criterion without its wipe"

    FRODOKEM_STACK_DEPTHS="$depths" harness_all "$scratch/shipped" "$scratch/shipped.out"
    status="$harness_status"
    cat "$scratch/shipped.out"
    # The lines whose wipe has a size: the deep ones and the shallow ones not in a zero list.
    recorded="$wiped"
    while IFS= read -r label; do
        [ -n "$label" ] || continue
        zero=0
        case "$label" in
            *" std "*) op="${label#* std }"; for s in "${zero_std[@]}"; do [ "$op" = "$s" ] && zero=1; done ;;
            *" low "*) op="${label#* low }"; for s in "${zero_low[@]}"; do [ "$op" = "$s" ] && zero=1; done ;;
        esac
        [ "$zero" = 1 ] || recorded="$recorded"$'\n'"$label"
    done <<< "$shallow"
    # The control's wipes are off: on no sized line does the control's zero interval below the top
    # slice reach as far as the shipped build's wipe does; and on every one the deepest byte the
    # control writes, of any value, lies above where the shipped build's zeros reach. Each sized line
    # must have exactly one record in the shipped run's output, and no other line any.
    on=0
    compared=0
    expected=0
    passed=""
    while IFS= read -r label; do
        [ -n "$label" ] || continue
        expected=$((expected + 1))
        records="$(awk -v l="$label" 'index($0, "record reach ") == 1 {
            p = index($0, " line "); if (substr($0, p + 6) == l) print }' "$scratch/shipped.out")"
        count="$(printf '%s' "$records" | grep -c '^record' || true)"
        if [ "$count" != 1 ]; then
            echo "FAIL control: $label has $count reach records in the shipped run, not 1"
            on=$((on + 1))
            continue
        fi
        reach="$(printf '%s\n' "$records" | sed -nE 's/^record reach ([0-9]+) need .*/\1/p')"
        numbers="$(awk -v l="$label" 'index($0, "depth ") == 1 {
            p = index($0, ": used "); if (substr($0, 7, p - 7) == l) print substr($0, p + 2) }' "$depths")"
        used="$(printf '%s\n' "$numbers" | sed -nE 's/^used ([0-9]+) .*/\1/p')"
        zero="$(printf '%s\n' "$numbers" | sed -nE 's/.* zero-to ([0-9]+) .*/\1/p')"
        # Each must be exactly one integer: a label with two depth lines, or none, gives no single
        # number, and a test on such a value would error rather than fail.
        if ! [[ "$reach" =~ ^[0-9]+$ && "$used" =~ ^[0-9]+$ && "$zero" =~ ^[0-9]+$ ]]; then
            echo "FAIL control: $label: a record or a depth that is not exactly one integer"
            on=$((on + 1))
            continue
        fi
        compared=$((compared + 1))
        if [ "$zero" -ge "$reach" ]; then
            echo "FAIL control: $label's zero interval reaches $zero bytes in the control, as far as the shipped wipe ($reach)"
            on=$((on + 1))
        elif [ "$used" -ge "$reach" ]; then
            echo "FAIL control: $label's control writes to $used bytes, as deep as the shipped wipe reaches ($reach)"
            on=$((on + 1))
        else
            echo "ok   control off $label: the control's zeros reach $zero bytes and it writes to $used; the shipped wipe reaches $reach"
            passed="$passed"$'\n'"$label"
        fi
    done <<< "$recorded"
    while IFS= read -r label; do
        [ -n "$label" ] || continue
        if ! grep -qxF -- "$label" <<< "$recorded"; then
            echo "FAIL control: $label has a reach record but its wipe has no size here"
            on=$((on + 1))
        fi
    done < <(awk 'index($0, "record reach ") == 1 { p = index($0, " line "); print substr($0, p + 6) }' \
        "$scratch/shipped.out")
    echo "control off: compared $compared lines of $expected expected"
    if [ "$on" != 0 ] || [ "$compared" != "$expected" ] || [ "$expected" = 0 ]; then
        echo "FAIL control: the control-off comparison did not cover every sized line"
        exit 1
    fi
    echo "ok   control: on every one of $compared sized lines the control's zeros reach less far than the shipped wipe"
    # A line counted without rule S's word (nothing written below its zeros with every key set) must
    # owe that to its wipe: its own wipe-off control above must have passed.
    wordless=0
    while IFS= read -r label; do
        [ -n "$label" ] || continue
        wordless=$((wordless + 1))
        if ! grep -qxF -- "$label" <<< "$passed"; then
            echo "FAIL control: $label is counted without a word but has no passing wipe-off control"
            exit 1
        fi
    done < <(sed -n 's/^record wordless //p' "$scratch/shipped.out")
    echo "ok   control: each of the $wordless lines counted without a word has a passing wipe-off control"
    # Each word-only constant (one with no row count) against the lines it sizes: a constant that is
    # zero must have no record on any of them, and one that is not must have records, of which the
    # least slack is printed; so the constants, the harness's ZERO_SIZE_OPS and the lists above agree
    # or the script stops. The 64 bytes a sized one carries over the requirement are applied when it
    # is set; this prints them and does not enforce them.
    for form in "${forms[@]}"; do
    consts_file="$(file_of "$form")"
    names="$(grep -E "$(const_re "$form" '[A-Z_]+_WIPE_WORDS' '[0-9]+')" \
        "$scratch/shipped/$consts_file" | sed -E 's/^pub\([^)]*\) const ([A-Z_]+): .*/\1/')"
    for name in $names; do
        grep -qE "$(const_re "$form" "${name%_WORDS}_ROWS" '[0-9]+')" "$scratch/shipped/$consts_file" && continue
        case "$form $name" in
            "std DECODE_WIPE_WORDS") ops=("from_bytes_out" "from_bytes_out (bad pkh)") ;;
            "std ENCODE_WIPE_WORDS" | "low ENCODE_WIPE_WORDS") ops=("encode_out") ;;
            "std COMPARE_WIPE_WORDS" | "low COMPARE_WIPE_WORDS")
                ops=("PartialEq::eq (equal)" "PartialEq::eq (unequal)") ;;
            "low SEED_WIPE_WORDS") ops=("seed() (by value)") ;;
            "low ENCODE_PAIR_WIPE_WORDS") ops=("encode (by value)") ;;
            "low CLONE_WIPE_WORDS") ops=("Clone (by value)") ;;
            *) echo "FAIL word-only: $form $name sizes no lines this script knows"; exit 1 ;;
        esac
        least=""
        records=0
        for op in "${ops[@]}"; do
            while IFS= read -r slack; do
                records=$((records + 1))
                if [ -z "$least" ] || [ "$slack" -lt "$least" ]; then least="$slack"; fi
            done < <(awk -v o=" $form $op" 'index($0, "record reach ") == 1 {
                p = index($0, " line "); l = substr($0, p + 6)
                if (substr(l, length(l) - length(o) + 1) == o) print }' "$scratch/shipped.out" \
                | sed -nE 's/.* slack (-?[0-9]+) line .*/\1/p')
        done
        if grep -qE "$(const_re "$form" "$name" 0)" "$scratch/shipped/$consts_file"; then
            if [ "$records" != 0 ]; then
                echo "FAIL word-only: $form $name is zero, but $records of its lines have a record"
                exit 1
            fi
            echo "word-only: $form $name is zero; its lines have no record and the comparison decides them"
        else
            if [ "$records" = 0 ]; then
                echo "FAIL word-only: $form $name is not zero, but none of its lines has a record"
                exit 1
            fi
            echo "word-only: $form $name least slack $least bytes over $records records (64 applied when it was set, not enforced here)"
        fi
    done
    done
    echo "time: the harness runs and their checks took $SECONDS s, $jobs at a time"
    # The slot rule's failing closed, with its sources unreadable, is one of the harness's own slot
    # controls (`slot_in` over `read_own_text` of files that do not exist).
    [ "$status" = 0 ] || exit "$status"
}

echo "== without the fips feature =="
check_build ""
[ -z "$report" ] || exit 0
echo "== with the fips feature =="
features="--features fips"
check_build ".fips"

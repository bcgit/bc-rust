#!/bin/bash
# Regenerates bc-test-data's pqc/crypto/frodo/rejection/reference-witness.txt, which
# crypto/pqc/tests/frodokem_reference_witness_tests.rs reads, from the FrodoKEM reference
# implementation (github.com/microsoft/PQCrypto-LWEKE at e1edeb3a), its C through witness.c and
# its Python through witness.py, in a container with no network. Fails if the two differ in any
# row's shared secret.
#
#   dev_scripts/frodokem_witness/run.sh REFERENCE_CLONE WHEEL_DIR [OUT [LOG_DIR]]
#
# REFERENCE_CLONE is a clone of PQCrypto-LWEKE at the commit below, WHEEL_DIR holds the Python
# wheels named in WHEELS with a wheels-sha256.txt, and bc-test-data is beside this repository.
# The clone, the wheels and bc-test-data are mounted read-only, and nothing of the reference is
# built or run outside the container. LOG_DIR, if given, receives both witnesses' rows and the
# build logs.
# The wheels are for CPython 3.11 on aarch64, so this runs on an arm64 host only.
set -euo pipefail

COMMIT=e1edeb3af1fae0d5727683bd2f5465280ec2437a
IMAGE=rust:1.94-bookworm@sha256:6ae102bdbf528294bc79ad6e1fae682f6f7c2a6e6621506ba959f9685b308a55
WHEELS="bitstring 3.1.9, cffi 2.1.1, cryptography 51.0.1, pycparser 3.12"
FLAGS="-O2 -std=gnu11 -DNIX -D_ARM_ -D_REFERENCE_ -DNO_OPENSSL"
SETS="frodokem976shake frodokem1344shake efrodokem976shake efrodokem1344shake frodokem976aes frodokem1344aes efrodokem976aes efrodokem1344aes"

if [ "${1:-}" = --inside ]; then
    # In the container: /ref, /data (bc-test-data's pqc/crypto/frodo), /wheels and /driver are
    # read-only; /out is where the rows, the logs and the file go.
    cd /wheels && sha256sum -c --quiet wheels-sha256.txt
    for whl in *.whl; do
        grep -q "  $whl\$" wheels-sha256.txt || { echo "$whl is not named in wheels-sha256.txt"; exit 1; }
    done
    git config --global --add safe.directory /ref
    [ "$(git -C /ref rev-parse HEAD)" = $COMMIT ] || { echo "reference is not at $COMMIT"; exit 1; }
    [ -z "$(git -C /ref status --porcelain)" ] || { echo "reference clone is not clean"; exit 1; }
    mkdir -p /w/site /w/py && cp -r /ref/FrodoKEM /ref/eFrodoKEM /ref/common /w/
    cp /ref/FrodoKEM/python3/frodokem.py /ref/eFrodoKEM/python3/efrodokem.py /w/py/
    for whl in $(cut -d' ' -f3 /wheels/wheels-sha256.txt); do python3 -m zipfile -e "/wheels/$whl" /w/site; done

    kat() { # set, the reference's KAT file
        cmp -s "/data/$1.rsp" "/ref/$2" || { echo "$1.rsp differs from the reference's $2"; exit 1; }
    }
    for s in $SETS; do
        case $s in efrodokem*) dir=eFrodoKEM ;; *) dir=FrodoKEM ;; esac
        case $s in *976*) bytes=31296 ;; *) bytes=43088 ;; esac
        case $s in *shake) kat $s $dir/KAT/PQCkemKAT_${bytes}_shake.rsp ;; *) kat $s $dir/KAT/PQCkemKAT_$bytes.rsp ;; esac
    done

    : > /out/c-rows.txt
    for s in $SETS; do
        case $s in *976*) n=976 ;; *) n=1344 ;; esac
        case $s in *shake) gen=_SHAKE128_FOR_A_ ;; *) gen=_AES128_FOR_A_ ;; esac
        case $s in
            efrodokem*) dir=eFrodoKEM src=efrodo$n api=api_efrodo$n.h dec=crypto_kem_dec_eFrodo$n salted= ;;
            *) dir=FrodoKEM src=frodo$n api=api_frodo$n.h dec=crypto_kem_dec_Frodo$n salted=-DSALTED ;;
        esac
        gcc $FLAGS -D$gen -I/w/$dir/src -I/w/common/sha3 -DAPI_H="\"$api\"" -DDEC=$dec -DW_N=$n $salted \
            /driver/witness.c /w/$dir/src/$src.c /w/$dir/src/util.c /w/common/sha3/fips202.c \
            /w/common/aes/aes_c.c /w/common/random/random.c -o /w/witness-$s 2> /out/build-$s.txt \
            || { echo "$s: the build failed"; cat /out/build-$s.txt; exit 1; }
        [ ! -s /out/build-$s.txt ] || { echo "$s: the build printed warnings"; cat /out/build-$s.txt; exit 1; }
        /w/witness-$s $s /data/$s.rsp /out/java-rows.txt >> /out/c-rows.txt
    done

    PYTHONPATH=/w/site PYTHONDONTWRITEBYTECODE=1 python3 /driver/witness.py decaps /w/py /data /out/c-rows.txt \
        > /out/py-rows.txt
    cmp /out/c-rows.txt /out/py-rows.txt \
        || { echo "the C and Python witnesses differ"; exit 1; }
    echo "rows: $(wc -l < /out/py-rows.txt), C and Python identical"

    tampered_accepted=$(awk '$2 != "control" && $9 == 1' /out/py-rows.txt | wc -l)
    if [ "$tampered_accepted" = 0 ]; then
        ACCEPTED="No tampered row was accepted: only the $(awk '$2 == "control"' /out/py-rows.txt | wc -l) controls were."
    else
        ACCEPTED="$tampered_accepted tampered rows were accepted, and are marked so."
    fi
    export WITNESS_HEADER="$(cat <<HEADER
# FrodoKEM implicit-rejection secrets from the FrodoKEM reference implementation, a test witness
# for bc-rust's FrodoKEM tests (crypto/pqc/tests/frodokem_reference_witness_tests.rs); bc-java's
# FrodoKEM, which bc-rust's is a port of, defines the behaviour there, and a disagreement is
# reported rather than followed.
#
# Every row is decapsulated twice by github.com/microsoft/PQCrypto-LWEKE at ${COMMIT:0:8} (MIT):
# by its C, with its own AES and fips202, built by gcc $(gcc -dumpfullversion) on aarch64 with
#
#   $FLAGS
#   -D_AES128_FOR_A_ or -D_SHAKE128_FOR_A_
#
# and by its Python (frodokem.py, efrodokem.py) under CPython $(python3 -c 'import platform; print(platform.python_version())'), with
# $WHEELS,
# both in the container image, with no network,
#
#   $IMAGE
#
# The two gave every row the same shared secret and the same accepted value: whether step 16
# took 𝑘′ (an accepted ciphertext) or 𝑠 (a rejected one), read from the Python's choice itself
# and in the C by decapsulating again with a bit of 𝑠 changed, which moves only a rejected row's
# secret. $ACCEPTED
#
# Regenerate with bc-rust's dev_scripts/frodokem_witness/run.sh; it fails, before writing the
# rows, unless every control gives the case's ss and a secret equals the case's ss exactly when
# its row was accepted with the case's own ciphertext.
#
# What the witnesses are: the reference C and Python are by the specification's authors. The
# Python is a second implementation by the specification's authors, written line by line from
# the specification, sharing no code and no primitive implementation with the reference C (it
# takes SHAKE and AES from Python's cryptography package). bc-java's FrodoKEM, from which
# bc-rust's is ported, descends from the same reference: its first engine (bc-java 9dcf4ac5bb on
# main, 2022-01-03, FrodoKEMEngine.java; ec642971da, reachable only from the r1rv71 and
# r1rv72 tags, is the same change with the same file) carries the reference C's frodo_pack
# comments ("whole bytes already filled in", "whole uint16_t already copied") and the reference
# Python's sampling steps word for word. And the .rsp files beside this directory are byte for
# byte the reference's own KAT files. So none of the three is independent of the others in
# origin; the Python is the one that shares no code with the C.
#
# The rows, on the first three cases of each .rsp file, 83 per parameter set, no two alike:
# 64 distinct ciphertexts with one byte changed (every row of bc-java-rejections.txt; the first
# and last byte of c1, c2 and the salt; and the rest drawn from SHAKE256 of a recorded label and
# the set's name, every part on every case, one random bit each except every eighth, ff), 3
# untampered controls, and 8 private keys with one byte of S^T changed, each decapsulating the
# case's own ciphertext and one with a bit changed. witness.c, beside run.sh, documents how each
# row is chosen.
#
# One row per line:
#
#   file kind count sk_offset sk_mask ct_offset ct_mask ss accepted
#
# file is the .rsp file and count its case. The offsets are bytes of the whole private key and
# ciphertext, in decimal, and each mask (hex) is XORed there before decapsulating; ss (hex) is
# the shared secret; accepted is 1 if decapsulation took 𝑘′ at step 16 and 0 if it took 𝑠. kind
# says what the row changes:
#
#   java     a row of bc-java-rejections.txt, repeated: one byte of the ciphertext
#   edge     the first or last byte of c1, c2 or the salt
#   seeded   one byte of c1, c2 or the salt, at an offset drawn from the seeded stream
#   control  nothing: the case's own ciphertext
#   key      one byte of S^T in the private key, with the case's own ciphertext; a changed S^T
#            byte rejects even this untampered ciphertext
#   key-ct   the same byte of S^T as the key row before it, and one byte of the ciphertext
HEADER
)"
    python3 /driver/witness.py table /out/py-rows.txt /out/reference-witness.txt
    exit 0
fi

[ $# -ge 2 ] || { sed -n '2,13p' "$0"; exit 2; }
REF=$(cd "$1" && pwd)
WHEELDIR=$(cd "$2" && pwd)
REPO=$(cd "$(dirname "$0")/../.." && pwd)
DATA=$(cd "$REPO/../bc-test-data/pqc/crypto/frodo" && pwd)
OUT=${3:-$DATA/rejection/reference-witness.txt}
WORK=$(mktemp -d)
trap 'rm -rf "${WORK:?}"' EXIT

# The rows of bc-java-rejections.txt, as "file count offset mask".
awk '!/^#/ && NF { print $1, $2, $3, $4 }' "$DATA/rejection/bc-java-rejections.txt" > "$WORK/java-rows.txt"
[ -s "$WORK/java-rows.txt" ] || { echo "no rows found in bc-java-rejections.txt"; exit 1; }

docker run --rm --network none --platform linux/arm64 \
    -v "$REF:/ref:ro" -v "$DATA:/data:ro" -v "$WHEELDIR:/wheels:ro" \
    -v "$REPO/dev_scripts/frodokem_witness:/driver:ro" -v "$WORK:/out" \
    "$IMAGE" bash /driver/run.sh --inside
cp "$WORK/reference-witness.txt" "$OUT"
if [ -n "${4:-}" ]; then mkdir -p "$4" && cp "$WORK"/*.txt "$4"/; fi
echo "wrote $OUT"

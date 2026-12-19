#!/usr/bin/env bash
# The frodokem* / efrodokem* subcommands: key, ciphertext and seed lengths, round trips, and the
# refusals. The known answers are in frodokem_cli_tests.rs, which reads bc-test-data. Follows
# lib.sh's conventions: each test_* runs in its own subshell under `set -e`.

source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

# Each set as `command:sk_len:pk_len:ct_len:ss_len:seed_len`, the lengths of the FrodoKEM
# specification's Tables A.5 and A.6 and Section 8.1, step 1 (𝑠 ‖ 𝑠𝑒𝑒𝑑𝑆𝐸 ‖ 𝑧).
SETS="frodokem976-shake:31296:15632:15792:24:88
frodokem976-aes:31296:15632:15792:24:88
frodokem1344-shake:43088:21520:21696:32:112
frodokem1344-aes:43088:21520:21696:32:112
efrodokem976-shake:31296:15632:15744:24:64
efrodokem976-aes:31296:15632:15744:24:64
efrodokem1344-shake:43088:21520:21632:32:80
efrodokem1344-aes:43088:21520:21632:32:80"

# `keygen` draws from the OS; its keys must have the set's lengths, and encaps/decaps with them
# must agree on the shared secret through --ctfile and through stdout.
test_keygen_encaps_decaps_round_trip() {
    local line cmd sk_len pk_len ct_len ss_len seed_len ss_enc ss_dec lines
    for line in $SETS; do
        IFS=: read -r cmd sk_len pk_len ct_len ss_len seed_len <<<"$line"
        "$BC_RUST" $cmd keygen >"$TMP/sk"
        assert_size "$TMP/sk" "$sk_len" "$cmd sk length"
        "$BC_RUST" $cmd pk-from-sk --skfile "$TMP/sk" >"$TMP/pk"
        assert_size "$TMP/pk" "$pk_len" "$cmd pk length"
        expect_ok "$cmd: the pair must be consistent" "$BC_RUST" $cmd check-consistency --skfile "$TMP/sk" --pkfile "$TMP/pk" </dev/null >/dev/null
        ss_enc=$("$BC_RUST" $cmd encaps --pkfile "$TMP/pk" --ctfile "$TMP/ct" </dev/null | "$BC_RUST" hex-encode)
        assert_size "$TMP/ct" "$ct_len" "$cmd ct length"
        assert_eq "${#ss_enc}" $((2 * ss_len)) "$cmd ss length"
        ss_dec=$(hex_out "$BC_RUST" $cmd decaps --skfile "$TMP/sk" -x <"$TMP/ct")
        assert_eq "$ss_dec" "$ss_enc" "$cmd: decaps must recover the encapsulated secret"
        ss_dec=$(hex_out "$BC_RUST" $cmd decaps --skfile "$TMP/sk" --ctfile "$TMP/ct" -x </dev/null)
        assert_eq "$ss_dec" "$ss_enc" "$cmd: decaps with the ct from --ctfile"
        lines=$("$BC_RUST" $cmd encaps --pkfile "$TMP/pk" | wc -l | tr -d ' ')
        assert_eq "$lines" 1 "$cmd: without --ctfile, ct and ss are two hex lines separated by one newline"
    done
}

# `keygen-from-seed` is deterministic and takes the set's seed length, raw or as hex; decaps
# takes the seed in place of the key.
test_keygen_from_seed() {
    local line cmd sk_len pk_len ct_len ss_len seed_len ss_enc ss_dec
    for line in $SETS; do
        IFS=: read -r cmd sk_len pk_len ct_len ss_len seed_len <<<"$line"
        rng "$seed_len" >"$TMP/seed"
        "$BC_RUST" $cmd keygen-from-seed <"$TMP/seed" >"$TMP/sk1"
        assert_size "$TMP/sk1" "$sk_len" "$cmd sk length"
        hex "$TMP/seed" | "$BC_RUST" --hex-input $cmd keygen-from-seed >"$TMP/sk2"
        assert_same "$TMP/sk1" "$TMP/sk2" "$cmd: the same seed, raw and hex, gives the same key"
        "$BC_RUST" $cmd pk-from-sk <"$TMP/seed" >"$TMP/pk"
        expect_ok "$cmd: the seed's pair must be consistent" "$BC_RUST" $cmd check-consistency --skfile "$TMP/sk1" --pkfile "$TMP/pk" </dev/null >/dev/null
        ss_enc=$("$BC_RUST" $cmd encaps --pkfile "$TMP/pk" --ctfile "$TMP/ct" </dev/null | "$BC_RUST" hex-encode)
        ss_dec=$(hex_out "$BC_RUST" $cmd decaps --skfile "$TMP/seed" -x <"$TMP/ct")
        assert_eq "$ss_dec" "$ss_enc" "$cmd: decaps with the seed as the key"
    done
}

# A ciphertext of the wrong length, a corrupted key file, a seed of the wrong length and a
# mismatched pair are reported errors (exit 255 with an `Error:` line), never panics.
test_bad_inputs_are_errors_not_panics() {
    "$BC_RUST" frodokem976-shake keygen >"$TMP/sk"
    "$BC_RUST" frodokem976-shake pk-from-sk --skfile "$TMP/sk" >"$TMP/pk"
    rng 15791 >"$TMP/short-ct"
    expect_fail "short ct" "$BC_RUST" frodokem976-shake decaps --skfile "$TMP/sk" <"$TMP/short-ct"
    assert_stderr_has "Error: the ciphertext is 15791 bytes; a FrodoKEM-976-SHAKE ciphertext is 15792."
    "$BC_RUST" frodokem976-shake encaps --pkfile "$TMP/pk" --ctfile "$TMP/ct" </dev/null >/dev/null
    expect_fail "a FrodoKEM-976 ct to eFrodoKEM-976" "$BC_RUST" efrodokem976-shake decaps --skfile "$TMP/sk" <"$TMP/ct"
    assert_stderr_has "ciphertext is 15792 bytes"
    rng 100 >"$TMP/junk"
    expect_fail "junk sk" "$BC_RUST" frodokem976-shake pk-from-sk --skfile "$TMP/junk" </dev/null
    assert_stderr_has "private key or seed"
    expect_fail "junk pk" "$BC_RUST" frodokem976-shake encaps --pkfile "$TMP/junk" </dev/null
    assert_stderr_has "public key"
    expect_fail "a 976 key to 1344" "$BC_RUST" frodokem1344-shake pk-from-sk --skfile "$TMP/sk" </dev/null
    assert_stderr_has "FrodoKEM-1344-SHAKE private key or seed"
    rng 87 >"$TMP/seed87"
    expect_fail "87-byte seed" "$BC_RUST" frodokem976-shake keygen-from-seed <"$TMP/seed87"
    assert_stderr_has "the seed must be 88 bytes"
    rng 200000 >"$TMP/huge"
    rng 21696 >"$TMP/ct1344"
    expect_fail "an over-long sk file" "$BC_RUST" frodokem1344-shake decaps --skfile "$TMP/huge" <"$TMP/ct1344"
    assert_stderr_has "is longer than the 98304 bytes a secret may be"
    "$BC_RUST" frodokem976-shake keygen >"$TMP/sk2"
    expect_fail "a mismatched pair" "$BC_RUST" frodokem976-shake check-consistency --skfile "$TMP/sk2" --pkfile "$TMP/pk" </dev/null
    assert_stderr_has "do not match"
    ! grep -q panicked "$LAST_STDERR" || fail "a bad input must not panic"
}

# A hex key file is read with --hex-input, the largest private key (FrodoKEM-1344) included;
# without the flag it is raw bytes and refused as a key of the wrong length.
test_hex_key_files_need_the_hex_input_flag() {
    local ss_enc ss_dec
    "$BC_RUST" frodokem1344-aes keygen -x >"$TMP/sk.hex"
    "$BC_RUST" --hex-input frodokem1344-aes pk-from-sk --skfile "$TMP/sk.hex" -x >"$TMP/pk.hex"
    ss_enc=$(hex_out "$BC_RUST" --hex-input frodokem1344-aes encaps --pkfile "$TMP/pk.hex" --ctfile "$TMP/ct.hex" -x </dev/null)
    ss_dec=$(hex_out "$BC_RUST" --hex-input frodokem1344-aes decaps --skfile "$TMP/sk.hex" --ctfile "$TMP/ct.hex" -x </dev/null)
    assert_eq "$ss_dec" "$ss_enc" "hex keys and ciphertext with --hex-input"
    expect_fail "a hex pk without --hex-input" "$BC_RUST" frodokem1344-aes encaps --pkfile "$TMP/pk.hex" </dev/null
    assert_stderr_has "hex needs --hex-input"
    expect_fail "a hex sk without --hex-input" "$BC_RUST" frodokem1344-aes pk-from-sk --skfile "$TMP/sk.hex" </dev/null
    assert_stderr_has "hex needs --hex-input"
}

run_all

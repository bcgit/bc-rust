#!/usr/bin/env bash
# The rng subcommand: lengths, hex rendering and the streaming contract (no known answer exists; see the file header).
#
# Written for the 2026-11-03 CLI review (report 15) from the vector files named in each test;
# every expected value is copied from that file, none is typed by hand. Follows lib.sh's
# conventions: each test_* runs in its own subshell under `set -e`.

source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

# There is no known answer for `rng` seeded from the OS. What can be pinned is the contract of
# the command: exact lengths, the hex rendering, that successive draws differ, and that a seed
# file gives a reproducible stream.
test_raw_output_is_exactly_len_bytes() {
    local len
    for len in 0 1 2 1023 1024 1025 4096 10000; do
        "$BC_RUST" rng --len "$len" >"$TMP/out"
        assert_size "$TMP/out" "$len" "rng --len $len"
    done
}

test_hex_output_is_two_chars_per_byte_plus_a_newline() {
    local len
    for len in 0 1 1024 1025; do
        "$BC_RUST" rng --len "$len" -x >"$TMP/out"
        assert_size "$TMP/out" $((2 * len + 1)) "rng --len $len -x"
        [ "$(tail -c 1 "$TMP/out" | od -An -c | tr -d ' ')" = '\n' ] || fail "hex output must end in a newline"
        [ "$(head -c $((2 * len)) "$TMP/out" | tr -d '0-9a-f' | wc -c | tr -d ' ')" -eq 0 ] || fail "hex output must be lower-case hex"
    done
}

test_successive_draws_differ() {
    "$BC_RUST" rng --len 32 >"$TMP/a"
    "$BC_RUST" rng --len 32 >"$TMP/b"
    assert_differs "$TMP/a" "$TMP/b" "two 32-byte draws"
}

test_len_is_validated_by_clap() {
    expect_fail "negative" "$BC_RUST" rng --len -1
    expect_fail "non-numeric" "$BC_RUST" rng --len abc
    expect_fail "over u32" "$BC_RUST" rng --len 4294967296
}

# Without --len the command streams until the reader goes away; a closed pipe is a quiet exit 0.
test_streaming_until_the_reader_closes_exits_zero() {
    local status
    "$BC_RUST" rng 2>"$TMP/err" | head -c 100000 >"$TMP/out"
    status=${PIPESTATUS[0]}
    assert_eq "$status" 0 "exit status on a closed pipe"
    assert_size "$TMP/out" 100000 "the reader got what it asked for"
}

# --seed-file instantiates the DRBG from the file (SP 800-90A Rev. 1 Section 10.1.1.2 with the
# file as the entropy input), so the same file gives the same bytes, another file different ones,
# and a file too short for the instance's strength is refused with a message. There is no nonce,
# so the file must carry 3/2 of the strength (Section 9.1): 48 bytes at 256 bits, 24 at 128.
test_seed_file_gives_a_reproducible_stream() {
    rng 48 >"$TMP/seed"
    rng 48 >"$TMP/seed2"
    "$BC_RUST" rng --len 1000 --seed-file "$TMP/seed" >"$TMP/a"
    "$BC_RUST" rng --len 1000 --seed-file "$TMP/seed" >"$TMP/b"
    assert_same "$TMP/a" "$TMP/b" "the same seed file must give the same stream"
    "$BC_RUST" rng --len 1000 --seed-file "$TMP/seed2" >"$TMP/c"
    assert_differs "$TMP/a" "$TMP/c" "another seed file must give another stream"
    assert_eq "$(hex_out "$BC_RUST" --hex-input rng --len 16 --seed-file <(hex "$TMP/seed") -x)" "$(head -c 16 "$TMP/a" | hex_out "$BC_RUST" hex-encode)" "a hex seed file with --hex-input is the same seed"
    head -c 47 "$TMP/seed" >"$TMP/short"
    expect_fail "47 bytes is below the 256-bit instance" "$BC_RUST" rng --len 16 --seed-file "$TMP/short"
    assert_stderr_has "Error"
    head -c 24 "$TMP/seed" >"$TMP/short"
    "$BC_RUST" rng --len 16 --hash sha256 --seed-file "$TMP/short" >"$TMP/d"
    assert_size "$TMP/d" 16 "24 bytes seeds the 128-bit SHA-256 instance"
    head -c 23 "$TMP/seed" >"$TMP/short"
    expect_fail "23 bytes is below the 128-bit instance" "$BC_RUST" rng --len 16 --hash sha256 --seed-file "$TMP/short"
    assert_stderr_has "Error"
}

# The hex writer works a chunk at a time; a stream of several chunks and a part must be the hex
# of the same raw stream.
test_a_long_hex_stream_is_the_hex_of_the_raw_stream() {
    rng 48 >"$TMP/seed"
    "$BC_RUST" rng --len 5000 --seed-file "$TMP/seed" >"$TMP/raw"
    "$BC_RUST" rng --len 5000 --seed-file "$TMP/seed" -x >"$TMP/hex"
    assert_eq "$(tr -d '\n' <"$TMP/hex")" "$("$BC_RUST" hex-encode <"$TMP/raw" | tr -d '\n')" "rng -x over 5000 bytes"
}

test_hash_selects_the_drbg() {
    "$BC_RUST" rng --len 100 --hash sha256 >"$TMP/a"
    assert_size "$TMP/a" 100 "rng --hash sha256"
    "$BC_RUST" rng --len 100 --hash sha512 >"$TMP/b"
    assert_size "$TMP/b" 100 "rng --hash sha512"
    expect_fail "an unknown hash" "$BC_RUST" rng --len 1 --hash md5
}

# --mechanism selects Hash_DRBG or HMAC_DRBG, each over either hash, or CTR_DRBG over an AES key
# size. A seed file gives each its own reproducible stream: the mechanisms differ from the same
# seed, and so do the hashes and the ciphers.
test_mechanism_selects_the_drbg() {
    local mechanism hash
    rng 48 >"$TMP/seed"
    for mechanism in hash hmac; do
        for hash in sha256 sha512; do
            "$BC_RUST" rng --len 100 --mechanism "$mechanism" --hash "$hash" >"$TMP/os"
            assert_size "$TMP/os" 100 "rng --mechanism $mechanism --hash $hash"
            "$BC_RUST" rng --len 100 --mechanism "$mechanism" --hash "$hash" --seed-file "$TMP/seed" >"$TMP/$mechanism-$hash"
            "$BC_RUST" rng --len 100 --mechanism "$mechanism" --hash "$hash" --seed-file "$TMP/seed" >"$TMP/again"
            assert_same "$TMP/$mechanism-$hash" "$TMP/again" "the same seed file must give the same $mechanism stream"
        done
    done
    "$BC_RUST" rng --len 100 --seed-file "$TMP/seed" >"$TMP/default"
    assert_same "$TMP/default" "$TMP/hash-sha512" "the default mechanism is Hash_DRBG over SHA-512"
    assert_differs "$TMP/hash-sha256" "$TMP/hmac-sha256" "Hash_DRBG and HMAC_DRBG over SHA-256"
    assert_differs "$TMP/hash-sha512" "$TMP/hmac-sha512" "Hash_DRBG and HMAC_DRBG over SHA-512"
    assert_differs "$TMP/hmac-sha256" "$TMP/hmac-sha512" "HMAC_DRBG over the two hashes"
    local cipher
    for cipher in aes128 aes192 aes256; do
        "$BC_RUST" rng --len 100 --mechanism ctr --cipher "$cipher" >"$TMP/os"
        assert_size "$TMP/os" 100 "rng --mechanism ctr --cipher $cipher"
        "$BC_RUST" rng --len 100 --mechanism ctr --cipher "$cipher" --seed-file "$TMP/seed" >"$TMP/ctr-$cipher"
        "$BC_RUST" rng --len 100 --mechanism ctr --cipher "$cipher" --seed-file "$TMP/seed" >"$TMP/again"
        assert_same "$TMP/ctr-$cipher" "$TMP/again" "the same seed file must give the same CTR_DRBG stream"
    done
    "$BC_RUST" rng --len 100 --mechanism ctr --seed-file "$TMP/seed" >"$TMP/default"
    assert_same "$TMP/default" "$TMP/ctr-aes256" "CTR_DRBG's default cipher is AES-256"
    assert_differs "$TMP/ctr-aes128" "$TMP/ctr-aes256" "CTR_DRBG over two key sizes"
    assert_differs "$TMP/ctr-aes256" "$TMP/hmac-sha512" "CTR_DRBG and HMAC_DRBG"
    head -c 23 "$TMP/seed" >"$TMP/short"
    expect_fail "23 bytes is below the 128-bit HMAC_DRBG" "$BC_RUST" rng --len 16 --mechanism hmac --hash sha256 --seed-file "$TMP/short"
    assert_stderr_has "Error"
    expect_fail "23 bytes is below the 128-bit CTR_DRBG" "$BC_RUST" rng --len 16 --mechanism ctr --cipher aes128 --seed-file "$TMP/short"
    assert_stderr_has "Error"
    expect_fail "a hash for CTR_DRBG" "$BC_RUST" rng --len 16 --mechanism ctr --hash sha256
    expect_fail "a cipher for Hash_DRBG" "$BC_RUST" rng --len 16 --cipher aes256
    expect_fail "an unknown mechanism" "$BC_RUST" rng --len 1 --mechanism dual-ec
}

run_all

#!/bin/sh
# Makes the fixtures of pkix/tests/sm2_data with OpenSSL 3.0 (3.0.13 here). Run in an empty
# directory and copy the .der and .sig files tests/algorithms/sm2.rs names from it; the keys are new
# each time, so the whole set is replaced together.
set -e
# OpenSSL signs and verifies under the empty identifier unless it is given one, so the
# default one of RFC 8998 Section 3.2.1 is given wherever SM2 signs.
D=distid:1234567812345678
key() { # name
    openssl ecparam -name SM2 -genkey -noout -out "$1.sec1.pem"
    openssl pkcs8 -topk8 -nocrypt -in "$1.sec1.pem" -outform DER -out "$1.p8.der"
}
printf 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n' > ca.ext
printf 'keyUsage=critical,digitalSignature\n' > ee.ext

# A root, a CA under it and an end entity under that, all SM2 with SM3 under the default
# identifier.
key root; key ca; key ee
openssl req -new -x509 -key root.sec1.pem -sm3 -sigopt $D -subj "/CN=SM2 Root" -days 36500 \
    -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign \
    -out root.pem
openssl req -new -key ca.sec1.pem -sm3 -sigopt $D -subj "/CN=SM2 CA" -out ca.csr.pem
openssl x509 -req -in ca.csr.pem -vfyopt $D -CA root.pem -CAkey root.sec1.pem -sm3 -sigopt $D -set_serial 2 \
    -days 36500 -extfile ca.ext -out ca.pem
openssl req -new -key ee.sec1.pem -sm3 -sigopt $D -subj "/CN=SM2 EE" -out ee.csr.pem
openssl x509 -req -in ee.csr.pem -vfyopt $D -CA ca.pem -CAkey ca.sec1.pem -sm3 -sigopt $D -set_serial 3 \
    -days 36500 -extfile ee.ext -out ee.pem

# The same end entity key certified by the CA under another identifier, and under the
# empty one OpenSSL uses when it is given none.
openssl x509 -req -in ee.csr.pem -vfyopt $D -CA ca.pem -CAkey ca.sec1.pem -sm3 -set_serial 4 \
    -days 36500 -extfile ee.ext -sigopt distid:issuer@example.com -out ee_other_id.pem
openssl x509 -req -in ee.csr.pem -vfyopt $D -CA ca.pem -CAkey ca.sec1.pem -sm3 -set_serial 7 \
    -days 36500 -extfile ee.ext -out ee_empty_id.pem

# A P-256 root certifying the SM2 CA key with ECDSA, and the SM2 CA certifying a P-256
# end entity with SM2: the two mixed chains.
openssl ecparam -name prime256v1 -genkey -noout -out p256root.sec1.pem
openssl req -new -x509 -key p256root.sec1.pem -sha256 -subj "/CN=P-256 Root" -days 36500 \
    -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign \
    -out p256root.pem
openssl x509 -req -in ca.csr.pem -vfyopt $D -CA p256root.pem -CAkey p256root.sec1.pem -sha256 \
    -set_serial 5 -days 36500 -extfile ca.ext -out ca_under_p256.pem
openssl ecparam -name prime256v1 -genkey -noout -out p256ee.sec1.pem
openssl req -new -key p256ee.sec1.pem -sha256 -subj "/CN=P-256 EE" -out p256ee.csr.pem
openssl x509 -req -in p256ee.csr.pem -CA ca.pem -CAkey ca.sec1.pem -sm3 -sigopt $D -set_serial 6 \
    -days 36500 -extfile ee.ext -out p256ee_under_sm2.pem

# A message signed by the end entity key under the default identifier and under RFC 8998's
# for TLS 1.3.
printf 'the message OpenSSL signed' > message.bin
openssl pkey -in ee.sec1.pem -pubout -out ee.pub.pem
openssl dgst -sm3 -sigopt $D -sign ee.sec1.pem -out message.default.sig message.bin
openssl dgst -sm3 -sign ee.sec1.pem -sigopt distid:TLSv1.3+GM+Cipher+Suite \
    -out message.tls.sig message.bin

for f in root ca ee ee_other_id ee_empty_id p256root ca_under_p256 p256ee_under_sm2; do
    openssl x509 -in $f.pem -outform DER -out $f.der
done
openssl req -in ee.csr.pem -outform DER -out ee.csr.der

# The end entity's public key with the point compressed.
openssl ec -pubin -in ee.pub.pem -conv_form compressed -outform DER -out ee_compressed.spki.der

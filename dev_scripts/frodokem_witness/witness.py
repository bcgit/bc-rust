"""The Python witness for bc-test-data's pqc/crypto/frodo/rejection/reference-witness.txt, and the
writer of that file. Run by run.sh inside its container; it imports the reference implementation's own
frodokem.py and efrodokem.py (github.com/microsoft/PQCrypto-LWEKE), unchanged.

    witness.py decaps MODULE_DIR RSP_DIR C_ROWS   recomputes every row the C witness printed
    witness.py table PY_ROWS OUT                  writes the file from this script's rows

decaps reads the C witness's lines (file kind count sk_offset sk_mask ct_offset ct_mask ss
accepted), applies each row's changes to the file's private key and ciphertext, decapsulates with
the reference Python, and prints the same fields with its own shared secret and a last field, 1 if
decapsulation took k' at step 16 (accepted the ciphertext) and 0 if it took s (rejected it). The
step-16 choice is read through a subclass that wraps the module's private __ctselect, the one
call that makes it; the module's file is not changed. Before printing a row it checks both
witnesses' values against the case: a secret equals the case's ss exactly when the row was
accepted with the case's own ciphertext, and every control is accepted; it exits on the first
row that breaks either, so that no file is written from it.

table writes the header it is given in the environment, then the rows as decaps printed them.
"""

import os
import sys

CASES = 3
# The reference Python's variant names: efrodokem.py's class is also FrodoKEM, with names without
# the "e"; the module chooses the ephemeral variant.
SETS = {
    "frodokem976shake": ("frodokem", "FrodoKEM-976-SHAKE"),
    "frodokem1344shake": ("frodokem", "FrodoKEM-1344-SHAKE"),
    "efrodokem976shake": ("efrodokem", "FrodoKEM-976-SHAKE"),
    "efrodokem1344shake": ("efrodokem", "FrodoKEM-1344-SHAKE"),
    "frodokem976aes": ("frodokem", "FrodoKEM-976-AES"),
    "frodokem1344aes": ("frodokem", "FrodoKEM-1344-AES"),
    "efrodokem976aes": ("efrodokem", "FrodoKEM-976-AES"),
    "efrodokem1344aes": ("efrodokem", "FrodoKEM-1344-AES"),
}


def first_cases(path):
    """The first CASES (sk, ct, ss) of a .rsp file."""
    cases, sk, ct = [], None, None
    for line in open(path):
        if line.startswith("sk = "):
            sk = bytes.fromhex(line[5:].strip())
        elif line.startswith("ct = "):
            ct = bytes.fromhex(line[5:].strip())
        elif line.startswith("ss = "):
            cases.append((sk, ct, bytes.fromhex(line[5:].strip())))
            sk = ct = None
            if len(cases) == CASES:
                return cases
    sys.exit("%s: fewer than %d cases" % (path, CASES))


def witness_class(module):
    """module.FrodoKEM, with the step-16 choice of every decapsulation recorded in .choices."""
    original = module.FrodoKEM._FrodoKEM__ctselect

    class Witness(module.FrodoKEM):
        choices = []

    def recording(a, b, selector):
        Witness.choices.append(bool(selector))
        return original(a, b, selector)

    Witness._FrodoKEM__ctselect = staticmethod(recording)
    return Witness


def decaps(module_dir, rsp_dir, c_rows):
    sys.path.insert(0, module_dir)
    kems, cases = {}, {}
    for line in open(c_rows):
        fields = line.split()
        file, kind, count, sk_offset, sk_mask, ct_offset, ct_mask, c_ss, c_accepted = fields
        name = file[: -len(".rsp")]
        if name not in kems:
            module_name, variant = SETS[name]
            kems[name] = witness_class(__import__(module_name))(variant)
            cases[name] = first_cases(os.path.join(rsp_dir, file))
        kem = kems[name]
        sk, ct, case_ss = cases[name][int(count)]
        sk, ct = bytearray(sk), bytearray(ct)
        sk[int(sk_offset)] ^= int(sk_mask, 16)
        ct[int(ct_offset)] ^= int(ct_mask, 16)
        before = len(kem.choices)
        ss = kem.kem_decaps(bytes(sk), bytes(ct))
        if len(kem.choices) != before + 1:
            sys.exit("%s: step 16 was not seen exactly once" % line.strip())
        accepted = kem.choices[-1]
        witnesses = (("C", bytes.fromhex(c_ss), c_accepted == "1"), ("Python", ss, accepted))
        for who, got, took in witnesses:
            if (got == case_ss) != (took and int(ct_mask, 16) == 0):
                sys.exit("%s: the %s secret is %sthe case's ss, but accepted is %s" %
                         (line.strip(), who, "" if got == case_ss else "not ", took))
            if kind == "control" and not (took and got == case_ss):
                sys.exit("%s: the %s control is not the case's ss, accepted" % (line.strip(), who))
        print(" ".join(fields[:7] + [ss.hex(), "1" if accepted else "0"]), flush=True)


def table(py_rows, out):
    with open(out, "w") as f:
        f.write(os.environ["WITNESS_HEADER"])
        f.write("\n")
        f.write(open(py_rows).read())


if __name__ == "__main__":
    if sys.argv[1:2] == ["decaps"] and len(sys.argv) == 5:
        decaps(*sys.argv[2:])
    elif sys.argv[1:2] == ["table"] and len(sys.argv) == 4:
        table(*sys.argv[2:])
    else:
        sys.exit(__doc__)

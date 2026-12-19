// The bc-java side of examples/frodokem_interop.rs: FrodoKEM between bc-java and bc-rust on fresh
// randomness, all eight parameter sets, in both directions. The example's header has the six
// steps; the Java ones run this program as `java -cp <out> FrodoInterop ...`.
//
// It needs bc-java's FrodoKEMEngine and the NIST PQC DRBG NISTSecureRandom, which is among
// bc-java's test sources (core/src/test) and not in the bcprov jar, so it is compiled from a
// bc-java checkout (run at 27266c7ca6, 1.88-SNAPSHOT) with java 11 or later:
//
//   javac -d <out> -sourcepath <bc-java>/core/src/main/java:<bc-java>/core/src/test/java FrodoInterop.java
//
// The released bcprov-jdk18on 1.86 jar has FrodoKEMEngine with the eight parameter sets and the
// methods used here, but the program has not been run against it.

import java.io.BufferedReader;
import java.io.FileReader;
import java.io.PrintWriter;
import java.security.SecureRandom;

import org.bouncycastle.crypto.kems.frodo.FrodoKEMEngine;
import org.bouncycastle.crypto.params.FrodoKEMParameters;
import org.bouncycastle.pqc.crypto.test.NISTSecureRandom;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.encoders.Hex;

/**
 * bc-java's side of the FrodoKEM interoperation test with bc-rust, for all eight parameter sets.
 * Every random draw comes from NISTSecureRandom (the NIST PQC AES-256 CTR DRBG) seeded with 48
 * bytes from the OS RNG, and the seed is written beside the result, so any line reproduces.
 *
 *   keygen  OUT N           N key pairs per set: "set i seed pk sk"
 *   encaps  KEYS OUT        per Rust key line: "set i seed ct ss tampered_ct tampered_ss", where the
 *                           tampered ciphertext flips one bit chosen from the seed, and its secret is
 *                           this engine's kem_dec under the Rust private key
 *   check   KEYS RUST OUT   per Rust encapsulation line to a key of KEYS: decapsulate both forms'
 *                           ciphertexts and the tampered one, and compare with Rust's secrets
 */
public class FrodoInterop
{
    static final String[] NAMES = {"frodokem976shake", "frodokem1344shake", "efrodokem976shake", "efrodokem1344shake",
        "frodokem976aes", "frodokem1344aes", "efrodokem976aes", "efrodokem1344aes"};
    static final FrodoKEMParameters[] PARAMS = {FrodoKEMParameters.frodokem976shake, FrodoKEMParameters.frodokem1344shake,
        FrodoKEMParameters.efrodokem976shake, FrodoKEMParameters.efrodokem1344shake, FrodoKEMParameters.frodokem976aes,
        FrodoKEMParameters.frodokem1344aes, FrodoKEMParameters.efrodokem976aes, FrodoKEMParameters.efrodokem1344aes};

    static final SecureRandom OS = new SecureRandom();

    static FrodoKEMEngine engine(String name)
    {
        for (int i = 0; i < NAMES.length; i++)
        {
            if (NAMES[i].equals(name))
            {
                return FrodoKEMEngine.getInstance(PARAMS[i]);
            }
        }
        throw new IllegalArgumentException(name);
    }

    static byte[] osSeed()
    {
        byte[] seed = new byte[48];
        OS.nextBytes(seed);
        return seed;
    }

    /** Flips bit (seed[4] & 7) of byte (seed[0..4] as an unsigned int) mod ct.length. */
    static byte[] tamper(byte[] ct, byte[] seed)
    {
        long pos = ((seed[0] & 0xffL) << 24) | ((seed[1] & 0xffL) << 16) | ((seed[2] & 0xffL) << 8) | (seed[3] & 0xffL);
        byte[] t = Arrays.clone(ct);
        t[(int)(pos % t.length)] ^= (byte)(1 << (seed[4] & 7));
        return t;
    }

    static byte[] decaps(FrodoKEMEngine e, byte[] ct, byte[] sk)
    {
        byte[] ss = new byte[e.getSessionKeySize()];
        e.kem_dec(ss, ct, sk);
        return ss;
    }

    public static void main(String[] args) throws Exception
    {
        if (args[0].equals("keygen"))
        {
            int n = Integer.parseInt(args[2]);
            PrintWriter out = new PrintWriter(args[1]);
            for (String name : NAMES)
            {
                FrodoKEMEngine e = engine(name);
                for (int i = 0; i < n; i++)
                {
                    byte[] seed = osSeed();
                    byte[] pk = new byte[e.getPublicKeySize()];
                    byte[] sk = new byte[e.getPrivateKeySize()];
                    e.kem_keypair(pk, sk, new NISTSecureRandom(seed, null));
                    out.println(name + " " + i + " " + Hex.toHexString(seed) + " " + Hex.toHexString(pk) + " " + Hex.toHexString(sk));
                }
            }
            out.close();
        }
        else if (args[0].equals("encaps"))
        {
            BufferedReader in = new BufferedReader(new FileReader(args[1]));
            PrintWriter out = new PrintWriter(args[2]);
            String line;
            while ((line = in.readLine()) != null)
            {
                String[] f = line.split(" ");
                FrodoKEMEngine e = engine(f[0]);
                byte[] pk = Hex.decode(f[3]);
                byte[] sk = Hex.decode(f[4]);
                byte[] seed = osSeed();
                byte[] ct = new byte[e.getCipherTextSize()];
                byte[] ss = new byte[e.getSessionKeySize()];
                e.kem_enc(ct, ss, pk, new NISTSecureRandom(seed, null));
                byte[] t = tamper(ct, seed);
                byte[] tss = decaps(e, t, sk);
                out.println(f[0] + " " + f[1] + " " + Hex.toHexString(seed) + " " + Hex.toHexString(ct) + " " + Hex.toHexString(ss)
                    + " " + Hex.toHexString(t) + " " + Hex.toHexString(tss));
            }
            in.close();
            out.close();
        }
        else if (args[0].equals("check"))
        {
            java.util.Map<String, byte[]> sks = new java.util.HashMap<String, byte[]>();
            BufferedReader keys = new BufferedReader(new FileReader(args[1]));
            String line;
            while ((line = keys.readLine()) != null)
            {
                String[] f = line.split(" ");
                sks.put(f[0] + " " + f[1], Hex.decode(f[4]));
            }
            keys.close();
            // Rust line: set i seed_std ct_std ss_std seed_low ct_low ss_low tampered_ct tss_std tss_low
            BufferedReader in = new BufferedReader(new FileReader(args[2]));
            PrintWriter out = new PrintWriter(args[3]);
            int pass = 0, fail = 0;
            while ((line = in.readLine()) != null)
            {
                String[] f = line.split(" ");
                FrodoKEMEngine e = engine(f[0]);
                byte[] sk = sks.get(f[0] + " " + f[1]);
                boolean std = Arrays.areEqual(decaps(e, Hex.decode(f[3]), sk), Hex.decode(f[4]));
                boolean low = Arrays.areEqual(decaps(e, Hex.decode(f[6]), sk), Hex.decode(f[7]));
                byte[] jt = decaps(e, Hex.decode(f[8]), sk);
                boolean tstd = Arrays.areEqual(jt, Hex.decode(f[9]));
                boolean tlow = Arrays.areEqual(jt, Hex.decode(f[10]));
                boolean ok = std && low && tstd && tlow;
                if (ok) pass++; else fail++;
                out.println(f[0] + " " + f[1] + " " + (ok ? "PASS" : "FAIL") + " std_ss=" + std + " low_ss=" + low
                    + " tampered_vs_rust_std=" + tstd + " tampered_vs_rust_low=" + tlow);
            }
            in.close();
            out.println("TOTAL pass=" + pass + " fail=" + fail);
            out.close();
            System.out.println("TOTAL pass=" + pass + " fail=" + fail);
        }
    }
}

// What wrote tests/bcfks_data/bc_fips_*.txt: BCFKS key stores written by the Bouncy Castle
// FIPS Java provider (bc-fips-2.1.4.jar), with what is in them.
//
//   java -cp bc-fips-2.1.4.jar BcfksFipsSamples.java dump <store file> <store password>
//           <entry password>
//   java -cp bc-fips-2.1.4.jar BcfksFipsSamples.java rewrite <store file> <store password>
//           <entry password> ccm|kwp sha512|sha3-512 hmac-sha512|hmac-sha3-512
//
// "dump" reads a store keytool wrote with the provider at its defaults (the keytool of
// OpenJDK 11.0.33.1, whose own generator made the keys: the P-256 key is in the store as
// that generator encoded it):
//
//   P="-storetype BCFKS -providerpath bc-fips-2.1.4.jar -storepass storePassword
//      -providerclass org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider"
//   keytool -genkeypair -alias ec -keyalg EC -groupname secp256r1 -sigalg SHA256withECDSA
//       -dname "CN=BCFKS FIPS EC" -validity 3650 -keystore default.bcfks $P -keypass storePassword
//   keytool -genkeypair -alias rsa -keyalg RSA -keysize 2048 -sigalg SHA256withRSA
//       -dname "CN=BCFKS FIPS RSA" -validity 3650 -keystore default.bcfks $P -keypass entryPassword
//   keytool -exportcert -alias rsa -file rsa.der -keystore default.bcfks $P
//   keytool -importcert -noprompt -alias trusted -file rsa.der -keystore default.bcfks $P
//   keytool -genseckey -alias aes -keyalg AES -keysize 256 -keystore default.bcfks $P
//       -keypass entryPassword
//
// "rewrite" stores the same entries again under the algorithms named, at 2048 iterations:
// bc_fips_2.1.4_kwp_sha3-512_hmac-sha3-512.txt is "rewrite default.bcfks storePassword
// entryPassword kwp sha3-512 hmac-sha3-512", and bc_fips_2.1.4_default.txt is "dump
// default.bcfks storePassword entryPassword". Each prints one
// name=hex line: the store, and under the aliases above the PrivateKeyInfo of "ec" (the
// store password) and of "rsa" (the entry password), each one's certificate as "ec-chain"
// and "rsa-chain", the certificate "trusted" and the AES-256 key "aes" (the entry password).

import java.io.ByteArrayOutputStream;
import java.io.FileInputStream;
import java.security.Key;
import java.security.KeyStore;
import java.security.Security;
import java.security.cert.Certificate;

import org.bouncycastle.crypto.util.PBKDF2Config;
import org.bouncycastle.jcajce.BCFKSLoadStoreParameter;
import org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider;

public class BcfksFipsSamples
{
    private static final String[] ALIASES = { "ec", "rsa", "aes" };

    private static String hex(byte[] octets)
    {
        StringBuilder text = new StringBuilder();
        for (byte octet : octets)
        {
            text.append(String.format("%02x", octet & 0xff));
        }
        return text.toString();
    }

    public static void main(String[] args)
        throws Exception
    {
        Security.addProvider(new BouncyCastleFipsProvider());
        char[] storePassword = args[2].toCharArray();
        char[] entryPassword = args[3].toCharArray();

        KeyStore store = KeyStore.getInstance("BCFKS", "BCFIPS");
        try (FileInputStream in = new FileInputStream(args[1]))
        {
            store.load(in, storePassword);
        }
        byte[] encoded = java.nio.file.Files.readAllBytes(java.nio.file.Paths.get(args[1]));

        if (args[0].equals("rewrite"))
        {
            KeyStore rewritten = KeyStore.getInstance("BCFKS", "BCFIPS");
            rewritten.load(null, null);
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            BCFKSLoadStoreParameter parameter = parameter(out, storePassword, args[4], args[5], args[6]);
            // The entries' cipher is that of the last store() call.
            rewritten.store(parameter);
            out.reset();
            for (String alias : ALIASES)
            {
                char[] password = alias.equals("ec") ? storePassword : entryPassword;
                rewritten.setKeyEntry(alias, store.getKey(alias, password), password,
                    store.getCertificateChain(alias));
            }
            rewritten.setCertificateEntry("trusted", store.getCertificate("trusted"));
            rewritten.store(parameter);
            encoded = out.toByteArray();
            store = KeyStore.getInstance("BCFKS", "BCFIPS");
            store.load(new java.io.ByteArrayInputStream(encoded), storePassword);
        }

        System.out.println("store=" + hex(encoded));
        for (String alias : ALIASES)
        {
            Key key = store.getKey(alias, alias.equals("ec") ? storePassword : entryPassword);
            System.out.println(alias + "=" + hex(key.getEncoded()));
            Certificate[] chain = store.getCertificateChain(alias);
            if (chain != null)
            {
                ByteArrayOutputStream certificates = new ByteArrayOutputStream();
                for (Certificate certificate : chain)
                {
                    certificates.write(certificate.getEncoded());
                }
                System.out.println(alias + "-chain=" + hex(certificates.toByteArray()));
            }
        }
        System.out.println("trusted=" + hex(store.getCertificate("trusted").getEncoded()));
    }

    private static BCFKSLoadStoreParameter parameter(ByteArrayOutputStream out, char[] password,
        String cipher, String prf, String mac)
    {
        PBKDF2Config.Builder kdf = new PBKDF2Config.Builder().withIterationCount(2048);
        kdf = kdf.withPRF(prf.equals("sha3-512") ? PBKDF2Config.PRF_SHA3_512 : PBKDF2Config.PRF_SHA512);
        return new BCFKSLoadStoreParameter.Builder(out, password)
            .withStoreEncryptionAlgorithm(cipher.equals("kwp")
                ? BCFKSLoadStoreParameter.EncryptionAlgorithm.AES256_KWP
                : BCFKSLoadStoreParameter.EncryptionAlgorithm.AES256_CCM)
            .withStoreMacAlgorithm(mac.equals("hmac-sha3-512")
                ? BCFKSLoadStoreParameter.MacAlgorithm.HmacSHA3_512
                : BCFKSLoadStoreParameter.MacAlgorithm.HmacSHA512)
            .withStorePBKDFConfig(kdf.build())
            .build();
    }
}

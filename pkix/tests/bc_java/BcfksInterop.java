// The bc-java side of tests/bcfks/bcfks_bc_java.rs, and what wrote tests/bcfks_data/bc_java_*.txt:
// a BCFKS key store written by bc-java's "BCFKS" KeyStore, with what was put in it.
//
//   java -cp bcprov.jar:bcutil.jar BcfksInterop.java ccm|kwp sha512|sha3-512|scrypt|scrypt-p1
//           hmac-sha512|hmac-sha3-512|ecdsa|ecdsa-certs|rsa|rsa-certs <store password> <entry password>
//
// "scrypt" is written as bc-java writes it by default, with the block size as the
// parallelization parameter too (N = 1024, r = p = 8), and "scrypt-p1" with the property
// org.bouncycastle.bcfks.scrypt_p_eq_r cleared (N = 1024, r = 8, p = 1). A password of "-" is
// no password (null). Prints one name=hex line for the store and each thing in it:
//
//   store      the key store
//   sigkey     the SubjectPublicKeyInfo of the key that signed it, if it is signed
//   ec         the PrivateKeyInfo of the P-256 key under the alias "ec" and the entry password
//   ec-chain   its two certificates, one after the other
//   rsa        the PrivateKeyInfo of the RSA-2048 key under "rsa" and the store password
//   rsa-chain  its one certificate
//   trusted    the certificate under "trusted"
//   aes        the AES-256 key under "aes" and the entry password
//   pbe        the encoding of the key under "pbe" and the entry password, which is PBKDF2's
//              under HMAC with SHA-256 of the password "pbe password", the salt 000102..0f
//              and 1000 iterations

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Security;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.util.Date;

import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import javax.security.auth.x500.X500Principal;

import org.bouncycastle.crypto.util.PBKDF2Config;
import org.bouncycastle.crypto.util.PBKDFConfig;
import org.bouncycastle.crypto.util.ScryptConfig;
import org.bouncycastle.jcajce.BCFKSLoadStoreParameter;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.encoders.Hex;
import org.bouncycastle.x509.X509V3CertificateGenerator;

public class BcfksInterop
{
    private static final String BC = "BC";
    private static BigInteger serial = BigInteger.ONE;

    public static void main(String[] args)
        throws Exception
    {
        Security.addProvider(new BouncyCastleProvider());
        String cipher = args[0], kdf = args[1], integrity = args[2];
        char[] storePassword = args[3].equals("-") ? null : args[3].toCharArray();
        char[] entryPassword = args[4].equals("-") ? null : args[4].toCharArray();

        KeyPairGenerator ecGen = KeyPairGenerator.getInstance("EC", BC);
        ecGen.initialize(new ECGenParameterSpec("P-256"));
        KeyPairGenerator rsaGen = KeyPairGenerator.getInstance("RSA", BC);
        rsaGen.initialize(2048);
        KeyPair ca = ecGen.generateKeyPair(), ec = ecGen.generateKeyPair();
        KeyPair rsa = rsaGen.generateKeyPair();
        X509Certificate caCert = certificate("CN=BCFKS Test CA", ca.getPrivate(), "CN=BCFKS Test CA", ca.getPublic(), "SHA256withECDSA");
        X509Certificate ecCert = certificate("CN=BCFKS Test CA", ca.getPrivate(), "CN=BCFKS Test EC", ec.getPublic(), "SHA256withECDSA");
        X509Certificate rsaCert = certificate("CN=BCFKS Test RSA", rsa.getPrivate(), "CN=BCFKS Test RSA", rsa.getPublic(), "SHA256withRSA");

        byte[] aes = new byte[32];
        new SecureRandom().nextBytes(aes);
        byte[] salt = Hex.decode("000102030405060708090a0b0c0d0e0f");
        SecretKey pbe = SecretKeyFactory.getInstance("PBKDF2WITHHMACSHA256", BC).generateSecret(
            new PBEKeySpec("pbe password".toCharArray(), salt, 1000, 256));

        PBKDFConfig config;
        if (kdf.equals("sha512"))
        {
            config = new PBKDF2Config.Builder().withPRF(PBKDF2Config.PRF_SHA512).withIterationCount(2048).build();
        }
        else if (kdf.equals("sha3-512"))
        {
            config = new PBKDF2Config.Builder().withPRF(PBKDF2Config.PRF_SHA3_512).withIterationCount(2048).build();
        }
        else
        {
            if (kdf.equals("scrypt-p1"))
            {
                System.setProperty("org.bouncycastle.bcfks.scrypt_p_eq_r", "false");
            }
            config = new ScryptConfig.Builder(1024, 8, 1).build();
        }
        boolean isEc = integrity.startsWith("ecdsa");
        PrivateKey signer = integrity.startsWith("hmac") ? null : isEc ? ec.getPrivate() : rsa.getPrivate();
        X509Certificate[] certs = !integrity.endsWith("-certs") ? null
            : isEc ? new X509Certificate[]{ ecCert, caCert } : new X509Certificate[]{ rsaCert };

        KeyStore store = KeyStore.getInstance("BCFKS", BC);
        store.load(null, null);
        // An entry is encrypted, as it is set, with the cipher the store was last stored
        // with, so it is stored once empty.
        store.store(parameter(new ByteArrayOutputStream(), cipher, config, integrity, storePassword, signer, certs));
        store.setKeyEntry("ec", ec.getPrivate(), entryPassword, new X509Certificate[]{ ecCert, caCert });
        store.setKeyEntry("rsa", rsa.getPrivate(), storePassword, new X509Certificate[]{ rsaCert });
        store.setCertificateEntry("trusted", caCert);
        store.setKeyEntry("aes", new SecretKeySpec(aes, "AES"), entryPassword, null);
        store.setKeyEntry("pbe", pbe, entryPassword, null);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        store.store(parameter(out, cipher, config, integrity, storePassword, signer, certs));

        print("store", out.toByteArray());
        if (signer != null)
        {
            print("sigkey", (isEc ? ec.getPublic() : rsa.getPublic()).getEncoded());
        }
        print("ec", ec.getPrivate().getEncoded());
        print("ec-chain", Arrays.concatenate(ecCert.getEncoded(), caCert.getEncoded()));
        print("rsa", rsa.getPrivate().getEncoded());
        print("rsa-chain", rsaCert.getEncoded());
        print("trusted", caCert.getEncoded());
        print("aes", aes);
        print("pbe", pbe.getEncoded());
    }

    private static BCFKSLoadStoreParameter parameter(ByteArrayOutputStream out, String cipher, PBKDFConfig config,
        String integrity, char[] storePassword, PrivateKey signer, X509Certificate[] certs)
    {
        BCFKSLoadStoreParameter.Builder builder;
        if (signer == null)
        {
            builder = new BCFKSLoadStoreParameter.Builder(out, storePassword)
                .withStoreMacAlgorithm(integrity.equals("hmac-sha512")
                    ? BCFKSLoadStoreParameter.MacAlgorithm.HmacSHA512
                    : BCFKSLoadStoreParameter.MacAlgorithm.HmacSHA3_512);
        }
        else
        {
            builder = new BCFKSLoadStoreParameter.Builder(out, signer)
                .withStoreSignatureAlgorithm(integrity.startsWith("ecdsa")
                    ? BCFKSLoadStoreParameter.SignatureAlgorithm.SHA512withECDSA
                    : BCFKSLoadStoreParameter.SignatureAlgorithm.SHA512withRSA);
            if (certs != null)
            {
                builder = builder.withCertificates(certs);
            }
        }
        return builder.withStorePBKDFConfig(config).withStoreEncryptionAlgorithm(cipher.equals("ccm")
            ? BCFKSLoadStoreParameter.EncryptionAlgorithm.AES256_CCM
            : BCFKSLoadStoreParameter.EncryptionAlgorithm.AES256_KWP).build();
    }

    private static void print(String name, byte[] value)
    {
        System.out.println(name + "=" + Hex.toHexString(value));
    }

    private static X509Certificate certificate(String issuer, PrivateKey issuerKey, String subject, PublicKey key, String algorithm)
        throws Exception
    {
        X509V3CertificateGenerator generator = new X509V3CertificateGenerator();
        generator.setSerialNumber(serial = serial.add(BigInteger.ONE));
        generator.setIssuerDN(new X500Principal(issuer));
        generator.setSubjectDN(new X500Principal(subject));
        generator.setNotBefore(new Date(System.currentTimeMillis() - 3600 * 1000L));
        generator.setNotAfter(new Date(System.currentTimeMillis() + 10 * 365 * 86400 * 1000L));
        generator.setPublicKey(key);
        generator.setSignatureAlgorithm(algorithm);
        return generator.generate(issuerKey, BC);
    }
}

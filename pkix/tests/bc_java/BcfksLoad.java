// The bc-java side of tests/bcfks/bcfks_bc_java.rs for the stores made here: a BCFKS key store
// loaded by bc-java's "BCFKS" KeyStore, and everything in it printed.
//
//   java -cp bcprov.jar:bcutil.jar BcfksLoad.java <store hex> <integrity> ccm|kwp <kdf>
//           <load password> <entry password> <rsa password>
//
// <integrity> is how the store is loaded:
//   hmac-sha512 | hmac-sha3-512   with KeyStore.load(stream, password), and again with a
//                                 BCFKSLoadStoreParameter of the cipher, <kdf> and MAC named,
//                                 which bc-java checks against the store's; the two loads
//                                 must hold the same aliases
//   ecdsa:<hex> | rsa:<hex>       with a BCFKSLoadStoreParameter under the public key of the
//                                 SubjectPublicKeyInfo <hex>, which must have signed it
//   ecdsa-certs:<hex> | rsa-certs:<hex>
//                                 with one under a CertChainValidator that accepts the
//                                 store's certificates if the first of them is <hex>
// <kdf> is sha512:<iterations>:<salt length>, sha3-512:<iterations>:<salt length> or
// scrypt:<N>:<r>:<p>:<salt length>. A password of "-" is no password (null). The key under
// the alias "rsa" is recovered with <rsa password> and every other with <entry password>.
//
// Prints one name=value line for the number of aliases and for each alias, the values in
// hex but for the dates and algorithms:
//   cert.<alias>        a certificate entry's certificate
//   key.<alias>         a private key's PrivateKeyInfo, after a signature it makes has
//                       verified under its first certificate
//   chain.<alias>       its certificates, one after the other
//   secret.<alias>      a secret key's encoding
//   algorithm.<alias>   its algorithm, as the key names it
//   date.<alias>        the entry's creation date, in seconds since 1970
// and exits with a status other than 0 if anything does not load, verify or decrypt.

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.security.Key;
import java.security.KeyFactory;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Security;
import java.security.Signature;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.security.spec.X509EncodedKeySpec;
import java.util.Collections;
import java.util.TreeSet;

import org.bouncycastle.crypto.util.PBKDF2Config;
import org.bouncycastle.crypto.util.PBKDFConfig;
import org.bouncycastle.crypto.util.ScryptConfig;
import org.bouncycastle.jcajce.BCFKSLoadStoreParameter;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.encoders.Hex;

public class BcfksLoad
{
    private static final String BC = "BC";

    public static void main(String[] args)
        throws Exception
    {
        Security.addProvider(new BouncyCastleProvider());
        byte[] encoded = Hex.decode(args[0]);
        String integrity = args[1];
        BCFKSLoadStoreParameter.EncryptionAlgorithm cipher = args[2].equals("ccm")
            ? BCFKSLoadStoreParameter.EncryptionAlgorithm.AES256_CCM
            : BCFKSLoadStoreParameter.EncryptionAlgorithm.AES256_KWP;
        PBKDFConfig config = config(args[3].split(":"));
        char[] loadPassword = password(args[4]);
        char[] entryPassword = password(args[5]);
        char[] rsaPassword = password(args[6]);

        KeyStore store = KeyStore.getInstance("BCFKS", BC);
        if (integrity.startsWith("hmac"))
        {
            store.load(new ByteArrayInputStream(encoded), loadPassword);
            KeyStore again = KeyStore.getInstance("BCFKS", BC);
            again.load(new BCFKSLoadStoreParameter.Builder(new ByteArrayInputStream(encoded), loadPassword)
                .withStorePBKDFConfig(config)
                .withStoreEncryptionAlgorithm(cipher)
                .withStoreMacAlgorithm(integrity.equals("hmac-sha512")
                    ? BCFKSLoadStoreParameter.MacAlgorithm.HmacSHA512
                    : BCFKSLoadStoreParameter.MacAlgorithm.HmacSHA3_512)
                .build());
            if (!new TreeSet<String>(Collections.list(again.aliases())).equals(
                new TreeSet<String>(Collections.list(store.aliases()))))
            {
                throw new IllegalStateException("the two loads differ");
            }
        }
        else
        {
            String[] parts = integrity.split(":");
            boolean isEc = parts[0].startsWith("ecdsa");
            final byte[] given = Hex.decode(parts[1]);
            BCFKSLoadStoreParameter.Builder builder;
            if (parts[0].endsWith("-certs"))
            {
                builder = new BCFKSLoadStoreParameter.Builder(new ByteArrayInputStream(encoded),
                    new BCFKSLoadStoreParameter.CertChainValidator()
                    {
                        public boolean isValid(X509Certificate[] chain)
                        {
                            try
                            {
                                return Arrays.areEqual(chain[0].getEncoded(), given);
                            }
                            catch (Exception e)
                            {
                                return false;
                            }
                        }
                    });
            }
            else
            {
                PublicKey key = KeyFactory.getInstance(isEc ? "EC" : "RSA", BC).generatePublic(
                    new X509EncodedKeySpec(given));
                builder = new BCFKSLoadStoreParameter.Builder(new ByteArrayInputStream(encoded), key);
            }
            store.load(builder
                .withStorePBKDFConfig(config)
                .withStoreEncryptionAlgorithm(cipher)
                .withStoreSignatureAlgorithm(isEc
                    ? BCFKSLoadStoreParameter.SignatureAlgorithm.SHA512withECDSA
                    : BCFKSLoadStoreParameter.SignatureAlgorithm.SHA512withRSA)
                .build());
        }

        System.out.println("aliases=" + store.size());
        for (String alias : new TreeSet<String>(Collections.list(store.aliases())))
        {
            System.out.println("date." + alias + "=" + store.getCreationDate(alias).getTime() / 1000);
            if (store.isCertificateEntry(alias))
            {
                print("cert." + alias, store.getCertificate(alias).getEncoded());
                continue;
            }
            Key key = store.getKey(alias, alias.equals("rsa") ? rsaPassword : entryPassword);
            if (key instanceof PrivateKey)
            {
                Certificate[] chain = store.getCertificateChain(alias);
                if (!chain[0].equals(store.getCertificate(alias)))
                {
                    throw new IllegalStateException("the first certificate is not the key's");
                }
                String algorithm = key.getAlgorithm().equals("RSA") ? "SHA256withRSA" : "SHA256withECDSA";
                Signature signer = Signature.getInstance(algorithm, BC);
                signer.initSign((PrivateKey)key);
                signer.update(encoded);
                Signature verifier = Signature.getInstance(algorithm, BC);
                verifier.initVerify(chain[0].getPublicKey());
                verifier.update(encoded);
                if (!verifier.verify(signer.sign()))
                {
                    throw new IllegalStateException("the key is not the certificate's");
                }
                ByteArrayOutputStream certificates = new ByteArrayOutputStream();
                for (Certificate certificate : chain)
                {
                    certificates.write(certificate.getEncoded());
                }
                print("key." + alias, key.getEncoded());
                print("chain." + alias, certificates.toByteArray());
            }
            else
            {
                print("secret." + alias, key.getEncoded());
                System.out.println("algorithm." + alias + "=" + key.getAlgorithm());
            }
        }
    }

    private static char[] password(String password)
    {
        return password.equals("-") ? null : password.toCharArray();
    }

    private static PBKDFConfig config(String[] kdf)
    {
        if (kdf[0].equals("scrypt"))
        {
            return new ScryptConfig.Builder(Integer.parseInt(kdf[1]), Integer.parseInt(kdf[2]), Integer.parseInt(kdf[3]))
                .withSaltLength(Integer.parseInt(kdf[4])).build();
        }
        return new PBKDF2Config.Builder()
            .withPRF(kdf[0].equals("sha512") ? PBKDF2Config.PRF_SHA512 : PBKDF2Config.PRF_SHA3_512)
            .withIterationCount(Integer.parseInt(kdf[1]))
            .withSaltLength(Integer.parseInt(kdf[2])).build();
    }

    private static void print(String name, byte[] value)
    {
        System.out.println(name + "=" + Hex.toHexString(value));
    }
}

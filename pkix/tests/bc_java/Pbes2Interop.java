// The bc-java side of tests/operator/operator_pbes2_bc_java.rs: an EncryptedPrivateKeyInfo under PBES2
// with AES-256 in CCM or as the key wrap with padding, in both directions, made from the
// pieces bc-java's BCFKS key store encrypts with (the "AES/CCM/NoPadding" and "AESKWP"
// ciphers, PKCS5S2ParametersGenerator and SCrypt). The password is its UTF-8 octets.
//
//   java -cp bcprov.jar:bcutil.jar Pbes2Interop.java make ccm|kwp sha512|sha3-512|scrypt <password> <PrivateKeyInfo hex>
//       prints the hex of the EncryptedPrivateKeyInfo bc-java makes.
//   java -cp ... Pbes2Interop.java open <password> <EncryptedPrivateKeyInfo hex>
//       prints the hex of what it decrypts to, or "failed".

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.AlgorithmParameters;
import java.security.SecureRandom;
import java.security.Security;

import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;

import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.cms.CCMParameters;
import org.bouncycastle.asn1.misc.MiscObjectIdentifiers;
import org.bouncycastle.asn1.misc.ScryptParams;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.EncryptedPrivateKeyInfo;
import org.bouncycastle.asn1.pkcs.EncryptionScheme;
import org.bouncycastle.asn1.pkcs.KeyDerivationFunc;
import org.bouncycastle.asn1.pkcs.PBES2Parameters;
import org.bouncycastle.asn1.pkcs.PBKDF2Params;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.digests.SHA3Digest;
import org.bouncycastle.crypto.digests.SHA512Digest;
import org.bouncycastle.crypto.generators.PKCS5S2ParametersGenerator;
import org.bouncycastle.crypto.generators.SCrypt;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.util.encoders.Hex;

public class Pbes2Interop
{
    private static final String BC = "BC";
    private static final int KEY_LEN = 32;

    public static void main(String[] args)
        throws Exception
    {
        Security.addProvider(new BouncyCastleProvider());
        if (args[0].equals("make"))
        {
            make(args[1], args[2], args[3].getBytes(StandardCharsets.UTF_8), Hex.decode(args[4]));
        }
        else
        {
            open(args[1].getBytes(StandardCharsets.UTF_8), Hex.decode(args[2]));
        }
    }

    private static byte[] key(KeyDerivationFunc kdf, byte[] password)
    {
        if (kdf.getAlgorithm().equals(MiscObjectIdentifiers.id_scrypt))
        {
            ScryptParams params = ScryptParams.getInstance(kdf.getParameters());
            return SCrypt.generate(password, params.getSalt(), params.getCostParameter().intValue(),
                params.getBlockSize().intValue(), params.getParallelizationParameter().intValue(), KEY_LEN);
        }
        PBKDF2Params params = PBKDF2Params.getInstance(kdf.getParameters());
        ASN1ObjectIdentifier prf = params.getPrf().getAlgorithm();
        Digest digest;
        if (prf.equals(PKCSObjectIdentifiers.id_hmacWithSHA512))
        {
            digest = new SHA512Digest();
        }
        else if (prf.equals(NISTObjectIdentifiers.id_hmacWithSHA3_512))
        {
            digest = new SHA3Digest(512);
        }
        else
        {
            throw new IllegalArgumentException("prf " + prf);
        }
        PKCS5S2ParametersGenerator generator = new PKCS5S2ParametersGenerator(digest);
        generator.init(password, params.getSalt(), params.getIterationCount().intValue());
        return ((KeyParameter)generator.generateDerivedParameters(KEY_LEN * 8)).getKey();
    }

    private static void make(String cipher, String kdfName, byte[] password, byte[] plain)
        throws Exception
    {
        byte[] salt = new byte[16];
        new SecureRandom().nextBytes(salt);
        KeyDerivationFunc kdf;
        if (kdfName.equals("scrypt"))
        {
            kdf = new KeyDerivationFunc(MiscObjectIdentifiers.id_scrypt,
                new ScryptParams(salt, BigInteger.valueOf(1024), BigInteger.valueOf(8), BigInteger.valueOf(2),
                    BigInteger.valueOf(KEY_LEN)));
        }
        else
        {
            ASN1ObjectIdentifier prf = kdfName.equals("sha512")
                ? PKCSObjectIdentifiers.id_hmacWithSHA512 : NISTObjectIdentifiers.id_hmacWithSHA3_512;
            kdf = new KeyDerivationFunc(PKCSObjectIdentifiers.id_PBKDF2,
                new PBKDF2Params(salt, 2048, KEY_LEN, new AlgorithmIdentifier(prf, DERNull.INSTANCE)));
        }
        SecretKeySpec key = new SecretKeySpec(key(kdf, password), "AES");
        EncryptionScheme scheme;
        byte[] encrypted;
        if (cipher.equals("ccm"))
        {
            Cipher c = Cipher.getInstance("AES/CCM/NoPadding", BC);
            c.init(Cipher.ENCRYPT_MODE, key);
            encrypted = c.doFinal(plain);
            scheme = new EncryptionScheme(NISTObjectIdentifiers.id_aes256_CCM,
                CCMParameters.getInstance(c.getParameters().getEncoded()));
        }
        else
        {
            Cipher c = Cipher.getInstance("AESKWP", BC);
            c.init(Cipher.ENCRYPT_MODE, key);
            encrypted = c.doFinal(plain);
            scheme = new EncryptionScheme(NISTObjectIdentifiers.id_aes256_wrap_pad);
        }
        AlgorithmIdentifier algorithm =
            new AlgorithmIdentifier(PKCSObjectIdentifiers.id_PBES2, new PBES2Parameters(kdf, scheme));
        System.out.println(
            Hex.toHexString(new EncryptedPrivateKeyInfo(algorithm, encrypted).getEncoded(ASN1Encoding.DER)));
    }

    private static void open(byte[] password, byte[] encoded)
        throws Exception
    {
        EncryptedPrivateKeyInfo info = EncryptedPrivateKeyInfo.getInstance(encoded);
        PBES2Parameters parameters = PBES2Parameters.getInstance(info.getEncryptionAlgorithm().getParameters());
        EncryptionScheme scheme = parameters.getEncryptionScheme();
        SecretKeySpec key = new SecretKeySpec(key(parameters.getKeyDerivationFunc(), password), "AES");
        Cipher c;
        AlgorithmParameters cipherParameters = null;
        if (scheme.getAlgorithm().equals(NISTObjectIdentifiers.id_aes256_CCM))
        {
            c = Cipher.getInstance("AES/CCM/NoPadding", BC);
            cipherParameters = AlgorithmParameters.getInstance("CCM", BC);
            cipherParameters.init(CCMParameters.getInstance(scheme.getParameters()).getEncoded());
        }
        else if (scheme.getAlgorithm().equals(NISTObjectIdentifiers.id_aes256_wrap_pad))
        {
            if (scheme.getParameters() != null)
            {
                throw new IllegalArgumentException("parameters with id-aes256-wrap-pad");
            }
            c = Cipher.getInstance("AESKWP", BC);
        }
        else
        {
            throw new IllegalArgumentException("cipher " + scheme.getAlgorithm());
        }
        try
        {
            c.init(Cipher.DECRYPT_MODE, key, cipherParameters);
            System.out.println(Hex.toHexString(c.doFinal(info.getEncryptedData())));
        }
        catch (Exception e)
        {
            System.out.println("failed");
        }
    }
}

// The bc-java side of tests/cmp/cmp_bc_java.rs, cmp_pop_challenge.rs and cmp_confirmation.rs:
// RFC 9810 PKI messages, in both directions.
//
//   java -cp bcprov.jar:bcutil.jar:bcpkix.jar CmpInterop.java verify sig <PKIMessage hex> <SPKI hex>
//   java -cp ... CmpInterop.java verify pbm|pbmac1 <PKIMessage hex> <password>
//       checks the message's protection and prints "valid" or "invalid".
//   java -cp ... CmpInterop.java make sig|pbm|pbmac1
//       prints the hex of a protected pkiconf message bc-java makes, after the hex of the
//       signer's SubjectPublicKeyInfo for "sig"; the password is "shared secret".
//   java -cp ... CmpInterop.java rsa
//       prints the hex of a new RSA-2048 key's SubjectPublicKeyInfo and of its PrivateKeyInfo.
//   java -cp ... CmpInterop.java open <popdecc hex> <PrivateKeyInfo hex>
//       prints the number of each challenge.
//   java -cp ... CmpInterop.java challenge <SPKI hex>
//       prints the hex of a popdecc with two challenges for an RSA key, and of each number.
//   java -cp ... CmpInterop.java confirm <certificate hex>...
//       prints the hex of the certHash that confirms each certificate.

import java.math.BigInteger;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Security;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;

import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.cmp.PBMParameter;
import org.bouncycastle.asn1.cmp.PKIBody;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.cmp.CertificateConfirmationContentBuilder;
import org.bouncycastle.cert.cmp.ChallengeContent;
import org.bouncycastle.cert.cmp.GeneralPKIMessage;
import org.bouncycastle.cert.cmp.POPODecryptionKeyChallengeContent;
import org.bouncycastle.cert.cmp.POPODecryptionKeyChallengeContentBuilder;
import org.bouncycastle.cert.cmp.ProtectedPKIMessage;
import org.bouncycastle.cert.cmp.ProtectedPKIMessageBuilder;
import org.bouncycastle.cert.crmf.PKMACBuilder;
import org.bouncycastle.cert.crmf.jcajce.JcePKMACValuesCalculator;
import org.bouncycastle.cms.CMSAlgorithm;
import org.bouncycastle.cms.jcajce.JceKeyTransEnvelopedRecipient;
import org.bouncycastle.cms.jcajce.JceKeyTransRecipientInfoGenerator;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.DigestCalculatorProvider;
import org.bouncycastle.operator.jcajce.JcaAlgorithmParametersConverter;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.pkcs.jcajce.JcePBMac1CalculatorBuilder;
import org.bouncycastle.pkcs.jcajce.JcePBMac1CalculatorProviderBuilder;
import org.bouncycastle.util.encoders.Hex;

public class CmpInterop
{
    private static final String BC = "BC";
    private static final byte[] SALT = Hex.decode("000102030405060708090a0b0c0d0e0f");

    public static void main(String[] args)
        throws Exception
    {
        Security.addProvider(new BouncyCastleProvider());
        if (args[0].equals("verify"))
        {
            verify(args[1], Hex.decode(args[2]), args[3]);
        }
        else if (args[0].equals("rsa"))
        {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA", BC);
            generator.initialize(2048);
            KeyPair pair = generator.generateKeyPair();
            System.out.println(Hex.toHexString(pair.getPublic().getEncoded()));
            System.out.println(Hex.toHexString(pair.getPrivate().getEncoded()));
        }
        else if (args[0].equals("open"))
        {
            open(Hex.decode(args[1]), Hex.decode(args[2]));
        }
        else if (args[0].equals("confirm"))
        {
            for (int i = 1; i != args.length; i++)
            {
                System.out.println(Hex.toHexString(new CertificateConfirmationContentBuilder()
                    .addAcceptedCertificate(
                        new X509CertificateHolder(Hex.decode(args[i])), BigInteger.ZERO)
                    .build(digests()).toASN1Structure().toCertStatusArray()[0]
                    .getCertHash().getOctets()));
            }
        }
        else if (args[0].equals("challenge"))
        {
            challenge(Hex.decode(args[1]));
        }
        else
        {
            make(args[1]);
        }
    }

    private static DigestCalculatorProvider digests()
        throws Exception
    {
        return new JcaDigestCalculatorProviderBuilder().setProvider(BC).build();
    }

    private static void open(byte[] encoded, byte[] key)
        throws Exception
    {
        GeneralPKIMessage message = new GeneralPKIMessage(encoded);
        PrivateKey privateKey =
            KeyFactory.getInstance("RSA", BC).generatePrivate(new PKCS8EncodedKeySpec(key));
        for (ChallengeContent challenge : POPODecryptionKeyChallengeContent
            .fromPKIBody(message.getBody(), digests()).toChallengeArray())
        {
            System.out.println(Hex.toHexString(challenge.extractChallenge(message.getHeader(),
                new JceKeyTransEnvelopedRecipient(privateKey).setProvider(BC))));
        }
    }

    private static void challenge(byte[] spki)
        throws Exception
    {
        PublicKey key = KeyFactory.getInstance("RSA", BC).generatePublic(new X509EncodedKeySpec(spki));
        AlgorithmIdentifier oaep = new JcaAlgorithmParametersConverter().getAlgorithmIdentifier(
            PKCSObjectIdentifiers.id_RSAES_OAEP, new OAEPParameterSpec("SHA-256", "MGF1",
                new MGF1ParameterSpec("SHA-256"), PSource.PSpecified.DEFAULT));
        GeneralName sender = new GeneralName(new X500Name("CN=bc-java"));
        POPODecryptionKeyChallengeContentBuilder challenges =
            new POPODecryptionKeyChallengeContentBuilder(
                digests().get(new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256)),
                CMSAlgorithm.AES128_CBC);
        // The second is a number of which the first octet is to be kept from being a sign.
        byte[][] numbers = { Hex.decode("1122334455667788"), Hex.decode("00ff00ff00ff00ff") };
        for (byte[] number : numbers)
        {
            challenges.addChallenge(
                new JceKeyTransRecipientInfoGenerator(new byte[]{ 1 }, oaep, key).setProvider(BC),
                sender, number);
        }
        // cmp2021, which encryptedRand needs; the builder's own pvno is cmp2000.
        ProtectedPKIMessageBuilder builder = new ProtectedPKIMessageBuilder(
            3, sender, new GeneralName(new X500Name("CN=bc-rust")));
        builder.setBody(challenges.build());
        ProtectedPKIMessage message = builder.build(
            pbm().setParameters(new PBMParameter(SALT,
                new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256), 1000,
                new AlgorithmIdentifier(PKCSObjectIdentifiers.id_hmacWithSHA256, DERNull.INSTANCE)))
                .build("shared secret".toCharArray()));
        System.out.println(Hex.toHexString(message.toASN1Structure().getEncoded()));
        for (byte[] number : numbers)
        {
            System.out.println(Hex.toHexString(number));
        }
    }

    private static PKMACBuilder pbm()
    {
        return new PKMACBuilder(new JcePKMACValuesCalculator().setProvider(BC));
    }

    private static void verify(String kind, byte[] encoded, String key)
        throws Exception
    {
        ProtectedPKIMessage message = new ProtectedPKIMessage(new GeneralPKIMessage(encoded));
        boolean valid;
        if (kind.equals("sig"))
        {
            valid = message.verify(new JcaContentVerifierProviderBuilder().setProvider(BC)
                .build(SubjectPublicKeyInfo.getInstance(Hex.decode(key))));
        }
        else if (kind.equals("pbm"))
        {
            valid = message.verify(pbm(), key.toCharArray());
        }
        else
        {
            valid = message.verify(
                new JcePBMac1CalculatorProviderBuilder().setProvider(BC).build(), key.toCharArray());
        }
        System.out.println(valid ? "valid" : "invalid");
    }

    private static void make(String kind)
        throws Exception
    {
        ProtectedPKIMessageBuilder builder = new ProtectedPKIMessageBuilder(
            new GeneralName(new X500Name("CN=bc-java")), new GeneralName(new X500Name("CN=bc-rust")));
        builder.setTransactionID(Hex.decode("a0a1a2a3a4a5a6a7a8a9aaabacadaeaf"));
        builder.setSenderNonce(Hex.decode("b0b1b2b3b4b5b6b7b8b9babbbcbdbebf"));
        builder.setBody(new PKIBody(PKIBody.TYPE_CONFIRM, DERNull.INSTANCE));
        char[] password = "shared secret".toCharArray();

        ProtectedPKIMessage message;
        if (kind.equals("sig"))
        {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("EC", BC);
            generator.initialize(new ECGenParameterSpec("P-256"));
            KeyPair pair = generator.generateKeyPair();
            System.out.println(Hex.toHexString(pair.getPublic().getEncoded()));
            message = builder.build(
                new JcaContentSignerBuilder("SHA256withECDSA").setProvider(BC).build(pair.getPrivate()));
        }
        else if (kind.equals("pbm"))
        {
            // RFC 9045's SHA-256 and HMAC-SHA256, in place of the builder's SHA-1 defaults.
            PBMParameter parameters = new PBMParameter(SALT,
                new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256), 1000,
                new AlgorithmIdentifier(PKCSObjectIdentifiers.id_hmacWithSHA256, DERNull.INSTANCE));
            message = builder.build(pbm().setParameters(parameters).build(password));
        }
        else
        {
            message = builder.build(new JcePBMac1CalculatorBuilder("HmacSHA256", 256)
                .setProvider(BC).setIterationCount(1000).setSalt(SALT)
                .setPrf(JcePBMac1CalculatorBuilder.PRF_SHA256).build(password));
        }
        System.out.println(Hex.toHexString(message.toASN1Structure().getEncoded()));
    }
}

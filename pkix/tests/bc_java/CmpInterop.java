// The bc-java side of tests/cmp/cmp_bc_java.rs: RFC 9810 PKI messages, in both directions.
//
//   java -cp bcprov.jar:bcutil.jar:bcpkix.jar CmpInterop.java verify sig <PKIMessage hex> <SPKI hex>
//   java -cp ... CmpInterop.java verify pbm|pbmac1 <PKIMessage hex> <password>
//       checks the message's protection and prints "valid" or "invalid".
//   java -cp ... CmpInterop.java make sig|pbm|pbmac1
//       prints the hex of a protected pkiconf message bc-java makes, after the hex of the
//       signer's SubjectPublicKeyInfo for "sig"; the password is "shared secret".

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Security;
import java.security.spec.ECGenParameterSpec;

import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.cmp.PBMParameter;
import org.bouncycastle.asn1.cmp.PKIBody;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.cmp.GeneralPKIMessage;
import org.bouncycastle.cert.cmp.ProtectedPKIMessage;
import org.bouncycastle.cert.cmp.ProtectedPKIMessageBuilder;
import org.bouncycastle.cert.crmf.PKMACBuilder;
import org.bouncycastle.cert.crmf.jcajce.JcePKMACValuesCalculator;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;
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
        else
        {
            make(args[1]);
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

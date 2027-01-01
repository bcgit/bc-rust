// The bc-java side of tests/cmp/crmf_bc_java.rs: RFC 4211 certificate request messages, in both
// directions.
//
//   java -cp bcprov.jar:bcutil.jar:bcpkix.jar CrmfInterop.java verify <CertReqMsg hex> [password]
//       checks the signing key proof of possession against the template's public key, with
//       the publicKeyMAC when a password is given, and prints "valid" or "invalid".
//   java -cp ... CrmfInterop.java make subject|sender|mac
//       prints the hex of a request bc-java makes for a fresh P-256 key: with a subject, with
//       a sender and no subject, or with a publicKeyMAC under the password "shared secret".

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Security;
import java.security.spec.ECGenParameterSpec;

import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.cmp.PBMParameter;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.cert.crmf.CertificateRequestMessage;
import org.bouncycastle.cert.crmf.PKMACBuilder;
import org.bouncycastle.cert.crmf.RegTokenControl;
import org.bouncycastle.cert.crmf.jcajce.JcaCertificateRequestMessageBuilder;
import org.bouncycastle.cert.crmf.jcajce.JcePKMACValuesCalculator;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentVerifierProvider;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;
import org.bouncycastle.util.encoders.Hex;

public class CrmfInterop
{
    private static final String BC = "BC";

    public static void main(String[] args)
        throws Exception
    {
        Security.addProvider(new BouncyCastleProvider());
        if (args[0].equals("verify"))
        {
            verify(Hex.decode(args[1]), args.length > 2 ? args[2].toCharArray() : null);
        }
        else
        {
            make(args[1]);
        }
    }

    private static PKMACBuilder macBuilder()
    {
        return new PKMACBuilder(new JcePKMACValuesCalculator().setProvider(BC));
    }

    private static void verify(byte[] encoded, char[] password)
        throws Exception
    {
        CertificateRequestMessage request = new CertificateRequestMessage(encoded);
        ContentVerifierProvider provider = new JcaContentVerifierProviderBuilder().setProvider(BC)
            .build(request.getCertTemplate().getPublicKey());
        boolean valid = password == null
            ? request.isValidSigningKeyPOP(provider)
            : request.isValidSigningKeyPOP(provider, macBuilder(), password);
        System.out.println(valid ? "valid" : "invalid");
    }

    private static void make(String form)
        throws Exception
    {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC", BC);
        generator.initialize(new ECGenParameterSpec("P-256"));
        KeyPair pair = generator.generateKeyPair();

        JcaCertificateRequestMessageBuilder builder =
            new JcaCertificateRequestMessageBuilder(BigInteger.valueOf(7));
        builder.setPublicKey(pair.getPublic());
        builder.addControl(new RegTokenControl("from bc-java"));
        if (form.equals("subject"))
        {
            builder.setSubject(new X500Name("CN=example.org"));
        }
        else if (form.equals("sender"))
        {
            builder.setAuthInfoSender(new GeneralName(new X500Name("CN=known requester")));
        }
        else
        {
            // RFC 9045's SHA-256 and HMAC-SHA256, in place of the builder's SHA-1 defaults.
            byte[] salt = Hex.decode("000102030405060708090a0b0c0d0e0f");
            PBMParameter parameters = new PBMParameter(salt,
                new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256), 1000,
                new AlgorithmIdentifier(PKCSObjectIdentifiers.id_hmacWithSHA256, DERNull.INSTANCE));
            builder.setAuthInfoPKMAC(macBuilder().setParameters(parameters),
                "shared secret".toCharArray());
        }
        builder.setProofOfPossessionSigningKeySigner(
            new JcaContentSignerBuilder("SHA256withECDSA").setProvider(BC).build(pair.getPrivate()));
        System.out.println(Hex.toHexString(builder.build().getEncoded()));
    }
}

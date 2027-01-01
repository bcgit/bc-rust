// The bc-java side of tests/cms_recipients/cms_xdh.rs: RFC 8418 key agreement recipients (X25519, X448)
// in CMS enveloped-data, in both directions.
//
//   java -cp bcprov.jar:bcutil.jar:bcpkix.jar CmsXdhInterop.java make
//       prints "<name> <private key hex> <message hex>" for a set of messages to fresh
//       recipients, named <X25519|X448>-<scheme>-<ukm|noukm>; these are the fixtures in
//       the test.
//   java -cp ... CmsXdhInterop.java open <X25519|X448> <private key hex> <message hex>
//       opens a message as the recipient and prints the content in hex.

import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.Security;
import java.security.spec.PKCS8EncodedKeySpec;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.edec.EdECObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.cms.CMSAlgorithm;
import org.bouncycastle.cms.CMSEnvelopedData;
import org.bouncycastle.cms.CMSEnvelopedDataGenerator;
import org.bouncycastle.cms.CMSProcessableByteArray;
import org.bouncycastle.cms.RecipientInformation;
import org.bouncycastle.cms.jcajce.JceCMSContentEncryptorBuilder;
import org.bouncycastle.cms.jcajce.JceKeyAgreeEnvelopedRecipient;
import org.bouncycastle.cms.jcajce.JceKeyAgreeRecipientInfoGenerator;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.util.Strings;
import org.bouncycastle.util.encoders.Hex;

public class CmsXdhInterop
{
    private static final String BC = "BC";
    private static final byte[] CONTENT = Strings.toByteArray("The quick brown fox jumps over the lazy dog.");

    public static void main(String[] args)
        throws Exception
    {
        Security.addProvider(new BouncyCastleProvider());
        if (args.length == 1 && args[0].equals("make"))
        {
            make("X25519", "x963-sha256", CMSAlgorithm.ECDH_SHA256KDF, CMSAlgorithm.AES128_WRAP, null);
            make("X25519", "hkdf-sha256", CMSAlgorithm.ECDH_HKDF_SHA256, CMSAlgorithm.AES128_WRAP, null);
            make("X25519", "hkdf-sha384", CMSAlgorithm.ECDH_HKDF_SHA384, CMSAlgorithm.AES256_WRAP, Hex.decode("cafed1ea0529"));
            make("X448", "x963-sha512", CMSAlgorithm.ECDH_SHA512KDF, CMSAlgorithm.AES256_WRAP, Hex.decode("cafed1ea0529"));
            make("X448", "hkdf-sha512", CMSAlgorithm.ECDH_HKDF_SHA512, CMSAlgorithm.AES256_WRAP, null);
            make("X448", "hkdf-sha256", CMSAlgorithm.ECDH_HKDF_SHA256, CMSAlgorithm.AES192_WRAP, Hex.decode("cafed1ea0529"));
        }
        else if (args.length == 4 && args[0].equals("open"))
        {
            ASN1ObjectIdentifier algorithm = args[1].equals("X448") ? EdECObjectIdentifiers.id_X448 : EdECObjectIdentifiers.id_X25519;
            PrivateKeyInfo info = new PrivateKeyInfo(new AlgorithmIdentifier(algorithm), new DEROctetString(Hex.decode(args[2])));
            PrivateKey key = KeyFactory.getInstance(args[1], BC).generatePrivate(new PKCS8EncodedKeySpec(info.getEncoded()));
            CMSEnvelopedData message = new CMSEnvelopedData(Hex.decode(args[3]));
            RecipientInformation recipient = (RecipientInformation)message.getRecipientInfos().getRecipients().iterator().next();
            System.out.println(Hex.toHexString(recipient.getContent(new JceKeyAgreeEnvelopedRecipient(key).setProvider(BC))));
        }
        else
        {
            System.err.println("usage: make | open <X25519|X448> <private key hex> <message hex>");
            System.exit(2);
        }
    }

    private static void make(String curve, String scheme, ASN1ObjectIdentifier agreement, ASN1ObjectIdentifier wrap, byte[] ukm)
    {
        String name = curve + "-" + scheme + "-" + (ukm != null ? "ukm" : "noukm");
        try
        {
            System.out.println(name + " " + message(curve, agreement, wrap, ukm));
        }
        catch (Exception e)
        {
            // A scheme this bc-java does not run over the curve: reported, not a fixture.
            System.err.println(name + ": " + e.getMessage());
        }
    }

    private static String message(String curve, ASN1ObjectIdentifier agreement, ASN1ObjectIdentifier wrap, byte[] ukm)
        throws Exception
    {
        KeyPairGenerator generator = KeyPairGenerator.getInstance(curve, BC);
        KeyPair originator = generator.generateKeyPair();
        KeyPair recipient = generator.generateKeyPair();
        JceKeyAgreeRecipientInfoGenerator recipientGenerator =
            new JceKeyAgreeRecipientInfoGenerator(agreement, originator.getPrivate(), originator.getPublic(), wrap);
        recipientGenerator.addRecipient(Strings.toByteArray("recipient"), recipient.getPublic());
        recipientGenerator.setProvider(BC);
        if (ukm != null)
        {
            recipientGenerator.setUserKeyingMaterial(ukm);
        }
        CMSEnvelopedDataGenerator generatorOfMessage = new CMSEnvelopedDataGenerator();
        generatorOfMessage.addRecipientInfoGenerator(recipientGenerator);
        CMSEnvelopedData message = generatorOfMessage.generate(
            new CMSProcessableByteArray(CONTENT),
            new JceCMSContentEncryptorBuilder(CMSAlgorithm.AES128_CBC).setProvider(BC).build());
        // The raw private key is the OCTET STRING inside the PKCS #8 privateKey (RFC 8410).
        byte[] raw = ASN1OctetString.getInstance(
            PrivateKeyInfo.getInstance(recipient.getPrivate().getEncoded()).parsePrivateKey()).getOctets();
        return Hex.toHexString(raw) + " " + Hex.toHexString(message.toASN1Structure().getEncoded("DER"));
    }
}

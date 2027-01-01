// The bc-java side of `tests/cms_recipients/cms_password_recipient.rs`: a message for one password
// recipient, its key under id-alg-PWRI-KEK.
//
//   java -cp <bc jars> CmsPasswordInterop.java enveloped <kek cipher oid> <password>
//       prints an enveloped-data message in hex, AES-128-CBC over the content
//   java -cp <bc jars> CmsPasswordInterop.java auth <kek cipher oid> <password>
//       prints an authenticated-enveloped-data message in hex, AES-128-GCM over the content
//   java -cp <bc jars> CmsPasswordInterop.java open <message in hex> <password>
//   java -cp <bc jars> CmsPasswordInterop.java open-auth <message in hex> <password>
//       prints in hex the content of the message, of either type, opened as its one
//       password recipient

import java.security.Security;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.cms.CMSAlgorithm;
import org.bouncycastle.cms.CMSAuthEnvelopedData;
import org.bouncycastle.cms.CMSAuthEnvelopedDataGenerator;
import org.bouncycastle.cms.CMSEnvelopedData;
import org.bouncycastle.cms.CMSEnvelopedDataGenerator;
import org.bouncycastle.cms.CMSProcessableByteArray;
import org.bouncycastle.cms.RecipientInfoGenerator;
import org.bouncycastle.cms.RecipientInformation;
import org.bouncycastle.cms.jcajce.JceCMSContentEncryptorBuilder;
import org.bouncycastle.cms.jcajce.JcePasswordAuthEnvelopedRecipient;
import org.bouncycastle.cms.jcajce.JcePasswordEnvelopedRecipient;
import org.bouncycastle.cms.jcajce.JcePasswordRecipientInfoGenerator;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.OutputAEADEncryptor;
import org.bouncycastle.util.encoders.Hex;

public class CmsPasswordInterop {
    static final byte[] CONTENT = "The quick brown fox jumps over the lazy dog.".getBytes();

    public static void main(String[] args) throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        if (args[0].startsWith("open")) {
            byte[] encoded = Hex.decode(args[1]);
            char[] password = args[2].toCharArray();
            byte[] content;
            if (args[0].equals("open")) {
                RecipientInformation recipient = new CMSEnvelopedData(encoded)
                    .getRecipientInfos().getRecipients().iterator().next();
                content = recipient.getContent(
                    new JcePasswordEnvelopedRecipient(password).setProvider("BC"));
            } else {
                RecipientInformation recipient = new CMSAuthEnvelopedData(encoded)
                    .getRecipientInfos().getRecipients().iterator().next();
                content = recipient.getContent(
                    new JcePasswordAuthEnvelopedRecipient(password).setProvider("BC"));
            }
            System.out.println(Hex.toHexString(content));
            return;
        }
        RecipientInfoGenerator recipient = new JcePasswordRecipientInfoGenerator(
            new ASN1ObjectIdentifier(args[1]), args[2].toCharArray()).setProvider("BC");
        byte[] message;
        if (args[0].equals("enveloped")) {
            CMSEnvelopedDataGenerator generator = new CMSEnvelopedDataGenerator();
            generator.addRecipientInfoGenerator(recipient);
            message = generator.generate(new CMSProcessableByteArray(CONTENT),
                new JceCMSContentEncryptorBuilder(CMSAlgorithm.AES128_CBC).setProvider("BC").build())
                .getEncoded();
        } else {
            CMSAuthEnvelopedDataGenerator generator = new CMSAuthEnvelopedDataGenerator();
            generator.addRecipientInfoGenerator(recipient);
            message = generator.generate(new CMSProcessableByteArray(CONTENT),
                (OutputAEADEncryptor) new JceCMSContentEncryptorBuilder(CMSAlgorithm.AES128_GCM)
                    .setProvider("BC").build())
                .toASN1Structure().getEncoded();
        }
        System.out.println(Hex.toHexString(message));
    }
}

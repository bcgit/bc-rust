// The bc-java side of `tests/cms_content/cms_auth_enveloped_data_stream.rs`: authenticated-enveloped-data
// with authenticated attributes for one KEK recipient, AES-128-GCM.
//
//   java -cp <bc jars> CmsAuthEnvelopedStreamInterop.java make
//       prints two messages in hex, one DER and one written as a stream
//   java -cp <bc jars> CmsAuthEnvelopedStreamInterop.java open <hex> attrs|none [<certs> <crls>]
//       reads a message as a stream and prints its content in hex, after checking the
//       originator's certificate and CRL counts if they are given

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.OutputStream;
import java.security.Security;
import java.util.Hashtable;
import org.bouncycastle.asn1.DERSet;
import org.bouncycastle.asn1.cms.Attribute;
import org.bouncycastle.asn1.cms.AttributeTable;
import org.bouncycastle.asn1.cms.CMSAttributes;
import org.bouncycastle.asn1.cms.CMSObjectIdentifiers;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import org.bouncycastle.cms.CMSAlgorithm;
import org.bouncycastle.cms.CMSAuthEnvelopedDataGenerator;
import org.bouncycastle.cms.CMSAuthEnvelopedDataParser;
import org.bouncycastle.cms.CMSAuthEnvelopedDataStreamGenerator;
import org.bouncycastle.cms.CMSProcessableByteArray;
import org.bouncycastle.cms.CMSAttributeTableGenerator;
import org.bouncycastle.cms.RecipientInformation;
import org.bouncycastle.cms.jcajce.JceCMSContentEncryptorBuilder;
import org.bouncycastle.cms.jcajce.JceKEKAuthEnvelopedRecipient;
import org.bouncycastle.cms.jcajce.JceKEKRecipientInfoGenerator;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.OutputAEADEncryptor;
import org.bouncycastle.util.encoders.Hex;
import org.bouncycastle.util.io.Streams;

public class CmsAuthEnvelopedStreamInterop {
    static final byte[] KEK_ID = "kek-1".getBytes();
    static final SecretKey KEK = new SecretKeySpec(Hex.decode("000102030405060708090a0b0c0d0e0f"), "AES");

    static OutputAEADEncryptor encryptor() throws Exception {
        return (OutputAEADEncryptor) new JceCMSContentEncryptorBuilder(CMSAlgorithm.AES128_GCM)
            .setProvider("BC").build();
    }

    /** The content-type attribute alone. */
    static CMSAttributeTableGenerator attributes() {
        return parameters -> {
            Hashtable<Object, Object> table = new Hashtable<>();
            table.put(CMSAttributes.contentType,
                new Attribute(CMSAttributes.contentType, new DERSet(CMSObjectIdentifiers.data)));
            return new AttributeTable(table);
        };
    }

    public static void main(String[] args) throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        if (args[0].equals("make")) {
            byte[] content = new byte[200];
            for (int i = 0; i < content.length; i++) {
                content[i] = (byte) (i * 5 + i / 253);
            }
            CMSAuthEnvelopedDataGenerator whole = new CMSAuthEnvelopedDataGenerator();
            whole.addRecipientInfoGenerator(new JceKEKRecipientInfoGenerator(KEK_ID, KEK).setProvider("BC"));
            whole.setAuthenticatedAttributeGenerator(attributes());
            byte[] der = whole.generate(new CMSProcessableByteArray(content), encryptor())
                .toASN1Structure().getEncoded("DER");
            System.out.println(Hex.toHexString(der));

            CMSAuthEnvelopedDataStreamGenerator stream = new CMSAuthEnvelopedDataStreamGenerator();
            stream.addRecipientInfoGenerator(new JceKEKRecipientInfoGenerator(KEK_ID, KEK).setProvider("BC"));
            stream.setAuthenticatedAttributeGenerator(attributes());
            stream.setBufferSize(64);
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            OutputStream body = stream.open(out, encryptor());
            body.write(content);
            body.close();
            System.out.println(Hex.toHexString(out.toByteArray()));
        } else {
            CMSAuthEnvelopedDataParser parser =
                new CMSAuthEnvelopedDataParser(new ByteArrayInputStream(Hex.decode(args[1])));
            RecipientInformation recipient = parser.getRecipientInfos().getRecipients().iterator().next();
            byte[] content = Streams.readAll(
                recipient.getContentStream(new JceKEKAuthEnvelopedRecipient(KEK).setProvider("BC")).getContentStream());
            // The tag is checked when the attributes have been read.
            if ((parser.getAuthAttrs() == null) == args[2].equals("attrs")) {
                throw new IllegalStateException("authenticated attributes: not as expected");
            }
            if (args.length > 3) {
                // The originator's certificates and CRLs, by count.
                int certs = parser.getOriginatorInfo().getCertificates().getMatches(null).size();
                int crls = parser.getOriginatorInfo().getCRLs().getMatches(null).size();
                if (certs != Integer.parseInt(args[3]) || crls != Integer.parseInt(args[4])) {
                    throw new IllegalStateException("originator: " + certs + " certificates, " + crls + " CRLs");
                }
            }
            System.out.println(Hex.toHexString(content));
        }
    }
}

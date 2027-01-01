// The bc-java side of `tests/cms_content/cms_authenticated_data_bc_java.rs`: authenticated-data under
// HMAC for three recipients, a KEK, a password (id-alg-PWRI-KEK) and an RSA key
// (RSAES-OAEP).
//
//   java -cp <bc jars> CmsAuthenticatedInterop.java make <password>
//       prints the RSA private key as `key <PKCS #8 in hex>`, then a message a line as
//       `<whole|stream> <MAC OID> <attrs|none> <hex>`
//   java -cp <bc jars> CmsAuthenticatedInterop.java make-sha1 <password>
//       prints messages under HMAC with SHA-1, named as RFC 3370 and as RFC 8018 name
//       it, a line each as `make` has them: the first under a key of 20 octets for the
//       password, the second under one of 32 for the KEK and the password; with
//       attributes the content digest is SHA-1
//   java -cp <bc jars> CmsAuthenticatedInterop.java open <password> <PKCS #8 in hex>
//           <attrs|none> <message in hex>...
//       opens each message as each of its recipients, whole and as a stream, comparing
//       the MAC each computes with the message's, and prints its content in hex

import java.io.ByteArrayOutputStream;
import java.io.OutputStream;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Security;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.RSAPublicKeySpec;
import java.util.Arrays;
import javax.crypto.SecretKey;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import javax.crypto.spec.SecretKeySpec;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.oiw.OIWObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.cms.CMSAlgorithm;
import org.bouncycastle.cms.CMSAuthenticatedData;
import org.bouncycastle.cms.CMSAuthenticatedDataGenerator;
import org.bouncycastle.cms.CMSAuthenticatedDataParser;
import org.bouncycastle.cms.CMSAuthenticatedDataStreamGenerator;
import org.bouncycastle.cms.CMSAuthenticatedGenerator;
import org.bouncycastle.cms.CMSProcessableByteArray;
import org.bouncycastle.cms.KEKRecipientInformation;
import org.bouncycastle.cms.KeyTransRecipientInformation;
import org.bouncycastle.cms.PasswordRecipient;
import org.bouncycastle.cms.PasswordRecipientInformation;
import org.bouncycastle.cms.Recipient;
import org.bouncycastle.cms.RecipientInformation;
import org.bouncycastle.cms.jcajce.JceCMSMacCalculatorBuilder;
import org.bouncycastle.cms.jcajce.JceKEKAuthenticatedRecipient;
import org.bouncycastle.cms.jcajce.JceKEKRecipientInfoGenerator;
import org.bouncycastle.cms.jcajce.JceKeyTransAuthenticatedRecipient;
import org.bouncycastle.cms.jcajce.JceKeyTransRecipientInfoGenerator;
import org.bouncycastle.cms.jcajce.JcePasswordAuthenticatedRecipient;
import org.bouncycastle.cms.jcajce.JcePasswordRecipientInfoGenerator;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.DigestCalculator;
import org.bouncycastle.operator.DigestCalculatorProvider;
import org.bouncycastle.operator.MacCalculator;
import org.bouncycastle.operator.jcajce.JcaAlgorithmParametersConverter;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.util.encoders.Hex;
import org.bouncycastle.util.io.Streams;

public class CmsAuthenticatedInterop {
    static final byte[] CONTENT = "The quick brown fox jumps over the lazy dog.".getBytes();
    static final byte[] KEK_ID = "kek-1".getBytes();
    static final byte[] KEY_ID = "rsa-1".getBytes();
    static final SecretKey KEK = new SecretKeySpec(Hex.decode("000102030405060708090a0b0c0d0e0f"), "AES");
    static final ASN1ObjectIdentifier[] MACS = {
        PKCSObjectIdentifiers.id_hmacWithSHA256,
        PKCSObjectIdentifiers.id_hmacWithSHA384,
        PKCSObjectIdentifiers.id_hmacWithSHA512,
    };

    static DigestCalculatorProvider digests() throws Exception {
        return new JcaDigestCalculatorProviderBuilder().setProvider("BC").build();
    }

    static void addRecipients(CMSAuthenticatedGenerator generator, char[] password, PublicKey publicKey,
        int keySize) throws Exception {
        // The AES key wrap takes a key of a multiple of 8 octets.
        if (keySize % 64 == 0) {
            generator.addRecipientInfoGenerator(new JceKEKRecipientInfoGenerator(KEK_ID, KEK).setProvider("BC"));
        }
        generator.addRecipientInfoGenerator(
            new JcePasswordRecipientInfoGenerator(CMSAlgorithm.AES256_CBC, password)
                .setProvider("BC").setPRF(PasswordRecipient.PRF.HMacSHA256));
        if (publicKey == null) {
            return;
        }
        AlgorithmIdentifier oaep = new JcaAlgorithmParametersConverter().getAlgorithmIdentifier(
            PKCSObjectIdentifiers.id_RSAES_OAEP,
            new OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT));
        generator.addRecipientInfoGenerator(
            new JceKeyTransRecipientInfoGenerator(KEY_ID, oaep, publicKey).setProvider("BC"));
    }

    static Recipient recipientFor(RecipientInformation information, char[] password, PrivateKey privateKey) {
        if (information instanceof KEKRecipientInformation) {
            return new JceKEKAuthenticatedRecipient(KEK).setProvider("BC");
        }
        if (information instanceof PasswordRecipientInformation) {
            return new JcePasswordAuthenticatedRecipient(password).setProvider("BC");
        }
        if (information instanceof KeyTransRecipientInformation) {
            return new JceKeyTransAuthenticatedRecipient(privateKey).setProvider("BC");
        }
        throw new IllegalStateException("a recipient of another kind");
    }

    static void make(ASN1ObjectIdentifier mac, ASN1ObjectIdentifier digestOid, char[] password, PublicKey publicKey,
        int keySize) throws Exception {
        DigestCalculator none = null;
        for (boolean attributes : new boolean[] { false, true }) {
            String shape = " " + mac.getId() + (attributes ? " attrs " : " none ");
            DigestCalculator digest = attributes ? digests().get(new AlgorithmIdentifier(digestOid)) : none;
            MacCalculator calculator = new JceCMSMacCalculatorBuilder(mac, keySize).setProvider("BC").build();
            CMSAuthenticatedDataGenerator whole = new CMSAuthenticatedDataGenerator();
            addRecipients(whole, password, publicKey, keySize);
            CMSAuthenticatedData data = attributes
                ? whole.generate(new CMSProcessableByteArray(CONTENT), calculator, digest)
                : whole.generate(new CMSProcessableByteArray(CONTENT), calculator);
            System.out.println("whole" + shape + Hex.toHexString(data.getEncoded()));

            digest = attributes ? digests().get(new AlgorithmIdentifier(digestOid)) : none;
            calculator = new JceCMSMacCalculatorBuilder(mac, keySize).setProvider("BC").build();
            CMSAuthenticatedDataStreamGenerator stream = new CMSAuthenticatedDataStreamGenerator();
            addRecipients(stream, password, publicKey, keySize);
            stream.setBufferSize(16);
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            OutputStream body = attributes
                ? stream.open(out, calculator, digest) : stream.open(out, calculator);
            body.write(CONTENT);
            body.close();
            System.out.println("stream" + shape + Hex.toHexString(out.toByteArray()));
        }
    }

    static void check(boolean condition, String what) {
        if (!condition) {
            throw new IllegalStateException(what);
        }
    }

    public static void main(String[] args) throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        char[] password = args[1].toCharArray();
        if (args[0].equals("make")) {
            KeyPairGenerator pairs = KeyPairGenerator.getInstance("RSA", "BC");
            pairs.initialize(2048);
            KeyPair pair = pairs.generateKeyPair();
            System.out.println("key " + Hex.toHexString(pair.getPrivate().getEncoded()));
            // Each under a key of the hash's length.
            int[] keySizes = { 256, 384, 512 };
            for (int i = 0; i < MACS.length; i++) {
                make(MACS[i], NISTObjectIdentifiers.id_sha256, password, pair.getPublic(), keySizes[i]);
            }
            return;
        }
        if (args[0].equals("make-sha1")) {
            make(new ASN1ObjectIdentifier("1.3.6.1.5.5.8.1.2"), OIWObjectIdentifiers.idSHA1, password, null, 160);
            make(PKCSObjectIdentifiers.id_hmacWithSHA1, OIWObjectIdentifiers.idSHA1, password, null, 256);
            return;
        }
        PrivateKey privateKey = KeyFactory.getInstance("RSA", "BC")
            .generatePrivate(new PKCS8EncodedKeySpec(Hex.decode(args[2])));
        boolean attributes = args[3].equals("attrs");
        for (int i = 4; i < args.length; i++) {
            byte[] encoded = Hex.decode(args[i]);
            CMSAuthenticatedData data = new CMSAuthenticatedData(encoded, digests());
            check((data.getAuthAttrs() != null) == attributes, "authenticated attributes: not as expected");
            int count = data.getRecipientInfos().size();
            check(count == 3, "recipients: " + count);
            for (RecipientInformation recipient : data.getRecipientInfos().getRecipients()) {
                byte[] content = recipient.getContent(recipientFor(recipient, password, privateKey));
                check(Arrays.equals(content, CONTENT), "the content, read whole");
                check(Arrays.equals(data.getMac(), recipient.getMac()), "the MAC, read whole");
            }
            // A stream is read once, so once for each recipient.
            for (int which = 0; which < count; which++) {
                CMSAuthenticatedDataParser parser = new CMSAuthenticatedDataParser(encoded, digests());
                RecipientInformation recipient = (RecipientInformation)
                    parser.getRecipientInfos().getRecipients().toArray()[which];
                byte[] content = Streams.readAll(recipient.getContentStream(
                    recipientFor(recipient, password, privateKey)).getContentStream());
                check(Arrays.equals(content, CONTENT), "the content, read as a stream");
                check(Arrays.equals(parser.getMac(), recipient.getMac()), "the MAC, read as a stream");
            }
            System.out.println(Hex.toHexString(CONTENT));
        }
    }
}

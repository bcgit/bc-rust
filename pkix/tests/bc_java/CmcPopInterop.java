// The bc-java side of tests/cmc_signed_messages/cmc_pop_challenge.rs: proof of possession by
// decrypting, RFC 10002 Section 6.7, for a key agreement or a KEM key.
//
//   java -cp bcprov.jar:bcutil.jar:bcpkix.jar CmcPopInterop.java answer <PKCS #8 hex> <PKIResponse hex>
//       decrypts the POP Proof Value of the response's EncryptedPOP, checks the witness, and prints
//       the PKIData that answers it.
//   java -cp ... CmcPopInterop.java challenge <PKIData hex> <value hex>
//       prints a PKIResponse that challenges the key of the first request with the value.

import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Security;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.DERSet;
import org.bouncycastle.asn1.cmc.BodyPartID;
import org.bouncycastle.asn1.cmc.CMCObjectIdentifiers;
import org.bouncycastle.asn1.cmc.CertificationRequest;
import org.bouncycastle.asn1.cmc.DecryptedPOP;
import org.bouncycastle.asn1.cmc.EncryptedPOP;
import org.bouncycastle.asn1.cmc.OtherMsg;
import org.bouncycastle.asn1.cmc.PKIData;
import org.bouncycastle.asn1.cmc.PKIResponse;
import org.bouncycastle.asn1.cmc.TaggedAttribute;
import org.bouncycastle.asn1.cmc.TaggedCertificationRequest;
import org.bouncycastle.asn1.cmc.TaggedContentInfo;
import org.bouncycastle.asn1.cmc.TaggedRequest;
import org.bouncycastle.asn1.cms.CMSObjectIdentifiers;
import org.bouncycastle.asn1.cms.ContentInfo;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cms.CMSAlgorithm;
import org.bouncycastle.cms.CMSAuthEnvelopedData;
import org.bouncycastle.cms.CMSEnvelopedData;
import org.bouncycastle.cms.CMSEnvelopedDataGenerator;
import org.bouncycastle.cms.CMSProcessableByteArray;
import org.bouncycastle.cms.KEMRecipientInformation;
import org.bouncycastle.cms.RecipientInformation;
import org.bouncycastle.cms.RecipientInformationStore;
import org.bouncycastle.cms.jcajce.JceCMSContentEncryptorBuilder;
import org.bouncycastle.cms.jcajce.JceKEMEnvelopedRecipient;
import org.bouncycastle.cms.jcajce.JceKEMRecipientInfoGenerator;
import org.bouncycastle.cms.jcajce.JceKEMAuthEnvelopedRecipient;
import org.bouncycastle.cms.jcajce.JceKeyAgreeAuthEnvelopedRecipient;
import org.bouncycastle.cms.jcajce.JceKeyAgreeEnvelopedRecipient;
import org.bouncycastle.cms.jcajce.JceKeyAgreeRecipientInfoGenerator;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.util.encoders.Hex;

public class CmcPopInterop
{
    private static final String BC = "BC";
    private static final AlgorithmIdentifier SHA256 = new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256);
    private static final AlgorithmIdentifier HMAC = new AlgorithmIdentifier(PKCSObjectIdentifiers.id_hmacWithSHA256, DERNull.INSTANCE);

    public static void main(String[] args)
        throws Exception
    {
        Security.addProvider(new BouncyCastleProvider());
        if (args.length == 3 && args[0].equals("answer"))
        {
            System.out.println(Hex.toHexString(answer(Hex.decode(args[1]), Hex.decode(args[2]))));
        }
        else if (args.length == 3 && args[0].equals("challenge"))
        {
            System.out.println(Hex.toHexString(challenge(Hex.decode(args[1]), Hex.decode(args[2]))));
        }
        else
        {
            System.err.println("usage: answer <PKCS #8 hex> <PKIResponse hex> | challenge <PKIData hex> <value hex>");
            System.exit(2);
        }
    }

    private static byte[] answer(byte[] pkcs8, byte[] response)
        throws Exception
    {
        String algorithm = PrivateKeyInfo.getInstance(pkcs8).getPrivateKeyAlgorithm().getAlgorithm().getId();
        PrivateKey key = KeyFactory.getInstance(algorithm, BC).generatePrivate(new PKCS8EncodedKeySpec(pkcs8));
        EncryptedPOP pop = null;
        for (Object o : PKIResponse.getInstance(response).getControlSequence())
        {
            TaggedAttribute control = TaggedAttribute.getInstance(o);
            if (control.getAttrType().equals(CMCObjectIdentifiers.id_cmc_encryptedPOP))
            {
                pop = EncryptedPOP.getInstance(control.getAttrValues().getObjectAt(0));
            }
        }
        boolean authenticated = pop.getCms().getContentType().equals(CMSObjectIdentifiers.authEnvelopedData);
        RecipientInformationStore recipients = authenticated
            ? new CMSAuthEnvelopedData(pop.getCms()).getRecipientInfos()
            : new CMSEnvelopedData(pop.getCms()).getRecipientInfos();
        RecipientInformation recipient = (RecipientInformation)recipients.getRecipients().iterator().next();
        byte[] value;
        if (recipient instanceof KEMRecipientInformation)
        {
            value = authenticated
                ? recipient.getContent(new JceKEMAuthEnvelopedRecipient(key).setProvider(BC))
                : recipient.getContent(new JceKEMEnvelopedRecipient(key).setProvider(BC));
        }
        else
        {
            value = authenticated
                ? recipient.getContent(new JceKeyAgreeAuthEnvelopedRecipient(key).setProvider(BC))
                : recipient.getContent(new JceKeyAgreeEnvelopedRecipient(key).setProvider(BC));
        }
        if (!Arrays.equals(MessageDigest.getInstance("SHA-256").digest(value), pop.getWitness()))
        {
            throw new IllegalStateException("witness");
        }
        TaggedRequest request = pop.getRequest();
        DecryptedPOP decrypted = new DecryptedPOP(new BodyPartID(1), pop.getThePOPAlgID(), mac(value, request));
        TaggedAttribute control = new TaggedAttribute(
            new BodyPartID(2), CMCObjectIdentifiers.id_cmc_decryptedPOP, new DERSet(decrypted));
        return new PKIData(
            new TaggedAttribute[]{ control }, new TaggedRequest[]{ request }, new TaggedContentInfo[0], new OtherMsg[0]).getEncoded("DER");
    }

    private static byte[] mac(byte[] value, TaggedRequest request)
        throws Exception
    {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(value, "HmacSHA256"));
        return mac.doFinal(request.getEncoded("DER"));
    }

    private static byte[] challenge(byte[] data, byte[] value)
        throws Exception
    {
        TaggedRequest request = PKIData.getInstance(data).getReqSequence()[0];
        CertificationRequest pkcs10 = TaggedCertificationRequest.getInstance(request.getValue()).getCertificationRequest();
        SubjectPublicKeyInfo spki = new SubjectPublicKeyInfo(
            pkcs10.getSubjectPublicKeyAlgorithm(), pkcs10.getSubjectPublicKey().getBytes());
        String algorithm = spki.getAlgorithm().getAlgorithm().getId();
        PublicKey key = KeyFactory.getInstance(algorithm, BC).generatePublic(new X509EncodedKeySpec(spki.getEncoded()));
        CMSEnvelopedDataGenerator generator = new CMSEnvelopedDataGenerator();
        byte[] identifier = new byte[]{ 1, 2, 3, 4 };
        if (key.getAlgorithm().equals("X25519"))
        {
            KeyPair originator = KeyPairGenerator.getInstance("X25519", BC).generateKeyPair();
            JceKeyAgreeRecipientInfoGenerator recipient = new JceKeyAgreeRecipientInfoGenerator(
                CMSAlgorithm.ECDH_HKDF_SHA256, originator.getPrivate(), originator.getPublic(), CMSAlgorithm.AES128_WRAP);
            recipient.addRecipient(identifier, key);
            generator.addRecipientInfoGenerator(recipient.setProvider(BC));
        }
        else
        {
            generator.addRecipientInfoGenerator(
                new JceKEMRecipientInfoGenerator(identifier, key, CMSAlgorithm.AES256_WRAP)
                    .setKDF(new AlgorithmIdentifier(PKCSObjectIdentifiers.id_alg_hkdf_with_sha256)).setProvider(BC));
        }
        CMSEnvelopedData cms = generator.generate(
            new CMSProcessableByteArray(value), new JceCMSContentEncryptorBuilder(CMSAlgorithm.AES256_CBC).setProvider(BC).build());
        EncryptedPOP pop = new EncryptedPOP(
            request, ContentInfo.getInstance(cms.getEncoded()), HMAC, SHA256, MessageDigest.getInstance("SHA-256").digest(value));
        TaggedAttribute control = new TaggedAttribute(
            new BodyPartID(1), CMCObjectIdentifiers.id_cmc_encryptedPOP, new DERSet(pop));
        return new PKIResponse(
            new TaggedAttribute[]{ control }, new TaggedContentInfo[0], new OtherMsg[0]).getEncoded();
    }
}

// The bc-java side of bc-rust's pkix/tests/cmc_signed_messages/cmc_cms_bc_java.rs: the CMS messages of CMC (RFC 10002).
//
//   java -cp <bc jars> CmcMessagesInterop.java make <identifier> <secret>
//       prints "certificate <hex>" and then a message a line as "<name> <hex>": a PKIData signed
//       by the key it asks a certificate for ("by-key"), by the same key as its certificate's
//       ("by-certificate"), in authenticated-data for the secret ("shared-secret"), a PKIResponse
//       signed for the certificate ("response") and certificates alone ("simple")
//   java -cp <bc jars> CmcMessagesInterop.java open <identifier> <secret> <certificate>
//           (<name> <hex>)...
//       reads each message, verifying what is signed or authenticated, and prints its content, or
//       for "simple" its certificates one after another, in hex

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Security;
import java.util.Arrays;
import java.util.Date;
import java.util.List;

import org.bouncycastle.asn1.DERUTF8String;
import org.bouncycastle.asn1.DERSet;
import org.bouncycastle.asn1.cmc.BodyPartID;
import org.bouncycastle.asn1.cmc.CMCObjectIdentifiers;
import org.bouncycastle.asn1.cmc.PKIData;
import org.bouncycastle.asn1.cmc.PKIResponse;
import org.bouncycastle.asn1.cmc.TaggedAttribute;
import org.bouncycastle.asn1.cmc.TaggedCertificationRequest;
import org.bouncycastle.asn1.cmc.TaggedRequest;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.ExtensionsGenerator;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.cmc.SimplePKIResponse;
import org.bouncycastle.cms.CMSAbsentContent;
import org.bouncycastle.cms.CMSAlgorithm;
import org.bouncycastle.cms.CMSAuthenticatedData;
import org.bouncycastle.cms.CMSAuthenticatedDataGenerator;
import org.bouncycastle.cms.CMSProcessableByteArray;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.CMSSignedDataGenerator;
import org.bouncycastle.cms.PasswordRecipient;
import org.bouncycastle.cms.RecipientInformation;
import org.bouncycastle.cms.SignerInformation;
import org.bouncycastle.cms.jcajce.JcaSignerInfoGeneratorBuilder;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import org.bouncycastle.cms.jcajce.JceCMSMacCalculatorBuilder;
import org.bouncycastle.cms.jcajce.JcePasswordAuthenticatedRecipient;
import org.bouncycastle.cms.jcajce.JcePasswordRecipientInfoGenerator;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.DigestCalculatorProvider;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder;
import org.bouncycastle.util.encoders.Hex;

public class CmcMessagesInterop {
    static DigestCalculatorProvider digests() throws Exception {
        return new JcaDigestCalculatorProviderBuilder().setProvider("BC").build();
    }

    static void print(String name, byte[] encoding) {
        System.out.println(name + " " + Hex.toHexString(encoding));
    }

    static void check(boolean condition, String what) {
        if (!condition) {
            throw new IllegalStateException(what);
        }
    }

    static void make(String identifier, String secret) throws Exception {
        KeyPairGenerator pairs = KeyPairGenerator.getInstance("EC", "BC");
        pairs.initialize(256);
        KeyPair pair = pairs.generateKeyPair();
        ContentSigner signer = new JcaContentSignerBuilder("SHA256withECDSA").setProvider("BC").build(pair.getPrivate());
        X500Name name = new X500Name("CN=client");
        byte[] keyIdentifier = new JcaX509ExtensionUtils().createSubjectKeyIdentifier(pair.getPublic())
            .getKeyIdentifier();
        Date from = new Date(1767225600000L);
        X509CertificateHolder certificate = new JcaX509v3CertificateBuilder(name, BigInteger.ONE, from,
            new Date(from.getTime() + 315360000000L), name, pair.getPublic())
            .addExtension(Extension.subjectKeyIdentifier, false,
                new JcaX509ExtensionUtils().createSubjectKeyIdentifier(pair.getPublic()))
            .build(signer);
        print("certificate", certificate.getEncoded());

        ExtensionsGenerator extensions = new ExtensionsGenerator();
        extensions.addExtension(Extension.subjectKeyIdentifier, false,
            new JcaX509ExtensionUtils().createSubjectKeyIdentifier(pair.getPublic()));
        PKCS10CertificationRequest request = new JcaPKCS10CertificationRequestBuilder(name, pair.getPublic())
            .addAttribute(PKCSObjectIdentifiers.pkcs_9_at_extensionRequest, extensions.generate())
            .build(signer);
        TaggedAttribute identification = new TaggedAttribute(new BodyPartID(1),
            CMCObjectIdentifiers.id_cmc_identification, new DERSet(new DERUTF8String(identifier)));
        byte[] data = new PKIData(new TaggedAttribute[] { identification },
            new TaggedRequest[] { new TaggedRequest(
                new TaggedCertificationRequest(new BodyPartID(2),
                    org.bouncycastle.asn1.cmc.CertificationRequest.getInstance(request.getEncoded()))) },
            new org.bouncycastle.asn1.cmc.TaggedContentInfo[0], new org.bouncycastle.asn1.cmc.OtherMsg[0])
            .getEncoded("DER");

        JcaSignerInfoGeneratorBuilder infos = new JcaSignerInfoGeneratorBuilder(digests());
        for (boolean byKey : new boolean[] { true, false }) {
            CMSSignedDataGenerator generator = new CMSSignedDataGenerator();
            generator.addSignerInfoGenerator(byKey ? infos.build(signer, keyIdentifier)
                : infos.build(signer, new org.bouncycastle.cert.jcajce.JcaX509CertificateConverter()
                    .setProvider("BC").getCertificate(certificate)));
            CMSSignedData message = generator.generate(
                new CMSProcessableByteArray(CMCObjectIdentifiers.id_cct_PKIData, data), true);
            print(byKey ? "by-key" : "by-certificate", message.getEncoded());
        }

        CMSAuthenticatedDataGenerator authenticated = new CMSAuthenticatedDataGenerator();
        authenticated.addRecipientInfoGenerator(
            new JcePasswordRecipientInfoGenerator(CMSAlgorithm.AES256_CBC, (identifier + secret).toCharArray())
                .setProvider("BC").setPasswordConversionScheme(PasswordRecipient.PKCS5_SCHEME2_UTF8)
                .setPRF(PasswordRecipient.PRF.HMacSHA256));
        print("shared-secret", authenticated.generate(
            new CMSProcessableByteArray(CMCObjectIdentifiers.id_cct_PKIData, data),
            new JceCMSMacCalculatorBuilder(PKCSObjectIdentifiers.id_hmacWithSHA256, 256).setProvider("BC").build(),
            digests().get(new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256))).getEncoded());

        byte[] response = new PKIResponse(new TaggedAttribute[] { identification },
            new org.bouncycastle.asn1.cmc.TaggedContentInfo[0], new org.bouncycastle.asn1.cmc.OtherMsg[0])
            .getEncoded("DER");
        CMSSignedDataGenerator generator = new CMSSignedDataGenerator();
        generator.addSignerInfoGenerator(infos.build(signer, keyIdentifier));
        generator.addCertificate(certificate);
        print("response", generator.generate(
            new CMSProcessableByteArray(CMCObjectIdentifiers.id_cct_PKIResponse, response), true).getEncoded());

        generator = new CMSSignedDataGenerator();
        generator.addCertificate(certificate);
        print("simple", generator.generate(new CMSAbsentContent()).getEncoded());
    }

    static byte[] open(String name, byte[] encoding, X509CertificateHolder certificate, String password)
        throws Exception {
        if (name.equals("simple")) {
            SimplePKIResponse response = new SimplePKIResponse(encoding);
            check(response.getPKIResponse() == null, "a PKIResponse in a simple response");
            java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
            for (X509CertificateHolder holder : response.getCertificates().getMatches(null)) {
                out.write(holder.getEncoded());
            }
            return out.toByteArray();
        }
        if (name.startsWith("shared-secret")) {
            CMSAuthenticatedData data = new CMSAuthenticatedData(encoding, digests());
            check(data.getRecipientInfos().size() == 1, "one recipient");
            RecipientInformation recipient = data.getRecipientInfos().getRecipients().iterator().next();
            byte[] content = recipient.getContent(new JcePasswordAuthenticatedRecipient(password.toCharArray())
                .setProvider("BC").setPasswordConversionScheme(PasswordRecipient.PKCS5_SCHEME2_UTF8));
            check(Arrays.equals(data.getMac(), recipient.getMac()), "the MAC");
            check(Arrays.equals(data.getContentDigest(), recipient.getContentDigest()), "the content digest");
            return content;
        }
        CMSSignedData data = new CMSSignedData(encoding);
        List<SignerInformation> signers = new java.util.ArrayList<>(data.getSignerInfos().getSigners());
        check(signers.size() == 1, "one signer");
        check(signers.get(0).getSID().match(certificate), "the signer's identifier");
        check(signers.get(0).verify(
            new JcaSimpleSignerInfoVerifierBuilder().setProvider("BC").build(certificate)), "the signature");
        boolean response = data.getSignedContentTypeOID().equals(CMCObjectIdentifiers.id_cct_PKIResponse.getId());
        check(response == name.startsWith("response"), "the content type");
        byte[] content = (byte[])data.getSignedContent().getContent();
        if (response) {
            return PKIResponse.getInstance(content).getEncoded("DER");
        }
        return PKIData.getInstance(content).getEncoded("DER");
    }

    public static void main(String[] args) throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        if (args[0].equals("make")) {
            make(args[1], args[2]);
            return;
        }
        X509CertificateHolder certificate = new X509CertificateHolder(Hex.decode(args[3]));
        for (int i = 4; i < args.length; i += 2) {
            System.out.println(Hex.toHexString(
                open(args[i], Hex.decode(args[i + 1]), certificate, args[1] + args[2])));
        }
    }
}

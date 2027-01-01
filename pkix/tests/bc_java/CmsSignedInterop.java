// The bc-java side of tests/cms_signed/cms_bc_java.rs: signed-data with an RSASSA-PSS signer, in
// both directions.
//
//   java -cp bcprov.jar:bcutil.jar:bcpkix.jar CmsSignedInterop.java verify
//           <certificate DER hex> <message hex> [<detached content hex>]
//       verifies the message's one signer with the certificate and prints "valid", then
//       the content type if it is not id-data and what it reads of the signer's attributes: the signing time in seconds, the
//       signing-certificate-v2 hash and whether it has an issuerSerial, and the DER of the
//       CMS algorithm protection attribute's value.
//   java -cp ... CmsSignedInterop.java make <SHA-256|SHA-384|SHA-512> <salt length>
//           <default|spec> <attached|detached>
//       prints the hex of a new RSA certificate and of a message over "signed by bc-java"
//       signed with its key under RSASSA-PSS: by the signature's name ("default", which
//       takes the salt length from the digest) or by a PSSParameterSpec ("spec").

import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Security;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.util.Collections;
import java.util.Date;

import javax.security.auth.x500.X500Principal;

import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.cms.Attribute;
import org.bouncycastle.asn1.cms.AttributeTable;
import org.bouncycastle.asn1.cms.CMSAlgorithmProtection;
import org.bouncycastle.asn1.cms.CMSAttributes;
import org.bouncycastle.asn1.cms.Time;
import org.bouncycastle.asn1.ess.ESSCertIDv2;
import org.bouncycastle.asn1.ess.SigningCertificateV2;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.cert.jcajce.JcaCertStore;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.cms.CMSProcessableByteArray;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.CMSSignedDataGenerator;
import org.bouncycastle.cms.SignerInformation;
import org.bouncycastle.cms.jcajce.JcaSignerInfoGeneratorBuilder;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.util.encoders.Hex;

public class CmsSignedInterop
{
    private static final String BC = "BC";

    public static void main(String[] args)
        throws Exception
    {
        Security.addProvider(new BouncyCastleProvider());
        if (args[0].equals("verify"))
        {
            verify(args);
        }
        else
        {
            make(args[1], Integer.parseInt(args[2]), args[3].equals("spec"), args[4].equals("detached"));
        }
    }

    private static void verify(String[] args)
        throws Exception
    {
        X509Certificate certificate = (X509Certificate)CertificateFactory.getInstance("X.509", BC)
            .generateCertificate(new ByteArrayInputStream(Hex.decode(args[1])));
        CMSSignedData signedData = args.length > 3
            ? new CMSSignedData(new CMSProcessableByteArray(Hex.decode(args[3])), Hex.decode(args[2]))
            : new CMSSignedData(Hex.decode(args[2]));
        SignerInformation signer = signedData.getSignerInfos().getSigners().iterator().next();
        if (!signer.verify(new JcaSimpleSignerInfoVerifierBuilder().setProvider(BC).build(certificate)))
        {
            throw new IllegalStateException("the signature does not verify");
        }
        System.out.println("valid");
        if (!signedData.getSignedContentTypeOID().equals("1.2.840.113549.1.7.1"))
        {
            System.out.println("contentType=" + signedData.getSignedContentTypeOID());
        }
        AttributeTable signed = signer.getSignedAttributes();
        Attribute time = signed.get(CMSAttributes.signingTime);
        if (time != null)
        {
            Date date = Time.getInstance(time.getAttrValues().getObjectAt(0)).getDate();
            System.out.println("signingTime=" + date.getTime() / 1000);
        }
        Attribute signing = signed.get(PKCSObjectIdentifiers.id_aa_signingCertificateV2);
        if (signing != null)
        {
            ESSCertIDv2 id = SigningCertificateV2.getInstance(signing.getAttrValues().getObjectAt(0)).getCerts()[0];
            System.out.println("signingCertificateV2=" + Hex.toHexString(id.getCertHash())
                + " issuerSerial=" + (id.getIssuerSerial() != null));
        }
        Attribute protection = signed.get(CMSAttributes.cmsAlgorithmProtect);
        if (protection != null)
        {
            ASN1Encodable value = protection.getAttrValues().getObjectAt(0);
            // Parsed as the type before it is shown.
            CMSAlgorithmProtection.getInstance(value);
            System.out.println("algorithmProtection="
                + Hex.toHexString(value.toASN1Primitive().getEncoded(ASN1Encoding.DER)));
        }
    }

    private static void make(String hash, int saltLength, boolean spec, boolean detached)
        throws Exception
    {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA", BC);
        generator.initialize(2048);
        KeyPair pair = generator.generateKeyPair();
        X500Principal name = new X500Principal("CN=bc-java RSA-PSS signer");
        long now = System.currentTimeMillis();
        X509Certificate certificate = new JcaX509CertificateConverter().setProvider(BC).getCertificate(
            new JcaX509v3CertificateBuilder(name, BigInteger.valueOf(7), new Date(now - 60000L),
                new Date(now + 86400000L), name, pair.getPublic())
                .build(new JcaContentSignerBuilder("SHA256withRSA").setProvider(BC).build(pair.getPrivate())));

        String compact = hash.replace("-", "");
        JcaContentSignerBuilder builder = spec
            ? new JcaContentSignerBuilder("RSASSA-PSS",
                new PSSParameterSpec(hash, "MGF1", new MGF1ParameterSpec(hash), saltLength, 1))
            : new JcaContentSignerBuilder(compact + "withRSAandMGF1");
        ContentSigner signer = builder.setProvider(BC).build(pair.getPrivate());
        CMSSignedDataGenerator messages = new CMSSignedDataGenerator();
        messages.addSignerInfoGenerator(new JcaSignerInfoGeneratorBuilder(
            new JcaDigestCalculatorProviderBuilder().setProvider(BC).build()).build(signer, certificate));
        messages.addCertificates(new JcaCertStore(Collections.singletonList(certificate)));
        CMSSignedData signedData =
            messages.generate(new CMSProcessableByteArray("signed by bc-java".getBytes("UTF-8")), !detached);
        System.out.println(Hex.toHexString(certificate.getEncoded()));
        System.out.println(Hex.toHexString(signedData.toASN1Structure().getEncoded(ASN1Encoding.DER)));
    }
}

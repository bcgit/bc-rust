// The bc-java side of bc-rust's pkix/tests/algorithms/lms_bc_java.rs: what LMS and HSS keys signed, in
// certificates, CRLs, a certification request and CMS signed-data (RFC 9802, RFC 9708), for
// bc-rust, which verifies these signatures and does not make them, to read.
//
//   java -cp bcprov.jar:bcutil.jar:bcpkix.jar LmsInterop.java write <directory>
//       writes the files of bc-test-data's pkix/lms: its README.md lists them. The keys come
//       from a fixed seed and the dates are fixed, so the files are the same on every run.
//   java -cp ... LmsInterop.java make <directory>
//       writes the same files with new keys.
//   java -cp ... LmsInterop.java key <SubjectPublicKeyInfo DER hex> ...
//       reads each public key and prints the hex of the SubjectPublicKeyInfo bc-java writes for
//       it, a space and its number of levels.

import java.io.File;
import java.io.OutputStream;
import java.math.BigInteger;
import java.nio.file.Files;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Security;
import java.security.spec.X509EncodedKeySpec;
import java.util.Date;

import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERSet;
import org.bouncycastle.asn1.cms.Attribute;
import org.bouncycastle.asn1.cms.AttributeTable;
import org.bouncycastle.asn1.cms.CMSAttributes;
import org.bouncycastle.asn1.cms.Time;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.CRLNumber;
import org.bouncycastle.asn1.x509.CRLReason;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v2CRLBuilder;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cms.CMSProcessableByteArray;
import org.bouncycastle.cms.CMSSignedDataGenerator;
import org.bouncycastle.cms.DefaultSignedAttributeTableGenerator;
import org.bouncycastle.cms.SignerInfoGeneratorBuilder;
import org.bouncycastle.crypto.params.LMOtsParameters;
import org.bouncycastle.crypto.params.LMSigParameters;
import org.bouncycastle.jcajce.interfaces.LMSKey;
import org.bouncycastle.jcajce.spec.LMSHSSKeyGenParameterSpec;
import org.bouncycastle.jcajce.spec.LMSKeyGenParameterSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.DigestCalculatorProvider;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequestBuilder;
import org.bouncycastle.util.encoders.Hex;

public class LmsInterop
{
    private static final String BC = "BC";
    private static final byte[] CONTENT = bytes("signed by bc-java");
    private static final AlgorithmIdentifier SHA256 =
        new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256);
    private static final AlgorithmIdentifier SHAKE256 =
        new AlgorithmIdentifier(NISTObjectIdentifiers.id_shake256);
    private static final AlgorithmIdentifier SHA512 =
        new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha512);

    // The four hash functions of SP 800-208, each with its tree of height 5 and its Winternitz
    // parameter 8, which makes the shortest signatures.
    private static final Family[] FAMILIES = {
        new Family("sha256", LMSigParameters.lms_sha256_n32_h5, LMOtsParameters.sha256_n32_w8, SHA256),
        new Family("sha256-192", LMSigParameters.lms_sha256_n24_h5, LMOtsParameters.sha256_n24_w8, SHA256),
        new Family("shake256", LMSigParameters.lms_shake256_n32_h5, LMOtsParameters.shake256_n32_w8, SHAKE256),
        new Family("shake256-192", LMSigParameters.lms_shake256_n24_h5, LMOtsParameters.shake256_n24_w8,
            SHAKE256)
    };

    private static SecureRandom random;
    private static File directory;

    public static void main(String[] args)
        throws Exception
    {
        Security.addProvider(new BouncyCastleProvider());
        if (args[0].equals("key"))
        {
            for (int i = 1; i != args.length; i++)
            {
                PublicKey key = KeyFactory.getInstance("LMS", BC)
                    .generatePublic(new X509EncodedKeySpec(Hex.decode(args[i])));
                // Its own encoding, and not the octets it was read from.
                SubjectPublicKeyInfo info = SubjectPublicKeyInfo.getInstance(key.getEncoded());
                System.out.println(Hex.toHexString(info.getEncoded(ASN1Encoding.DER)) + " " + ((LMSKey)key).getLevels());
            }
            return;
        }
        random = args[0].equals("write") ? new FixedRandom() : new SecureRandom();
        directory = new File(args[1]);
        everyKey();
        chain();
        refused();
    }

    /** A self-signed certificate and two messages under a key of each hash function and one or two levels. */
    private static void everyKey()
        throws Exception
    {
        for (Family family : FAMILIES)
        {
            for (int levels = 1; levels <= 2; levels++)
            {
                String name = family.name + "-l" + levels;
                Key key = levels == 1 ? new Key("bc-java " + name, family)
                    : new Key("bc-java " + name, family, family);
                write(name + ".crt", certificate(key, 1, key, true, KeyUsage.keyCertSign).getEncoded());
                write(name + "-attributes.p7s", message(key, family.digest, true));
                write(name + "-no-attributes.p7s", message(key, family.digest, false));
            }
        }
    }

    /** A root, a CA and end entities, each over another hash function, the CRLs of the two issuers, and a request. */
    private static void chain()
        throws Exception
    {
        Key root = new Key("bc-java root", FAMILIES[0], FAMILIES[0]);
        Key ca = new Key("bc-java CA", FAMILIES[3]);
        Key ee = new Key("bc-java end entity", FAMILIES[1]);
        write("root.crt", certificate(root, 1, root, true, KeyUsage.keyCertSign | KeyUsage.cRLSign).getEncoded());
        write("ca.crt", certificate(root, 2, ca, true, KeyUsage.keyCertSign | KeyUsage.cRLSign).getEncoded());
        write("ee.crt", certificate(ca, 3, ee, false, KeyUsage.digitalSignature).getEncoded());
        write("ee-revoked.crt", certificate(ca, 4, ee, false, KeyUsage.digitalSignature).getEncoded());
        write("ee-no-key-usage.crt", certificate(ca, 5, ee, false, 0).getEncoded());
        write("root.crl", crl(root, 0));
        write("ca.crl", crl(ca, 4));
        write("ee.p10", new PKCS10CertificationRequestBuilder(ee.name, ee.info).build(ee.signer(SHA256)).getEncoded());

        // What RFC 9802 Section 6 has an HSS certificate not assert.
        write("refused-ee-key-cert-sign.crt",
            certificate(ca, 6, ee, false, KeyUsage.digitalSignature | KeyUsage.keyCertSign).getEncoded());
        write("refused-ee-key-encipherment.crt",
            certificate(ca, 7, ee, false, KeyUsage.digitalSignature | KeyUsage.keyEncipherment).getEncoded());
        write("refused-ca-key-agreement.crt",
            certificate(root, 8, ca, true, KeyUsage.keyCertSign | KeyUsage.keyAgreement).getEncoded());
    }

    /** Signatures that bc-java verifies in structures the RFCs or SP 800-208 do not allow. */
    private static void refused()
        throws Exception
    {
        Key key = new Key("bc-java refused", FAMILIES[0]);
        AlgorithmIdentifier algorithm = key.info.getAlgorithm();
        AlgorithmIdentifier withNull = new AlgorithmIdentifier(algorithm.getAlgorithm(), DERNull.INSTANCE);
        byte[] raw = key.info.getPublicKeyData().getOctets();

        // RFC 8708's HSS-LMS-HashSig-PublicKey, before its errata: an OCTET STRING in the BIT STRING.
        write("refused-octet-string-key.crt", certificate(key, 1, key.name,
            new SubjectPublicKeyInfo(algorithm, new DEROctetString(raw)), key.signer(SHA256)).getEncoded());
        write("refused-key-parameters.crt", certificate(key, 2, key.name,
            new SubjectPublicKeyInfo(withNull, raw), key.signer(SHA256)).getEncoded());
        write("refused-signature-parameters.crt", certificate(key, 3, key.name, key.info,
            new Renamed(key.signer(SHA256), withNull)).getEncoded());
        write("refused-sha512-attributes.p7s", message(key, SHA512, true));
        write("refused-sha512-no-attributes.p7s", message(key, SHA512, false));
        // SP 800-208 Section 4 has one hash function for all the trees of a key.
        Key mixed = new Key("bc-java two hash functions", FAMILIES[0], FAMILIES[2]);
        write("refused-two-hash-functions.crt", certificate(mixed, 1, mixed, true, KeyUsage.keyCertSign).getEncoded());
        write("sha512-signer.crt", certificate(key, 4, key, true, KeyUsage.digitalSignature).getEncoded());
    }

    private static X509CertificateHolder certificate(Key issuer, int serial, Key subject, boolean ca, int keyUsage)
        throws Exception
    {
        X509v3CertificateBuilder builder = builder(issuer.name, serial, subject.name, subject.info);
        if (ca)
        {
            builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(true));
        }
        if (keyUsage != 0)
        {
            builder.addExtension(Extension.keyUsage, true, new KeyUsage(keyUsage));
        }
        return builder.build(issuer.signer(issuer.family.digest));
    }

    private static X509CertificateHolder certificate(Key issuer, int serial, X500Name subject,
        SubjectPublicKeyInfo info, ContentSigner signer)
        throws Exception
    {
        return builder(issuer.name, serial, subject, info).build(signer);
    }

    private static X509v3CertificateBuilder builder(X500Name issuer, int serial, X500Name subject,
        SubjectPublicKeyInfo info)
    {
        return new X509v3CertificateBuilder(issuer, BigInteger.valueOf(serial), date("2027-01-01"),
            date("2047-01-01"), subject, info);
    }

    private static byte[] crl(Key issuer, int revoked)
        throws Exception
    {
        X509v2CRLBuilder builder = new X509v2CRLBuilder(issuer.name, date("2027-01-01"));
        builder.setNextUpdate(date("2047-01-01"));
        builder.addExtension(Extension.cRLNumber, false, new CRLNumber(BigInteger.ONE));
        if (revoked != 0)
        {
            builder.addCRLEntry(BigInteger.valueOf(revoked), date("2027-01-01"), CRLReason.keyCompromise);
        }
        return builder.build(issuer.signer(issuer.family.digest)).getEncoded();
    }

    /** A message of one signer, named by the issuer and serial number of the key's own certificate. */
    private static byte[] message(Key key, AlgorithmIdentifier digest, boolean attributes)
        throws Exception
    {
        DigestCalculatorProvider digests = new JcaDigestCalculatorProviderBuilder().setProvider(BC).build();
        SignerInfoGeneratorBuilder builder = new SignerInfoGeneratorBuilder(digests);
        if (attributes)
        {
            ASN1EncodableVector table = new ASN1EncodableVector();
            table.add(new Attribute(CMSAttributes.signingTime, new DERSet(new Time(date("2027-01-01")))));
            builder.setSignedAttributeGenerator(
                new DefaultSignedAttributeTableGenerator(new AttributeTable(table)));
        }
        else
        {
            builder.setDirectSignature(true);
        }
        X509CertificateHolder holder = certificate(key, 1, key, true, KeyUsage.digitalSignature);
        CMSSignedDataGenerator generator = new CMSSignedDataGenerator();
        generator.addSignerInfoGenerator(builder.build(key.signer(digest), holder));
        return generator.generate(new CMSProcessableByteArray(CONTENT), true)
            .toASN1Structure().getEncoded(ASN1Encoding.DER);
    }

    private static void write(String name, byte[] encoding)
        throws Exception
    {
        Files.write(new File(directory, name).toPath(), encoding);
    }

    private static Date date(String day)
    {
        return Date.from(java.time.Instant.parse(day + "T00:00:00Z"));
    }

    private static byte[] bytes(String text)
    {
        return text.getBytes(java.nio.charset.StandardCharsets.UTF_8);
    }

    private static class Family
    {
        final String name;
        final LMSKeyGenParameterSpec sets;
        final AlgorithmIdentifier digest;

        Family(String name, LMSigParameters tree, LMOtsParameters oneTime, AlgorithmIdentifier digest)
        {
            this.name = name;
            this.sets = new LMSKeyGenParameterSpec(tree, oneTime);
            this.digest = digest;
        }
    }

    private static class Key
    {
        final X500Name name;
        final Family family;
        final KeyPair pair;
        final SubjectPublicKeyInfo info;

        /** A key of a tree over each of the families, from the top. */
        Key(String name, Family... families)
            throws Exception
        {
            this.name = new X500Name("CN=" + name);
            this.family = families[0];
            LMSKeyGenParameterSpec[] trees = new LMSKeyGenParameterSpec[families.length];
            for (int i = 0; i != trees.length; i++)
            {
                trees[i] = families[i].sets;
            }
            KeyPairGenerator generator = KeyPairGenerator.getInstance("LMS", BC);
            if (trees.length == 1)
            {
                generator.initialize(trees[0], random);
            }
            else
            {
                generator.initialize(new LMSHSSKeyGenParameterSpec(trees), random);
            }
            this.pair = generator.generateKeyPair();
            this.info = SubjectPublicKeyInfo.getInstance(pair.getPublic().getEncoded());
        }

        /** A signer that CMS is told signs with "digest", which a certificate does not say. */
        ContentSigner signer(AlgorithmIdentifier digest)
            throws Exception
        {
            return new JcaContentSignerBuilder("LMS", digest).setProvider(BC).setSecureRandom(random)
                .build(pair.getPrivate());
        }
    }

    /** A signer that names its algorithm another way. */
    private static class Renamed
        implements ContentSigner
    {
        private final ContentSigner signer;
        private final AlgorithmIdentifier algorithm;

        Renamed(ContentSigner signer, AlgorithmIdentifier algorithm)
        {
            this.signer = signer;
            this.algorithm = algorithm;
        }

        public AlgorithmIdentifier getAlgorithmIdentifier()
        {
            return algorithm;
        }

        public OutputStream getOutputStream()
        {
            return signer.getOutputStream();
        }

        public byte[] getSignature()
        {
            return signer.getSignature();
        }
    }

    /** The SHA-256 of a counter, again and again: for test keys only. */
    private static class FixedRandom
        extends SecureRandom
    {
        private int counter;

        public void nextBytes(byte[] out)
        {
            try
            {
                for (int i = 0; i < out.length; i += 32)
                {
                    byte[] block = MessageDigest.getInstance("SHA-256").digest(bytes("bc-rust LMS " + counter++));
                    System.arraycopy(block, 0, out, i, Math.min(32, out.length - i));
                }
            }
            catch (java.security.NoSuchAlgorithmException e)
            {
                throw new IllegalStateException(e);
            }
        }
    }
}

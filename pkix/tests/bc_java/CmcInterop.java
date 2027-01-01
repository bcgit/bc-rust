// The bc-java side of bc-rust's pkix/tests/cmc_bc_java.rs: the structures of CMC (RFC 10002), in both
// directions. bc-java's classes for them are of RFC 5272.
//
//   java -cp bcprov.jar:bcutil.jar:bcpkix.jar CmcInterop.java make
//       prints a line "<structure> <case> <hex>" for each of a fixed set of encodings. Those
//       under "Refused <structure>-<case>" bc-java writes and RFC 10002 does not allow.
//   java -cp ... CmcInterop.java reencode <structure> <hex> [<structure> <hex> ...]
//       decodes each encoding with the structure's class and prints the hex of what the class
//       then writes.
//   java -cp ... CmcInterop.java write <directory>
//       writes what "make" prints to <directory>/<structure>.txt, a line "<case> <hex>" each:
//       bc-test-data's pkix/cmc.

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.OutputStream;
import java.math.BigInteger;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DERSet;
import org.bouncycastle.asn1.DERTaggedObject;
import org.bouncycastle.asn1.DERUTF8String;
import org.bouncycastle.asn1.cmc.BodyPartID;
import org.bouncycastle.asn1.cmc.BodyPartList;
import org.bouncycastle.asn1.cmc.BodyPartPath;
import org.bouncycastle.asn1.cmc.BodyPartReference;
import org.bouncycastle.asn1.cmc.CMCObjectIdentifiers;
import org.bouncycastle.asn1.cmc.CMCStatus;
import org.bouncycastle.asn1.cmc.CMCStatusInfoV2Builder;
import org.bouncycastle.asn1.cmc.CMCUnsignedData;
import org.bouncycastle.asn1.cmc.CertificationRequest;
import org.bouncycastle.asn1.cmc.OtherMsg;
import org.bouncycastle.asn1.cmc.PKIData;
import org.bouncycastle.asn1.cmc.PKIResponse;
import org.bouncycastle.asn1.cmc.TaggedAttribute;
import org.bouncycastle.asn1.cmc.TaggedCertificationRequest;
import org.bouncycastle.asn1.cmc.TaggedContentInfo;
import org.bouncycastle.asn1.cmc.TaggedRequest;
import org.bouncycastle.asn1.cms.CMSObjectIdentifiers;
import org.bouncycastle.asn1.cms.ContentInfo;
import org.bouncycastle.asn1.crmf.CertReqMsg;
import org.bouncycastle.asn1.edec.EdECObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.crmf.CertificateRequestMessageBuilder;
import org.bouncycastle.cms.CMSProcessableByteArray;
import org.bouncycastle.cms.CMSSignedDataGenerator;
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.bouncycastle.crypto.signers.Ed25519Signer;
import org.bouncycastle.crypto.util.SubjectPublicKeyInfoFactory;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.pkcs.PKCS10CertificationRequestBuilder;
import org.bouncycastle.util.encoders.Hex;

public class CmcInterop
{
    // Under the OID bc-java's tests use for what is not registered.
    private static final ASN1ObjectIdentifier OTHER = new ASN1ObjectIdentifier("1.3.6.1.4.1.22554.999.1");

    private static final Map<String, List<String>> made = new LinkedHashMap<String, List<String>>();

    public static void main(String[] args)
        throws Exception
    {
        if (args[0].equals("reencode"))
        {
            for (int i = 1; i < args.length; i += 2)
            {
                System.out.println(encode(decode(args[i], Hex.decode(args[i + 1]))));
            }
            return;
        }
        make();
        for (Map.Entry<String, List<String>> structure : made.entrySet())
        {
            if (args[0].equals("write"))
            {
                Files.write(new File(args[1], structure.getKey() + ".txt").toPath(), structure.getValue());
                continue;
            }
            for (String line : structure.getValue())
            {
                System.out.println(structure.getKey() + " " + line);
            }
        }
    }

    private static ASN1Encodable decode(String structure, byte[] encoding)
    {
        switch (structure)
        {
        case "BodyPartID":
            return BodyPartID.getInstance(encoding);
        case "BodyPartPath":
            return BodyPartPath.getInstance(encoding);
        case "BodyPartReference":
            return BodyPartReference.getInstance(encoding);
        case "TaggedAttribute":
            return TaggedAttribute.getInstance(encoding);
        case "TaggedCertificationRequest":
            return TaggedCertificationRequest.getInstance(encoding);
        case "TaggedRequest":
            return TaggedRequest.getInstance(encoding);
        case "TaggedContentInfo":
            return TaggedContentInfo.getInstance(encoding);
        case "OtherMsg":
            return OtherMsg.getInstance(encoding);
        case "CMCUnsignedData":
            return CMCUnsignedData.getInstance(encoding);
        case "PKIData":
            return PKIData.getInstance(encoding);
        case "PKIResponse":
            return PKIResponse.getInstance(encoding);
        default:
            throw new IllegalArgumentException(structure);
        }
    }

    private static String encode(ASN1Encodable value)
        throws Exception
    {
        return Hex.toHexString(value.toASN1Primitive().getEncoded(ASN1Encoding.DER));
    }

    private static void add(String structure, String name, ASN1Encodable value)
        throws Exception
    {
        made.computeIfAbsent(structure, k -> new ArrayList<String>()).add(name + " " + encode(value));
    }

    private static BodyPartID id(long id)
    {
        return new BodyPartID(id);
    }

    private static BodyPartPath path(long... ids)
    {
        BodyPartID[] parts = new BodyPartID[ids.length];
        for (int i = 0; i != ids.length; i++)
        {
            parts[i] = id(ids[i]);
        }
        return new BodyPartPath(parts);
    }

    private static TaggedAttribute control(long id, ASN1ObjectIdentifier type, ASN1Encodable... values)
    {
        return new TaggedAttribute(id(id), type, new DERSet(values));
    }

    private static ASN1Encodable octets(int first, int length)
    {
        byte[] octets = new byte[length];
        for (int i = 0; i != length; i++)
        {
            octets[i] = (byte)(first + i);
        }
        return new DEROctetString(octets);
    }

    /** An Ed25519 key of a fixed seed, so that what it signs is the same on every run. */
    private static ContentSigner signer(final Ed25519PrivateKeyParameters key)
    {
        return new ContentSigner()
        {
            private final ByteArrayOutputStream content = new ByteArrayOutputStream();

            public AlgorithmIdentifier getAlgorithmIdentifier()
            {
                return new AlgorithmIdentifier(EdECObjectIdentifiers.id_Ed25519);
            }

            public OutputStream getOutputStream()
            {
                return content;
            }

            public byte[] getSignature()
            {
                Ed25519Signer signer = new Ed25519Signer();
                signer.init(true, key);
                signer.update(content.toByteArray(), 0, content.size());
                return signer.generateSignature();
            }
        };
    }

    private static TaggedRequest other(long id)
    {
        return TaggedRequest.getInstance(new DERTaggedObject(false, 2,
            new DERSequence(new ASN1Encodable[]{ id(id), OTHER, new DERUTF8String("a request of another kind") })));
    }

    private static TaggedRequest crmf(Ed25519PrivateKeyParameters key, BigInteger certReqId)
        throws Exception
    {
        CertificateRequestMessageBuilder builder = new CertificateRequestMessageBuilder(certReqId);
        builder.setSubject(new X500Name("CN=crmf.example.org"));
        builder.setPublicKey(SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(key.generatePublicKey()));
        builder.setProofOfPossessionSigningKeySigner(signer(key));
        return new TaggedRequest(CertReqMsg.getInstance(builder.build().getEncoded()));
    }

    private static void make()
        throws Exception
    {
        Ed25519PrivateKeyParameters key = new Ed25519PrivateKeyParameters(Hex.decode(
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"), 0);
        SubjectPublicKeyInfo publicKey = SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(key.generatePublicKey());

        for (long id : new long[]{ 0, 1, 127, 128, 255, 256, 65535, 2147483647L, 2147483648L, 4294967295L })
        {
            add("BodyPartID", Long.toString(id), id(id));
        }

        add("BodyPartPath", "one", path(1));
        add("BodyPartPath", "three", path(1, 4294967295L, 201));
        add("BodyPartPath", "current", path(0));

        add("BodyPartReference", "id", new BodyPartReference(id(201)));
        add("BodyPartReference", "path", new BodyPartReference(path(1, 201)));

        TaggedAttribute nonce = control(103, CMCObjectIdentifiers.id_cmc_senderNonce, octets(0, 16));
        TaggedAttribute identification = control(102, CMCObjectIdentifiers.id_cmc_identification, new DERUTF8String("client 17"));
        TaggedAttribute status = control(104, CMCObjectIdentifiers.id_cmc_statusInfoV2,
            new CMCStatusInfoV2Builder(CMCStatus.success, new BodyPartID[]{ id(201), id(4294967295L) }).build());
        TaggedAttribute batch = control(105, CMCObjectIdentifiers.id_cmc_batchRequests,
            new BodyPartList(new BodyPartID[]{ id(1), id(2) }));
        add("TaggedAttribute", "senderNonce", nonce);
        add("TaggedAttribute", "identification", identification);
        add("TaggedAttribute", "transactionId", control(1, CMCObjectIdentifiers.id_cmc_transactionId, new ASN1Integer(10001)));
        add("TaggedAttribute", "statusInfoV2", status);
        add("TaggedAttribute", "batchRequests", batch);
        add("TaggedAttribute", "unknown", control(5, OTHER, DERNull.INSTANCE));
        add("TaggedAttribute", "no-values", control(6, OTHER));
        add("TaggedAttribute", "two-values", control(7, OTHER, octets(0x20, 2), new ASN1Integer(7)));

        CertificationRequest pkcs10 = CertificationRequest.getInstance(new PKCS10CertificationRequestBuilder(
            new X500Name("CN=pkcs10.example.org"), publicKey).build(signer(key)).getEncoded());
        CertificationRequest nullSubject = CertificationRequest.getInstance(new PKCS10CertificationRequestBuilder(
            new X500Name(""), publicKey).build(signer(key)).getEncoded());
        TaggedCertificationRequest tagged = new TaggedCertificationRequest(id(301), pkcs10);
        add("TaggedCertificationRequest", "subject", tagged);
        add("TaggedCertificationRequest", "null-subject", new TaggedCertificationRequest(id(302), nullSubject));

        TaggedRequest tcr = new TaggedRequest(tagged);
        TaggedRequest crm = crmf(key, BigInteger.valueOf(201));
        add("TaggedRequest", "tcr", tcr);
        add("TaggedRequest", "crm", crm);
        add("TaggedRequest", "crm-largest", crmf(key, BigInteger.valueOf(4294967295L)));
        add("TaggedRequest", "orm", other(401));

        ContentInfo data = new ContentInfo(CMSObjectIdentifiers.data, octets(0x30, 20));
        PKIData inner = new PKIData(new TaggedAttribute[]{ nonce }, new TaggedRequest[]{ crm },
            new TaggedContentInfo[0], new OtherMsg[0]);
        ContentInfo signed = ContentInfo.getInstance(new CMSSignedDataGenerator().generate(
            new CMSProcessableByteArray(CMCObjectIdentifiers.id_cct_PKIData, inner.getEncoded(ASN1Encoding.DER)), true)
            .toASN1Structure().getEncoded(ASN1Encoding.DER));
        TaggedContentInfo taggedData = new TaggedContentInfo(id(1), data);
        TaggedContentInfo taggedSigned = new TaggedContentInfo(id(2), signed);
        add("TaggedContentInfo", "data", taggedData);
        add("TaggedContentInfo", "signed-pkidata", taggedSigned);

        OtherMsg message = new OtherMsg(id(501), OTHER, new DERUTF8String("other"));
        add("OtherMsg", "string", message);
        add("OtherMsg", "sequence", new OtherMsg(id(502), OTHER, new DERSequence(new ASN1Encodable[]{ new ASN1Integer(1), DERNull.INSTANCE })));

        add("CMCUnsignedData", "string", new CMCUnsignedData(path(2, 102), OTHER, new DERUTF8String("removable")));
        add("CMCUnsignedData", "sequence", new CMCUnsignedData(path(102), OTHER, new DERSequence(octets(1, 200))));

        TaggedAttribute[] noControls = new TaggedAttribute[0];
        TaggedRequest[] noRequests = new TaggedRequest[0];
        TaggedContentInfo[] noContentInfos = new TaggedContentInfo[0];
        OtherMsg[] noMessages = new OtherMsg[0];
        add("PKIData", "empty", new PKIData(noControls, noRequests, noContentInfos, noMessages));
        add("PKIData", "pkcs10", new PKIData(new TaggedAttribute[]{ identification, nonce }, new TaggedRequest[]{ tcr }, noContentInfos, noMessages));
        add("PKIData", "crmf", inner);
        add("PKIData", "batch", new PKIData(new TaggedAttribute[]{ batch, nonce }, noRequests,
            new TaggedContentInfo[]{ taggedData, taggedSigned }, noMessages));
        add("PKIData", "every-part", new PKIData(new TaggedAttribute[]{ identification, nonce, batch },
            new TaggedRequest[]{ tcr, crm, other(401) }, new TaggedContentInfo[]{ taggedData, taggedSigned }, new OtherMsg[]{ message }));

        add("PKIResponse", "empty", new PKIResponse(noControls, noContentInfos, noMessages));
        add("PKIResponse", "status", new PKIResponse(status));
        add("PKIResponse", "every-part", new PKIResponse(new TaggedAttribute[]{ status, nonce },
            new TaggedContentInfo[]{ taggedData }, new OtherMsg[]{ message }));

        add("Refused", "BodyPartPath-empty", path());
        add("Refused", "CMCUnsignedData-empty-path", new CMCUnsignedData(path(), OTHER, DERNull.INSTANCE));
        add("Refused", "PKIData-repeated-in-a-sequence", new PKIData(new TaggedAttribute[]{ nonce, nonce }, noRequests, noContentInfos, noMessages));
        add("Refused", "PKIData-repeated-across-sequences", new PKIData(new TaggedAttribute[]{ nonce }, new TaggedRequest[]{ other(103) }, noContentInfos, noMessages));
        add("Refused", "PKIData-repeated-certReqId", new PKIData(new TaggedAttribute[]{ control(201, OTHER) }, new TaggedRequest[]{ crm }, noContentInfos, noMessages));
        add("Refused", "PKIData-numbered-0", new PKIData(new TaggedAttribute[]{ control(0, OTHER) }, noRequests, noContentInfos, noMessages));
        add("Refused", "PKIData-certReqId-out-of-range", new PKIData(noControls, new TaggedRequest[]{ crmf(key, BigInteger.valueOf(4294967296L)) }, noContentInfos, noMessages));
        add("Refused", "PKIData-certReqId-negative", new PKIData(noControls, new TaggedRequest[]{ crmf(key, BigInteger.valueOf(-1)) }, noContentInfos, noMessages));
        add("Refused", "PKIResponse-repeated", new PKIResponse(new TaggedAttribute[]{ status }, noContentInfos, new OtherMsg[]{ new OtherMsg(id(104), OTHER, DERNull.INSTANCE) }));
        add("Refused", "PKIResponse-numbered-0", new PKIResponse(noControls, new TaggedContentInfo[]{ new TaggedContentInfo(id(0), data) }, noMessages));
    }
}

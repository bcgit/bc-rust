// The bc-java side of bc-rust's pkix/tests/cmc/cmc_bc_java.rs: the structures of CMC (RFC 10002), in both
// directions.
//
//   java -cp bcprov.jar:bcutil.jar:bcpkix.jar CmcInterop.java make
//       prints a line "<structure> <case> <hex>" for each of a fixed set of encodings. Those
//       under "Refused <structure>-<case>" and "RefusedControl <case>" RFC 10002 does not allow.
//       Those under "EarlierControl <case>" are the "Control" of the same case as RFC 5272 or RFC
//       6402 had it.
//   java -cp ... CmcInterop.java reencode <structure> <hex> [<structure> <hex> ...]
//       decodes each encoding with the structure's class and prints the hex of what the class
//       then writes. "Control" is a TaggedAttribute whose value goes through its own class.
//   java -cp ... CmcInterop.java write <directory>
//       writes what "make" prints to <directory>/<structure>.txt, a line "<case> <hex>" each:
//       bc-test-data's pkix/cmc.
//
// What is made is the same under every bc-java: what some version's classes do not write is put
// together here from the module of RFC 10002 Appendix A.1. bc-java up to 1.87 has no class for
// ChangeSubjectName and leaves the tag [1] out of extendedFailInfo; none has one for AddExtensions. Such
// a value is read as what bc-java has a class for, an ASN1Sequence if nothing else.

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.OutputStream;
import java.math.BigInteger;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.bouncycastle.asn1.ASN1Boolean;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.ASN1Set;
import org.bouncycastle.asn1.ASN1TaggedObject;
import org.bouncycastle.asn1.ASN1UTF8String;
import org.bouncycastle.asn1.DERGeneralizedTime;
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
import org.bouncycastle.asn1.cmc.CMCFailInfo;
import org.bouncycastle.asn1.cmc.CMCObjectIdentifiers;
import org.bouncycastle.asn1.cmc.CMCPublicationInfo;
import org.bouncycastle.asn1.cmc.CMCStatus;
import org.bouncycastle.asn1.cmc.CMCStatusInfo;
import org.bouncycastle.asn1.cmc.CMCStatusInfoBuilder;
import org.bouncycastle.asn1.cmc.CMCStatusInfoV2;
import org.bouncycastle.asn1.cmc.CMCStatusInfoV2Builder;
import org.bouncycastle.asn1.cmc.CMCUnsignedData;
import org.bouncycastle.asn1.cmc.CertificationRequest;
import org.bouncycastle.asn1.cmc.ControlsProcessed;
import org.bouncycastle.asn1.cmc.DecryptedPOP;
import org.bouncycastle.asn1.cmc.EncryptedPOP;
import org.bouncycastle.asn1.cmc.ExtendedFailInfo;
import org.bouncycastle.asn1.cmc.GetCRL;
import org.bouncycastle.asn1.cmc.GetCert;
import org.bouncycastle.asn1.cmc.IdentityProofV2;
import org.bouncycastle.asn1.cmc.LraPopWitness;
import org.bouncycastle.asn1.cmc.ModCertTemplate;
import org.bouncycastle.asn1.cmc.OtherMsg;
import org.bouncycastle.asn1.cmc.PKIData;
import org.bouncycastle.asn1.cmc.PKIResponse;
import org.bouncycastle.asn1.cmc.PendInfo;
import org.bouncycastle.asn1.cmc.PopLinkWitnessV2;
import org.bouncycastle.asn1.cmc.PublishTrustAnchors;
import org.bouncycastle.asn1.cmc.RevokeRequest;
import org.bouncycastle.asn1.cmc.TaggedAttribute;
import org.bouncycastle.asn1.cmc.TaggedCertificationRequest;
import org.bouncycastle.asn1.cmc.TaggedContentInfo;
import org.bouncycastle.asn1.cmc.TaggedRequest;
import org.bouncycastle.asn1.cms.AuthEnvelopedData;
import org.bouncycastle.asn1.cms.CMSObjectIdentifiers;
import org.bouncycastle.asn1.cms.ContentInfo;
import org.bouncycastle.asn1.cms.EncryptedContentInfo;
import org.bouncycastle.asn1.cms.EnvelopedData;
import org.bouncycastle.asn1.cms.IssuerAndSerialNumber;
import org.bouncycastle.asn1.cms.KeyTransRecipientInfo;
import org.bouncycastle.asn1.cms.RecipientIdentifier;
import org.bouncycastle.asn1.cms.RecipientInfo;
import org.bouncycastle.asn1.crmf.CertReqMsg;
import org.bouncycastle.asn1.crmf.CertTemplateBuilder;
import org.bouncycastle.asn1.crmf.PKIPublicationInfo;
import org.bouncycastle.asn1.crmf.SinglePubInfo;
import org.bouncycastle.asn1.edec.EdECObjectIdentifiers;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.CRLReason;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.Extensions;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.ReasonFlags;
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

    private static final ASN1ObjectIdentifier RA_IDENTITY_WITNESS = new ASN1ObjectIdentifier("1.3.6.1.5.5.7.7.35");
    private static final ASN1ObjectIdentifier CHANGE_SUBJECT_NAME = new ASN1ObjectIdentifier("1.3.6.1.5.5.7.7.36");
    private static final ASN1ObjectIdentifier RESPONSE_BODY = new ASN1ObjectIdentifier("1.3.6.1.5.5.7.7.37");

    private static final AlgorithmIdentifier SHA256 = new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256);
    private static final AlgorithmIdentifier HMAC_SHA256 = new AlgorithmIdentifier(PKCSObjectIdentifiers.id_hmacWithSHA256);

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

    /** Whether this bc-java writes the [1] of extendedFailInfo. */
    private static final boolean TAGS_EXTENDED_FAIL_INFO = hasExtendedFailInfo(extendedStatus());

    private static ASN1Encodable extendedStatus()
    {
        return new CMCStatusInfoV2Builder(CMCStatus.failed, id(201))
            .setOtherInfo(new ExtendedFailInfo(OTHER, new ASN1Integer(7))).build();
    }

    private static boolean hasExtendedFailInfo(ASN1Encodable statusInfoV2)
    {
        ASN1Sequence members = ASN1Sequence.getInstance(statusInfoV2.toASN1Primitive());
        return members.getObjectAt(members.size() - 1).toASN1Primitive() instanceof ASN1TaggedObject;
    }

    /** A ChangeSubjectName through bc-java's class for it, where there is one. */
    private static ASN1Encodable changeSubjectName(ASN1Encodable value)
    {
        Class<?> type;
        try
        {
            type = Class.forName("org.bouncycastle.asn1.cmc.ChangeSubjectName");
        }
        catch (ClassNotFoundException e)
        {
            return ASN1Sequence.getInstance(value);
        }
        try
        {
            return (ASN1Encodable)type.getMethod("getInstance", Object.class).invoke(null, value);
        }
        catch (ReflectiveOperationException e)
        {
            throw new IllegalStateException(e);
        }
    }

    /** The value of a control through the class bc-java has for it, if it has one. */
    private static ASN1Encodable decodeValue(ASN1ObjectIdentifier type, ASN1Encodable value)
    {
        switch (Integer.parseInt(type.getId().substring(type.getId().lastIndexOf('.') + 1)))
        {
        case 1:
            return CMCStatusInfo.getInstance(value);
        case 2:
            return ASN1UTF8String.getInstance(value);
        case 3:
        case 4:
        case 6:
        case 7:
        case 18:
        case 19:
        case 21:
        case 22:
        case 23:
            return ASN1OctetString.getInstance(value);
        case 5:
            return ASN1Integer.getInstance(value);
        case 8:
            return ASN1Sequence.getInstance(value);
        case 36:
            return changeSubjectName(value);
        case 9:
            return EncryptedPOP.getInstance(value);
        case 10:
            return DecryptedPOP.getInstance(value);
        case 11:
            return LraPopWitness.getInstance(value);
        case 15:
            return GetCert.getInstance(value);
        case 16:
            return GetCRL.getInstance(value);
        case 17:
            return RevokeRequest.getInstance(value);
        case 24:
            return IssuerAndSerialNumber.getInstance(value);
        case 25:
            return TAGS_EXTENDED_FAIL_INFO || !hasExtendedFailInfo(value)
                ? CMCStatusInfoV2.getInstance(value) : ASN1Sequence.getInstance(value);
        case 26:
            return PublishTrustAnchors.getInstance(value);
        case 27:
            return BodyPartID.getInstance(value);
        case 28:
        case 29:
            return BodyPartList.getInstance(value);
        case 30:
            return CMCPublicationInfo.getInstance(value);
        case 31:
            return ModCertTemplate.getInstance(value);
        case 32:
            return ControlsProcessed.getInstance(value);
        case 33:
            return PopLinkWitnessV2.getInstance(value);
        case 34:
            return IdentityProofV2.getInstance(value);
        case 35:
        case 37:
            return BodyPartPath.getInstance(value);
        default:
            throw new IllegalArgumentException(type.getId());
        }
    }

    private static ASN1Encodable decode(String structure, byte[] encoding)
    {
        switch (structure)
        {
        case "Control":
            TaggedAttribute attribute = TaggedAttribute.getInstance(encoding);
            return new TaggedAttribute(attribute.getBodyPartID(), attribute.getAttrType(), new DERSet(
                decodeValue(attribute.getAttrType(), attribute.getAttrValues().getObjectAt(0))));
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

    private static byte[] hash(int first)
    {
        return ((ASN1OctetString)octets(first, 32)).getOctets();
    }

    private static BodyPartID[] ids(long... ids)
    {
        BodyPartID[] parts = new BodyPartID[ids.length];
        for (int i = 0; i != ids.length; i++)
        {
            parts[i] = id(ids[i]);
        }
        return parts;
    }

    private static ASN1Encodable sequence(ASN1Encodable... members)
    {
        return new DERSequence(members);
    }

    private static void addControl(String name, ASN1ObjectIdentifier type, ASN1Encodable value)
        throws Exception
    {
        add("Control", name, control(100, type, value));
    }

    private static void refuseControl(String name, ASN1ObjectIdentifier type, ASN1Encodable... values)
        throws Exception
    {
        add("RefusedControl", name, control(100, type, values));
    }

    private static void makeControls(TaggedRequest tcr, TaggedRequest crm, SubjectPublicKeyInfo publicKey)
        throws Exception
    {
        X500Name issuer = new X500Name("CN=ca.example.org");
        GeneralName uri = new GeneralName(GeneralName.uniformResourceIdentifier, "http://example.org/crl");
        DERGeneralizedTime time = new DERGeneralizedTime("20270203040506Z");
        PendInfo pendInfo = new PendInfo(Hex.decode("70656e64"), time);
        ASN1ObjectIdentifier status = CMCObjectIdentifiers.id_cmc_statusInfo;
        ASN1ObjectIdentifier statusV2 = CMCObjectIdentifiers.id_cmc_statusInfoV2;

        addControl("statusInfo-success", status, new CMCStatusInfoBuilder(CMCStatus.success, id(201)).build());
        addControl("statusInfo-failed", status, new CMCStatusInfoBuilder(CMCStatus.failed, ids(201, 102))
            .setStatusString("no").setOtherInfo(CMCFailInfo.badIdentity).build());
        addControl("statusInfo-pending", status, new CMCStatusInfoBuilder(CMCStatus.pending, id(201))
            .setOtherInfo(pendInfo).build());

        addControl("identification", CMCObjectIdentifiers.id_cmc_identification, new DERUTF8String("client 17 \u00e9"));
        addControl("identityProof", CMCObjectIdentifiers.id_cmc_identityProof, octets(0x40, 20));
        addControl("dataReturn", CMCObjectIdentifiers.id_cmc_dataReturn, octets(0x50, 5));
        addControl("dataReturn-empty", CMCObjectIdentifiers.id_cmc_dataReturn, octets(0, 0));
        addControl("transactionId", CMCObjectIdentifiers.id_cmc_transactionId, new ASN1Integer(10001));
        addControl("transactionId-large", CMCObjectIdentifiers.id_cmc_transactionId, new ASN1Integer(BigInteger.ONE.shiftLeft(160)));
        addControl("transactionId-negative", CMCObjectIdentifiers.id_cmc_transactionId, new ASN1Integer(-1));
        addControl("senderNonce", CMCObjectIdentifiers.id_cmc_senderNonce, octets(0, 16));
        addControl("recipientNonce", CMCObjectIdentifiers.id_cmc_recipientNonce, octets(16, 16));

        Extension extension = new Extension(Extension.basicConstraints, true, new BasicConstraints(0).getEncoded());
        addControl("addExtensions", CMCObjectIdentifiers.id_cmc_addExtensions,
            sequence(id(2), sequence(id(201), id(301)), sequence(extension)));
        addControl("addExtensions-empty", CMCObjectIdentifiers.id_cmc_addExtensions, sequence(id(0), sequence(), sequence()));

        // A POP Proof Value for a recipient named by its key identifier; nothing in them decrypts.
        ASN1Set recipients = new DERSet(new RecipientInfo(new KeyTransRecipientInfo(
            new RecipientIdentifier((ASN1OctetString)octets(0x20, 20)),
            new AlgorithmIdentifier(PKCSObjectIdentifiers.id_RSAES_OAEP), (ASN1OctetString)octets(0x50, 32))));
        ContentInfo enveloped = new ContentInfo(CMSObjectIdentifiers.envelopedData, new EnvelopedData(null, recipients,
            new EncryptedContentInfo(CMSObjectIdentifiers.data, new AlgorithmIdentifier(
                NISTObjectIdentifiers.id_aes128_CBC, octets(0, 16)), (ASN1OctetString)octets(0x30, 32)), (ASN1Set)null));
        ContentInfo authEnveloped = new ContentInfo(CMSObjectIdentifiers.authEnvelopedData, new AuthEnvelopedData(null,
            recipients, new EncryptedContentInfo(CMSObjectIdentifiers.data, new AlgorithmIdentifier(
                NISTObjectIdentifiers.id_aes128_GCM, sequence(octets(0, 12), new ASN1Integer(16))),
                (ASN1OctetString)octets(0x30, 32)), null, (ASN1OctetString)octets(0x70, 16), null));
        addControl("encryptedPOP-tcr", CMCObjectIdentifiers.id_cmc_encryptedPOP,
            new EncryptedPOP(tcr, authEnveloped, HMAC_SHA256, SHA256, hash(0x60)));
        addControl("encryptedPOP-crm", CMCObjectIdentifiers.id_cmc_encryptedPOP,
            new EncryptedPOP(crm, enveloped, HMAC_SHA256, SHA256, hash(0x60)));
        addControl("decryptedPOP", CMCObjectIdentifiers.id_cmc_decryptedPOP, new DecryptedPOP(id(201), HMAC_SHA256, hash(0x61)));
        addControl("lraPOPWitness", CMCObjectIdentifiers.id_cmc_lraPOPWitness,
            new LraPopWitness(id(0), new DERSequence(ids(201, 301))));
        addControl("lraPOPWitness-empty", CMCObjectIdentifiers.id_cmc_lraPOPWitness, new LraPopWitness(id(2), new DERSequence()));

        addControl("getCert", CMCObjectIdentifiers.id_cmc_getCert, new GetCert(new GeneralName(issuer), BigInteger.valueOf(4660)));
        addControl("getCRL-issuer", CMCObjectIdentifiers.id_cmc_getCRL, new GetCRL(issuer, null, null, null));
        addControl("getCRL-all", CMCObjectIdentifiers.id_cmc_getCRL,
            new GetCRL(issuer, uri, time, new ReasonFlags(ReasonFlags.keyCompromise | ReasonFlags.superseded)));
        addControl("getCRL-time", CMCObjectIdentifiers.id_cmc_getCRL, new GetCRL(issuer, null, time, null));
        addControl("revokeRequest", CMCObjectIdentifiers.id_cmc_revokeRequest, new RevokeRequest(issuer,
            new ASN1Integer(4660), CRLReason.lookup(CRLReason.unspecified), null, null, null));
        addControl("revokeRequest-all", CMCObjectIdentifiers.id_cmc_revokeRequest, new RevokeRequest(issuer,
            new ASN1Integer(4660), CRLReason.lookup(CRLReason.keyCompromise), time,
            new DEROctetString(Hex.decode("736563726574")), new DERUTF8String("lost")));
        addControl("revokeRequest-comment", CMCObjectIdentifiers.id_cmc_revokeRequest, new RevokeRequest(issuer,
            new ASN1Integer(4660), CRLReason.lookup(CRLReason.aACompromise), null, null, new DERUTF8String("lost")));
        addControl("regInfo", CMCObjectIdentifiers.id_cmc_regInfo, octets(0x70, 3));
        addControl("responseInfo", CMCObjectIdentifiers.id_cmc_responseInfo, octets(0x71, 3));
        addControl("queryPending", CMCObjectIdentifiers.id_cmc_queryPending, new DEROctetString(Hex.decode("70656e64")));
        addControl("popLinkRandom", CMCObjectIdentifiers.id_cmc_popLinkRandom, octets(0x80, 64));
        addControl("popLinkWitness", CMCObjectIdentifiers.id_cmc_popLinkWitness, octets(0x41, 20));
        addControl("confirmCertAcceptance", CMCObjectIdentifiers.id_cmc_confirmCertAcceptance,
            new IssuerAndSerialNumber(issuer, BigInteger.valueOf(4660)));

        addControl("statusInfoV2-success", statusV2, new CMCStatusInfoV2Builder(CMCStatus.success, ids(201, 4294967295L)).build());
        addControl("statusInfoV2-failed", statusV2, new CMCStatusInfoV2Builder(CMCStatus.failed, id(1))
            .setStatusString("no").setOtherInfo(CMCFailInfo.authDataFail).build());
        addControl("statusInfoV2-pending", statusV2, new CMCStatusInfoV2Builder(CMCStatus.pending, id(201))
            .setOtherInfo(pendInfo).build());
        addControl("statusInfoV2-path", statusV2, CMCStatusInfoV2.getInstance(
            sequence(CMCStatus.partial, sequence(path(2, 201), id(3)), new DERUTF8String("more later"), pendInfo)));
        ASN1Encodable extended = sequence(OTHER, new ASN1Integer(7));
        addControl("statusInfoV2-extended", statusV2, TAGS_EXTENDED_FAIL_INFO ? extendedStatus()
            : sequence(CMCStatus.failed, sequence(id(201)), new DERTaggedObject(false, 1, extended)));

        addControl("trustedAnchors", CMCObjectIdentifiers.id_cmc_trustedAnchors,
            new PublishTrustAnchors(BigInteger.valueOf(9), SHA256, new byte[][]{ hash(1), hash(2) }));
        addControl("trustedAnchors-none", CMCObjectIdentifiers.id_cmc_trustedAnchors,
            new PublishTrustAnchors(BigInteger.valueOf(10), SHA256, new byte[0][]));
        addControl("authData", CMCObjectIdentifiers.id_cmc_authData, id(2));
        addControl("batchRequests", CMCObjectIdentifiers.id_cmc_batchRequests, new BodyPartList(ids(1, 2)));
        addControl("batchResponses", CMCObjectIdentifiers.id_cmc_batchResponses, new BodyPartList(id(1)));
        addControl("publishCert", CMCObjectIdentifiers.id_cmc_publishCert, new CMCPublicationInfo(SHA256,
            new byte[][]{ hash(3) }, new PKIPublicationInfo(new SinglePubInfo(SinglePubInfo.web, uri))));
        addControl("publishCert-dontPublish", CMCObjectIdentifiers.id_cmc_publishCert, new CMCPublicationInfo(SHA256,
            new byte[0][], new PKIPublicationInfo(PKIPublicationInfo.dontPublish)));

        CertTemplateBuilder template = new CertTemplateBuilder().setSubject(new X500Name("CN=new.example.org"))
            .setPublicKey(publicKey).setExtensions(new Extensions(extension));
        addControl("modCertTemplate", CMCObjectIdentifiers.id_cmc_modCertTemplate,
            new ModCertTemplate(path(0), new BodyPartList(id(201)), true, template.build()));
        addControl("modCertTemplate-remove", CMCObjectIdentifiers.id_cmc_modCertTemplate,
            new ModCertTemplate(path(1, 2), new BodyPartList(ids(201, 301)), false, template.build()));
        addControl("controlProcessed", CMCObjectIdentifiers.id_cmc_controlProcessed, new ControlsProcessed(
            new BodyPartReference[]{ new BodyPartReference(id(101)), new BodyPartReference(path(2, 102)) }));
        addControl("popLinkWitnessV2", CMCObjectIdentifiers.id_cmc_popLinkWitnessV2, new PopLinkWitnessV2(SHA256, HMAC_SHA256, hash(4)));
        addControl("identityProofV2", CMCObjectIdentifiers.id_cmc_identityProofV2, new IdentityProofV2(SHA256, HMAC_SHA256, hash(5)));
        addControl("raIdentityWitness", RA_IDENTITY_WITNESS, path(2, 102));
        GeneralNames names = new GeneralNames(new GeneralName(GeneralName.dNSName, "new.example.org"));
        addControl("changeSubjectName", CHANGE_SUBJECT_NAME,
            changeSubjectName(sequence(new X500Name("CN=new.example.org"), new DERTaggedObject(false, 1, names))));
        addControl("changeSubjectName-subject", CHANGE_SUBJECT_NAME,
            changeSubjectName(sequence(new X500Name("CN=new.example.org"))));
        addControl("changeSubjectName-subjectAlt", CHANGE_SUBJECT_NAME,
            changeSubjectName(sequence(new DERTaggedObject(false, 1, names))));
        addControl("responseBody", RESPONSE_BODY, path(1));

        add("EarlierControl", "statusInfoV2-extended", control(100, statusV2,
            sequence(CMCStatus.failed, sequence(id(201)), extended)));
        add("EarlierControl", "changeSubjectName", control(100, CHANGE_SUBJECT_NAME,
            sequence(new X500Name("CN=new.example.org"), names)));
        add("EarlierControl", "changeSubjectName-subjectAlt", control(100, CHANGE_SUBJECT_NAME, sequence(names)));

        refuseControl("statusInfo-extended", status, sequence(CMCStatus.failed, sequence(id(201)), extended));
        refuseControl("statusInfoV2-no-parts", statusV2, sequence(CMCStatus.success, sequence()));
        refuseControl("statusInfo-no-parts", status, sequence(CMCStatus.success, sequence()));
        refuseControl("controlProcessed-no-parts", CMCObjectIdentifiers.id_cmc_controlProcessed, sequence(sequence()));
        refuseControl("batchRequests-no-parts", CMCObjectIdentifiers.id_cmc_batchRequests, sequence());
        refuseControl("modCertTemplate-no-requests", CMCObjectIdentifiers.id_cmc_modCertTemplate,
            sequence(path(0), sequence(), template.build()));
        refuseControl("modCertTemplate-no-path", CMCObjectIdentifiers.id_cmc_modCertTemplate,
            sequence(sequence(), new BodyPartList(id(201)), template.build()));
        refuseControl("modCertTemplate-replace-encoded", CMCObjectIdentifiers.id_cmc_modCertTemplate,
            sequence(path(0), new BodyPartList(id(201)), ASN1Boolean.TRUE, template.build()));
        refuseControl("raIdentityWitness-no-path", RA_IDENTITY_WITNESS, sequence());
        refuseControl("changeSubjectName-neither", CHANGE_SUBJECT_NAME, sequence());
        refuseControl("changeSubjectName-empty-subjectAlt", CHANGE_SUBJECT_NAME,
            sequence(new DERTaggedObject(false, 1, sequence())));
        refuseControl("changeSubjectName-empty-untagged-subjectAlt", CHANGE_SUBJECT_NAME,
            sequence(new X500Name("CN=new.example.org"), sequence()));
        refuseControl("authData-out-of-range", CMCObjectIdentifiers.id_cmc_authData, new ASN1Integer(4294967296L));
        refuseControl("senderNonce-no-values", CMCObjectIdentifiers.id_cmc_senderNonce);
        refuseControl("senderNonce-two-values", CMCObjectIdentifiers.id_cmc_senderNonce, octets(1, 2), octets(2, 2));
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
        makeControls(tcr, crm, publicKey);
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

        add("Refused", "BodyPartPath-empty", sequence());
        add("Refused", "CMCUnsignedData-empty-path", sequence(sequence(), OTHER, DERNull.INSTANCE));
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

// bc-java's half of the LMS and HSS interoperation test (tests/lms_bc_java_tests.rs): bc-rust
// verifies LMS and HSS signatures and does not make them, so the keys and signatures of the test
// are made here.
//
//   java -cp <bcprov jar> LmsInterop.java sign <message hex> <signatures> <key>...
//
// A key is its levels from the top, separated by commas, each <LMS typecode>:<LM-OTS typecode>
// in decimal: "5:4" is one tree of LMS_SHA256_M32_H5 over LMOTS_SHA256_N32_W8, and "6:3,5:4" a
// tree of LMS_SHA256_M32_H10 over LMOTS_SHA256_N32_W4 above trees of the first. For each key, a
// new HSS key pair is generated and <signatures> signatures of the message made with it, each
// with the next leaf, and each verified here; the output is in the layout of bc-test-data's
// pqc/crypto/lms/depth_1.txt.

import java.security.SecureRandom;

import org.bouncycastle.crypto.params.HSSKeyGenerationParameters;
import org.bouncycastle.crypto.params.HSSPrivateKeyParameters;
import org.bouncycastle.crypto.params.HSSPublicKeyParameters;
import org.bouncycastle.crypto.params.LMOtsParameters;
import org.bouncycastle.crypto.params.LMSParameters;
import org.bouncycastle.crypto.params.LMSigParameters;
import org.bouncycastle.crypto.signers.HSSSigner;
import org.bouncycastle.util.encoders.Hex;

public class LmsInterop
{
    public static void main(String[] args)
        throws Exception
    {
        if (args.length < 4 || !args[0].equals("sign"))
        {
            throw new IllegalArgumentException("usage: sign <message hex> <signatures> <key>...");
        }
        byte[] message = Hex.decode(args[1]);
        int signatures = Integer.parseInt(args[2]);
        SecureRandom random = new SecureRandom();
        StringBuilder out = new StringBuilder();
        for (int k = 3; k < args.length; k++)
        {
            String[] levels = args[k].split(",");
            LMSParameters[] parameters = new LMSParameters[levels.length];
            out.append("Depth: ").append(levels.length).append('\n');
            for (int i = 0; i < levels.length; i++)
            {
                String[] types = levels[i].split(":");
                parameters[i] = LMSParameters.create(
                    LMSigParameters.getParametersForType(Integer.parseInt(types[0])),
                    LMOtsParameters.getParametersForType(Integer.parseInt(types[1])));
                out.append("LMType: ").append(types[0]).append('\n');
            }
            for (int i = 0; i < levels.length; i++)
            {
                out.append("LMOtsType: ").append(levels[i].split(":")[1]).append('\n');
            }
            HSSPrivateKeyParameters privateKey =
                HSSPrivateKeyParameters.generate(new HSSKeyGenerationParameters(parameters, random));
            HSSPublicKeyParameters publicKey = privateKey.getPublicKey();
            out.append("HSSPublicKey: ").append(Hex.toHexString(publicKey.getEncoded())).append('\n');
            out.append("Message: ").append(Hex.toHexString(message)).append('\n');
            for (int s = 0; s < signatures; s++)
            {
                HSSSigner signer = new HSSSigner();
                signer.init(true, privateKey);
                byte[] signature = signer.generateSignature(message);
                HSSSigner verifier = new HSSSigner();
                verifier.init(false, publicKey);
                if (!verifier.verifySignature(message, signature))
                {
                    throw new IllegalStateException(args[k] + ": bc-java does not verify its own signature");
                }
                out.append("Signature: ").append(Hex.toHexString(signature)).append('\n');
            }
            out.append('\n');
        }
        System.out.print(out);
    }
}

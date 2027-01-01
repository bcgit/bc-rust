import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.params.Argon2Parameters;
import org.bouncycastle.util.encoders.Hex;

/**
 * Prints the rows of VECTORS in mod.rs, from BC Java's Argon2BytesGenerator:
 *
 * java -cp bcprov.jar Argon2idVectors.java
 */
public class Argon2idVectors
{
    private static final int[] TAG = { 32, 4, 64, 65, 96, 97, 128, 200, 5, 33, 63, 1024 };
    private static final int[] PASSWORD = { 0, 1, 16, 32, 127, 128, 129, 300 };
    private static final int[] SALT = { 16, 8, 0, 32, 1, 200, 16 };
    private static final int[] SECRET = { 0, 8, 32, 0, 200 };
    private static final int[] DATA = { 0, 12, 0, 300 };

    private static int row = 0;

    public static void main(String[] args)
    {
        for (int p : new int[]{ 1, 2, 3, 4, 8 })
        {
            for (int t = 1; t <= 4; t++)
            {
                // The least memory, and two sizes that are no multiple of 4p.
                print(8 * p, t, p);
                print(8 * p + 4 * p - 1, t, p);
                print(53 * p + 1, t, p);
            }
        }
        // Segments of 128 blocks, one fewer and one more, where a second address block starts.
        print(4 * 127, 1, 1);
        print(4 * 128, 2, 1);
        print(4 * 129, 2, 1);
        print(4 * 3 * 300 + 7, 2, 3);
        print(4 * 4 * 257, 3, 4);
    }

    private static void print(int m, int t, int p)
    {
        int tagLen = TAG[row % TAG.length];
        byte[] password = input(0, PASSWORD[row % PASSWORD.length]);
        byte[] salt = input(1, SALT[row % SALT.length]);
        byte[] secret = input(2, SECRET[row % SECRET.length]);
        byte[] data = input(3, DATA[row % DATA.length]);
        row++;

        Argon2BytesGenerator generator = new Argon2BytesGenerator();
        generator.init(new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
            .withVersion(Argon2Parameters.ARGON2_VERSION_13)
            .withMemoryAsKB(m).withIterations(t).withParallelism(p)
            .withSalt(salt).withSecret(secret).withAdditional(data).build());
        byte[] tag = new byte[tagLen];
        generator.generateBytes(password, tag);

        System.out.println("    (" + m + ", " + t + ", " + p + ", [" + password.length + ", " + salt.length + ", "
            + secret.length + ", " + data.length + "], \"" + Hex.toHexString(tag) + "\"),");
    }

    /** Byte i of input number n is 31i + 67n + 1. */
    private static byte[] input(int n, int length)
    {
        byte[] bytes = new byte[length];
        for (int i = 0; i < length; i++)
        {
            bytes[i] = (byte)(31 * i + 67 * n + 1);
        }
        return bytes;
    }
}

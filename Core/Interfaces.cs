namespace CryptoCoursework7.Core;

public interface ISymmetricCipher
{
    int BlockSize { get; }
    void SetKey(byte[] key);
    byte[] Encrypt(byte[] block);
    byte[] Decrypt(byte[] block);
}

public enum CipherAlgorithm : byte { Camellia = 1, Serpent = 2 }
public enum CipherMode : byte { ECB, CBC, PCBC, CFB, OFB, CTR, RandomDelta }
public enum PaddingMode : byte { Zeros, AnsiX923, PKCS7, ISO10126 }

public static class CipherFactory
{
    public static ISymmetricCipher Create(CipherAlgorithm algorithm) => algorithm switch
    {
        CipherAlgorithm.Camellia => new Camellia(),
        CipherAlgorithm.Serpent => new Serpent(),
        _ => throw new ArgumentException("Неизвестный алгоритм.")
    };

    public static void ValidateKey(byte[] key)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (key.Length != 16 && key.Length != 24 && key.Length != 32)
            throw new ArgumentException("Ключ должен содержать 16, 24 или 32 байта.");
    }
}
